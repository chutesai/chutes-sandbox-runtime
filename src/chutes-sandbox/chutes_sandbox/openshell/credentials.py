"""The sealed credential release, opened in a short-lived helper.

sandboxd starts one helper process per envelope (``helper_command``: an isolated interpreter in
the sandbox's ``helpers`` cgroup, its environment fixed, no value in its argv or environment).
The helper receives the envelope, the session, the attached profiles and the providers already
installed on its stdin (JSON), and the sandbox's X25519 key-release private key (32 raw bytes)
on an inherited descriptor; it makes itself non-dumpable, opens the envelope with the shared
module's ``open_credential_release`` (its refusals, in their order), and installs
each provider in the TD-local gateway: ``provider create``, or ``provider update`` for a provider
the gateway already holds (one a replacing release names among the request's ``installed``, or any
of its ``unattached``: created by an earlier release whose attach failed), with
``--credential KEY`` for each key, the value passed in that one CLI process's
environment (``subprocess``'s ``env``: never in any argv, where ``/proc/<pid>/cmdline`` is
world-readable; the CLI reads a ``KEY``-only credential from its environment; v0.1.10, as
v0.1.9, takes values from argv or the environment only), then ``sandbox provider attach``. A
key outside the credential names a provider may use (``op.credential_env_name_allowed``, the
compiler's allowlist, checked here again), a key the CLI child's environment holds itself
(``reserved_key``) and a value of whitespace only (``blank_value``: the CLI's environment lookup
refuses it) are refused ``plaintext`` before any child. It prints the installed names, or the
refusal reason with the names installed before an ``install`` failure (and, as ``unattached``, a
provider whose attach failed after the gateway took it), and exits, so the plaintext
lives for that process's lifetime (Python cannot guarantee zeroed immutable buffers; the
bytearrays it holds are overwritten).

The helper's own argv and environment carry no value; the values do pass through the environment
of the CLI child the helper starts for each provider, because the CLI (v0.1.9 and v0.1.10) has no
descriptor or stdin input for a credential. That child is never root and never runs ``nsenter``:
the helper forks it (``run_cli_child``), and the child enters the sandbox's egress netns
(``setns`` on the netns path), drops every supplementary group and takes the CLI's own user and
group (``layout.CLI_USER``), sets no-new-privileges, points its standard descriptors at
``/dev/null``, closes every other descriptor and only then executes the CLI with its fixed
environment and the release's allowed names, so no root process ever runs with a value in its
environment and the CLI's loader starts unprivileged (its ``/proc/<pid>/environ`` is the CLI
user's and root's, for the child's lifetime). Every other CLI call, the attach included, runs
through ``GatewayCli.argv`` (``nsenter`` then ``setpriv`` to the same user) with the fixed
environment only.
"""

from __future__ import annotations

import ctypes
import json
import os
import signal
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Iterable, Mapping, Sequence

from chutes_sandbox_common import openshell_policy as op

from . import layout as layout_module

PR_SET_DUMPABLE = 4
PR_SET_NO_NEW_PRIVS = 38
CHILD_FAILED = 127
CHILD_POLL_SECONDS = 0.05
BOOT = (
    "import sys; sys.path[:0] = sys.argv[1].split(':'); "
    "from chutes_sandbox.openshell.credentials import main; "
    "sys.exit(main(sys.argv[2:]))"
)
HELPER_SECONDS = 120
CLI_SECONDS = 60


def helper_command(roots: Sequence[str], key_fd: int, key: str) -> list:
    return [sys.executable, "-I", "-B", "-c", BOOT, ":".join(roots), str(key_fd), key]


def _no_dump() -> None:
    try:
        libc = ctypes.CDLL(None, use_errno=True)
        libc.prctl(PR_SET_DUMPABLE, 0, 0, 0, 0)
    except OSError:
        pass


def _answer(**fields: Any) -> int:
    sys.stdout.write(json.dumps(fields, sort_keys=True) + "\n")
    sys.stdout.flush()
    return 0


def provider_arguments(
    name: str, profile: Mapping[str, Any], keys: Sequence[str], update: bool
) -> list:
    """The CLI's arguments for one provider as OpenShell v0.1.10 parses them
    (``openshell-cli`` ``ProviderCommands``): ``provider create --name <NAME> --type <TYPE>``,
    but ``provider update <NAME>``, the name positional (``--name`` on update exits
    2, "unexpected argument"); each key as ``--credential KEY``, the env lookup form, so its
    value is read from the child's environment and never in an argv. ``update``: a replacing
    release of a provider the gateway holds; it also blanks each of the profile's keys the
    envelope omits (``--credential KEY=``: an empty value, which the gateway deletes, so replace
    replaces). A provider the gateway does not hold is created, under a replace too."""
    if update:
        arguments = ["provider", "update", name]
    else:
        arguments = ["provider", "create", "--name", name, "--type", str(profile["id"])]
    for key in keys:
        arguments += ["--credential", key]
    if update:
        for key in op.profile_env_vars(profile):
            if key not in keys:
                arguments += ["--credential", f"{key}="]
    return arguments


def reserved_key(key: str, fixed: Iterable[str]) -> bool:
    """A credential key the CLI child's environment must not take from an envelope: one of its
    fixed names (``GatewayCli.environment``: ``HOME``, ``PATH``,
    ``OPENSHELL_TELEMETRY_ENABLED``, ...), any ``OPENSHELL_`` name, which the CLI reads as its
    own settings (``OPENSHELL_GATEWAY_ENDPOINT``, ...), or any name outside the credential
    names a provider may use (``op.credential_env_name_allowed``: the loader's, libc's, a TLS
    stack's, an interpreter's or a proxy's among them), which the compiler already refused.
    """
    return (
        key in fixed
        or key.startswith("OPENSHELL_")
        or not op.credential_env_name_allowed(key)
    )


def blank_value(value: str) -> bool:
    """A credential value of whitespace only, which the shared module admits (1 to 8,192 bytes
    without NUL) but the CLI's environment lookup refuses: refused ``plaintext`` before any
    child rather than failing that child's ``install``."""
    return not value.strip()


class AttachFailed(RuntimeError):
    """The provider call succeeded and its required attach did not: the gateway holds the
    provider unattached."""


def enter_and_drop(netns: str, uid: int, gid: int, prctl: Any) -> None:
    """The CLI child's steps before its exec, in order: enter the sandbox's egress netns (the
    netns path's descriptor, ``setns``), clear the supplementary groups, take the CLI's group
    and user (real, effective and saved), set no-new-privileges; then hold the result (no
    root id, no group left). Raises on any failure; the caller exits the child."""
    if uid == 0 or gid == 0:
        raise PermissionError("the CLI child never runs as root")
    fd = os.open(netns, os.O_RDONLY | os.O_CLOEXEC)
    try:
        os.setns(fd, os.CLONE_NEWNET)
    finally:
        os.close(fd)
    os.setgroups([])
    os.setresgid(gid, gid, gid)
    os.setresuid(uid, uid, uid)
    if prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0:
        raise OSError(ctypes.get_errno(), "PR_SET_NO_NEW_PRIVS")
    if (
        os.getresuid() != (uid, uid, uid)
        or os.getresgid() != (gid, gid, gid)
        or os.getgroups()
    ):
        raise PermissionError("the CLI child kept an identity it dropped")


def run_cli_child(
    lay,
    cli: Path,
    arguments: Sequence[str],
    environment: Mapping[str, str],
    timeout: float = CLI_SECONDS,
) -> int:
    """The CLI with a provider's values, as the CLI's own user in the sandbox's egress netns
    (the module docstring): the helper forks; the child runs ``enter_and_drop``, takes
    ``/dev/null`` as its standard descriptors, closes every other descriptor (the helper's
    key, request and answer included), changes to the CLI's home and executes ``cli`` with
    ``environment`` alone (``execve``: nothing inherited). Returns the child's exit status
    (127: a step before the exec failed); a child past ``timeout`` is killed
    (``subprocess.TimeoutExpired``)."""
    try:
        uid, gid = layout_module.cli_identity()
    except KeyError as exc:
        raise RuntimeError(f"the CLI's user: {exc}") from None
    argv = [str(cli), *arguments]
    env = {str(name): str(value) for name, value in environment.items()}
    netns = str(lay.netns)
    home = str(lay.cli_home)
    prctl = ctypes.CDLL(None, use_errno=True).prctl
    highest = os.sysconf("SC_OPEN_MAX")
    devnull = os.open(os.devnull, os.O_RDWR | os.O_CLOEXEC)
    try:
        pid = os.fork()
        if pid == 0:
            try:
                enter_and_drop(netns, uid, gid, prctl)
                for target in (0, 1, 2):
                    os.dup2(devnull, target)
                os.closerange(3, highest)
                os.chdir(home)
                os.execve(argv[0], argv, env)
            finally:
                os._exit(CHILD_FAILED)
    finally:
        os.close(devnull)
        env.clear()
    deadline = time.monotonic() + timeout
    while True:
        waited, status = os.waitpid(pid, os.WNOHANG)
        if waited == pid:
            return os.waitstatus_to_exitcode(status)
        if time.monotonic() >= deadline:
            try:
                os.kill(pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            os.waitpid(pid, 0)
            raise subprocess.TimeoutExpired(argv, timeout)
        time.sleep(CHILD_POLL_SECONDS)


def _install(
    lay,
    name: str,
    profile: Mapping[str, Any],
    values: Mapping[str, str],
    update: bool,
    attached: bool = False,
) -> None:
    """One provider: ``provider update`` (``update``: the gateway holds it) or ``provider
    create``, then ``sandbox provider attach``, whose failure is tolerated only for a provider
    already ``attached`` (it stays attached); otherwise ``AttachFailed``."""
    from .gateway import GatewayCli

    cli = GatewayCli(lay, spawn=None)  # type: ignore[arg-type]
    keys = sorted(values)
    verb = "update" if update else "create"
    arguments = provider_arguments(name, profile, keys, update)
    # The values go to this one non-root child's environment only (``execve``'s, nothing
    # inherited), never to an argv: ``/proc/<pid>/cmdline`` is world-readable, ``environ`` is
    # the owner's.
    environment = cli.environment()
    environment.update({key: values[key] for key in keys})
    try:
        returncode = run_cli_child(lay, cli.cli, arguments, environment, CLI_SECONDS)
    finally:
        environment.clear()
    if returncode != 0:
        raise RuntimeError(f"provider {verb} exited {returncode}")
    attach_argv = cli.argv(
        "sandbox", "provider", "attach", layout_module.SANDBOX_NAME, name
    )
    attach = subprocess.run(
        attach_argv,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        timeout=CLI_SECONDS,
    )
    if attach.returncode != 0 and not attached:
        raise AttachFailed(f"provider attach exited {attach.returncode}")


def main(argv: Sequence[str]) -> int:
    """The helper: ``<key fd> <sandbox key>``; stdin ``{envelope, session, profiles,
    installed, unattached}``; stdout one JSON answer."""
    _no_dump()
    from chutes_sandbox_common import sandbox_session as ss
    from cryptography.hazmat.primitives.asymmetric import x25519

    key_fd, key = int(argv[0]), argv[1]
    raw = bytearray(os.read(key_fd, 64))
    os.close(key_fd)
    try:
        recipient = x25519.X25519PrivateKey.from_private_bytes(bytes(raw))
    finally:
        raw[:] = b"\0" * len(raw)
    request = json.loads(sys.stdin.buffer.read())
    # What the gateway holds (sandboxd's record, failed releases' partial installs included):
    # ``installed`` attached (a replace updates those, an attach failure tolerated; another
    # release naming one is refused ``installed``), ``unattached`` created by a release whose
    # attach then failed (any release naming one updates it, its keys replaced, and requires its
    # attach). The rest are created.
    attached = set(request["installed"])
    unattached = set(request.get("unattached") or []) - attached
    try:
        opened = ss.open_credential_release(
            request["envelope"],
            session=request["session"],
            recipient=recipient,
            profiles=request["profiles"],
            installed=request["installed"],
        )
    except ss.CredentialReleaseError as exc:
        return _answer(result="refused", reason=exc.reason)
    lay = layout_module.Layout(key)
    replace = bool(request["envelope"]["header"]["replace"])
    installed: list = []
    left_unattached: list = []
    try:
        from .gateway import GatewayCli

        fixed = GatewayCli(lay, spawn=None).environment()  # type: ignore[arg-type]
        if any(
            reserved_key(credential_key, fixed) or blank_value(value)
            for values in opened["providers"].values()
            for credential_key, value in values.items()
        ):
            # The route's reason for a key or value the release may not carry; no child
            # started.
            return _answer(result="refused", reason="plaintext")
        for name in sorted(opened["providers"]):
            update = name in unattached or (replace and name in attached)
            try:
                _install(
                    lay,
                    name,
                    request["profiles"][name],
                    opened["providers"][name],
                    update,
                    attached=replace and name in attached,
                )
            except AttachFailed:
                left_unattached.append(name)
                raise
            installed.append(name)
    except (RuntimeError, OSError, subprocess.SubprocessError):
        if left_unattached:
            return _answer(
                result="refused",
                reason="install",
                installed=installed,
                unattached=left_unattached,
            )
        return _answer(result="refused", reason="install", installed=installed)
    finally:
        for values in opened["providers"].values():
            values.clear()
        opened.clear()
    return _answer(result="ok", installed=installed)


def parse_answer(returncode: int | None, stdout: bytes) -> dict:
    """The helper's answer as sandboxd reads it; anything else is ``install`` refused."""
    try:
        answer = json.loads(stdout.decode("utf-8").strip().splitlines()[-1])
    except (UnicodeDecodeError, IndexError, ValueError):
        return {"result": "refused", "reason": "install"}
    if returncode != 0 or not isinstance(answer, dict):
        return {"result": "refused", "reason": "install"}
    return answer


def module_roots() -> list:
    """The install roots holding ``chutes_sandbox`` and ``chutes_sandbox_common``."""
    import chutes_sandbox_common

    roots = []
    for module_file in (__file__, chutes_sandbox_common.__file__):
        root = str(
            Path(module_file).resolve().parents[2 if module_file == __file__ else 1]
        )
        if root not in roots:
            roots.append(root)
    return roots
