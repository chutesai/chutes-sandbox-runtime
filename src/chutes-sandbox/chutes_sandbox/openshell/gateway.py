"""The TD-local gateway's client: the pinned OpenShell CLI inside the egress netns.

The gateway of one sandbox listens only on ``127.0.0.1:17680`` inside that sandbox's egress netns,
with mTLS (its ``generate-certs`` material on the TD's /run) and no unauthenticated user. Its
only client is sandboxd (and the agent at the start), which reaches it
as ``nsenter --net=/run/netns/sbx-<key> -- setpriv --reuid=chutes-osh-cli
--regid=chutes-osh-cli --clear-groups --no-new-privs -- openshell ...``: the CLI never runs as
root, it runs as the CLI's own user (``layout.CLI_USER``) with no supplementary group and no new
privileges, with a client configuration of its own (``<base>/cli``, that user's, 0700: the
gateway's CA, the client certificate and key, the gateway's metadata) and a fixed environment
(``env -i``). The gateway's listener is TCP on the netns's loopback, so the non-root client
reaches it as root did; mTLS is the client's only credential. Every call goes through the
sandbox's helper spawner, so the CLI runs in the sandbox's ``helpers`` cgroup like podman's
processes. The one call that takes provider credentials (``credentials._install``) enters the
netns and drops to the same user itself, without ``nsenter`` or ``setpriv``, before it executes
the CLI with the values.

The CLI's JSON shapes used here are v0.1.10's, unchanged from v0.1.9 (``openshell-cli/src/
run.rs``): ``sandbox list -o json`` is ``{"sandboxes": [{id, name, phase, current_policy_version,
...}], "next_page_token"}`` and ``policy list <name> -o json`` is ``{"revisions": [{version, hash,
status, loaded_at_ms, ...}]}``; ``sandbox exec`` exits with the command's exit code. A shape that
does not read back refuses (``GatewayError``), never a guess.
"""

from __future__ import annotations

import asyncio
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Awaitable, Callable, Mapping, Sequence

from . import layout as layout_module
from . import release
from .layout import Layout

NSENTER = "/usr/bin/nsenter"
SETPRIV = "/usr/bin/setpriv"
ENV = "/usr/bin/env"
PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
READY_PHASE = "Ready"
TERMINAL_PHASES = ("Error", "Failed", "Deleting", "Deleted", "Unknown")


class GatewayError(RuntimeError):
    """The gateway did not answer as the pinned release does (``openshell_unavailable``)."""

    def __init__(self, message: str, reason: str = "gateway_lost"):
        super().__init__(message)
        self.reason = reason


@dataclass
class Result:
    rc: int
    stdout: bytes
    stderr: bytes


Spawn = Callable[..., Awaitable[asyncio.subprocess.Process]]


def client_files(lay: Layout) -> dict:
    """The CLI's configuration: ``{path: bytes}`` from the gateway's generated certificates
    (written once by the start, then given to the CLI's user: ``lifecycle.write_client_files``),
    naming the one gateway as active."""
    tls = lay.gateway_tls
    gateway = (
        lay.cli_home / ".config" / "openshell" / "gateways" / layout_module.GATEWAY_NAME
    )
    metadata = {
        "auth_mode": "mtls",
        "gateway_endpoint": lay.gateway_endpoint,
        "gateway_port": layout_module.GATEWAY_PORT,
        "is_remote": False,
        "name": layout_module.GATEWAY_NAME,
    }
    return {
        gateway / "mtls" / "ca.crt": (tls / "ca.crt").read_bytes(),
        gateway / "mtls" / "tls.crt": (tls / "client" / "tls.crt").read_bytes(),
        gateway / "mtls" / "tls.key": (tls / "client" / "tls.key").read_bytes(),
        gateway / "metadata.json": json.dumps(metadata, sort_keys=True).encode("ascii"),
        lay.cli_home
        / ".config"
        / "openshell"
        / "active_gateway": (layout_module.GATEWAY_NAME.encode("ascii")),
    }


def generate_certs_argv(lay: Layout, gateway_binary: Path | None = None) -> list:
    """``openshell-gateway generate-certs`` for the gateway's TLS and JWT material: like every
    OpenShell process, with telemetry off and inside the sandbox's egress netns (so nothing it
    could dial leaves but through the sandbox's fence)."""
    binary = gateway_binary or release.binary_path("gateway")
    return [
        ENV,
        "-i",
        f"PATH={PATH}",
        "LANG=C.UTF-8",
        f"HOME={lay.gateway_dir}",
        "OPENSHELL_TELEMETRY_ENABLED=false",
        NSENTER,
        f"--net={lay.netns}",
        "--",
        str(binary),
        "generate-certs",
        "--output-dir",
        str(lay.gateway_tls),
        "--server-san",
        "127.0.0.1",
        "--server-san",
        "localhost",
        "--server-san",
        "host.openshell.internal",
    ]


# The readiness probe, the image's own python (stdlib, isolated) in the egress netns.
READY_PROBE = (
    "import socket, sys; "
    "socket.create_connection(('127.0.0.1', int(sys.argv[1])), 1).close()"
)


def ready_argv(lay: Layout) -> list:
    """A probe that exits 0 once the gateway accepts a TCP connection on its port in the
    sandbox's egress netns (``lifecycle.wait_for_gateway``), with a fixed environment.
    """
    return [
        ENV,
        "-i",
        f"PATH={PATH}",
        "LANG=C.UTF-8",
        NSENTER,
        f"--net={lay.netns}",
        "--",
        str(layout_module.HOOK_PYTHON),
        "-I",
        "-B",
        "-c",
        READY_PROBE,
        str(layout_module.GATEWAY_PORT),
    ]


# The readiness wait's CLI process may take this long past its own ``--timeout``.
PROVIDER_STATUS_MARGIN_SECONDS = 5
PROVIDER_READY = "ready"
PROVIDER_SUPERSEDED = "superseded"
PROVIDER_NOT_READY = "not_ready"


def provider_ready(document: Any, provider: str) -> bool:
    """``sandbox provider status <sandbox> <provider> --wait -o json`` (v0.1.10
    ``provider_readiness::print_statuses``) reports the provider in effect: one target, state
    ``ready`` with its wait ``complete``, for this provider and the sandbox ``sbx``, the
    supervisor's observation acknowledging the credentials, the policy and the environment of
    new processes (``launch_environment_installed``: the workload boundary replaced its launch
    environment) at the desired revisions."""
    targets = document.get("targets") if isinstance(document, Mapping) else None
    if not isinstance(targets, list) or len(targets) != 1:
        return False
    (target,) = targets
    if not isinstance(target, Mapping):
        return False
    receipt = target.get("receipt")
    observed = target.get("observed")
    if not isinstance(receipt, Mapping) or not isinstance(observed, Mapping):
        return False
    desired = receipt.get("desired")
    if not isinstance(desired, Mapping):
        return False
    return (
        target.get("state") == "ready"
        and target.get("wait_outcome") == "complete"
        and receipt.get("provider") == provider
        and desired.get("sandbox") == layout_module.SANDBOX_NAME
        and observed.get("credentials_installed") is True
        and observed.get("policy_active") is True
        and observed.get("launch_environment_installed") is True
        and all(
            observed.get(key) == desired.get(key)
            for key in (
                "attachment_epoch",
                "provider_env_revision",
                "config_revision",
                "policy_hash",
            )
        )
    )


def provider_superseded(document: Any, provider: str) -> bool:
    """The wait ended because the gateway's current state for ``provider`` is no longer the one
    it observed (``superseded``, terminal for that one status: a policy revision or another
    release landed during it); a new status observes the new state."""
    targets = document.get("targets") if isinstance(document, Mapping) else None
    if not isinstance(targets, list) or len(targets) != 1:
        return False
    (target,) = targets
    receipt = target.get("receipt") if isinstance(target, Mapping) else None
    return (
        isinstance(receipt, Mapping)
        and receipt.get("provider") == provider
        and target.get("state") == "superseded"
    )


def memory_quantity(memory_bytes: int) -> str:
    """A byte count as the CLI's quantity (``Mi`` when whole, else plain bytes)."""
    if type(memory_bytes) is not int or memory_bytes < 1:
        raise ValueError("memory_bytes is a positive integer")
    mebibyte = 1024 * 1024
    return (
        f"{memory_bytes // mebibyte}Mi"
        if memory_bytes % mebibyte == 0
        else str(memory_bytes)
    )


class GatewayCli:
    """The gateway's client for one sandbox (``spawn``: the sandbox's helper spawner)."""

    def __init__(
        self,
        lay: Layout,
        spawn: Spawn,
        *,
        cli: Path | None = None,
        sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
    ):
        self.layout = lay
        self.spawn = spawn
        self.cli = cli or release.binary_path("cli")
        self.sleep = sleep

    def environment(self) -> dict:
        """The CLI's fixed environment (nothing inherited)."""
        home = self.layout.cli_home
        return {
            "PATH": PATH,
            "LANG": "C.UTF-8",
            "HOME": str(home),
            "XDG_CONFIG_HOME": str(home / ".config"),
            "NO_COLOR": "1",
            "OPENSHELL_TELEMETRY_ENABLED": "false",
        }

    def command(self, *arguments: str) -> list:
        """The CLI in the sandbox's egress netns as the CLI's own user (``layout.CLI_USER``, no
        supplementary group, no new privileges), without an environment prefix."""
        return [
            NSENTER,
            f"--net={self.layout.netns}",
            "--",
            SETPRIV,
            f"--reuid={layout_module.CLI_USER}",
            f"--regid={layout_module.CLI_USER}",
            "--clear-groups",
            "--no-new-privs",
            "--",
            str(self.cli),
            *arguments,
        ]

    def argv(self, *arguments: str) -> list:
        """The CLI with its fixed environment only (``env -i``): no call through here carries a
        name or value of a provider's credentials."""
        fixed = [f"{name}={value}" for name, value in self.environment().items()]
        return [ENV, "-i", *fixed, *self.command(*arguments)]

    async def run(self, *arguments: str, timeout: float = 60) -> Result:
        command = self.argv(*arguments)  # the OpenShell CLI, never podman
        process = await self.spawn(command)
        try:
            stdout, stderr = await asyncio.wait_for(process.communicate(b""), timeout)
        except (asyncio.TimeoutError, asyncio.CancelledError):
            try:
                process.kill()
            except ProcessLookupError:
                pass
            await process.wait()
            raise
        rc = process.returncode if process.returncode is not None else -1
        return Result(rc, stdout, stderr)

    async def json(self, *arguments: str, timeout: float = 60) -> Any:
        result = await self.run(*arguments, "-o", "json", timeout=timeout)
        if result.rc != 0:
            raise GatewayError(
                f"openshell {' '.join(arguments[:2])} exited {result.rc}: "
                + result.stderr.decode("utf-8", "replace").strip()[-300:]
            )
        try:
            return json.loads(result.stdout)
        except ValueError as exc:
            raise GatewayError(
                f"openshell {' '.join(arguments[:2])} gave no JSON"
            ) from exc

    async def check(
        self, *arguments: str, timeout: float = 60, what: str = ""
    ) -> Result:
        result = await self.run(*arguments, timeout=timeout)
        if result.rc != 0:
            raise GatewayError(
                f"{what or arguments[0]} exited {result.rc}: "
                + result.stderr.decode("utf-8", "replace").strip()[-300:]
            )
        return result

    # settings and providers -----------------------------------------------------------------

    async def configure(self) -> None:
        """OCSF JSON on (the supervisor's stderr is the capture source) and agent policy
        proposals off (the advisor)."""
        for key, value in (
            ("ocsf_json_enabled", "true"),
            ("agent_policy_proposals_enabled", "false"),
        ):
            await self.check(
                "settings",
                "set",
                "--global",
                "--key",
                key,
                "--value",
                value,
                "--yes",
                what=f"settings {key}",
            )

    async def import_profile(self, path: Path) -> None:
        await self.check(
            "provider", "profile", "import", "-f", str(path), what="profile import"
        )

    # the sandbox ----------------------------------------------------------------------------

    async def create(
        self,
        *,
        image: str,
        policy: Path,
        cpu_millis: int,
        memory_bytes: int,
        env: Mapping[str, str],
        timeout: float = 120,
    ) -> None:
        """Create the one sandbox with an inert command (``sleep infinity``): nothing of the
        user's runs before the read-back. Providers are attached when
        their sealed credentials arrive (``credentials``)."""
        arguments = [
            "sandbox", "create",
            "--name", layout_module.SANDBOX_NAME,
            "--from", image,
            "--policy", str(policy),
            "--cpu", f"{cpu_millis}m",
            "--memory", memory_quantity(memory_bytes),
            "--no-tty", "--detach", "--no-auto-providers",
        ]  # fmt: skip
        for name in sorted(env):
            arguments += ["--env", f"{name}={env[name]}"]
        arguments += ["--", "sleep", "infinity"]
        await self.check(*arguments, timeout=timeout, what="sandbox create")

    async def sandbox(self) -> dict:
        document = await self.json("sandbox", "list")
        rows = document.get("sandboxes") if isinstance(document, Mapping) else None
        if not isinstance(rows, list):
            raise GatewayError("sandbox list did not read back")
        mine = [row for row in rows if row.get("name") == layout_module.SANDBOX_NAME]
        if len(mine) != 1 or len(rows) != 1:
            raise GatewayError(
                f"the gateway runs {len(rows)} sandboxes, not ours alone"
            )
        return mine[0]

    async def wait_ready(self, bound: float = 120, step: float = 0.5) -> dict:
        loop = asyncio.get_running_loop()
        deadline = loop.time() + bound
        while True:
            row = await self.sandbox()
            phase = row.get("phase")
            if phase == READY_PHASE:
                return row
            if phase in TERMINAL_PHASES:
                raise GatewayError(f"the sandbox is {phase}")
            if loop.time() + step > deadline:
                raise GatewayError(
                    f"the sandbox is still {phase} after {bound} s", "load_timeout"
                )
            await self.sleep(step)

    async def revisions(self) -> list:
        document = await self.json("policy", "list", layout_module.SANDBOX_NAME)
        rows = document.get("revisions") if isinstance(document, Mapping) else None
        if not isinstance(rows, list):
            raise GatewayError("policy list did not read back")
        for row in rows:
            if not isinstance(row.get("version"), int) or not isinstance(
                row.get("hash"), str
            ):
                raise GatewayError("a policy revision without version or hash")
        return sorted(rows, key=lambda row: row["version"])

    async def loaded(self) -> dict:
        """The newest revision the supervisor reported loaded."""
        rows = [row for row in await self.revisions() if row.get("status") == "loaded"]
        if not rows:
            raise GatewayError("no policy revision is loaded", "load_timeout")
        return rows[-1]

    async def set_policy(self, policy: Path, *, timeout: float = 30) -> Result:
        """``policy set --wait``: the gateway reports the new version loaded, or the call ends
        within ``timeout`` (the route's 30 s; sandboxd keeps waiting up to 300 s)."""
        return await self.run(
            "policy", "set", layout_module.SANDBOX_NAME, "--policy", str(policy),
            "--wait", "--yes", "--timeout", str(int(timeout)),
            timeout=timeout + 10,
        )  # fmt: skip

    async def provider_in_effect(self, provider: str, timeout_seconds: int) -> str:
        """Whether the attached ``provider`` is in effect for the workload's new
        processes, waiting at most ``timeout_seconds`` (``sandbox provider status --wait``,
        OpenShell v0.1.10's readiness protocol: the gateway's latest saved state against the
        supervisor's report; the status holds no credential material). ``PROVIDER_READY`` (exit
        0 and ``provider_ready``), ``PROVIDER_SUPERSEDED`` (the saved state changed during the
        wait: a concurrent revision or release; the caller may ask again) or
        ``PROVIDER_NOT_READY``."""
        result = await self.run(
            "sandbox", "provider", "status", layout_module.SANDBOX_NAME, provider,
            "--wait", "--timeout", str(int(timeout_seconds)), "-o", "json",
            timeout=timeout_seconds + PROVIDER_STATUS_MARGIN_SECONDS,
        )  # fmt: skip
        try:
            document = json.loads(result.stdout)
        except ValueError:
            return PROVIDER_NOT_READY
        if result.rc == 0 and provider_ready(document, provider):
            return PROVIDER_READY
        if provider_superseded(document, provider):
            return PROVIDER_SUPERSEDED
        return PROVIDER_NOT_READY

    async def attach_provider(self, name: str) -> None:
        await self.check(
            "sandbox", "provider", "attach", layout_module.SANDBOX_NAME, name,
            what="provider attach",
        )  # fmt: skip

    async def stop(self, timeout: float = 60) -> None:
        await self.check(
            "sandbox",
            "stop",
            layout_module.SANDBOX_NAME,
            timeout=timeout,
            what="sandbox stop",
        )

    async def delete(self, timeout: float = 60) -> None:
        await self.run("sandbox", "delete", layout_module.SANDBOX_NAME, timeout=timeout)

    def exec_argv(
        self,
        argv: Sequence[str],
        *,
        cwd: str | None,
        env: Mapping[str, str] | None,
        timeout_seconds: int,
    ) -> list:
        """One user command through the gateway's exec (``ExecSandbox``): it descends from the
        runtime's launcher, under Landlock and OpenShell's mediation, as the policy's identity
        (an exec ``user`` is refused before this). No login shell: the argv runs unchanged.
        """
        arguments = [
            "sandbox", "exec", "-n", layout_module.SANDBOX_NAME,
            "--no-tty", "--no-login-shell", "--timeout", str(int(timeout_seconds)),
        ]  # fmt: skip
        if cwd is not None:
            arguments += ["--workdir", cwd]
        variables = dict(env or {})
        for name in sorted(variables):
            arguments += ["--env", f"{name}={variables[name]}"]
        return self.argv(*arguments, "--", *argv)
