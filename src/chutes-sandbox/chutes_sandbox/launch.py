"""Staging sandboxd's credentials and driving the per-sandbox units.

The agent stages T, the S key and certificate, the session, its signature, the public boot
certificate and sandboxd's small launch configuration in ``/run/chutes-sandbox/<id>/creds/``
(root 0700, files 0600); ``chutes-sandboxd@<id>.service`` loads them with ``LoadCredential=``
and signals ``READY=1``; the agent then removes the staging directory (systemd keeps its own
root-only copy for the unit's life). The egress socket and service start after sandboxd, fenced.

Role ``runner``: the credential set adds ``release.key`` (R), loaded by
a runtime drop-in for that one sandboxd instance (``LoadCredential=`` refuses a missing source, so
the shared unit cannot name it); the relay socket unit ``chutes-sandbox-relay@<id>.socket`` starts
before the egress service, which then also receives the relay's listening socket. No other role
stages R, writes the drop-in or starts the relay socket.

A shared slot serves on its own port, ``8100 + index`` (``sandboxd.json``'s ``listen_port``),
and its ``sandboxd.json`` also carries ``ledger_open``, the link memberd returned for the slot's
``slot_open``, and ``image_store``, the member image store's read-only view its podman reads image
layers from. Before its egress units start, the slot's egress service instance gets its own
``MemoryMax``, the member session version's egress cap (``ss.slot_egress_bytes``:
``SLOT_EGRESS_BYTES``, 64 MiB, on a member v1; ``SLOT_EGRESS_BYTES_V2``, 256 MiB, on a member v2,
which every claim signs, gVisor or runc; ``systemctl set-property --runtime``, read back). At
claim the agent sizes the two slices for the shape (``slice_settings``, over the member version's
shape row, written at runtime and read back): ``chutes-control.slice``
``MemoryMin = 4 GiB + slots_max x`` the member version's control reserve
(``ss.slot_control_bytes``: ``SLOT_CONTROL_BYTES``, 96 MiB, on a member v1;
``SLOT_CONTROL_BYTES_V2``, 240 MiB, on a member v2) and ``AllowedCPUs`` the shape's control CPUs,
and ``chutes-sandbox-egress.slice`` ``MemoryMax = slots_max x`` the member version's egress cap
and the same ``AllowedCPUs`` (the member session's ``shape.control_memory_bytes`` and
``shape.egress_memory_bytes``); both slices are started first, so their cgroups exist from the
claim on (the member ledger reads their effective CPUs and the egress slice's OOM counters). The
slice's limit is the sum of the instances', so one slot's broker over its own limit is OOM-killed
inside its own cgroup and never gets a co-tenant's broker killed.

The same holds for the slots' sandboxds. ``chutes-control.slice`` is capped at its ``MemoryMin``
(``MemoryMax`` the same value, read back), and on a member v2 each slot's sandboxd unit gets
``MemoryMax`` its share, ``ss.slot_control_bytes(2)`` (``set_sandboxd_memory``, before the unit
starts, read back), so a sandboxd over its budget is OOM-killed inside its own unit, its sandbox
failing closed, before the slice reaches its limit; the slice's other processes (memberd, the
agent) keep the 4 GiB base.

memberd (``chutes-sandbox-member.service``, one per shared VM) loads its credentials the same way
from ``/run/chutes-sandbox/member/creds/`` (``MEMBER_CREDENTIALS``), removed once it is ready.
"""

from __future__ import annotations

import asyncio
import json
import os
import shutil
import time
from pathlib import Path
from typing import Any, Awaitable, Callable, Iterable, Mapping

from chutes_sandbox_common import sandbox_session as ss
from chutes_sandbox_member.slices import slice_path
from chutes_sandboxd import capabilities
from chutes_sandboxd.objects import WARM_SANDBOXD_UNIT, is_slot_token

from .errors import ReadbackMismatch, ResourcesFailed, SessionFailed
from .host import Host

SANDBOXD_UNIT = "chutes-sandboxd@{}.service"
EGRESS_SOCKET = "chutes-sandbox-egress@{}.socket"
EGRESS_SERVICE = "chutes-sandbox-egress@{}.service"
RELAY_SOCKET = "chutes-sandbox-relay@{}.socket"
# The LoadCredential names of chutes-sandboxd@.service, in its unit order.
CREDENTIALS = (
    "transcript.key",
    "serving.key",
    "serving.crt",
    "issuer.crt",
    "session.json",
    "session.sig",
    "sandboxd.json",
)
RUNNER_CREDENTIALS = CREDENTIALS + ("release.key",)
# A variant run's runner also gets its
# relay handover ``{address, chain_pem, key_pem}`` (canonical JSON; the key made in TD memory by
# the agent), loaded by the same drop-in as R and handed to the runner over SL-19.
RELAY_CREDENTIAL = "relay.json"
RUNNER_DROPIN = "60-runner-release.conf"
SANDBOXD_PORT = 8002
UNIT_START_TIMEOUT = 60
STOP_BOUND_SECONDS = 10
# memberd: its unit, port and the LoadCredential names of its unit, in order.
MEMBER_UNIT = "chutes-sandbox-member.service"
MEMBER_PORT = 8001
MEMBER_CREDENTIALS = (
    "ledger.key",
    "serving.key",
    "serving.crt",
    "issuer.crt",
    "member-session.json",
    "member-session.sig",
    "memberd.json",
)
CONTROL_SLICE = "chutes-control.slice"
EGRESS_SLICE = "chutes-sandbox-egress.slice"


def credentials_for(role: str, *, keyed: bool = False, relay: bool = False) -> tuple:
    """The role-dependent credential set: R (``release.key``) only for role ``runner`` and, as
    its key-release key, for the OpenShell variant (``keyed``); ``relay.json`` only for a
    variant run's runner (``relay``)."""
    if relay and role != ss.RUNNER_ROLE:
        raise SessionFailed("a relay handover belongs to a variant run's runner only")
    names = RUNNER_CREDENTIALS if role == ss.RUNNER_ROLE or keyed else CREDENTIALS
    return names + (RELAY_CREDENTIAL,) if relay else names


def stage_credentials(
    creds_dir: Path,
    files: Mapping[str, bytes],
    role: str = "console",
    *,
    keyed: bool = False,
    relay: bool = False,
) -> None:
    names = credentials_for(role, keyed=keyed, relay=relay)
    if set(files) != set(names):
        raise SessionFailed(f"sandboxd credentials are exactly {names}")
    creds_dir.mkdir(mode=0o700, parents=False, exist_ok=False)
    os.chmod(creds_dir, 0o700)
    for name in names:
        fd = os.open(creds_dir / name, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        with os.fdopen(fd, "wb") as handle:
            handle.write(files[name])


def remove_credentials(creds_dir: Path) -> None:
    shutil.rmtree(creds_dir, ignore_errors=True)


def runner_dropin_dir(host: Host, sandbox_id: str) -> Path:
    return host.paths.systemd_run / f"{SANDBOXD_UNIT.format(sandbox_id)}.d"


def runner_dropin_text(host: Host, sandbox_id: str, *, relay: bool = False) -> str:
    """The line that loads R for this sandboxd instance (role ``runner``, or the OpenShell
    variant's key-release key), and for a variant run's runner (``relay``) the one that loads
    its relay handover."""
    creds = host.paths.creds_dir(sandbox_id)
    text = f"[Service]\nLoadCredential=release.key:{creds / 'release.key'}\n"
    if relay:
        text += f"LoadCredential={RELAY_CREDENTIAL}:{creds / RELAY_CREDENTIAL}\n"
    return text


async def install_runner_dropin(
    host: Host, sandbox_id: str, *, relay: bool = False
) -> None:
    """Write the runner's drop-in (root 0644 under ``/run/systemd/system``) and reload."""
    directory = runner_dropin_dir(host, sandbox_id)
    directory.mkdir(mode=0o755, parents=True, exist_ok=True)
    (directory / RUNNER_DROPIN).write_text(
        runner_dropin_text(host, sandbox_id, relay=relay), "ascii"
    )
    os.chmod(directory / RUNNER_DROPIN, 0o644)
    result = await host.run(["systemctl", "daemon-reload"], UNIT_START_TIMEOUT)
    if result.rc != 0:
        raise SessionFailed(f"daemon-reload failed: {result.stderr.strip()[:200]}")


def remove_runner_dropin(host: Host, sandbox_id: str) -> None:
    shutil.rmtree(runner_dropin_dir(host, sandbox_id), ignore_errors=True)


def launch_config(
    sandbox_id: str,
    listen_host: str,
    storage_mode: str,
    *,
    listen_port: int = SANDBOXD_PORT,
    ledger_open: Mapping[str, Any] | None = None,
    image_store: Path | None = None,
    object_key: str | None = None,
) -> bytes:
    """``sandboxd.json``. A shared slot's names its own port, ``ledger_open`` (its ``slot_open``
    link) and ``image_store`` (the member image store's view); an isolated sandbox's has neither
    key, and its port is 8002. A prepared slot's, always a shared slot's, also names its
    slot token as its ``object_key``; a cold start's has none (its unit's instance is its
    sandbox id)."""
    if (ledger_open is None) != (image_store is None):
        raise SessionFailed("a shared slot names both ledger_open and image_store")
    if object_key is not None and ledger_open is None:
        raise SessionFailed("a prepared slot is a shared slot: it names ledger_open")
    config: dict[str, Any] = {
        "sandbox_id": sandbox_id,
        "listen_host": listen_host,
        "listen_port": listen_port,
        "storage_mode": storage_mode,
    }
    if ledger_open is not None:
        config["ledger_open"] = {
            "seq": ledger_open["seq"],
            "sha256": ledger_open["sha256"],
        }
        config["image_store"] = str(image_store)
    if object_key is not None:
        config["object_key"] = object_key
    return json.dumps(config, sort_keys=True, separators=(",", ":")).encode("ascii")


async def member_address(host: Host, target: str) -> str:
    """The TD's own VPC address: the source of its route to the mirror, whose address
    (``target``) is the measured ``mirror.json``'s host (no address in code).
    """
    output = await host.check(["ip", "-j", "route", "get", target], "route lookup")
    try:
        (route,) = json.loads(output)
        return route["prefsrc"]
    except (ValueError, KeyError, TypeError) as exc:
        raise SessionFailed("the member address is unavailable") from exc


async def start_sandboxd(host: Host, sandbox_id: str) -> None:
    unit = SANDBOXD_UNIT.format(sandbox_id)
    result = await host.run(["systemctl", "start", unit], UNIT_START_TIMEOUT)
    if result.rc != 0:
        raise SessionFailed(
            f"{unit} did not become ready: {result.stderr.strip()[:200]}"
        )
    active = await host.run(["systemctl", "is-active", unit], 10)
    if active.stdout.strip() != "active":
        raise SessionFailed(f"{unit} is {active.stdout.strip() or 'unknown'}")


def egress_units(sandbox_id: str, role: str = "console") -> tuple:
    """The egress units in start order; the relay socket only for role ``runner``."""
    relay = (RELAY_SOCKET.format(sandbox_id),) if role == ss.RUNNER_ROLE else ()
    return (
        EGRESS_SOCKET.format(sandbox_id),
        *relay,
        EGRESS_SERVICE.format(sandbox_id),
    )


async def start_egress(host: Host, sandbox_id: str, role: str = "console") -> None:
    for unit in egress_units(sandbox_id, role):
        result = await host.run(["systemctl", "start", unit], UNIT_START_TIMEOUT)
        if result.rc != 0:
            raise SessionFailed(
                f"{unit} failed to start: {result.stderr.strip()[:200]}"
            )


async def stop_units(host: Host, sandbox_id: str) -> None:
    """Best effort: the egress service and sockets, then sandboxd (SIGTERM; it signs its
    close). Stopping a relay socket that never started is harmless."""
    for unit in (
        EGRESS_SERVICE.format(sandbox_id),
        EGRESS_SOCKET.format(sandbox_id),
        RELAY_SOCKET.format(sandbox_id),
        SANDBOXD_UNIT.format(sandbox_id),
    ):
        try:
            await host.run(["systemctl", "stop", unit], STOP_BOUND_SECONDS + 5)
        except (OSError, asyncio.TimeoutError):
            pass


def sandboxd_unit_of(key: str) -> str:
    """The sandboxd unit of an object key: ``chutes-sandboxd-warm@<token>.service`` for a
    prepared slot's token, ``chutes-sandboxd@<sandbox id>.service`` otherwise."""
    return (WARM_SANDBOXD_UNIT if is_slot_token(key) else SANDBOXD_UNIT).format(key)


async def stop_sandboxd_bounded(
    host: Host,
    sandbox_id: str,
    *,
    bound: float = STOP_BOUND_SECONDS,
    sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
    monotonic: Callable[[], float] = time.monotonic,
) -> bool:
    """SIGTERM sandboxd (``systemctl stop --no-block``) and wait until the unit is inactive, at
    most ``bound`` seconds (its ``TimeoutStopSec``) in all: one absolute deadline covers the stop
    request, every status query and every sleep, and each command's timeout is capped to the
    time left. Returns whether it stopped in time. ``sandbox_id`` is the slot's object key: a
    slot started in a prepared slot stops its ``chutes-sandboxd-warm@<token>`` unit.
    """
    unit = sandboxd_unit_of(sandbox_id)
    deadline = monotonic() + bound
    step = 0.5

    def left(cap: float) -> float:
        return max(0.0, min(cap, deadline - monotonic()))

    try:
        await host.run(["systemctl", "stop", "--no-block", unit], left(5) or 0.01)
    except (OSError, asyncio.TimeoutError):
        pass
    while left(bound) > 0:
        try:
            state = (
                await host.run(["systemctl", "is-active", unit], left(5) or 0.01)
            ).stdout.strip()
        except (OSError, asyncio.TimeoutError):
            state = "unknown"
        if state in ("inactive", "failed", "unknown"):
            return True
        pause = left(step)
        if pause <= 0:
            break
        await sleep(pause)
    return False


async def stop_every_sandboxd(host: Host) -> None:
    """When the sandbox id is unknown (an unreadable state file, or a shared member's agent
    restarted): stop every instance of both sandboxd templates at once, cold
    ``chutes-sandboxd@<sandbox id>`` and warm ``chutes-sandboxd-warm@<slot token>``, each
    bounded by the unit's ``TimeoutStopSec``. Each one that serves signs its SIGTERM close; a
    warm one still waiting for its handoff exits with nothing recorded."""
    await asyncio.gather(
        _stop_every(host, "chutes-sandboxd@*.service"),
        _stop_every(host, "chutes-sandboxd-warm@*.service"),
    )


async def _stop_every(host: Host, pattern: str) -> None:
    try:
        await host.run(["systemctl", "stop", pattern], STOP_BOUND_SECONDS + 5)
    except (OSError, asyncio.TimeoutError):
        pass


# Shared members ---------------------------------------------------------------------------------


def _cpus(text: str) -> frozenset:
    """A CPU list as systemd or the kernel prints it (``0-1``, ``0,2``, ``0 1``)."""
    cpus: set[int] = set()
    for part in text.replace(" ", ",").split(","):
        if not part:
            continue
        low, _, high = part.partition("-")
        if not low.isdigit() or (high and not high.isdigit()):
            raise ValueError(f"not a CPU list: {text!r}")
        cpus.update(range(int(low), int(high or low) + 1))
    return frozenset(cpus)


async def show_properties(host: Host, unit: str, names: Iterable[str]) -> dict:
    """``systemctl show -p A -p B <unit>`` as ``{name: value}``; ReadbackMismatch when a
    property is missing or the command fails."""
    names = tuple(names)
    argv = ["systemctl", "show", *(f"-p{name}" for name in names), unit]
    result = await host.run(argv, 15)
    if result.rc != 0:
        raise ReadbackMismatch(f"systemctl show {unit} failed: {result.stderr[:200]}")
    shown = {}
    for line in result.stdout.splitlines():
        name, separator, value = line.partition("=")
        if separator:
            shown[name.strip()] = value.strip()
    missing = [name for name in names if name not in shown]
    if missing:
        raise ReadbackMismatch(f"systemctl show {unit} lacks {missing}")
    return shown


async def set_properties(
    host: Host, unit: str, properties: Mapping[str, str | int]
) -> dict:
    """Write ``properties`` to ``unit`` for this boot (``systemctl set-property --runtime``) and
    read them back: memory sizes as bytes, ``AllowedCPUs`` as a CPU set. ResourcesFailed when
    the write fails, ReadbackMismatch when a value reads back otherwise. Returns the read-back.
    """
    argv = [
        "systemctl",
        "set-property",
        "--runtime",
        unit,
        *(f"{name}={value}" for name, value in properties.items()),
    ]
    result = await host.run(argv, 15)
    if result.rc != 0:
        raise ResourcesFailed(
            f"systemctl set-property {unit} failed: {result.stderr.strip()[:200]}"
        )
    shown = await show_properties(host, unit, properties)
    for name, value in properties.items():
        observed = shown[name]
        if name == "AllowedCPUs":
            try:
                ok = _cpus(observed) == _cpus(str(value))
            except ValueError:
                ok = False
        else:
            ok = observed == str(value)
        if not ok:
            raise ReadbackMismatch(
                f"{unit} {name} reads back {observed!r}, not {value!r}"
            )
    return {name: shown[name] for name in properties}


def slice_settings(row: Mapping[str, Any], *, member_version: int) -> dict:
    """The claim's slice settings for a shared shape: ``row`` is the
    member version's shape row (``ss.member_shape_row``), whose ``slots_max`` the control slice's
    ``MemoryMin`` (and its ``MemoryMax``) multiplies by the version's control reserve
    (``ss.slot_control_bytes``) and the egress slice's ``MemoryMax`` by its egress cap
    (``ss.slot_egress_bytes``): the member session's ``shape.control_memory_bytes`` and
    ``shape.egress_memory_bytes``.

    Only a member v2's: every claim is one (``member.MEMBER_VERSION``),
    and a member v1's sandboxds would keep their units' own ``MemoryMax``, which a slice capped at
    96 MiB a slot would not hold (a slice-level OOM could reach memberd), so a member v1 is
    refused here (ValueError) rather than capped."""
    if member_version != 2:
        raise ValueError(f"only a member v2 is claimed, not a member v{member_version}")
    slots = row["slots_max"]
    control = ss.CONTROL_RESERVE_V3["memory_bytes"] + slots * ss.slot_control_bytes(
        member_version
    )
    return {
        CONTROL_SLICE: {
            "MemoryMin": control,
            # Capped at its reservation, so the slots' sandboxds never grow into the
            # memory the slots' containers are sized for.
            "MemoryMax": control,
            "AllowedCPUs": row["control_cpus"],
        },
        EGRESS_SLICE: {
            "MemoryMax": slots * ss.slot_egress_bytes(member_version),
            "AllowedCPUs": row["control_cpus"],
        },
    }


async def apply_slices(
    host: Host, row: Mapping[str, Any], *, member_version: int
) -> dict:
    """Start both slices, then write and read back their settings (``slice_settings``); returns
    the read-back. The egress slice is otherwise started only with the first slot's egress
    service, after that slot's ``slot_open``: started here, its cgroup's effective CPUs and OOM
    counters can be read for the member ledger from the first slot on
    (``chutes_sandbox.slices``). Starting the control slice, where the agent runs, is a no-op.
    Each slice's ``ControlGroup`` must be its name's path (``slice_path``), where the ledger's
    readers look; ReadbackMismatch otherwise."""
    settings = slice_settings(row, member_version=member_version)
    for unit in settings:
        result = await host.run(["systemctl", "start", unit], UNIT_START_TIMEOUT)
        if result.rc != 0:
            raise ResourcesFailed(
                f"{unit} did not start: {result.stderr.strip()[:200]}"
            )
        # The member ledger reads the slice's own cgroup files where systemd's naming rule puts
        # them (chutes_sandbox_member.slices.slice_path); systemd must agree.
        group = (await show_properties(host, unit, ["ControlGroup"]))["ControlGroup"]
        if group != "/" + slice_path(unit).as_posix():
            raise ReadbackMismatch(f"{unit} is in cgroup {group!r}")
    return {
        unit: await set_properties(host, unit, wanted)
        for unit, wanted in settings.items()
    }


async def set_egress_memory(
    host: Host, sandbox_id: str, *, member_version: int
) -> dict:
    """A shared slot's egress service instance: ``MemoryMax`` the member session version's
    egress cap (``ss.slot_egress_bytes``: 64 MiB on a member v1, ``SLOT_EGRESS_BYTES_V2`` on a
    member v2), written before the unit starts and read back."""
    return await set_properties(
        host,
        EGRESS_SERVICE.format(sandbox_id),
        {"MemoryMax": ss.slot_egress_bytes(member_version)},
    )


def sandboxd_slot_memory_bytes(member_version: int) -> int | None:
    """A shared slot's sandboxd ``MemoryMax``, its share of ``chutes-control.slice``,
    on a member v2: the per-slot control reserve ``ss.slot_control_bytes(2)``
    (``SLOT_CONTROL_BYTES_V2``, 240 MiB), which is sandboxd's own shared budget
    (``chutes_sandboxd.memory.SHARED_MEMORY_MAX_BYTES``). None on a member v1, whose 96 MiB never
    held a sandboxd: its units keep their own limit."""
    if member_version < 2:
        return None
    return ss.slot_control_bytes(member_version)


async def set_sandboxd_memory(host: Host, key: str, *, member_version: int) -> dict:
    """A shared slot's sandboxd unit (``sandboxd_unit_of``: a cold slot's or a prepared one's):
    ``MemoryMax`` its share (``sandboxd_slot_memory_bytes``), written before the unit starts and
    read back, as the egress instance's is; nothing on a member v1."""
    budget = sandboxd_slot_memory_bytes(member_version)
    if budget is None:
        return {}
    return await set_properties(host, sandboxd_unit_of(key), {"MemoryMax": budget})


async def readback_sandboxd_capabilities(
    host: Host, key: str, *, member_version: int
) -> dict:
    """A shared slot's running sandboxd (its unit's
    ``MainPID``) holds no ``CAP_SYS_RESOURCE`` in its own sets (``/proc/<pid>/status``), so the
    kernel holds its outputs and spooled uploads to the slot's quota; it drops the capability
    itself at its start (``chutes_sandboxd.capabilities``) and its bounding set keeps it for
    podman. Read once its unit has started, beside its ``MemoryMax``; nothing on a member v1.
    ReadbackMismatch when it is unreadable or held. Returns ``{MainPID, CapEff, CapBnd}``."""
    if sandboxd_slot_memory_bytes(member_version) is None:
        return {}
    unit = sandboxd_unit_of(key)
    pid = (await show_properties(host, unit, ("MainPID",)))["MainPID"]
    if not pid.isdigit() or pid == "0":
        raise ReadbackMismatch(f"{unit} has no main process ({pid!r})")
    try:
        sets = capabilities.status_capabilities(
            (host.paths.proc_root / pid / "status").read_text()
        )
    except (OSError, ValueError) as exc:
        raise ReadbackMismatch(f"{unit}'s capabilities are unreadable: {exc}") from exc
    if capabilities.holds(sets):
        raise ReadbackMismatch(f"{unit} still holds CAP_SYS_RESOURCE")
    return {
        "MainPID": pid,
        "CapEff": f"{sets['CapEff']:016x}",
        "CapBnd": f"{sets.get('CapBnd', 0):016x}",
    }


def remove_sandboxd_memory(host: Host, key: str) -> None:
    """A torn-down slot's sandboxd unit loses its ``MemoryMax`` drop-in
    (``set_sandboxd_memory``), as its egress instance does."""
    shutil.rmtree(runtime_property_dir(host, sandboxd_unit_of(key)), ignore_errors=True)


def runtime_property_dir(host: Host, unit: str) -> Path:
    """Where ``systemctl set-property --runtime`` keeps ``unit``'s drop-ins:
    ``/run/systemd/system.control/<unit>.d``."""
    return host.paths.systemd_run.parent / "system.control" / f"{unit}.d"


def remove_egress_memory(host: Host, sandbox_id: str) -> None:
    """A torn-down slot's egress instance loses its ``MemoryMax`` drop-in
    (``set_egress_memory``), so none build up on ``/run`` over a member's life; the unit is
    stopped and its sandbox id never starts again."""
    shutil.rmtree(
        runtime_property_dir(host, EGRESS_SERVICE.format(sandbox_id)),
        ignore_errors=True,
    )


def member_creds_dir(host: Host) -> Path:
    return host.paths.run_root / "member" / "creds"


def stage_member_credentials(creds_dir: Path, files: Mapping[str, bytes]) -> None:
    """memberd's credentials (``MEMBER_CREDENTIALS``), root 0700 and 0600 as a sandbox's."""
    if set(files) != set(MEMBER_CREDENTIALS):
        raise SessionFailed(f"memberd's credentials are exactly {MEMBER_CREDENTIALS}")
    creds_dir.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(creds_dir.parent, 0o700)
    creds_dir.mkdir(mode=0o700, parents=False, exist_ok=False)
    os.chmod(creds_dir, 0o700)
    for name in MEMBER_CREDENTIALS:
        fd = os.open(creds_dir / name, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        with os.fdopen(fd, "wb") as handle:
            handle.write(files[name])


async def start_member(host: Host) -> None:
    """``chutes-sandbox-member.service`` (Type=notify: READY once ``member_open`` is appended and
    it serves)."""
    result = await host.run(["systemctl", "start", MEMBER_UNIT], UNIT_START_TIMEOUT)
    if result.rc != 0:
        raise SessionFailed(
            f"{MEMBER_UNIT} did not become ready: {result.stderr.strip()[:200]}"
        )
    active = await host.run(["systemctl", "is-active", MEMBER_UNIT], 10)
    if active.stdout.strip() != "active":
        raise SessionFailed(f"{MEMBER_UNIT} is {active.stdout.strip() or 'unknown'}")


async def stop_member(host: Host) -> None:
    try:
        await host.run(["systemctl", "stop", MEMBER_UNIT], STOP_BOUND_SECONDS + 5)
    except (OSError, asyncio.TimeoutError):
        pass


async def units_inactive(host: Host, units: Iterable[str]) -> bool:
    """Whether every unit reads ``inactive`` or ``failed`` (the slot teardown's units check)."""
    for unit in units:
        try:
            result = await host.run(["systemctl", "is-active", unit], 10)
        except (OSError, asyncio.TimeoutError):
            return False
        if result.stdout.strip() not in ("inactive", "failed"):
            return False
    return True


async def request_poweroff(host: Host) -> None:
    """Power the TD off the way ``chutes_agent.service._request_poweroff`` does."""
    await host.run(["systemctl", "--no-block", "poweroff"], 10)
