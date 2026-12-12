"""``python -m chutes_sandboxd <sandbox_id>`` (``chutes-sandboxd@<id>.service``).

Self-check, load the credentials systemd staged in ``$CREDENTIALS_DIRECTORY`` (a session v3),
open the record store in ``$RUNTIME_DIRECTORY``, append ``open`` with the self-check's isolation
dict, listen for the egress service, serve HTTPS on the member's address,
signal ``READY=1``, and on SIGTERM close ``monitor_lost`` within 5 s (the kills and drains of
live background processes included). After ``close`` the service keeps serving evidence reads
until the VM is deleted.

A runner TD (role ``runner``) also checks the handover's measured material against its
session (the stack CA and the platform endpoints, by digest) before ``open``, and listens on the
SL-19 socket ``/run/chutes-sandbox/<id>/runner/sandboxd.sock``; its egress fallback also stops the
relay socket unit. sandboxd never powers the TD off.

A shared slot serves on its slot's port, its podman reads image
layers from the member image store's view (``sandboxd.json``'s ``image_store``), its ``open``
names its ``slot_open`` link (``ledger_open``), and its close kills the container and confirms
the exit (``podman kill``, then ``podman container inspect`` until it is not running) before it
reads memberd's head over the local socket (``member_link.read_head``). Its SIGTERM egress
deadline is shorter by those two bounds, so the close is still signed within 5 s. The signed
close outcome is written to ``/run/chutes-sandbox/<object key>/close.json`` (root 0600) for the
agent's ``slot_close``.

``python -m chutes_sandboxd --warm <slot token>`` (``chutes-sandboxd-warm@<token>.service``): a
prepared slot's sandboxd. It runs the self-check, binds the slot's egress
link socket (``egress_link.bind_link_socket``; the slot's egress service, which the agent starts
next, connects and waits there), listens on the slot's handoff socket and signals
``READY=1`` (the waiting state), takes the agent's one bundle (``chutes_sandboxd.handoff``), then
proceeds exactly as above with ``load_warm_launch`` (the link served over the bound socket after
``open``) and answers the agent once it serves and its egress link is up (the service's first
health recorded, ``EgressLink.wait_linked``), what the service's READY=1 is to a cold start.
Its objects (the store, the cgroup, the network namespace, the egress units and link socket, the
runtime directory and its close report) are named by the
token, the object key (``chutes_sandboxd.objects``); its container, session and records by its
sandbox id. A SIGTERM before the handoff ends it with nothing recorded.
"""

from __future__ import annotations

import asyncio
import functools
import grp
import logging
import os
import signal
import socket
import sys
from pathlib import Path

from aiohttp import web
from chutes_sandbox_common import sandbox_session as ss

from . import close as closing
from . import member_link
from .app import Sandboxd, build_app
from .capabilities import (
    CapabilityError,
    drop_sys_resource,
    release_oom_score,
    set_oom_floor,
)
from .config import (
    CREDENTIAL_NAMES,
    LaunchError,
    load_launch,
    load_warm_launch,
    self_check,
)
from .egress_link import (
    EGRESS_GROUP,
    SIGTERM_EGRESS_SECONDS,
    EgressLink,
    bind_link_socket,
    stop_units_verified,
)
from .handoff import HandoffError, HandoffServer
from .memory import cap_connections, limit_socket_buffers, release_import_memory
from .objects import EGRESS_SERVICE, EGRESS_SOCKET, egress_socket_path, is_slot_token
from .operations import Operations
from .podman import (
    HELPER_OOM_SCORE_ADJ,
    SANDBOX_CGROUP_BASE,
    SCRATCH_ROOT,
    Podman,
    storage_paths,
)
from .proctree import (
    GvisorProcTree,
    ProcTree,
    RunscProcSource,
    container_cgroups,
    kill_and_drain,
    protect_main,
    wait_main_exit,
)
from .runner_link import RunnerLink, handover_material
from .store import open_store, slot_room
from .tls import server_context

logger = logging.getLogger("chutes_sandboxd")
RUN_ROOT = Path("/run/chutes-sandbox")
CGROUP_ROOT = Path("/sys/fs/cgroup")
# The SIGTERM close is signed within 5 s; past that, the close is still awaited up to just
# under the unit's TimeoutStopSec (10 s) rather than abandoned at loop teardown.
SIGTERM_CLOSE_SECONDS = 5
SIGTERM_EXIT_SECONDS = 9
# A shared slot's close after its fence: the container stop and memberd's head, on SIGTERM.
SHARED_SIGTERM_RESERVE_SECONDS = (
    closing.SIGTERM_CONTAINER_STOP_SECONDS + closing.HEAD_READ_SECONDS
)
CLOSE_REPORT = "close.json"
CONTAINER_POLL_SECONDS = 0.1
# A prepared slot's handoff is answered once its egress service linked, within this bound (the
# service connected while the slot waited; a cold start's egress start waits as long).
EGRESS_LINK_SECONDS = 30.0


def sd_notify(message: str) -> None:
    address = os.environ.get("NOTIFY_SOCKET")
    if not address:
        return
    if address.startswith("@"):
        address = "\0" + address[1:]
    with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as sock:
        sock.connect(address)
        sock.sendall(message.encode())


async def _run_command(argv, timeout=30):
    """A host command; a timed-out one is killed (chutes_sandbox.host.run_command)."""
    from chutes_sandbox.host import run_command

    result = await run_command(argv, timeout)
    return result.rc, result.stdout


async def sigterm_close(
    daemon, *, close_seconds=SIGTERM_CLOSE_SECONDS, exit_seconds=SIGTERM_EXIT_SECONDS
) -> None:
    """Close ``monitor_lost`` within ``close_seconds``; past that, keep waiting for the close
    task up to ``exit_seconds`` in all before the service exits."""
    loop = asyncio.get_running_loop()
    started = loop.time()
    closing_task = asyncio.ensure_future(closing.sigterm(daemon))
    _done, pending = await asyncio.wait({closing_task}, timeout=close_seconds)
    if pending:
        logger.error(
            "the SIGTERM close passed %s s; still waiting for it", close_seconds
        )
        task = daemon.close_entry.task if daemon.close_entry is not None else None
        waiting = {closing_task} | ({task} if task is not None else set())
        await asyncio.wait(
            waiting, timeout=max(0.0, exit_seconds - (loop.time() - started))
        )
    if closing_task.done() and not closing_task.cancelled():
        if closing_task.exception() is not None:
            logger.error("the SIGTERM close failed: %r", closing_task.exception())


async def wait_for_handoff(handoff: HandoffServer) -> dict | None:
    """A prepared slot's waiting state: the one bundle's files, or None when the unit is
    stopped (SIGTERM) before any handoff (the slot was discarded; nothing was recorded).
    """
    loop = asyncio.get_running_loop()
    receiving = asyncio.ensure_future(handoff.receive())
    loop.add_signal_handler(signal.SIGTERM, receiving.cancel)
    sd_notify("READY=1")
    try:
        return await receiving
    except asyncio.CancelledError:
        if receiving.cancelled():
            logger.info("prepared slot %s stopped before its handoff", handoff.token)
            return None
        raise
    finally:
        # From the handoff on, SIGTERM is a cold start's: the default until sandboxd serves.
        loop.remove_signal_handler(signal.SIGTERM)


async def serve(key: str, *, warm: bool = False) -> int:
    """``key``: the unit's instance, its object key: a cold start's sandbox id, or with
    ``warm`` a prepared slot's token (``chutes-sandboxd-warm@<token>``), whose credentials
    arrive over its handoff socket (``chutes_sandboxd.handoff``)."""
    handoff = None
    # The handed-off files, held only until load_warm_launch has read them.
    bundle: dict = {}
    if warm:
        self_check()  # a unit whose masks are not in force never waits for credentials
        try:
            bundle["listening"] = bind_link_socket(
                egress_socket_path(key, RUN_ROOT),
                group_gid=grp.getgrnam(EGRESS_GROUP).gr_gid,
            )
        except (OSError, KeyError) as exc:
            raise LaunchError(f"the egress link socket is not ready: {exc}") from exc
        handoff = HandoffServer(key, CREDENTIAL_NAMES, run_root=RUN_ROOT)
        try:
            await handoff.start()
        except (HandoffError, OSError) as exc:
            # a stale socket, a directory that is not private: a refused launch (exit 78)
            raise LaunchError(f"the handoff socket is not ready: {exc}") from exc
        try:
            files = await wait_for_handoff(handoff)
        except HandoffError as exc:
            await handoff.answer(False, str(exc))
            raise LaunchError(str(exc)) from exc
        if files is None:
            await handoff.close()
            bundle.pop("listening").close()
            return 0
        bundle["files"] = files
        del files
    try:
        return await _serve(key, handoff, bundle)
    except BaseException as exc:
        if handoff is not None:
            await handoff.answer(False, f"{type(exc).__name__}: {exc}")
        raise


async def _serve(key: str, handoff: HandoffServer | None, bundle: dict) -> int:
    isolation = self_check()
    if handoff is None:
        credentials = Path(os.environ["CREDENTIALS_DIRECTORY"])
        launch = load_launch(key, credentials)
    else:
        launch = load_warm_launch(key, bundle.pop("files"))
    sandbox_id = launch.sandbox_id
    runner_role = ss.runner_session(launch.session)
    material = None
    if runner_role:
        try:
            material = handover_material(launch.session)
        except (OSError, ValueError, KeyError, ss.SessionError) as exc:
            raise LaunchError(f"the runner handover material is not measured: {exc}")
    runtime_dir = Path(
        os.environ.get("RUNTIME_DIRECTORY", f"/run/chutes-sandboxd/{key}")
    )
    shared = launch.ledger_open is not None
    # A shared slot's outputs and spooled uploads go to its own disk.
    slot_root = storage_paths(key, launch.storage_mode, scratch_root=SCRATCH_ROOT).root
    store, upload_spool = open_store(runtime_dir, slot_root if shared else None)
    # The store, the cgroup and the namespace by the object key; the container by the sandbox id.
    podman = Podman(
        key,
        launch.storage_mode,
        sandbox_id=sandbox_id,
        image_store=launch.image_store,
        runtime=launch.oci_runtime,
    )
    runtime_probe = None
    if launch.oci_runtime is not None:
        # A gVisor slot: exec attribution and kill through runsc, the begin probe
        # (which binds the process source to the container), files by tar through exec
        # (Operations, from the podman's runtime).
        from .gvisor_probe import runtime_probe as probe_runtime

        source = RunscProcSource(podman)
        proctree = GvisorProcTree(key, source=source, cgroup_root=CGROUP_ROOT)

        async def gvisor_probe() -> dict:
            return await probe_runtime(podman, launch.session, key, bind=source.bind)

        runtime_probe = gvisor_probe
    else:
        proctree = ProcTree(key, cgroup_root=CGROUP_ROOT)
    paths = storage_paths(key, launch.storage_mode)

    from chutes_sandbox.network import netns_name, read_counters
    from chutes_sandbox.resources import work_event_counters
    from chutes_sandbox.storage import storage_full

    baseline = work_event_counters(CGROUP_ROOT, key)

    def work_events():
        return work_event_counters(CGROUP_ROOT, key)

    def work_event_totals():
        now = work_events()
        return {
            "oom_kill": max(0, now["oom_kill"] - baseline["oom_kill"]),
            "pids_max": max(0, now["pids_max"] - baseline["pids_max"]),
            "enospc": 1 if storage_full(paths.root) else 0,
        }

    async def counters():
        from chutes_sandbox.host import CommandResult, Host

        async def runner(argv, timeout=None, input=None):
            rc, out = await _run_command(argv, timeout or 10)
            return CommandResult(rc, out, "")

        assert netns_name(key)
        return await read_counters(Host(runner=runner), key)

    async def stop_egress_units(grace: float) -> bool:
        from chutes_sandbox.host import run_command

        units = (EGRESS_SERVICE.format(key), EGRESS_SOCKET.format(key))
        if runner_role:  # the relay socket would otherwise start the service again
            units += (f"chutes-sandbox-relay@{key}.socket",)
        return await stop_units_verified(run_command, units, grace=grace)

    async def main_pid():
        result = await podman.run(
            "container",
            "inspect",
            "--format",
            "{{.State.Pid}}",
            f"sbx-{sandbox_id}",
            timeout=30,
        )
        out = result.stdout.decode("ascii", "replace").strip()
        return int(out) if result.rc == 0 and out.isdigit() else None

    async def stop_container(bound: float) -> bool:
        return await kill_and_confirm(podman, sandbox_id, bound)

    def close_report(entry) -> None:
        write_close_report(RUN_ROOT / key / CLOSE_REPORT, entry)

    operations = Operations(
        sandbox_id,
        podman,
        store,
        proctree,
        work_events=work_events,
        storage_full=lambda: storage_full(paths.root),
    )
    variant = None
    if ss.is_openshell_session(launch.session):
        # The OpenShell variant (session v5): its stack runs since the agent's start; the
        # workload container's main process is OpenShell's, so no pid is read for it.
        from .variant import Variant

        async def systemctl(*arguments: str) -> str:
            rc, out = await _run_command(["systemctl", *arguments], 60)
            if rc != 0 and arguments[0] != "show":
                raise RuntimeError(f"systemctl {' '.join(arguments)} exited {rc}")
            return out

        try:
            variant = Variant(
                session=launch.session,
                key=key,
                storage_mode=launch.storage_mode,
                own_podman=podman,
                release_key=launch.release_key,
                spawn_helper=podman.spawn_helper,
                systemctl=systemctl,
                run_root=RUN_ROOT,
                cgroup_root=CGROUP_ROOT,
            )
        except (OSError, ValueError, KeyError) as exc:
            raise LaunchError(
                f"the OpenShell variant's state is not the start's: {exc}"
            )
        variant.attach(operations)
    if variant is None:
        # As in Docker: every podman process of a workload or runner sandbox, and
        # the conmon it starts, at oom_score_adj -1000; the container is created at 0
        # (``chutes_sandbox.container``), so the slot's OOM killer takes a workload process.
        podman.oom_score_adj = HELPER_OOM_SCORE_ADJ
    daemon = Sandboxd(
        session=launch.session,
        session_signature=launch.session_signature,
        serving_cert_pem=launch.serving_cert_pem.decode("ascii"),
        transcript_key=launch.transcript_key,
        store=store,
        podman=podman,
        operations=operations,
        work_event_totals=work_event_totals,
        storage_full=lambda: storage_full(paths.root),
        container_main_pid=main_pid if variant is None else None,
        # A sandbox whose container ends by itself after begin closes itself
        # (``Sandboxd._watch_container``); a runner's link and the variant watch their own.
        container_exit_wait=(
            functools.partial(wait_main_exit, cgroup=f"/{SANDBOX_CGROUP_BASE}/{key}")
            if variant is None and not runner_role
            else None
        ),
        # A runc workload container's init (the shell and its idle sleep) at
        # oom_score_adj -1000, read back in begin; a gVisor slot's Sentry stays the OOM victim (its
        # death is reported).
        protect_main=(
            functools.partial(
                protect_main,
                cgroup=f"/{SANDBOX_CGROUP_BASE}/{key}",
                spawn_helper=podman.spawn_helper,
            )
            if variant is None and not runner_role and launch.oci_runtime is None
            else None
        ),
        isolation=isolation,
        ledger_open=launch.ledger_open,
        stop_container=stop_container if shared else None,
        member_head=member_link.read_head if shared else None,
        close_report=close_report if shared else None,
        variant=variant,
        runtime_probe=runtime_probe,
        upload_spool=upload_spool,
        # Every put into a shared slot's container fits its room under the slot's quota
        put_room=functools.partial(slot_room, slot_root) if shared else None,
    )
    link = EgressLink(
        daemon,
        egress_socket_path(key, RUN_ROOT),
        counters=counters,
        stop_units=stop_egress_units,
        object_key=key,
        listening=bundle.pop("listening", None),
    )
    if shared:
        link.sigterm_egress_seconds = (
            SIGTERM_EGRESS_SECONDS - SHARED_SIGTERM_RESERVE_SECONDS
        )
    daemon.link = link
    if runner_role:  # always a cold start: its key is its sandbox id
        daemon.runner = RunnerLink(
            daemon,
            RUN_ROOT / key / "runner",
            release_key=launch.release_key,
            material=material,
            relay=launch.relay,
        )
        launch.release_key = None
        launch.relay = None
    await daemon.open()
    await link.serve(group_gid=grp.getgrnam(EGRESS_GROUP).gr_gid)
    if daemon.runner is not None:
        await daemon.runner.serve()
    context = server_context(
        launch.serving_cert_pem,
        launch.serving_key_pem,
        launch.issuer_cert_pem,
        launch.client_cert_pem,
    )
    del launch.serving_key_pem
    app = build_app(
        daemon, client_spki_sha256=launch.session["keys"]["client_spki_sha256"]
    )
    runner = web.AppRunner(app, access_log=None)
    await runner.setup()
    if daemon.shared:
        # At most SHARED_CONNECTIONS_MAX connections at once
        cap_connections(runner)
    site = web.TCPSite(
        runner, launch.listen_host, launch.listen_port, ssl_context=context
    )
    release_import_memory()
    await site.start()
    if daemon.shared:
        # Its connections' kernel buffers are charged to its unit.
        limit_socket_buffers(
            getattr(getattr(site, "_server", None), "sockets", ()) or ()
        )
    stopping = asyncio.Event()
    loop = asyncio.get_running_loop()

    def on_sigterm() -> None:
        async def stop():
            try:
                await sigterm_close(daemon)
            except Exception:  # noqa: BLE001 - exit regardless after the bound
                logger.exception("the SIGTERM close did not complete")
            stopping.set()

        asyncio.ensure_future(stop())

    loop.add_signal_handler(signal.SIGTERM, on_sigterm)
    if handoff is None:
        sd_notify("READY=1")
    else:  # what READY=1 is to a cold start: the agent's handoff is answered ok
        if not await link.wait_linked(EGRESS_LINK_SECONDS):
            raise LaunchError("the slot's egress service did not link")
        await handoff.answer(True)
    await stopping.wait()
    await runner.cleanup()
    return 0


async def kill_and_confirm(
    podman: Podman,
    sandbox_id: str,
    bound: float,
    *,
    poll: float = CONTAINER_POLL_SECONDS,
) -> bool:
    """The container's cgroups killed (``cgroup.kill``) and emptied, ``podman kill --signal=KILL
    sbx-<id>``, then ``podman container inspect`` until the container is not running: True only
    when its exit is confirmed within ``bound`` seconds.

    The cgroup kill comes first and is sandboxd's own write. Each podman below is a
    new process inside the slot's cgroup, which a slot held at its ``pids.max`` cannot start.
    """
    loop = asyncio.get_running_loop()
    deadline = loop.time() + bound
    name = f"sbx-{sandbox_id}"

    def left() -> float:
        return max(0.05, deadline - loop.time())

    await kill_and_drain(container_cgroups(podman.cgroup), left())
    try:
        await podman.run("kill", "--signal=KILL", name, timeout=left())
    except (OSError, asyncio.TimeoutError):
        pass
    while True:
        try:
            result = await podman.run(
                "container",
                "inspect",
                "--format",
                "{{.State.Running}}",
                name,
                timeout=left(),
            )
            if (
                result.rc == 0
                and result.stdout.decode("ascii", "replace").strip() == "false"
            ):
                return True
        except (OSError, asyncio.TimeoutError):
            pass
        if loop.time() + poll > deadline:
            return False
        await asyncio.sleep(poll)


def write_close_report(path: Path, entry) -> None:
    """The close outcome's ``{record, signature}``, root 0600, replaced atomically."""
    data = ss.canonical({"record": entry["record"], "signature": entry["signature"]})
    temporary = path.with_suffix(".tmp")
    fd = os.open(temporary, os.O_CREAT | os.O_TRUNC | os.O_WRONLY, 0o600)
    with os.fdopen(fd, "wb") as handle:
        handle.write(data)
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(temporary, path)


USAGE = "usage: python -m chutes_sandboxd <sandbox_id> | --warm <slot token>"


def main(argv: list[str]) -> int:
    logging.basicConfig(level=logging.INFO, stream=sys.stderr)
    warm = argv[:1] == ["--warm"]
    if warm:
        argv = argv[1:]
    # A slot token starts only the warm template, and the warm template only a slot token.
    if len(argv) != 1 or is_slot_token(argv[0]) != warm:
        print(USAGE, file=sys.stderr)
        return 2
    # Before any thread, so that every thread of
    # sandboxd's has its own writes held to the slot's quota; refused to serve otherwise.
    # The oom_score_adj floor its podman helpers take (``capabilities``), set while
    # sandboxd still holds the capability, then its own score back to 0 without it.
    try:
        set_oom_floor()
        drop_sys_resource()
        release_oom_score()
    except CapabilityError as exc:
        logger.error("sandboxd refused to start: %s", exc)
        return 78
    try:
        return asyncio.run(serve(argv[0], warm=warm))
    except LaunchError as exc:
        logger.error("sandboxd refused to start: %s", exc)
        return 78


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
