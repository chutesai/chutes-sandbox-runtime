"""Prepared (warm) slots of a claimed shared member, the agent's side.

A trust domain may ask for ``warm.count`` slots of one class. The agent prepares each ahead of any
start, under the slot's token ``slot-<i>-<g>`` (the object key, ``chutes_sandboxd.objects``: ``i``
the slot index, ``g`` that index's reuses in this boot), in this order, each step read back:

1. the cgroup ``chutes-sandboxes/<token>`` with the class's controls (runtime policy v3) on the
   slot's CPU group and the io weight, as a cold slot's (``resources.prepare_cgroups`` with the slot
   table's ``Slot``);
2. the slot's store ``/var/lib/containers/sbx/<token>``, tagged with project ``1000 + i`` and held
   to the class's quota and inode limit (``storage.prepare_slot_storage``; the inode limit is the
   class's in the shape's ``SHAPES_V4`` row, ``WarmSlots``'s ``row``);
3. the network namespace ``sbx-<token>`` with its table (``network.create_namespace``);
4. the images of ``warm.images`` in the member image store, each held by the token, so the store
   never evicts them while the slot is prepared (``MemberImageStore.acquire``);
4b. (made beside step 5, which does not need it) the container of its first
   warm image with that image's default process (``DEFAULT_PROCESS``: no user, workdir or
   environment of the request's), created and read back as a start would create and read back
   its own (``container.create_arguments``, the slot's
   cgroup, namespace and CPU group, ``host.slot_copy_podman`` without ``CAP_SYS_RESOURCE``, so
   the per-slot copy, when podman makes one, is held to the slot's limits as a start's is), and
   named ``sbx-<token>``: created, never started, so no process of the image runs before the
   start's ``slot_open`` and ``begin``. Its image is ``slot_prepare``'s ``container_image``. It
   is best effort: a create or read-back that fails leaves the slot prepared without it
   (``container_image`` null), the container removed, and the start creates its own;
5. the units: the egress instance's ``MemoryMax`` (``SLOT_EGRESS_BYTES``, set before the instance
   starts and read back, ``launch.set_egress_memory``), the egress socket unit
   ``chutes-sandbox-egress@<token>.socket`` (bound in the slot's namespace),
   ``chutes-sandboxd-warm@<token>.service``, whose start returns once its sandboxd waits on the
   slot's handoff socket with the slot's egress link socket bound, and the egress
   service ``chutes-sandbox-egress@<token>.service``, whose start returns once it waits, fenced,
   connected to that link socket: it serves nothing before the slot's start, whose sandboxd
   accepts the link after its ``open`` and answers the handoff only once the link is up.

A prepared slot holds its share of capacity (its index, CPU group, memory and quota) from its
preparation on; none of it needs request data. A preparation that fails is torn down at once.

**Yielding to starts.** The namespace's commands and the units' start-ups
(sandboxd's and the egress service's interpreters) run on the member's control CPUs, which every
start's own steps need too (one CPU on TDX ``c3-standard-8``). Each of those steps (the
namespace; the egress memory and socket; sandboxd's unit; the egress service) goes through
``WarmSlots``'s ``control_step``: ``MemberStarter`` runs the member's preparation steps one at a
time, each once no start is in flight (bounded), so a start that arrives meanwhile shares the
control CPUs with one step at most and a make-up takes the gaps between starts. The slot's
podman (step 4b) runs in the slot's own cgroup and waits for none of them: the container is made
beside the units, so a make-up's control-CPU steps come early, just after the take whose
delivery set it off.

**The warm start** (``MemberStarter.start`` on a claimed member, for a start of a class
with a ready prepared slot). It runs inside ``MemberStarter.start``, under its slot's lock (beside
other slots' starts) and after its look-up of the sandbox id in
``SlotTable.by_sandbox`` under the member's lock, and its ``SlotEntry`` is registered by
sandbox id before the slot is taken and gets the start's ack, ok or failed. So a redelivered start
(``chutes_sandbox.slot_relay``) is answered from that record and never takes a second slot. Then:
``WarmSlots.take`` the slot (the one the payload's ``boundary.slot`` names); acquire the start's
image with the token as holder. When the start's ``podman create`` arguments are the prepared
container's (``PreparedContainer.matches``: its image and the image's default process, in the
slot's objects), the start takes that container and its read-back from the preparation and only
renames it ``sbx-<sandbox id>`` (``rename_container``, beside the steps that follow; the ack waits
for it). Otherwise the prepared container is removed first (``remove_prepared_container``) and
the start creates the container ``sbx-<sandbox id>`` in the slot's cgroup and
namespace (``container.create_container(..., key=token)`` through
``host.slot_copy_podman(token, image_store=..., sandbox_id=...)``, without ``CAP_SYS_RESOURCE``)
and reads it back with the same key through ``host.podman(token, "scratch", image_store=...,
sandbox_id=...)``, which keeps it, as the teardown's ``rm`` does; build and sign
session v4 and append ``slot_open`` (``MemberStarter._commit_open``); ``sandboxd.json`` is
``launch.launch_config(sandbox_id, address, "scratch", listen_port=slot.port, object_key=token)``
with ``ledger_open`` and ``image_store``; ``hand_off`` the seven files to the slot's sandboxd
(nothing is staged on disk) and wait for its answer, what ``READY=1`` and the egress service's
start are to a cold start: the slot's egress service started with the slot,
and its sandboxd answers once it serves and has accepted that service's link (its first health
recorded), so the start runs no unit of its own. Every later step of the slot (its
``release_slot``) names its objects by the token: ``WarmSlots.teardown`` does it for a taken slot
(the container too), ``WarmSlots.discard``
for one never taken, and ``WarmSlots.by_sandbox_id`` finds the slot a ``release_slot`` names. A
teardown also removes the egress instance's runtime ``MemoryMax`` drop-in
(``launch.remove_egress_memory``), as a cold slot's does.

**The controller.** This module takes the index and the CPU group from its caller, the member's
``SlotTable``. ``MemberStarter`` (``chutes_sandbox.member``) drives it: its
``prepare_slots`` command (sandbox-api's change to the member's prepared slots, for the trust
domain's ``warm`` setting) prepares and discards slots here and has memberd record each as
``slot_prepare`` or ``slot_discard``; its ``start_sandbox`` takes the prepared slot the payload's
index names (the warm start above); its ``release_slot`` tears a taken slot down by its token.
sandbox-api learns each prepared slot's index, token and CPU group from the command's ack.

**gVisor.** A gVisor member's prepared slots (its runtime is fixed at its claim,
``WarmSlots``'s ``oci_runtime``) are made the same way with a gVisor slot's objects: the slot's
``/tmp`` directory in its store (``storage.prepare_slot_tmp``), the cgroup's host ``pids.max``,
and the container ahead created and read back as a gVisor start's (``container.GvisorSlot``, every
podman of the slot carrying the runtime's flags). The egress instance's ``MemoryMax`` is the member
version's cap (``WarmSlots``'s ``member_version``).
"""

from __future__ import annotations

import asyncio
import json
import logging
import shutil
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable, Iterable, Mapping

from chutes_sandbox_common import sandbox_session as ss
from chutes_sandboxd.egress_link import stop_units_verified
from chutes_sandboxd.handoff import MAX_ANSWER_BYTES, encode_bundle, read_to_end
from chutes_sandboxd.objects import (
    EGRESS_SERVICE,
    EGRESS_SOCKET,
    WARM_SANDBOXD_UNIT,
    handoff_socket,
    slot_token,
)
from chutes_sandboxd.oci_runtime import GvisorRuntime
from chutes_sandboxd.podman import sandbox_cgroup

from . import container, launch, network, pull, resources, storage
from .errors import SessionFailed, StartError
from .host import Host
from .resources import Slot

logger = logging.getLogger("chutes_sandbox.warm")

# A prepared slot's life: preparing -> ready -> taken (by a start) -> released (its teardown
# after its sandbox), or ready -> discarded (torn down untaken); failed when its preparation or a
# teardown failed (a failed teardown quarantines the index: it keeps its capacity). WarmSlots
# forgets a released or discarded slot once its teardown is done; it keeps a failed one.
STATES = ("preparing", "ready", "taken", "released", "discarded", "failed")
LIVE_STATES = ("preparing", "ready", "taken")
GONE_STATES = ("released", "discarded")
HANDOFF_CONNECT_SECONDS = 5.0
# A cold start waits this long for READY=1 (launch.UNIT_START_TIMEOUT); a handoff for its answer.
HANDOFF_ANSWER_SECONDS = float(launch.UNIT_START_TIMEOUT)
TEARDOWN_KEYS = ("container", "netns", "storage", "cgroup", "units")
# sandboxd's close report under the slot's runtime directory (``chutes_sandboxd.__main__``).
CLOSE_REPORT = "close.json"
# The process a prepared container is created with (step 4b): the image's own user, workdir and
# environment, as a start payload's process with no user, workdir or env names them.
DEFAULT_PROCESS = {"env": {}, "user": None, "workdir": None}
RENAME_TIMEOUT_SECONDS = 60


@dataclass(frozen=True)
class PreparedContainer:
    """A prepared slot's container (step 4b): the image it was created from (its pull read-back's
    ``reference`` and its manifest digest), the ``podman create`` arguments it was created with
    (named ``sbx-<token>``) and its read-back (``container.readback_container``'s
    ``{posture, effective}``)."""

    reference: str
    manifest_digest: str
    arguments: tuple
    readback: dict

    def matches(self, arguments) -> bool:
        """Whether a start's ``podman create`` arguments, built with the slot's token as the
        container's name, are this container's: the same image, process, slot and posture.
        """
        return tuple(arguments) == self.arguments


@dataclass
class PreparedSlot:
    index: int
    generation: int
    slot_class: str
    cpuset: str
    # The shape's inode limit of the class (``ss.slot_inode_limit``), its store's project's.
    inode_limit: int
    # The references the slot holds in the member image store (its warm.images).
    images: tuple = ()
    state: str = "preparing"
    # The objects made so far, in order (what a teardown removes).
    made: list = field(default_factory=list)
    # Set when a start takes the slot.
    sandbox_id: str | None = None
    teardown: dict | None = None
    # The close report its sandboxd wrote (``/run/chutes-sandbox/<token>/close.json``), read by
    # the teardown once the units are stopped and before the runtime directory goes.
    close_report: bytes | None = None
    # Step 4b's container, None when the slot holds none; a take that renames
    # it keeps it here (its read-back is the start's).
    container: PreparedContainer | None = None
    # The member's runtime: its measured gVisor runtime, or None for runc; and the member
    # session's version (the egress instance's cap).
    oci_runtime: GvisorRuntime | None = None
    member_version: int = 1

    @property
    def runtime_name(self) -> str:
        return ss.RUNC_RUNTIME if self.oci_runtime is None else ss.GVISOR_RUNTIME

    @property
    def block(self) -> Slot:
        """The slot as the slot table holds it (``resources.Slot``), with its runtime."""
        return Slot(self.index, self.slot_class, self.cpuset, self.runtime_name)

    def gvisor(self, host: Host) -> container.GvisorSlot | None:
        """A gVisor slot's create inputs (its ``/tmp`` in its store), or None for runc."""
        if self.oci_runtime is None:
            return None
        return container.GvisorSlot(
            self.oci_runtime,
            str(storage.slot_tmp_dir(host, self.token)),
            host.paths.gvisor_helper_dir,
        )

    def masks(self, host: Host) -> list:
        """The container's masks: the tmpfs form for a gVisor slot."""
        form = "mask" if self.oci_runtime is None else "tmpfs"
        return container.workload_masks(host.paths.sys_root, form=form)

    def seccomp_path(self, host: Host):
        """The host path of the profile its container runs (the gVisor slots' own for gVisor)."""
        return (
            host.paths.seccomp
            if self.oci_runtime is None
            else host.paths.seccomp_gvisor
        )

    @property
    def token(self) -> str:
        """The slot's object key, ``slot-<index>-<generation>``."""
        return slot_token(self.index, self.generation)

    @property
    def port(self) -> int:
        """The slot's sandboxd port, ``8100 + index``."""
        return ss.slot_port(self.index)

    @property
    def runtime(self) -> dict:
        """The class's runtime policy v3."""
        return ss.RUNTIME_POLICIES_V3[self.slot_class]

    @property
    def quota_bytes(self) -> int:
        return self.runtime["storage"]["quota_bytes"]


async def _start_unit(host: Host, unit: str) -> None:
    """``systemctl start`` and the unit reads ``active`` (``launch.start_sandboxd``'s check)."""
    result = await host.run(["systemctl", "start", unit], launch.UNIT_START_TIMEOUT)
    if result.rc != 0:
        raise SessionFailed(f"{unit} did not start: {result.stderr.strip()[:200]}")
    active = await host.run(["systemctl", "is-active", unit], 10)
    if active.stdout.strip() != "active":
        raise SessionFailed(f"{unit} is {active.stdout.strip() or 'unknown'}")


def remove_slot_directory(host: Host, index: int) -> None:
    """The slot index's runtime directory (its handoff socket) of an earlier generation."""
    shutil.rmtree(host.paths.slot_dir(index), ignore_errors=True)


ControlStep = Callable[[Callable[[], Awaitable[Any]]], Awaitable[Any]]


async def _directly(step: Callable[[], Awaitable[Any]]) -> Any:
    return await step()


async def _side_by_side(*steps: Awaitable[None]) -> None:
    """``steps`` at once. A failed step does not cut the others off: each ends before the first
    failure is raised, so the teardown that follows finds every object a step made. Cut off from
    outside (the command's deadline), every step is cancelled and awaited."""
    tasks = [asyncio.ensure_future(step) for step in steps]
    try:
        outcomes = await asyncio.gather(*tasks, return_exceptions=True)
    except BaseException:
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        raise
    for outcome in outcomes:
        if isinstance(outcome, BaseException):
            raise outcome


async def prepare_slot_objects(
    host: Host,
    slot: PreparedSlot,
    images: Iterable[Mapping[str, Any]] = (),
    image_store=None,
    *,
    control_step: ControlStep | None = None,
) -> None:
    """Steps 1-5 of the module docstring for ``slot``, each object recorded in ``slot.made``
    as it is made. Raises the step's StartError (or SlotUnavailable from the image store).
    The namespace and each unit's start go through ``control_step`` (the docstring, "Yielding to
    starts"); the container (step 4b) is made beside the units (step 5)."""
    control = control_step or _directly
    token, runtime = slot.token, slot.runtime
    remove_slot_directory(host, slot.index)
    slot.made.append("cgroup")
    resources.prepare_cgroups(host, token, runtime, slot=slot.block)
    slot.made.append("storage")
    await storage.prepare_slot_storage(
        host, token, slot.index, runtime, inode_limit=slot.inode_limit
    )
    if slot.oci_runtime is not None:
        storage.prepare_slot_tmp(host, token)
    slot.made.append("netns")
    await control(lambda: network.create_namespace(host, token))
    held = []
    first = None
    for image in images:
        if image_store is None:
            raise SessionFailed("a prepared slot's images need the member image store")
        readback = await image_store.acquire(
            image, token, sandbox_id=token, slot_quota_bytes=slot.quota_bytes
        )
        if first is None:
            first = (image, readback)
        held.append(pull.image_reference(image))
        slot.images = tuple(held)

    async def egress_socket() -> None:
        await launch.set_egress_memory(host, token, member_version=slot.member_version)
        await _start_unit(host, EGRESS_SOCKET.format(token))

    async def units() -> None:
        slot.made.append("units")
        await control(egress_socket)
        # sandboxd first: it binds the link socket the egress service then connects to and
        # waits on; its MemoryMax before it starts
        await control(
            lambda: launch.set_sandboxd_memory(
                host, token, member_version=slot.member_version
            )
        )
        await control(lambda: _start_unit(host, WARM_SANDBOXD_UNIT.format(token)))
        # Its sandboxd dropped CAP_SYS_RESOURCE (read back, as its MemoryMax is)
        await launch.readback_sandboxd_capabilities(
            host, token, member_version=slot.member_version
        )
        await control(lambda: _start_unit(host, EGRESS_SERVICE.format(token)))

    async def container_ahead() -> None:
        if first is not None:
            await prepare_container(host, slot, *first, image_store=image_store)

    await _side_by_side(units(), container_ahead())


def container_arguments(
    host: Host, slot: PreparedSlot, reference: str, process: Mapping[str, Any]
) -> list:
    """The ``podman create`` arguments of a container of ``reference`` with ``process`` in the
    slot's objects, named ``sbx-<token>`` (a start's and the prepared container's compare equal
    exactly when the two containers would be the same)."""
    return container.create_arguments(
        slot.token,
        reference,
        process,
        slot.runtime,
        slot.masks(host),
        slot=slot.block,
        key=slot.token,
        gvisor=slot.gvisor(host),
    )


async def prepare_container(
    host: Host,
    slot: PreparedSlot,
    image: Mapping[str, Any],
    readback: Mapping[str, Any],
    *,
    image_store,
) -> None:
    """Step 4b (the module docstring): the container ``sbx-<token>`` of ``image`` (its pull
    read-back ``readback``) with ``DEFAULT_PROCESS``, created through ``slot_copy_podman`` and read
    back through the slot's podman, as a start's own. Best effort: a create or read-back that
    fails is logged, the container removed (SessionFailed when it cannot be: the preparation
    fails and is torn down), and the slot is prepared without one."""
    token, view = slot.token, image_store.view
    block = slot.block
    masks = slot.masks(host)
    gvisor = slot.gvisor(host)
    reference = readback["reference"]
    arguments = container.create_arguments(
        token,
        reference,
        DEFAULT_PROCESS,
        slot.runtime,
        masks,
        slot=block,
        key=token,
        gvisor=gvisor,
    )
    slot.made.append("container")
    try:
        await container.create_container(
            host.slot_copy_podman(
                token, image_store=view, sandbox_id=token, runtime=slot.oci_runtime
            ),
            token,
            reference,
            DEFAULT_PROCESS,
            slot.runtime,
            masks,
            slot=block,
            key=token,
            gvisor=gvisor,
        )
        checked = await container.readback_container(
            host.podman(
                token,
                "scratch",
                image_store=view,
                sandbox_id=token,
                runtime=slot.oci_runtime,
            ),
            token,
            reference=reference,
            image_config=readback["image_config"],
            process=DEFAULT_PROCESS,
            runtime=slot.runtime,
            seccomp_path=slot.seccomp_path(host),
            slot=block,
            key=token,
            gvisor=gvisor,
            masks=masks,
        )
    except StartError as exc:
        logger.warning(
            "prepared slot %s: no container of %s ahead (%s %s); its start creates its own",
            token,
            reference,
            exc.code,
            exc,
        )
        if await _remove_containers(host, slot, image_store) != "removed":
            raise SessionFailed(
                f"prepared slot {token}: its failed container could not be removed"
            ) from exc
        slot.made.remove("container")
        return
    slot.container = PreparedContainer(
        reference=reference,
        manifest_digest=image["manifest_digest"],
        arguments=tuple(arguments),
        readback=dict(checked),
    )


async def rename_container(
    host: Host, slot: PreparedSlot, sandbox_id: str, image_store
) -> None:
    """A take of the prepared container: ``podman rename sbx-<token> sbx-<sandbox id>`` with the
    slot's podman (which keeps ``CAP_SYS_RESOURCE``: the rename writes podman's state in the
    slot's store). SessionFailed when podman does not rename it."""
    podman = host.podman(
        slot.token,
        "scratch",
        image_store=image_store.view,
        sandbox_id=sandbox_id,
        runtime=slot.oci_runtime,
    )
    old = container.container_name(slot.token)
    try:
        result = await podman.run(
            "rename", old, podman.container, timeout=RENAME_TIMEOUT_SECONDS
        )
    except (OSError, asyncio.TimeoutError) as exc:
        raise SessionFailed(f"podman rename of {old} could not run: {exc}") from exc
    if result.rc != 0:
        detail = result.stderr.decode("utf-8", "replace").strip()[:200]
        raise SessionFailed(f"podman rename of {old} failed (rc={result.rc}): {detail}")


async def remove_prepared_container(
    host: Host, slot: PreparedSlot, image_store
) -> None:
    """A take whose container differs from the prepared one: the prepared container is removed
    before the start creates its own (under the per-slot copy it holds the slot's quota).
    SessionFailed when it cannot be removed."""
    if await _remove_containers(host, slot, image_store) != "removed":
        raise SessionFailed(
            f"prepared slot {slot.token}: its container was not removed"
        )
    slot.container = None


async def hand_off(
    host: Host,
    slot: PreparedSlot,
    credentials: Mapping[str, bytes],
    *,
    connect_seconds: float = HANDOFF_CONNECT_SECONDS,
    answer_seconds: float = HANDOFF_ANSWER_SECONDS,
) -> None:
    """Send the slot's sandboxd its seven credential files over the slot's handoff socket
    (``chutes_sandboxd.handoff``) and wait for its answer: ``ok`` once it serves, as a cold
    sandboxd's ``READY=1``. SessionFailed otherwise (the start fails ``session_failed``).
    """
    unit = WARM_SANDBOXD_UNIT.format(slot.token)
    if slot.state != "taken" or slot.sandbox_id is None:
        raise SessionFailed(f"{unit} is not a taken prepared slot")
    path = handoff_socket(slot.token, host.paths.run_root)
    bundle = encode_bundle(slot.token, credentials)
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_unix_connection(str(path)), connect_seconds
        )
    except (OSError, asyncio.TimeoutError) as exc:
        raise SessionFailed(f"{unit} is not waiting for its handoff: {exc}") from exc
    try:
        writer.write(bundle)
        await writer.drain()
        writer.write_eof()
        raw = await asyncio.wait_for(
            read_to_end(reader, MAX_ANSWER_BYTES), answer_seconds
        )
    except (OSError, ValueError, asyncio.TimeoutError) as exc:
        raise SessionFailed(f"{unit} did not answer its handoff: {exc}") from exc
    finally:
        writer.close()
    try:
        answer = json.loads(raw)
    except ValueError:
        answer = raw[:200]
    if answer != {"status": "ok"}:
        raise SessionFailed(f"{unit} refused its handoff: {answer!r}"[:300])


async def teardown(host: Host, slot: PreparedSlot, image_store=None) -> dict:
    """Remove a prepared slot's objects, taken or not: its container (a taken slot's), its
    units (stopped and verified inactive; a waiting sandboxd exits with nothing recorded), its
    namespace, its store (its project must then be empty), its cgroup and its runtime
    directories; the close report a taken slot's sandboxd wrote is kept in ``close_report``,
    read once its units stopped. Returns ``{container, netns, storage, cgroup, units}``, each ``removed`` or
    ``failed`` (``slot_close``'s teardown values). Never raises. The images it held are released
    unless its store's teardown failed: its container's overlay may still use them.
    """
    token = slot.token
    result = dict.fromkeys(TEARDOWN_KEYS, "removed")
    made = set(slot.made)
    taken = slot.sandbox_id is not None
    if "units" in made:  # sandboxd first: it signs its close before its container goes
        units = (
            EGRESS_SERVICE.format(token),
            EGRESS_SOCKET.format(token),
            WARM_SANDBOXD_UNIT.format(token),
        )
        try:
            stopped = await stop_units_verified(
                host.run, units, grace=launch.STOP_BOUND_SECONDS
            )
        except Exception:  # noqa: BLE001 - recorded as failed
            stopped = False
        if not stopped:
            result["units"] = "failed"
        launch.remove_egress_memory(host, token)
        launch.remove_sandboxd_memory(host, token)
    try:
        slot.close_report = (host.paths.sandbox_dir(token) / CLOSE_REPORT).read_bytes()
    except OSError:
        slot.close_report = None
    if taken or "container" in made:
        result["container"] = await _remove_containers(host, slot, image_store)
    if "netns" in made:
        try:
            removed = await host.run(
                ["ip", "netns", "delete", network.netns_name(token)], 30
            )
            if (
                removed.rc != 0
                and (host.paths.netns_dir / network.netns_name(token)).exists()
            ):
                result["netns"] = "failed"
        except (OSError, asyncio.TimeoutError):
            result["netns"] = "failed"
    if "storage" in made:
        result["storage"] = await storage.release_slot_storage(host, token, slot.index)
    if "cgroup" in made:
        resources.remove_cgroups(host, token)
        if sandbox_cgroup(token, host.paths.cgroup_root).exists():
            result["cgroup"] = "failed"
    if image_store is not None and result["storage"] == "removed":
        image_store.release(token)
    remove_slot_directory(host, slot.index)
    shutil.rmtree(host.paths.sandbox_dir(token), ignore_errors=True)
    slot.teardown = result
    failed = [name for name, value in result.items() if value == "failed"]
    if failed:
        slot.state = "failed"
        logger.error("prepared slot %s: teardown failed (%s)", token, ", ".join(failed))
    else:
        slot.state = "released" if taken else "discarded"
    return result


def _container_names(slot: PreparedSlot) -> list[str]:
    """Every name a container of the slot may have: the prepared one's ``sbx-<token>`` (step 4b,
    until a take renames it) and a taken slot's ``sbx-<sandbox id>``."""
    names = [container.container_name(slot.token)]
    if slot.sandbox_id is not None:
        names.append(container.container_name(slot.sandbox_id))
    return names


async def _remove_containers(host: Host, slot: PreparedSlot, image_store=None) -> str:
    """The slot's cgroup killed and emptied first (``container.kill_slot_processes``),
    then ``podman rm --force --ignore`` of the slot's containers (``_container_names``) in
    the slot's store: ``removed`` when they are gone (or never were), else ``failed``. Its podman is
    the one the start's read-back used (``Host.podman`` with the store's view), which keeps
    ``CAP_SYS_RESOURCE`` as a cold slot's teardown does: ``rm`` writes podman's state in the
    slot's store, and must work when the workload filled the slot's inode or block limit."""
    view = image_store.view if image_store is not None else None
    podman = host.podman(
        slot.token,
        "scratch",
        image_store=view,
        sandbox_id=slot.sandbox_id,
        runtime=slot.oci_runtime,
    )
    try:
        left = await container.kill_slot_processes(podman)
        removed = await podman.run(
            "rm",
            "--force",
            "--ignore",
            "--time=0",
            *_container_names(slot),
            timeout=left,
        )
    except (OSError, asyncio.TimeoutError):
        return "failed"
    if removed.rc == 0 or b"no such container" in removed.stderr.lower():
        return "removed"
    return "failed"


class WarmSlots:
    """A shared member's prepared slots (one registry per member, from the claim on). It holds
    only the slots that still hold capacity, preparing, ready, taken or failed: a released or
    discarded slot is forgotten once its teardown is done, so the registry stays bounded by the
    shape's slot indices however many sandboxes the member serves. A failed slot stays, so its
    index stays quarantined."""

    def __init__(
        self,
        host: Host,
        *,
        row: Mapping[str, Any],
        image_store=None,
        control_step: ControlStep | None = None,
        oci_runtime: GvisorRuntime | None = None,
        member_version: int = 1,
    ):
        self.host = host
        # The member's shape row (its member version's): each class's inode limit.
        self.row = row
        # The member's runtime (fixed at its claim) and member session version.
        self.oci_runtime = oci_runtime
        self.member_version = member_version
        self.image_store = image_store
        # How the member runs a preparation's control-CPU steps (the docstring, "Yielding to
        # starts"); None runs them directly.
        self.control_step = control_step
        self.slots: dict[str, PreparedSlot] = {}
        self._by_sandbox: dict[str, PreparedSlot] = {}
        self._generations: dict[int, int] = {}

    def _forget(self, slot: PreparedSlot) -> None:
        if slot.state not in GONE_STATES:
            return
        if self.slots.get(slot.token) is slot:
            del self.slots[slot.token]
        if (
            slot.sandbox_id is not None
            and self._by_sandbox.get(slot.sandbox_id) is slot
        ):
            del self._by_sandbox[slot.sandbox_id]

    def by_sandbox_id(self, sandbox_id: str) -> PreparedSlot | None:
        """The slot a start took for ``sandbox_id`` (taken, or failed in its teardown), for
        ``release_slot {sandbox_id}``; None once it is released, or if none was taken.
        """
        return self._by_sandbox.get(sandbox_id)

    def live(self) -> list[PreparedSlot]:
        """The slots that hold capacity: preparing, ready or taken, and failed ones (a failed
        teardown keeps its index, CPU group and quota until the member is deleted)."""
        return [
            slot
            for slot in self.slots.values()
            if slot.state in LIVE_STATES
            or (slot.state == "failed" and slot.teardown is not None)
        ]

    def ready(self, slot_class: str | None = None) -> list[PreparedSlot]:
        return sorted(
            (
                slot
                for slot in self.slots.values()
                if slot.state == "ready"
                and (slot_class is None or slot.slot_class == slot_class)
            ),
            key=lambda slot: slot.index,
        )

    async def prepare(
        self,
        *,
        index: int,
        slot_class: str,
        cpuset: str,
        images: Iterable[Mapping[str, Any]] = (),
    ) -> PreparedSlot:
        """Prepare slot ``index`` (the caller's slot table allocated it with its CPU group
        ``cpuset``) under its next token; on failure it is torn down and the step's error is
        raised."""
        if slot_class not in ss.SLOT_CLASSES:
            raise ValueError(f"unknown slot class {slot_class!r}")
        ss.cpuset_cpus(cpuset)
        if any(slot.index == index for slot in self.live()):
            raise ValueError(f"slot {index} is in use")
        generation = self._generations.get(index, -1) + 1
        self._generations[index] = generation
        inode_limit = ss.slot_inode_limit(self.row, slot_class)
        slot = PreparedSlot(
            index,
            generation,
            slot_class,
            cpuset,
            inode_limit,
            oci_runtime=self.oci_runtime,
            member_version=self.member_version,
        )
        self.slots[slot.token] = slot
        try:
            await prepare_slot_objects(
                self.host,
                slot,
                images,
                self.image_store,
                control_step=self.control_step,
            )
        except BaseException:
            slot.state = "failed"
            await teardown(self.host, slot, self.image_store)
            if slot.teardown and "failed" not in slot.teardown.values():
                slot.state = "discarded"
            self._forget(slot)
            raise
        slot.state = "ready"
        logger.info(
            "prepared slot %s (%s, CPUs %s, images %s)",
            slot.token,
            slot_class,
            cpuset,
            list(slot.images),
        )
        return slot

    def take(
        self,
        slot_class: str,
        sandbox_id: str,
        *,
        index: int | None = None,
        image_reference: str | None = None,
    ) -> PreparedSlot | None:
        """A ready slot of the class for the start of ``sandbox_id``, now taken; None when there
        is none, or when ``sandbox_id`` already holds a slot (one sandbox never takes two).
        ``index``: the slot the start payload names (start payload v3's
        ``boundary.slot.index``), which only that index's ready slot of the class serves;
        without it, one holding the start's image first, then the lowest index."""
        if sandbox_id in self._by_sandbox:
            return None
        ready = [
            slot
            for slot in self.ready(slot_class)
            if index is None or slot.index == index
        ]
        if not ready:
            return None
        holding = [slot for slot in ready if image_reference in slot.images]
        slot = (holding or ready)[0]
        slot.state = "taken"
        slot.sandbox_id = sandbox_id
        self._by_sandbox[sandbox_id] = slot
        return slot

    async def teardown(self, slot: PreparedSlot) -> dict:
        """Tear down a taken slot (its sandbox's ``release_slot``, or a warm start that failed
        after the take): the module's ``teardown``, then the slot is forgotten unless its
        teardown failed. Returns the teardown result (``slot_close``'s ``teardown``)."""
        if slot.state != "taken" or self.slots.get(slot.token) is not slot:
            raise ValueError(
                f"slot {slot.token} is {slot.state}, not a taken slot here"
            )
        result = await teardown(self.host, slot, self.image_store)
        self._forget(slot)
        return result

    async def discard(self, slot: PreparedSlot) -> dict:
        """Tear down a ready slot that no start took (the domain closed, the member is
        released, or its class is no longer wanted), then forget it unless its teardown
        failed."""
        if slot.state != "ready" or self.slots.get(slot.token) is not slot:
            raise ValueError(f"slot {slot.token} is {slot.state}, not ready")
        result = await teardown(self.host, slot, self.image_store)
        self._forget(slot)
        return result
