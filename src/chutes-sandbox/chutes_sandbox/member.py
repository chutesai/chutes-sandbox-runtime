"""The shared member's controller, ``MemberStarter``, and its slot table.

A shared shape (a ``shared_vm`` row of ``ss.SHAPES_V4``, chosen from ``platform-shapes.json`` by
CPU count) hosts up to ``slots_max`` containers of one trust domain. The agent takes these
commands for it. **Concurrency**: starts and releases of different slots run side by side. The
member's lock (``lock``) is held only for the slot table's changes that span an await and for
every ledger append with its resolution (the head read, the record's session when it is a
``slot_open``, the compare-and-append, and the head read again when its answer was lost), so
memberd's records still go out one at a time, each over the head it was built on, and an
unanswered one is resolved before any other record can be appended. (A ``slot_open``'s session is
signed under the lock too: signing it outside gave no measurable gain, was worse in bursts and
held the boot key across the whole commit.) Each slot index has its own lock, which a start and a
``release_slot`` of that index hold for their whole run. ``claim_member`` holds the member's lock
throughout, and ``release_member`` and the lifetime's release take the member exclusively
(``MemberGate``): they wait for every start and release in flight, and none begins until they end.

* ``claim_member`` (single use: ``member-state.json``, ``O_CREAT | O_EXCL``): checks the claim
  (``payload.validate_claim``), the boot (no provisioned boot, no unprivileged user namespaces,
  the TD is the shape's), KSM off, the scratch at least the shape's ``scratch_min_bytes``
  (``storage.check_scratch_min``) with inodes for every slot at its inode limit and for the
  image store (``storage.check_scratch_inodes``); starts, sizes and reads back the control
  and egress slices (``launch.apply_slices``); prepares the member image store and detects
  its lower-layer mode (``MemberImageStore.detect_lower_layers``: podman's ``Supports
  shifting``, ``idmapped_shared`` or ``per_slot_copy``); generates the ledger key
  L and memberd's serving key; signs memberd's leaf and the member session v1 with the boot key;
  and starts ``chutes-sandbox-member.service``, which appends ``member_open`` (seq 0, the mode as
  ``lower_layers``) before it is ready. Ack ``{claim_request_sha256, member_session_sha256}``. A
  failed claim powers the VM off 10 s after its ack, as a failed isolated start does.
* ``start_sandbox`` (start payload v3): ``class_refused`` for a boundary that is not
  ``shared_vm`` (claimed or not), a runner or a slot class the shape does not offer;
  ``member_not_claimed`` before a claim; ``domain_mismatch`` for another trust domain;
  ``slot_unavailable`` when the slot table refuses the index or class (``SlotTable``). Then the
  slot is prepared and read back (its cgroup with the class's controls on its CPU group, its
  store under project quota ``1000 + index`` with the class's block and inode limits, the image
  from the member image store, its own network namespace, the container with its own uid
  range), session v4 is built over memberd's
  current head (``ledger_head_at_start``, and the slots live there as ``cotenants_at_start``),
  signed with the boot key, and memberd appends ``slot_open`` with that head as ``expect_head``;
  ``slot_open`` also names the store's inode limit as read back and the control and egress
  slices' effective CPUs as read then (``chutes_sandbox_member.slices``), which must lie within
  the shape's control CPUs (``readback_mismatch`` otherwise, as the ledger walk's
  ``control_cpus`` rule refuses them).
  When the head has moved memberd refuses, and the agent rebuilds and re-signs the session over
  the new head and tries again, still under the member's lock: every ``slot_open`` chains on
  its session's ``ledger_head_at_start``. Each signing loads the boot key for itself and drops it
  once the session is signed (``start.SessionSigner.discard``). The agent writes the returned
  link into the slot's
  ``sandboxd.json``
  (``ledger_open``), sets the slot's egress service instance's ``MemoryMax``, and starts the
  slot's sandboxd (port ``8100 + index``) and egress units. Ack as an isolated start's. A failed
  start acks its code and leaves the member running: a failure after ``slot_open`` tears the slot
  down and appends its ``slot_close``. Nothing is appended for a refusal. A ``slot_open`` that got
  no definitive answer (its reply lost, or the start deadline) is resolved from memberd's head:
  appended, it is closed the same way; not seen, or memberd silent, the index is quarantined,
  since the append may still land.
* ``release_slot {sandbox_id}`` (after sandbox-api synced the slot's final records): stops the
  slot's units (its sandboxd has signed its close; one still serving reads exits), removes the
  container, the network namespace, the storage and the cgroup, and appends ``slot_close``
  ``{close: the close head sandboxd reported, or null; status; teardown; egress_slice_oom}``
  (the egress slice's OOM counters as read then, or null). A slot whose teardown failed is
  ``teardown_failed``: it is quarantined, its index never opens again in this boot and
  its CPU group, memory and quota stay held (member record v1 has no kind that reclaims a
  quarantined slot, so the ledger counts it until ``member_close``). Its images stay held in
  the member image store too. A ``slot_close`` that got no definitive answer is resolved from
  memberd's head as a ``slot_open`` is: appended, its link is the slot's ``slot_close`` and the
  slot is freed or quarantined by its status; not seen, or memberd silent, the release fails
  ``session_failed`` and the slot stays held (a resent ``release_slot`` appends it again, and
  memberd's compare-and-append never closes a slot twice). A release of a sandbox whose start is
  still in flight waits for that start's ack first: it then releases the slot the start opened,
  or answers ``body_invalid`` when the start opened none.
* ``release_member {}``: stops every live slot's sandboxd as SIGTERM does (each signs its
  ``monitor_lost`` close, with its ``cotenancy`` event) and every prepared slot's waiting one,
  has memberd append ``member_close`` (with the egress slice's OOM counters), and powers the VM
  off 10 s after the ack. The claim's
  ``lifetime_max_seconds`` does the same with ``reason: "lifetime"``.
* ``prepare_slots {discard, images, member_id, prepare, trust_domain}``
  (``chutes_sandbox.warm``): sandbox-api's change to the member's prepared (warm) slots. A
  prepared slot is made before any start under its slot token ``slot-<i>-<g>`` (cgroup, store
  and quota, namespace, the domain's warm images held in the member image store, the egress
  socket and a ``chutes-sandboxd-warm@<token>`` unit waiting for its handoff) and recorded by
  memberd as ``slot_prepare``; it holds its index, CPU group, memory and quota in the slot table
  (and in the ledger's walk) from then on. A discarded one is torn down and recorded as
  ``slot_discard``. Prepared slots exist only on a claimed member, so each belongs to the one
  trust domain the member was claimed for. A slot's objects are made and torn down outside
  the lock (the table holds its index meanwhile), so a start never waits for them; the lock
  covers the table's changes and each record's append.

**The warm start.** A ``start_sandbox`` whose index is a ready prepared slot of its class
(sandbox-api sends it to memberd's ``POST /slots/start``, which relays it byte for byte to the
agent's start socket, ``chutes_sandbox.slot_relay``; the relayed start is the command handler's
``start_sandbox``, so it meets every check above) takes that slot: only the steps that need the
start's data run (the image, held already when it is a warm image; the container
``sbx-<sandbox id>`` in the slot's objects and its read-back; session v4 and ``slot_open``, as a
cold start's; the handoff of the seven credential files to the waiting sandboxd; its egress
service). Its ``slot_open`` takes the ``slot_prepare`` of the index in the ledger. Its
``release_slot`` tears the slot's objects down by its token.

**Member v2 and the container runtime.** Every claim signs
``chutes.sandbox-member-session.v2`` (``MEMBER_VERSION``), runc and gVisor alike: its shape
is member v2's (``ss.SHAPES_MEMBER_V2``: ``slots_max`` refitted for ``SLOT_EGRESS_BYTES_V2``), the
slices and every slot's egress instance are sized with member v2's cap, and its ``oci_runtime`` is
the claim's: ``ss.runc_member_block()`` without the claim's ``oci_runtime``, or for ``"gvisor"`` the
measured runtime file's (``ss.gvisor_member_block``: its release and sha256). A gVisor claim is
refused ``runtime_refused`` on a trust domain other than a direct one or on an image without the
runtime file (or one that does not check), before any effect. The member's runtime is fixed at the
claim: the slot table, every slot (cold or prepared) and every start use it, a start whose payload
names another runtime is refused ``runtime_refused`` (nothing appended), memberd's records name it
(``member_open``, ``slot_open``, ``slot_prepare``), and every podman of a gVisor slot carries its
global flags. A gVisor slot's session is v5 (``sandbox_variant: "standard"``, the ``oci_runtime``
block over the container's tmpfs masks); a runc slot's stays v4, its control reserve member v2's.

The agent never powers a shared VM off for one slot's failure. memberd's own failure is the
member's: its unit's ``FailureAction=poweroff`` powers the VM off (the ledger lives only in
memberd, which never restarts). An agent restart that finds
``member-state.json`` refuses everything, stops every sandboxd and memberd (sealing the ledger
``agent_restart``) and powers off (``dispatch``); so the member image store, which ``prepare``
refuses once it holds anything, is never prepared twice in one boot.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import os
import shutil
import time
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Awaitable, Callable, Mapping

from chutes_sandbox_common import sandbox_session as ss
from chutes_sandboxd.member_link import (
    AppendRefused,
    LedgerSealed,
    MemberLink,
    MemberLinkError,
    StaleHead,
)
from chutes_sandboxd.oci_runtime import GvisorRuntime
from chutes_sandboxd.oci_runtime import RuntimeRefused as RuntimeFileRefused
from chutes_sandboxd.oci_runtime import load_runtime, runtime_present
from cryptography.hazmat.primitives import serialization

from . import (
    SANDBOX_AGENT_VERSION,
    container,
    keys,
    launch,
    network,
    pull,
    resources,
    slot_relay,
    storage,
    warm,
)
from .errors import (
    AlreadyClaimed,
    BodyInvalid,
    ClassRefused,
    MemberNotClaimed,
    ProvisionedBoot,
    ReadbackMismatch,
    ResourcesFailed,
    RuntimeRefused,
    SessionFailed,
    SlotUnavailable,
    StartError,
)
from .host import Host, mem_total_bytes
from .image_store import PER_SLOT_COPY, MemberImageStore
from .measured import MeasuredConfig, check_platform, load_measured, shape_class
from .payload import payload_runtime, validate_claim, validate_payload, validate_prepare
from .resources import Slot
from .serving_leaf import build_member_leaf
from .slices import read_control_cpus, read_egress_slice_oom
from .start import (
    CLEANUP_BOUND_SECONDS,
    FAILURE_POWEROFF_DELAY_SECONDS,
    START_DEADLINE_SECONDS,
    dot_probe_plan,
    error_ack,
    failed_ack,
    load_boot,
    load_registration,
    ok_ack,
    ok_detail_ack,
    probe_until,
    provisioned_boot_reason,
    read_clocksource,
    request_digest,
    sign_sandbox_session,
)
from .state import MemberStateFile
from .warm import PreparedSlot, WarmSlots

logger = logging.getLogger("chutes_sandbox.member")

# The compare-and-append is tried this many times over a fresh head before the start fails.
APPEND_ATTEMPTS = 3
# Every claim signs member session v2 (runc and gVisor; the module docstring).
MEMBER_VERSION = 2
# Each of a preparation's control-CPU steps waits at most this long for the starts in flight to
# end (``chutes_sandbox.warm``, "Yielding to starts").
PREPARE_YIELD_SECONDS = 2.0
KSM_RUN = "kernel/mm/ksm/run"
SLOT_TEARDOWN = ss.SLOT_TEARDOWN_KEYS
CLOSE_REPORT = "close.json"
# The slot table's states that hold an index, its CPU group, memory and quota (``SlotEntry``).
HELD_STATES = (
    "preparing",
    "prepared",
    "discarding",
    "starting",
    "live",
    "quarantined",
)

Sleep = Callable[[float], Awaitable[None]]
StartHandler = Callable[[Any], Awaitable[dict]]


class AppendUnresolved(SessionFailed):
    """A record's append got no definitive answer and memberd's head does not show it: it may
    still land, so what it records stays held."""


# --- the slot table ------------------------------------------------------------------------------


@dataclass
class SlotEntry:
    """One sandbox's slot on this member, or a prepared slot no start has taken yet
    (``sandbox_id`` None): ``preparing`` while its objects are made and its ``slot_prepare``
    appended, ``prepared`` (ready, with its ``prepare_link``) once memberd appended it, and
    ``discarding`` while it is torn down and its ``slot_discard`` appended. Only a ``prepared``
    entry is ready: a start takes it and the ack lists it; the other two hold the index and its
    capacity and a start there is refused (``slot_live``)."""

    slot: Slot
    sandbox_id: str | None
    start_request_sha256: str | None
    state: str = "starting"
    cpus: frozenset = frozenset()
    ack: dict | None = None
    session: dict | None = None
    # The store's inode limit as read back, named by the slot's slot_open.
    inode_limit: int | None = None
    open_link: dict | None = None
    # The head a slot_open append went out over and got no definitive answer for (its reply
    # lost, or the start deadline cancelled it): memberd may have appended it.
    open_pending: dict | None = None
    teardown: dict | None = None
    close_link: dict | None = None
    # The head the current slot_close append went out over and got no definitive answer for (its
    # reply lost): memberd may have appended it.
    close_pending: dict | None = None
    # The link after the slot's slot_close, once memberd appended it.
    slot_close: dict | None = None
    release_ack: dict | None = None
    context: dict = field(default_factory=dict)
    # The prepared slot this entry is (state ``prepared``) or that its start took, with the
    # manifest digests it holds and the links of its ``slot_prepare`` and ``slot_discard``.
    prepared: PreparedSlot | None = None
    images: tuple = ()
    prepare_link: dict | None = None
    discard_link: dict | None = None
    # Set when the start that made the entry ended (its ack recorded): a redelivery of that start
    # waits for it.
    finished: asyncio.Event = field(default_factory=asyncio.Event)

    @property
    def held(self) -> bool:
        """Whether the slot holds its index, CPU group, memory and quota."""
        return self.state in HELD_STATES

    @property
    def key(self) -> str:
        """Its objects' key (``chutes_sandboxd.objects``): a prepared slot's token, else the
        sandbox id."""
        return self.prepared.token if self.prepared is not None else self.sandbox_id


class SlotTable:
    """The agent's authority over the member's slots: the shape's
    CPU groups over its app CPUs (an exclusive CPU per ``medium``, three per ``large``, groups of
    at most four ``small`` slots on a CPU no exclusive slot holds), its app memory (MemTotal less
    the reserved memory) and its scratch (less the image store's quota), all without
    oversubscription. A quarantined slot keeps all of it until ``member_close``."""

    def __init__(
        self,
        row: Mapping[str, Any],
        *,
        mem_total_bytes: int,
        scratch_total_bytes: int,
        oci_runtime: str = ss.RUNC_RUNTIME,
    ):
        self.row = row
        # The member's container runtime (fixed at its claim): every slot's.
        self.oci_runtime = oci_runtime
        self.app_cpus = sorted(ss.cpuset_cpus(row["app_cpus"]))
        self.app_memory = mem_total_bytes - row["reserved_memory_bytes"]
        self.scratch_total = scratch_total_bytes
        self.image_store_quota = row["image_store_quota_bytes"]
        self.by_index: dict[int, SlotEntry] = {}
        self.by_sandbox: dict[str, SlotEntry] = {}

    def held(self) -> list[SlotEntry]:
        return [entry for entry in self.by_index.values() if entry.held]

    def live(self) -> list[SlotEntry]:
        return [entry for entry in self.by_index.values() if entry.state == "live"]

    def _choose_cpus(self, slot_class: str) -> frozenset | None:
        held = self.held()
        exclusive = set()
        small = Counter()
        for entry in held:
            if ss.SLOT_CLASS_EXCLUSIVE[entry.slot.slot_class]:
                exclusive |= entry.cpus
            else:
                small.update(entry.cpus)
        if not ss.SLOT_CLASS_EXCLUSIVE[slot_class]:
            candidates = [
                cpu
                for cpu in self.app_cpus
                if cpu not in exclusive and small[cpu] < ss.SMALL_SLOTS_PER_CPU
            ]
            if not candidates:
                return None
            # Pack: the fullest small group first, then the lowest CPU.
            return frozenset({max(candidates, key=lambda cpu: (small[cpu], -cpu))})
        need = ss.SLOT_CLASS_CPUS[slot_class]
        free = [cpu for cpu in self.app_cpus if cpu not in exclusive and not small[cpu]]
        for start in range(len(free) - need + 1):
            run = free[start : start + need]
            if run[-1] - run[0] == need - 1:
                return frozenset(run)
        return frozenset(free[:need]) if len(free) >= need else None

    def prepared(self) -> list[SlotEntry]:
        """The ready prepared slots, by index."""
        return sorted(
            (entry for entry in self.by_index.values() if entry.state == "prepared"),
            key=lambda entry: entry.slot.index,
        )

    def reserve(self, index: int, slot_class: str, sandbox_id: str, digest: str):
        """Hold index ``index`` for a slot of ``slot_class``: SlotUnavailable (``slot_live``,
        ``slot_quarantined``, ``memory_unavailable``, ``disk_unavailable``,
        ``cpu_unavailable``) when it does not fit; else the new entry (``starting``). A ready
        prepared slot of the index is taken when its class is the start's: the entry is
        that slot's, with its CPU group, and its capacity is already held; a prepared slot of
        another class holds its index (``slot_live``)."""
        current = self.by_index.get(index)
        if current is not None and current.state == "prepared":
            if current.slot.slot_class != slot_class:
                raise SlotUnavailable(
                    "slot_live",
                    f"slot {index} is prepared for a {current.slot.slot_class} slot",
                )
            current.sandbox_id = sandbox_id
            current.start_request_sha256 = digest
            current.state = "starting"
            self.by_sandbox[sandbox_id] = current
            return current
        cpus = self._fit(index, slot_class)
        entry = SlotEntry(
            slot=Slot(index, slot_class, ss.cpuset_text(cpus), self.oci_runtime),
            sandbox_id=sandbox_id,
            start_request_sha256=digest,
            cpus=cpus,
        )
        self.by_index[index] = entry
        self.by_sandbox[sandbox_id] = entry
        return entry

    def prepare(self, index: int, slot_class: str) -> SlotEntry:
        """Hold index ``index`` for a prepared slot of ``slot_class`` (``prepare_slots``),
        as ``reserve`` holds a start's: the same refusals; the entry is ``preparing`` (held, not
        ready: no start takes it) and names no sandbox."""
        cpus = self._fit(index, slot_class)
        entry = SlotEntry(
            slot=Slot(index, slot_class, ss.cpuset_text(cpus), self.oci_runtime),
            sandbox_id=None,
            start_request_sha256=None,
            state="preparing",
            cpus=cpus,
        )
        self.by_index[index] = entry
        return entry

    def _fit(self, index: int, slot_class: str) -> frozenset:
        """The CPU group a new slot of ``slot_class`` at ``index`` takes; SlotUnavailable when
        the index is held or the class does not fit (``reserve``'s refusals)."""
        current = self.by_index.get(index)
        if current is not None and current.state == "quarantined":
            raise SlotUnavailable("slot_quarantined", f"slot {index} is quarantined")
        if current is not None and current.state in ("preparing", "discarding"):
            doing = "prepared" if current.state == "preparing" else "discarded"
            raise SlotUnavailable(
                "slot_live", f"slot {index} holds a prepared slot being {doing}"
            )
        if current is not None and current.held:
            raise SlotUnavailable("slot_live", f"slot {index} is live")
        held = self.held()
        policy = ss.RUNTIME_POLICIES_V3[slot_class]
        memory = sum(
            ss.RUNTIME_POLICIES_V3[entry.slot.slot_class]["app"]["memory_bytes"]
            for entry in held
        )
        if memory + policy["app"]["memory_bytes"] > self.app_memory:
            raise SlotUnavailable(
                "memory_unavailable",
                f"a {slot_class} slot does not fit the {self.app_memory - memory} bytes of "
                "app memory left",
            )
        quotas = [
            ss.RUNTIME_POLICIES_V3[entry.slot.slot_class]["storage"]["quota_bytes"]
            for entry in held
        ]
        if not storage.quota_capacity_fits(
            self.scratch_total,
            self.image_store_quota,
            quotas,
            policy["storage"]["quota_bytes"],
        ):
            raise SlotUnavailable(
                "disk_unavailable",
                f"a {slot_class} slot's quota does not fit the scratch",
            )
        cpus = self._choose_cpus(slot_class)
        if cpus is None:
            raise SlotUnavailable(
                "cpu_unavailable", f"no CPU group is free for a {slot_class} slot"
            )
        return cpus

    def free(self, entry: SlotEntry) -> None:
        """The slot is gone (released, or a start that never opened it): its index is free."""
        entry.state = "released"
        if self.by_index.get(entry.slot.index) is entry:
            del self.by_index[entry.slot.index]

    def quarantine(self, entry: SlotEntry) -> None:
        """The slot's teardown failed: it keeps its index and its capacity."""
        entry.state = "quarantined"


# --- teardown --------------------------------------------------------------------------------------


def _slot_units(sandbox_id: str) -> tuple[str, ...]:
    return (
        launch.EGRESS_SERVICE.format(sandbox_id),
        launch.EGRESS_SOCKET.format(sandbox_id),
        launch.SANDBOXD_UNIT.format(sandbox_id),
    )


def copy_refusal(
    exc: SessionFailed, slot: Slot, inode_limit: int | None, lower_layers: str
) -> StartError:
    """A slot's ``podman create`` that failed at its quota (EDQUOT) on a ``per_slot_copy``
    member: the create copies the image into the slot's store, held to the slot's block and
    inode limits (``Host.slot_copy_podman``), so the image does not fit the slot class. The image
    size rule holds its bytes (the API, and ``image_store.check_slot_image`` before the create),
    so the limit it reached is its files', or the blocks its many small files take:
    ``slot_unavailable`` with reason ``image_too_many_files``, the message naming the class's
    limits, so the start's failure names the cause where the API did not know the image's file
    count at create (its file count rule). EDQUOT is read from podman's whole stderr
    (``exc.quota_exceeded``, ``container.create_failure``), never from the cut message. On an
    ``idmapped_shared`` member the create makes no copy, so its EDQUOT is not the image's files:
    ``exc`` unchanged, as is any other create failure."""
    if not exc.quota_exceeded or lower_layers != PER_SLOT_COPY:
        return exc
    quota = slot.runtime["storage"]["quota_bytes"]
    return SlotUnavailable(
        "image_too_many_files",
        f"the image's copy reached the {slot.slot_class} slot class's quota "
        f"({inode_limit} files, {quota} bytes; {container.DISK_QUOTA_EXCEEDED}): {exc}",
    )


async def _remove_container(podman, sandbox_id: str) -> str:
    name = container.container_name(sandbox_id)
    try:
        left = await container.kill_slot_processes(podman)
        result = await podman.run("rm", "--force", "--time=0", name, timeout=left)
        if result.rc == 0:
            return "removed"
        exists = await podman.run("container", "exists", name, timeout=30)
        return "removed" if exists.rc == 1 else "failed"
    except (OSError, asyncio.TimeoutError):
        return "failed"


def read_close_report(path: Path, session: Mapping[str, Any] | None) -> dict | None:
    """The close head sandboxd reported for ``slot_close`` (``{seq, sha256}``): its close outcome
    record and signature, verified under the session's transcript key; None when absent or
    anything does not check."""
    try:
        raw = path.read_bytes()
    except OSError:
        return None
    return parse_close_report(raw, session)


def parse_close_report(
    raw: bytes | None, session: Mapping[str, Any] | None
) -> dict | None:
    """``read_close_report`` over the report's bytes (a prepared slot's teardown reads them,
    ``warm.PreparedSlot.close_report``)."""
    if session is None or raw is None:
        return None
    try:
        entry = json.loads(raw.decode("ascii"))
        record, signature = entry["record"], entry["signature"]
        if (
            set(entry) != {"record", "signature"}
            or record["op"] != "close"
            or record["stage"] != "outcome"
            or record["sandbox_id"] != session["sandbox_id"]
            or record["session_sha256"] != ss.session_sha256(session)
            or not ss.verify_record_signature(
                record, signature, session["keys"]["transcript_ed25519"]
            )
        ):
            return None
        return {"seq": record["seq"], "sha256": ss.record_link(record, signature)}
    except (UnicodeDecodeError, ValueError, KeyError, TypeError, ss.SessionError):
        return None


# --- the member gate -------------------------------------------------------------------------------


class MemberGate:
    """Shared holds (each start and ``release_slot``) and exclusive ones (``release_member`` and
    the lifetime's release), as a writer-preferring read-write lock: an exclusive hold waits for
    every shared one to end, and no shared hold begins while an exclusive one waits or is held.
    Releases are synchronous, so a cancelled holder never leaves a count behind."""

    def __init__(self):
        self.shared_holders = 0
        self.exclusive_held = False
        self.exclusive_waiting = 0
        self._waiters: list[asyncio.Future] = []

    def _notify(self) -> None:
        waiters, self._waiters = self._waiters, []
        for waiter in waiters:
            if not waiter.done():
                waiter.set_result(None)

    async def _wait(self, ready: Callable[[], bool]) -> None:
        while not ready():
            waiter = asyncio.get_running_loop().create_future()
            self._waiters.append(waiter)
            await waiter

    @contextlib.asynccontextmanager
    async def shared(self):
        await self._wait(lambda: not self.exclusive_held and not self.exclusive_waiting)
        self.shared_holders += 1
        try:
            yield
        finally:
            self.shared_holders -= 1
            self._notify()

    @contextlib.asynccontextmanager
    async def exclusive(self):
        self.exclusive_waiting += 1
        try:
            await self._wait(
                lambda: not self.exclusive_held and self.shared_holders == 0
            )
        finally:
            self.exclusive_waiting -= 1
            self._notify()
        self.exclusive_held = True
        try:
            yield
        finally:
            self.exclusive_held = False
            self._notify()


# --- the controller --------------------------------------------------------------------------------


class MemberStarter:
    """The agent's controller of a shared member (the module docstring)."""

    def __init__(
        self,
        *,
        server_id: str,
        provision_sentinel_path: str,
        owner_ssh_user: str,
        host: Host | None = None,
        sleep: Sleep = asyncio.sleep,
        monotonic: Callable[[], float] = time.monotonic,
        monotonic_ns: Callable[[], int] = time.monotonic_ns,
        keys_factory: Callable[[], keys.SandboxKeys] = keys.generate,
        member_keys_factory: Callable[[], keys.MemberKeys] = keys.generate_member,
        link: MemberLink | None = None,
        image_store_factory: Callable[..., MemberImageStore] = MemberImageStore,
        dot_probe: Callable[..., Awaitable[None]] | None = None,
        provisioned_boot_reason: Callable[[str, str], str | None] | None = None,
        start_deadline: float = START_DEADLINE_SECONDS,
        cleanup_bound: float = CLEANUP_BOUND_SECONDS,
        relay_peer_ok: Callable[[Any], bool] | None = None,
    ):
        self.server_id = server_id
        self.provision_sentinel_path = provision_sentinel_path
        self.owner_ssh_user = owner_ssh_user
        self.host = host or Host()
        self.sleep = sleep
        self.monotonic = monotonic
        self.monotonic_ns = monotonic_ns
        self.keys_factory = keys_factory
        self.member_keys_factory = member_keys_factory
        self.link = link or MemberLink()
        self.image_store_factory = image_store_factory
        self.dot_probe = dot_probe
        self._provisioned_boot_reason = provisioned_boot_reason
        self.start_deadline = start_deadline
        self.cleanup_bound = cleanup_bound
        # The member's lock (the module docstring, "Concurrency"), the gate and each slot index's
        # lock.
        self.lock = asyncio.Lock()
        self.gate = MemberGate()
        self._slot_locks: dict[int, asyncio.Lock] = {}
        # The starts in flight (from their arrival), which a preparation's control-CPU steps
        # yield to; those steps run one at a time (``_control_step``).
        self._starts_in_flight = 0
        self._starts_idle = asyncio.Event()
        self._starts_idle.set()
        self._prepare_control = asyncio.Lock()
        # prepare_slots commands run one at a time, each step under ``lock``.
        self.prepare_lock = asyncio.Lock()
        self.state = MemberStateFile(self.host.paths.member_state_file)
        self.poweroff_requested = False
        self._background: set[asyncio.Task] = set()
        # Set by a successful claim.
        self.claim_payload: dict | None = None
        self.member_session: dict | None = None
        self.member_session_sha256: str | None = None
        self.measured: MeasuredConfig | None = None
        self.shape: dict | None = None
        self.listen_host: str | None = None
        self.table: SlotTable | None = None
        self.image_store: MemberImageStore | None = None
        self.release_ack: dict | None = None
        # The claim's container runtime (its measured gVisor runtime, or None for runc).
        self.oci_runtime: GvisorRuntime | None = None
        # The prepared slots' objects (from the claim on), and the relayed start socket
        # memberd's ``POST /slots/start`` delivers to (``chutes_sandbox.slot_relay``), served from
        # the claim on. ``relay_start`` is the command handler's ``start_sandbox`` (``dispatch``
        # sets it, so a relayed start meets every check a command-channel start does).
        self.warm: WarmSlots | None = None
        self.relay: slot_relay.AgentStartSocket | None = None
        self.relay_start: StartHandler | None = None
        self.relay_peer_ok = relay_peer_ok

    @property
    def claimed(self) -> bool:
        return self.member_session is not None

    @property
    def member(self) -> dict | None:
        """The claim the starts are checked against: ``{member_id, trust_domain,
        member_version, oci_runtime}`` (the runtime's name)."""
        if self.claim_payload is None or not self.claimed:
            return None
        return {
            "member_id": self.claim_payload["member_id"],
            "trust_domain": dict(self.claim_payload["trust_domain"]),
            "member_version": ss.member_session_version(self.member_session),
            "oci_runtime": self.runtime_name,
        }

    @property
    def runtime_name(self) -> str:
        """The member's container runtime: ``runc`` or ``gvisor``."""
        return ss.RUNC_RUNTIME if self.oci_runtime is None else ss.GVISOR_RUNTIME

    @property
    def member_version(self) -> int:
        return ss.member_session_version(self.member_session)

    def _gvisor_slot(self, key: str) -> container.GvisorSlot | None:
        """A gVisor slot's create inputs by its object key, or None on a runc member."""
        if self.oci_runtime is None:
            return None
        return container.GvisorSlot(
            self.oci_runtime,
            str(storage.slot_tmp_dir(self.host, key)),
            self.host.paths.gvisor_helper_dir,
        )

    def _masks(self) -> list:
        form = "mask" if self.oci_runtime is None else "tmpfs"
        return container.workload_masks(self.host.paths.sys_root, form=form)

    def _seccomp_path(self) -> Path:
        paths = self.host.paths
        return paths.seccomp if self.oci_runtime is None else paths.seccomp_gvisor

    def _session_runtime(self, slot: Slot, masks) -> dict | None:
        """A gVisor slot's session ``oci_runtime`` block (``ss.gvisor_session_block``), or None."""
        if self.oci_runtime is None:
            return None
        try:
            return self.oci_runtime.session_block(
                pids_max=slot.runtime["app"]["pids_max"],
                masks=container.mask_destinations(masks),
            )
        except ss.SessionError as exc:
            raise SessionFailed(f"the gVisor session block: {exc}") from exc

    def _claim_runtime(self, payload: Mapping[str, Any]) -> GvisorRuntime | None:
        """The claim's runtime (the module docstring): None for runc; for gVisor the measured
        runtime file, on a direct trust domain only. RuntimeRefused otherwise."""
        if payload_runtime(payload) == ss.RUNC_RUNTIME:
            return None
        if payload["trust_domain"]["kind"] != "direct":
            raise RuntimeRefused("gVisor is offered on direct trust domains only")
        path = self.host.paths.oci_runtime_gvisor
        if not runtime_present(path):
            raise RuntimeRefused("this image carries no gVisor runtime")
        try:
            return load_runtime(path)
        except RuntimeFileRefused as exc:
            raise RuntimeRefused(str(exc)) from exc

    # claim_member ---------------------------------------------------------------------------

    async def claim(self, payload: Any) -> dict:
        digest = request_digest(payload)
        async with self.lock:
            existing = self.state.read()
            if existing is not None:
                if existing.get("claim_request_sha256") == digest and existing.get(
                    "ack"
                ):
                    return dict(existing["ack"])
                return error_ack(AlreadyClaimed("this member already took a claim"))
            member_id = payload.get("member_id") if isinstance(payload, dict) else None
            try:
                self.state.create(member_id if ss.is_uuid4(member_id) else None, digest)
            except FileExistsError:
                return error_ack(AlreadyClaimed("this member already took a claim"))
            context: dict = {}
            try:
                ack = await self._bounded(self._claim(payload, digest, context))
            except StartError as exc:
                return await self._claim_failed(exc, context)
            except (
                Exception
            ) as exc:  # noqa: BLE001 - every failure acks with a closed code
                logger.exception("the member claim failed")
                return await self._claim_failed(
                    SessionFailed(f"{type(exc).__name__}: {exc}"), context
                )
            self.state.update(state="claimed", ack=ack, member_id=payload["member_id"])
            self._spawn(self._lifetime(payload["lifetime_max_seconds"]))
            logger.info("member %s claimed", payload["member_id"])
            return ack

    async def _claim(self, payload: Any, digest: str, context: dict) -> dict:
        host = self.host
        measured = load_measured(host.paths.etc_sandbox, host.paths.certs_d)
        cpus = host.cpus()
        shape = measured.shape_for(cpus)
        if shape_class(shape) != "shared_vm":
            raise ClassRefused(f"{shape['machine_type']} is an isolated shape")
        registration = load_registration(host, self.server_id)
        validate_claim(
            payload,
            server_id=self.server_id,
            registration=registration,
            client_spki_sha256=measured.client_spki_sha256,
        )
        oci_runtime = self._claim_runtime(payload)
        reason = provisioned_boot_reason(
            self._provisioned_boot_reason,
            self.provision_sentinel_path,
            self.owner_ssh_user,
        )
        if reason:
            raise ProvisionedBoot(reason)
        container.require_no_unprivileged_userns(host.paths.userns_clone)
        container.require_no_core_dumps(
            host.paths.core_pattern, host.paths.suid_dumpable
        )
        check_platform(shape, dev_root=host.paths.dev_root, cpus=cpus)
        # Member v2's row: its refitted slots_max and reserved memory.
        row = ss.member_shape_row(
            shape["tee_type"], shape["machine_type"], member_version=MEMBER_VERSION
        )
        check_ksm(host)
        memory = mem_total_bytes(host.paths.meminfo)
        largest = max(
            ss.RUNTIME_POLICIES_V3[name]["app"]["memory_bytes"]
            for name in row["classes"]
        )
        if memory < row["reserved_memory_bytes"] + largest:
            raise ResourcesFailed(
                f"MemTotal {memory} is below the shape's reserved memory and largest slot"
            )
        scratch_total = storage.check_scratch_min(host, row["scratch_min_bytes"])
        storage.check_scratch_inodes(host, row)
        # The member's dirty page limits, written and read back (resources docstring).
        resources.apply_dirty_limits(host)
        await launch.apply_slices(host, row, member_version=MEMBER_VERSION)
        image_store = self.image_store_factory(
            host, quota_bytes=row["image_store_quota_bytes"], mirror=measured.mirror
        )
        await image_store.prepare()
        lower_layers = await image_store.detect_lower_layers()
        member_keys = self.member_keys_factory()
        boot_certificate, boot_key = load_boot(host)
        claim_request_sha256 = ss.canonical_sha256(payload)
        leaf = build_member_leaf(
            issuer_certificate=boot_certificate,
            issuer_private_key=boot_key,
            leaf_public_key=member_keys.serving.public_key(),
            member_id=payload["member_id"],
            claim_request_sha256=claim_request_sha256,
        )
        issuer_pem = boot_certificate.public_bytes(serialization.Encoding.PEM)
        from chutes_sandbox_member import MEMBERD_VERSION

        tee = shape["tee_type"]
        session = {
            "schema": ss.MEMBER_SESSION_SCHEMA_V2,
            "member_id": payload["member_id"],
            "claim_request_sha256": claim_request_sha256,
            "service_nonce": payload["service_nonce"],
            "server_id": payload["server_id"],
            "measurement_name": payload["measurement_name"],
            "enrollment_generation": payload["enrollment_generation"],
            "release_id": payload["release_id"],
            "provider": shape["provider"],
            "tee_type": tee,
            "platform": {
                "clocksource": read_clocksource(host),
                "machine_type": shape["machine_type"],
                "mem_total_bytes": memory,
                "tsc_protection": ss.TSC_PROTECTION_V3[tee],
                "vcpus": shape["vcpus"],
            },
            "shape": ss.member_shape(
                tee,
                shape["machine_type"],
                scratch_total_bytes=scratch_total,
                member_version=MEMBER_VERSION,
            ),
            "trust_domain": dict(payload["trust_domain"]),
            "keys": {
                "ledger_ed25519": ss.transcript_public_hex(member_keys.ledger),
                "serving_leaf_spki_sha256": ss.spki_sha256(leaf),
                "client_spki_sha256": payload["client_spki_sha256"],
                "issuer_spki_sha256": ss.spki_sha256(boot_certificate),
                "issuer_cert_pem": issuer_pem.decode("ascii"),
            },
            "agent_version": SANDBOX_AGENT_VERSION,
            "memberd_version": MEMBERD_VERSION,
            "issued_at": ss.wall_time(),
            "monotonic_anchor_ns": self.monotonic_ns(),
            "lifetime_max_seconds": payload["lifetime_max_seconds"],
            "oci_runtime": (
                ss.runc_member_block()
                if oci_runtime is None
                else oci_runtime.member_block()
            ),
        }
        try:
            ss.validate_member_session_v2(session)
            signature = ss.sign_member_session(session, boot_key)
        except ss.SessionError as exc:
            raise SessionFailed(f"the member session does not meet v2: {exc}") from exc
        del boot_key
        if not ss.verify_member_session_signature(session, signature, issuer_pem):
            raise SessionFailed("the member session signature does not verify")
        listen_host = await launch.member_address(host, measured.mirror_host)
        files = {
            "ledger.key": keys.private_pem(member_keys.ledger),
            "serving.key": keys.private_pem(member_keys.serving),
            "serving.crt": leaf.public_bytes(serialization.Encoding.PEM),
            "issuer.crt": issuer_pem,
            "member-session.json": ss.canonical(session),
            "member-session.sig": signature.encode("ascii"),
            "memberd.json": ss.canonical(
                {
                    "listen_host": listen_host,
                    "listen_port": launch.MEMBER_PORT,
                    "lower_layers": lower_layers,
                    "member_id": payload["member_id"],
                }
            ),
        }
        creds_dir = launch.member_creds_dir(host)
        context["memberd"] = True
        try:
            launch.stage_member_credentials(creds_dir, files)
            await launch.start_member(host)
        finally:
            launch.remove_credentials(creds_dir)
            files.clear()
            del member_keys
        try:
            view = await self.link.head()
        except MemberLinkError as exc:
            raise SessionFailed(f"memberd does not answer: {exc}") from exc
        if view["head"]["seq"] != 0 or view["state"] != "open" or view["live"]:
            raise SessionFailed(
                f"memberd's ledger does not start at member_open: {view}"
            )
        context["relay"] = True
        await self._serve_relay()
        self.claim_payload = dict(payload)
        self.measured = measured
        self.shape = dict(shape)
        self.listen_host = listen_host
        self.image_store = image_store
        self.oci_runtime = oci_runtime
        self.warm = WarmSlots(
            host,
            row=row,
            image_store=image_store,
            control_step=self._control_step,
            oci_runtime=oci_runtime,
            member_version=MEMBER_VERSION,
        )
        self.table = SlotTable(
            row,
            mem_total_bytes=memory,
            scratch_total_bytes=scratch_total,
            oci_runtime=self.runtime_name,
        )
        self.member_session = session
        self.member_session_sha256 = ss.session_sha256(session)
        return ok_detail_ack(
            {
                "claim_request_sha256": claim_request_sha256,
                "member_session_sha256": self.member_session_sha256,
            }
        )

    async def _serve_relay(self) -> None:
        """Serve the relayed start socket: one start per connection from memberd only,
        handled as a command-channel ``start_sandbox``."""

        async def start(payload: Any) -> dict:
            handler = self.relay_start or self.start
            return await handler(payload)

        self.relay = slot_relay.AgentStartSocket(
            slot_relay.json_start_handler(start),
            path=self.host.paths.agent_socket,
            peer_ok=self.relay_peer_ok,
        )
        await self.relay.start()

    async def _close_relay(self) -> None:
        if self.relay is not None:
            await self.relay.close()
            self.relay = None

    async def _claim_failed(self, exc: StartError, context: dict) -> dict:
        self.member_session = None
        ack = error_ack(exc)
        if context.get("relay"):
            await self._close_relay()
        if context.get("memberd"):
            await launch.stop_member(self.host)
            launch.remove_credentials(launch.member_creds_dir(self.host))
        try:
            self.state.update(state="failed", ack=ack, failure={"code": exc.code})
        except (OSError, ValueError):
            logger.exception("the member state file could not record the failure")
        logger.warning("member claim failed: %s %s", exc.code, exc)
        self.retire_later()
        return ack

    # start_sandbox ----------------------------------------------------------------------------

    def _slot_lock(self, index: int) -> asyncio.Lock:
        """The slot index's own lock (a start and a ``release_slot`` of it hold it)."""
        lock = self._slot_locks.get(index)
        if lock is None:
            lock = self._slot_locks[index] = asyncio.Lock()
        return lock

    async def start(self, payload: Any) -> dict:
        """``start_sandbox``: its look-up by sandbox id and its checks and reservation under the
        member's lock, then the slot's steps under the slot's lock beside other slots' starts
        (the module docstring, "Concurrency"). A redelivery of a start still in flight waits for
        it and answers its recorded ack. From its arrival to its ack a start is in flight, which
        a preparation's control-CPU steps yield to (``_control_step``)."""
        self._starts_in_flight += 1
        self._starts_idle.clear()
        try:
            return await self._start(payload)
        finally:
            self._starts_in_flight -= 1
            if not self._starts_in_flight:
                self._starts_idle.set()

    async def _start(self, payload: Any) -> dict:
        digest = request_digest(payload)
        async with self.gate.shared():
            entry = None
            async with self.lock:
                sandbox_id = (
                    payload.get("sandbox_id") if isinstance(payload, dict) else None
                )
                previous = (
                    self.table.by_sandbox.get(sandbox_id)
                    if self.table is not None and isinstance(sandbox_id, str)
                    else None
                )
                if previous is not None:
                    if previous.start_request_sha256 != digest:
                        return failed_ack(
                            "already_started",
                            f"this member already started {sandbox_id}",
                        )
                    if previous.ack:
                        return dict(previous.ack)
                else:
                    try:
                        entry = self._admit(payload, digest)
                    except StartError as exc:
                        logger.warning("shared start refused: %s %s", exc.code, exc)
                        return error_ack(exc)
                    except (
                        Exception
                    ) as exc:  # noqa: BLE001 - every refusal acks with a closed code
                        logger.exception("a shared start's checks failed")
                        return error_ack(SessionFailed(f"{type(exc).__name__}: {exc}"))
            if entry is None:
                await previous.finished.wait()
                if previous.ack:
                    return dict(previous.ack)
                return failed_ack(
                    "already_started", f"this member already started {sandbox_id}"
                )
            try:
                async with self._slot_lock(entry.slot.index):
                    # The start's ack time, which the DoT probe ends ahead of (``_probe``).
                    entry.context["ack_by"] = self.monotonic() + self.start_deadline
                    try:
                        return await self._bounded(
                            self._open_slot(entry, payload, digest)
                        )
                    except StartError as exc:
                        return await self._start_failed(entry, exc)
                    except (
                        Exception
                    ) as exc:  # noqa: BLE001 - every failure acks with a closed code
                        logger.exception("a shared start failed")
                        return await self._start_failed(
                            entry, SessionFailed(f"{type(exc).__name__}: {exc}")
                        )
            finally:
                entry.finished.set()

    async def _probe(self, entry: SlotEntry, payload: Mapping[str, Any]) -> None:
        """The slot's DoT probe (``start.dot_probe_plan``), retried within its budget and ending
        before the failure's teardown bound ahead of the start's ack (``probe_until``).
        """
        await dot_probe_plan(
            self.dot_probe,
            payload["egress_plan"],
            self.measured,
            sleep=self.sleep,
            monotonic=self.monotonic,
            until=probe_until(entry.context["ack_by"], self.cleanup_bound),
        )

    async def _control_step(self, step: Callable[[], Awaitable[Any]]) -> Any:
        """One of a preparation's control-CPU steps (``chutes_sandbox.warm``, "Yielding to
        starts"): the member's preparations take them one at a time (``_prepare_control``), each
        once no start is in flight, or after ``PREPARE_YIELD_SECONDS``."""
        async with self._prepare_control:
            if not self._starts_idle.is_set():
                try:
                    await asyncio.wait_for(
                        self._starts_idle.wait(), PREPARE_YIELD_SECONDS
                    )
                except asyncio.TimeoutError:
                    pass
            return await step()

    def _admit(self, payload: Any, digest: str) -> SlotEntry:
        """Every check before an effect, then the slot table's reservation."""
        host = self.host
        measured = self.measured or load_measured(
            host.paths.etc_sandbox, host.paths.certs_d
        )
        shape = self.shape or measured.shape_for(host.cpus())
        validate_payload(
            payload,
            server_id=self.server_id,
            registration=load_registration(host, self.server_id),
            mirror=measured.mirror,
            platform=measured.platform,
            client_spki_sha256=measured.client_spki_sha256,
            shape=shape,
            member=self.member,
        )
        if not self.claimed or self.table is None:
            raise MemberNotClaimed("the member has not been claimed")
        if self.release_ack is not None:
            raise MemberNotClaimed("the member has been released")
        if payload_runtime(payload) != self.runtime_name:
            raise RuntimeRefused(
                f"the start names {payload_runtime(payload)}; this member runs "
                f"{self.runtime_name}"
            )
        slot = payload["boundary"]["slot"]
        return self.table.reserve(
            slot["index"], slot["class"], payload["sandbox_id"], digest
        )

    async def _open_slot(self, entry: SlotEntry, payload: Mapping[str, Any], digest):
        if entry.prepared is not None:
            return await self._open_prepared(entry, payload, digest)
        host = self.host
        sandbox_id = entry.sandbox_id
        slot = entry.slot
        runtime = slot.runtime
        context = entry.context
        assert self.measured is not None and self.image_store is not None
        context["cgroups"] = True
        resources.prepare_cgroups(host, sandbox_id, runtime, slot=slot)
        context["storage"] = True
        stored = await storage.prepare_slot_storage(
            host,
            sandbox_id,
            slot.index,
            runtime,
            inode_limit=ss.slot_inode_limit(self.table.row, slot.slot_class),
        )
        entry.inode_limit = stored["inode_limit"]
        gvisor = self._gvisor_slot(sandbox_id)
        if gvisor is not None:
            storage.prepare_slot_tmp(host, sandbox_id)
        context["image"] = True
        image = await self.image_store.acquire(
            payload["image"],
            sandbox_id,
            sandbox_id=sandbox_id,
            slot_quota_bytes=runtime["storage"]["quota_bytes"],
        )
        podman = host.podman(
            sandbox_id,
            "scratch",
            image_store=self.image_store.view,
            runtime=self.oci_runtime,
        )
        context["netns"] = True
        await network.create_namespace(host, sandbox_id)
        masks = self._masks()
        context["container"] = True
        # Only the create (the copy) runs without CAP_SYS_RESOURCE; the read-back and the
        # teardown's podman keep it (Host.podman, Host.slot_copy_podman).
        try:
            await container.create_container(
                host.slot_copy_podman(
                    sandbox_id,
                    image_store=self.image_store.view,
                    runtime=self.oci_runtime,
                ),
                sandbox_id,
                image["reference"],
                payload["process"],
                runtime,
                masks,
                slot=slot,
                gvisor=gvisor,
            )
        except SessionFailed as exc:
            raise copy_refusal(
                exc, slot, entry.inode_limit, self.image_store.lower_layers
            ) from exc
        readback = await container.readback_container(
            podman,
            sandbox_id,
            reference=image["reference"],
            image_config=image["image_config"],
            process=payload["process"],
            runtime=runtime,
            seccomp_path=self._seccomp_path(),
            slot=slot,
            gvisor=gvisor,
            masks=masks,
        )
        enforced = resources.slot_resources_readback(
            host, sandbox_id, slot, self.shape, member_version=self.member_version
        )
        await network.readback_namespace(host, sandbox_id)
        installed = self._installed(image, readback, enforced, payload, runtime)
        sandbox_keys = self.keys_factory()
        session, credentials, link = await self._commit_open(
            entry,
            payload,
            installed,
            sandbox_keys,
            oci_runtime=self._session_runtime(slot, masks),
        )
        del sandbox_keys
        credentials["sandboxd.json"] = launch.launch_config(
            sandbox_id,
            self.listen_host,
            "scratch",
            listen_port=slot.port,
            ledger_open=link,
            image_store=self.image_store.view,
        )
        creds_dir = host.paths.creds_dir(sandbox_id)
        context["units"] = True
        try:
            launch.stage_credentials(creds_dir, credentials, payload["role"])
            await launch.set_egress_memory(
                host, sandbox_id, member_version=self.member_version
            )
            await launch.set_sandboxd_memory(
                host, sandbox_id, member_version=self.member_version
            )
            await launch.start_sandboxd(host, sandbox_id)
            await launch.readback_sandboxd_capabilities(
                host, sandbox_id, member_version=self.member_version
            )
        finally:
            launch.remove_credentials(creds_dir)
            credentials.clear()
        await launch.start_egress(host, sandbox_id, payload["role"])
        await self._probe(entry, payload)
        session_digest = ss.session_sha256(session)
        entry.ack = ok_ack(digest, session_digest)
        entry.state = "live"
        logger.info(
            "slot %d: sandbox %s started (session %s, slot_open seq %d)",
            slot.index,
            sandbox_id,
            session_digest,
            link["seq"],
        )
        return entry.ack

    def _installed(self, image, readback, enforced, payload, runtime) -> dict:
        """The session's read-back values of a slot about to open (cold or prepared)."""
        host = self.host
        assert self.measured is not None
        return {
            "task_image": {
                key: image[key]
                for key in ("mirror", "repository", "manifest_digest", "platform")
            }
            | {"mirror_ca_sha256": self.measured.mirror_ca_sha256},
            "effective": readback["effective"],
            "runtime_policy_sha256": ss.canonical_sha256(runtime),
            "storage_mode": enforced["storage"]["mode"],
            "tmpfs_bytes": enforced["storage"]["tmpfs_bytes"],
            "posture": readback["posture"],
            "plan": payload["egress_plan"],
            "dns_upstreams": self.measured.dns_upstreams,
            "platform_endpoints_sha256": self.measured.platform_endpoints_sha256,
            "ca_bundle_sha256": self.measured.ca_bundle_sha256,
            "egress_service_sha256": self.measured.egress_service_sha256,
            "platform": {
                **self.shape,
                "mem_total_bytes": mem_total_bytes(host.paths.meminfo),
            },
            "resources": enforced,
            "clocksource": read_clocksource(host),
        }

    async def _open_prepared(
        self, entry: SlotEntry, payload: Mapping[str, Any], digest: str
    ) -> dict:
        """The warm start (``chutes_sandbox.warm``): the start takes the
        prepared slot of its index, whose cgroup, store and quota, namespace, images, waiting
        units and container were made ahead. Only what needs request data runs
        now: the start's image (held already when it is one of the domain's warm images); the
        container: the prepared one renamed ``sbx-<sandbox id>`` when the start's ``podman
        create`` arguments are its own (``warm.PreparedContainer.matches``: its image and the
        image's default process), its read-back the preparation's, else the prepared one removed
        and ``sbx-<sandbox id>`` created in the slot's objects and read back; the slot's read-backs
        with its cgroup, quota and namespace; session v4 and ``slot_open`` (as a cold start's); the
        handoff of the seven files to the slot's waiting sandboxd, which answers once it serves
        and has accepted the link of the slot's egress service (started with the slot, waiting on
        it), what a cold start's sandboxd and egress unit starts are. The ack waits for the
        rename too."""
        host = self.host
        sandbox_id = entry.sandbox_id
        slot = entry.slot
        runtime = slot.runtime
        context = entry.context
        assert self.warm is not None and self.image_store is not None
        prepared = self.warm.take(
            slot.slot_class,
            sandbox_id,
            index=slot.index,
            image_reference=pull.image_reference(payload["image"]),
        )
        if prepared is None or prepared is not entry.prepared:
            raise SessionFailed(f"slot {slot.index}'s prepared slot is not ready")
        token = prepared.token
        view = self.image_store.view
        # The store's inode limit was read back equal to this when the slot was prepared
        # (storage.readback_slot_storage); its slot_open names it as a cold slot's does.
        entry.inode_limit = prepared.inode_limit
        context["units"] = True
        renaming: asyncio.Future | None = None
        try:
            context["image"] = True
            image = await self.image_store.acquire(
                payload["image"],
                token,
                sandbox_id=token,
                slot_quota_bytes=runtime["storage"]["quota_bytes"],
            )
            context["container"] = True
            held = prepared.container
            wanted = warm.container_arguments(
                host, prepared, image["reference"], payload["process"]
            )
            if held is not None and held.matches(wanted):
                readback = held.readback
                renaming = asyncio.ensure_future(
                    warm.rename_container(host, prepared, sandbox_id, self.image_store)
                )
            else:
                if held is not None:
                    await warm.remove_prepared_container(
                        host, prepared, self.image_store
                    )
                readback = await self._create_in_prepared(
                    entry, prepared, image, payload
                )
            enforced = resources.slot_resources_readback(
                host, token, slot, self.shape, member_version=self.member_version
            )
            await network.readback_namespace(host, token)
            installed = self._installed(image, readback, enforced, payload, runtime)
            sandbox_keys = self.keys_factory()
            session, credentials, link = await self._commit_open(
                entry,
                payload,
                installed,
                sandbox_keys,
                oci_runtime=self._session_runtime(slot, prepared.masks(host)),
            )
            del sandbox_keys
            credentials["sandboxd.json"] = launch.launch_config(
                sandbox_id,
                self.listen_host,
                "scratch",
                listen_port=slot.port,
                ledger_open=link,
                image_store=view,
                object_key=token,
            )
            try:
                await warm.hand_off(host, prepared, credentials)
            finally:
                credentials.clear()
            if renaming is not None:
                await renaming
        except BaseException:
            # The rename ends before the failure's teardown runs (it removes the containers).
            if renaming is not None:
                renaming.cancel()
                await asyncio.gather(renaming, return_exceptions=True)
            raise
        await self._probe(entry, payload)
        session_digest = ss.session_sha256(session)
        entry.ack = ok_ack(digest, session_digest)
        entry.state = "live"
        logger.info(
            "slot %d: sandbox %s started in prepared slot %s (%s, session %s, slot_open "
            "seq %d)",
            slot.index,
            sandbox_id,
            token,
            (
                "its prepared container"
                if renaming is not None
                else "a container of its own"
            ),
            session_digest,
            link["seq"],
        )
        return entry.ack

    async def _create_in_prepared(
        self,
        entry: SlotEntry,
        prepared: PreparedSlot,
        image: Mapping[str, Any],
        payload: Mapping[str, Any],
    ) -> dict:
        """A warm start's own container ``sbx-<sandbox id>`` in the prepared slot's objects (the
        start differs from the prepared container): created through ``slot_copy_podman`` and read
        back through the slot's podman, as a cold slot's."""
        host = self.host
        sandbox_id, slot, token = entry.sandbox_id, entry.slot, prepared.token
        runtime = slot.runtime
        view = self.image_store.view
        masks = prepared.masks(host)
        gvisor = prepared.gvisor(host)
        try:
            await container.create_container(
                host.slot_copy_podman(
                    token,
                    image_store=view,
                    sandbox_id=sandbox_id,
                    runtime=self.oci_runtime,
                ),
                sandbox_id,
                image["reference"],
                payload["process"],
                runtime,
                masks,
                slot=slot,
                key=token,
                gvisor=gvisor,
            )
        except SessionFailed as exc:
            raise copy_refusal(
                exc, slot, entry.inode_limit, self.image_store.lower_layers
            ) from exc
        return await container.readback_container(
            host.podman(
                token,
                "scratch",
                image_store=view,
                sandbox_id=sandbox_id,
                runtime=self.oci_runtime,
            ),
            sandbox_id,
            reference=image["reference"],
            image_config=image["image_config"],
            process=payload["process"],
            runtime=runtime,
            seccomp_path=self._seccomp_path(),
            slot=slot,
            key=token,
            gvisor=gvisor,
            masks=masks,
        )

    async def _commit_open(
        self,
        entry: SlotEntry,
        payload: Mapping[str, Any],
        installed: Mapping[str, Any],
        sandbox_keys: keys.SandboxKeys,
        *,
        oci_runtime: Mapping[str, Any] | None = None,
    ) -> tuple[dict, dict, dict]:
        """Session v4 over memberd's head, signed, and ``slot_open`` appended with that head as
        ``expect_head``; a moved head is read again and the session rebuilt (``APPEND_ATTEMPTS``).
        Returns ``(session, credentials, link)``.

        It runs under the member's lock: no other record is appended between the
        head it reads and its ``slot_open``, and a ``slot_open`` whose answer was lost, or that
        the start's deadline cut off in flight, is resolved from memberd's head before the lock
        is released (``_resolve_open``), so a head one past the head it went out over is that
        ``slot_open``. The session is signed under the lock too (the module docstring,
        "Concurrency"), each signing with a ``SessionSigner`` of its own that drops the boot key
        once the session is signed, so the key is never held across the append."""
        control_cpus = read_control_cpus(self.host, self.table.row)
        async with self.lock:
            return await self._commit_open_locked(
                entry, payload, installed, sandbox_keys, control_cpus, oci_runtime
            )

    async def _commit_open_locked(
        self,
        entry: SlotEntry,
        payload: Mapping[str, Any],
        installed: Mapping[str, Any],
        sandbox_keys: keys.SandboxKeys,
        control_cpus: Mapping[str, str],
        oci_runtime: Mapping[str, Any] | None = None,
    ) -> tuple[dict, dict, dict]:
        slot = entry.slot
        for _attempt in range(APPEND_ATTEMPTS):
            view = await self._view()
            boundary = {
                "member": {
                    "cotenants_at_start": view["live"],
                    "ledger_head_at_start": view["head"],
                    "member_id": self.claim_payload["member_id"],
                    "member_session_sha256": self.member_session_sha256,
                },
                "mode": "shared_vm",
                "slot": slot.block(),
                "trust_domain": dict(self.claim_payload["trust_domain"]),
            }
            session, _signature, credentials = sign_sandbox_session(
                self.host,
                payload,
                installed,
                sandbox_keys,
                boundary=boundary,
                oci_runtime=oci_runtime,
            )
            data = {
                "class": slot.slot_class,
                "control_cpus_effective": control_cpus,
                "cpuset": slot.cpuset,
                "image_manifest_digest": session["task_image"]["manifest_digest"],
                "inode_limit": entry.inode_limit,
                "port": slot.port,
                "project_quota_id": slot.project_quota_id,
                "role": session["role"],
                "run_id": session["run_id"],
                "sandbox_id": session["sandbox_id"],
                "session_sha256": ss.session_sha256(session),
                "slot": slot.index,
                "start_request_sha256": session["start_request_sha256"],
                "trial_id": session["trial_id"],
                "trust_domain_id": self.claim_payload["trust_domain"]["id"],
                "uid_base": slot.uid_base,
            }
            if self.member_version == 2:
                data["oci_runtime"] = self.runtime_name
            entry.open_pending = view["head"]
            try:
                link = await self.link.append(
                    "slot_open", data, expect_head=view["head"]
                )
            except StaleHead:
                entry.open_pending = None
                logger.info("slot %d: the ledger head moved; rebuilding", slot.index)
                continue
            except (LedgerSealed, AppendRefused) as exc:
                entry.open_pending = None
                raise SessionFailed(f"memberd did not append slot_open: {exc}") from exc
            except MemberLinkError as exc:
                # No definitive answer: resolved from the head now, under the member's lock.
                await self._resolve_open(entry)
                raise SessionFailed(f"memberd did not answer slot_open: {exc}") from exc
            except BaseException:
                # Cut off in flight (the start's deadline): resolved the same way first.
                await self._resolve_open(entry)
                raise
            entry.open_pending = None
            entry.session = session
            entry.open_link = link
            return session, credentials, link
        raise SessionFailed(
            f"the ledger head moved on {APPEND_ATTEMPTS} slot_open attempts in a row"
        )

    async def _view(self) -> dict:
        try:
            view = await self.link.head()
        except MemberLinkError as exc:
            raise SessionFailed(f"memberd does not answer: {exc}") from exc
        if view["state"] != "open":
            raise SessionFailed("the member ledger is sealed")
        return view

    async def _start_failed(self, entry: SlotEntry, exc: StartError) -> dict:
        logger.warning(
            "slot %d: sandbox %s failed to start: %s %s",
            entry.slot.index,
            entry.sandbox_id,
            exc.code,
            exc,
        )
        ack = error_ack(exc)
        entry.ack = ack
        try:
            # An unanswered slot_open was resolved under the member's lock (_commit_open); one
            # still pending stays held: its teardown quarantines the index.
            await self._bounded_teardown(entry)
            async with self.lock:
                if entry.open_link is not None:
                    await self._append_close(entry)
                elif entry.prepared is not None and entry.open_pending is None:
                    # A warm start that failed before its slot_open: the prepared slot it took
                    # never opened, so its slot_discard ends it in the ledger.
                    await self._append_discard(entry)
        except Exception:  # noqa: BLE001 - the failed ack goes out regardless
            logger.exception("slot %d: the failed start's teardown", entry.slot.index)
            self.table.quarantine(entry)
        return ack

    async def _resolve_open(self, entry: SlotEntry) -> None:
        """A ``slot_open`` append without a definitive answer (``open_pending``): memberd may
        have appended it. Only the agent appends while the ledger is open, under the member's
        lock, and this runs before that lock is released (``_commit_open``), so a head one past
        the head the append went out over is that ``slot_open``: the slot then
        closes as an opened one, with its ``slot_close``. Otherwise, or when memberd does not
        answer, the append may still land, and the index stays ``open_pending``: its teardown
        quarantines it, so the slot table never holds less than the ledger does."""
        expect = entry.open_pending
        if expect is None:
            return
        try:
            view = await self.link.head()
        except MemberLinkError as exc:
            logger.error(
                "slot %d: memberd does not answer after an unanswered slot_open: %s",
                entry.slot.index,
                exc,
            )
            return
        if view["state"] == "open" and view["head"]["seq"] == expect["seq"] + 1:
            entry.open_link = view["head"]
            entry.open_pending = None
            logger.warning(
                "slot %d: memberd appended the unanswered slot_open (seq %d)",
                entry.slot.index,
                view["head"]["seq"],
            )
        else:
            logger.error(
                "slot %d: the unanswered slot_open is not at the head %s; the index is "
                "quarantined",
                entry.slot.index,
                view["head"],
            )

    # release_slot ---------------------------------------------------------------------------

    async def release_slot(self, payload: Any) -> dict:
        """``release_slot {sandbox_id}``: its look-up under the member's lock, its teardown under
        the slot's lock beside other slots' starts and releases, and its ``slot_close`` under the
        member's lock (the module docstring, "Concurrency"). A resend waits for the release in
        flight and answers its ack.

        A release of a sandbox whose start is still in flight waits for that start to end
        (``SlotEntry.finished``) before it reads whether the start opened a slot:
        the start may yet append its ``slot_open``, and an answer of "no
        slot runs that sandbox" before then would let sandbox-api record the slot as never
        opened while the agent opens it."""
        async with self.gate.shared():
            async with self.lock:
                if not self.claimed or self.table is None:
                    return error_ack(
                        MemberNotClaimed("the member has not been claimed")
                    )
                if (
                    not isinstance(payload, dict)
                    or set(payload) != {"sandbox_id"}
                    or not ss.is_uuid4(payload["sandbox_id"])
                ):
                    return error_ack(BodyInvalid("release_slot is {sandbox_id}"))
                entry = self.table.by_sandbox.get(payload["sandbox_id"])
            if entry is not None and not entry.finished.is_set():
                await entry.finished.wait()
            if entry is None or entry.open_link is None:
                return error_ack(
                    BodyInvalid("no slot of this member runs that sandbox")
                )
            async with self._slot_lock(entry.slot.index):
                if entry.release_ack is not None:
                    return dict(entry.release_ack)
                try:
                    if entry.teardown is None:
                        await self._bounded_teardown(entry)
                    link = entry.slot_close
                    if link is None:
                        async with self.lock:
                            link = await self._append_close(entry)
                except StartError as exc:
                    return error_ack(exc)
                except (
                    Exception
                ) as exc:  # noqa: BLE001 - the release acks a closed code
                    logger.exception("slot %d: the release failed", entry.slot.index)
                    return error_ack(SessionFailed(f"{type(exc).__name__}: {exc}"))
                entry.release_ack = ok_detail_ack(
                    {
                        "sandbox_id": entry.sandbox_id,
                        "slot": entry.slot.index,
                        "slot_close": link,
                        "status": self._close_status(entry),
                    }
                )
                return dict(entry.release_ack)

    async def _bounded_teardown(self, entry: SlotEntry) -> None:
        try:
            await asyncio.wait_for(self._teardown(entry), self.cleanup_bound)
        except asyncio.TimeoutError:
            logger.error("slot %d: the teardown passed its bound", entry.slot.index)
            entry.teardown = {name: "failed" for name in SLOT_TEARDOWN}
        if any(value == "failed" for value in entry.teardown.values()):
            self.table.quarantine(entry)
        else:
            if (
                entry.prepared is None
                and self.image_store is not None
                and entry.context.get("image")
            ):
                # A prepared slot's teardown releases its token's images itself (``warm``).
                self.image_store.release(entry.sandbox_id)
            if entry.open_pending is not None:
                # memberd may hold its slot_open (_resolve_open): the index is never freed.
                self.table.quarantine(entry)
            elif entry.open_link is None and entry.prepared is None:
                # (a prepared slot that never opened is freed by its slot_discard)
                self.table.free(entry)

    async def _teardown(self, entry: SlotEntry) -> None:
        """Remove the slot's units, container, namespace, storage and cgroup (each step runs
        whatever the others did); ``entry.teardown`` is each one's ``removed`` or ``failed``.
        """
        if entry.prepared is not None:
            await self._teardown_prepared(entry)
            return
        host = self.host
        sandbox_id = entry.sandbox_id
        context = entry.context
        results = {name: "removed" for name in SLOT_TEARDOWN}
        entry.teardown = results

        async def step(name: str, action) -> None:
            try:
                if not await action():
                    results[name] = "failed"
            except asyncio.CancelledError:
                raise
            except (
                Exception
            ):  # noqa: BLE001 - each step is reported, the rest still run
                logger.exception("slot %d teardown step %s", entry.slot.index, name)
                results[name] = "failed"

        async def units() -> bool:
            if not context.get("units"):
                return True
            await launch.stop_units(host, sandbox_id)
            launch.remove_credentials(host.paths.creds_dir(sandbox_id))
            launch.remove_egress_memory(host, sandbox_id)
            launch.remove_sandboxd_memory(host, sandbox_id)
            return await launch.units_inactive(host, _slot_units(sandbox_id))

        async def remove_container() -> bool:
            if not context.get("container"):
                return True
            podman = host.podman(
                sandbox_id,
                "scratch",
                image_store=self.image_store.view,
                runtime=self.oci_runtime,
            )
            return await _remove_container(podman, sandbox_id) == "removed"

        async def netns() -> bool:
            if not context.get("netns"):
                return True
            await network.remove_namespace(host, sandbox_id)
            return not os.path.lexists(
                host.paths.netns_dir / network.netns_name(sandbox_id)
            )

        async def remove_storage() -> bool:
            if not context.get("storage"):
                return True
            entry.close_link = read_close_report(
                host.paths.sandbox_dir(sandbox_id) / CLOSE_REPORT, entry.session
            )
            result = await storage.release_slot_storage(
                host, sandbox_id, entry.slot.index
            )
            run_dir = host.paths.sandbox_dir(sandbox_id)
            shutil.rmtree(run_dir, ignore_errors=True)
            return result == "removed" and not os.path.lexists(run_dir)

        async def cgroup() -> bool:
            if not context.get("cgroups"):
                return True
            resources.remove_cgroups(host, sandbox_id)
            return not os.path.lexists(
                host.paths.cgroup_root / "chutes-sandboxes" / sandbox_id
            )

        await step("units", units)
        await step("container", remove_container)
        await step("netns", netns)
        await step("storage", remove_storage)
        await step("cgroup", cgroup)

    async def _teardown_prepared(self, entry: SlotEntry) -> None:
        """A prepared slot's objects (``warm.teardown``: its units, its container when a start
        took it, its namespace, store, cgroup and runtime directories, by its token), and the
        close head its sandboxd reported (read by the teardown once its units stopped).
        """
        assert self.warm is not None
        prepared = entry.prepared
        if prepared.state == "taken":
            entry.teardown = await self.warm.teardown(prepared)
            entry.close_link = parse_close_report(prepared.close_report, entry.session)
        elif prepared.state == "ready":
            entry.teardown = await self.warm.discard(prepared)
        else:
            entry.teardown = dict(
                prepared.teardown or {name: "failed" for name in SLOT_TEARDOWN}
            )

    @staticmethod
    def _close_status(entry: SlotEntry) -> str:
        if any(value == "failed" for value in entry.teardown.values()):
            return "teardown_failed"
        return "released"

    async def _append_close(self, entry: SlotEntry) -> dict:
        """``slot_close`` for a torn-down slot (its status from the teardown), under the member's
        lock (its callers hold it). An append without a definitive answer is resolved from
        memberd's head (``_resolve_close``) before that lock is released. SessionFailed when
        memberd did not append it: the slot then stays held, and a ``release_slot`` resent tries
        the append again."""
        data = {
            "close": entry.close_link,
            "egress_slice_oom": read_egress_slice_oom(self.host),
            "sandbox_id": entry.sandbox_id,
            "slot": entry.slot.index,
            "status": self._close_status(entry),
            "teardown": dict(entry.teardown),
        }
        # Only this command's own append is resolved from the head: others may have appended
        # since an earlier release's.
        entry.close_pending = None
        try:
            link = await self._append("slot_close", data, entry=entry)
        except SessionFailed:
            link = await self._resolve_close(entry)
            if link is None:
                raise
        entry.slot_close = link
        if data["status"] == "released":
            self.table.free(entry)
        else:
            self.table.quarantine(entry)
        logger.info(
            "slot %d: %s closed %s (slot_close seq %d)",
            entry.slot.index,
            entry.sandbox_id,
            data["status"],
            link["seq"],
        )
        return link

    async def _append(
        self, kind: str, data: Mapping[str, Any], *, entry: SlotEntry | None = None
    ) -> dict:
        """One compare-and-append over memberd's current head (``member_close``'s data is
        completed with that head). ``entry``: the slot a ``slot_close`` closes; each attempt's
        head stays in its ``close_pending`` until memberd answers it definitively (ok, stale,
        sealed or refused)."""
        for _attempt in range(APPEND_ATTEMPTS):
            view = await self._view()
            record = dict(data)
            if kind == "member_close":
                record["head_sha256"] = view["head"]["sha256"]
                record["records"] = view["head"]["seq"] + 1
            if entry is not None:
                entry.close_pending = view["head"]
            try:
                link = await self.link.append(kind, record, expect_head=view["head"])
            except StaleHead:
                if entry is not None:
                    entry.close_pending = None
                continue
            except (LedgerSealed, AppendRefused) as exc:
                if entry is not None:
                    entry.close_pending = None
                raise SessionFailed(f"memberd did not append {kind}: {exc}") from exc
            except MemberLinkError as exc:
                # No definitive answer: the caller may resolve it from the head.
                raise SessionFailed(f"memberd did not answer {kind}: {exc}") from exc
            if entry is not None:
                entry.close_pending = None
            return link
        raise SessionFailed(
            f"the ledger head moved on {APPEND_ATTEMPTS} {kind} attempts"
        )

    async def _resolve_close(self, entry: SlotEntry) -> dict | None:
        """A ``slot_close`` append without a definitive answer (``close_pending``), as
        ``_resolve_open`` resolves a ``slot_open``: only the agent appends while the ledger is
        open, under the member's lock, which ``_append_close``'s caller holds throughout, so a
        head one past the head the append went out over is that
        ``slot_close``, and the head is its link. Otherwise, or when memberd does not answer,
        None: the slot stays held (its ``slot_close`` may still land, and a ledger that closed a
        slot the table holds fails closed)."""
        expect = entry.close_pending
        if expect is None:
            return None
        try:
            view = await self.link.head()
        except MemberLinkError as exc:
            logger.error(
                "slot %d: memberd does not answer after an unanswered slot_close: %s",
                entry.slot.index,
                exc,
            )
            return None
        if view["state"] == "open" and view["head"]["seq"] == expect["seq"] + 1:
            entry.close_pending = None
            logger.warning(
                "slot %d: memberd appended the unanswered slot_close (seq %d)",
                entry.slot.index,
                view["head"]["seq"],
            )
            return dict(view["head"])
        logger.error(
            "slot %d: the unanswered slot_close is not at the head %s; the slot stays held",
            entry.slot.index,
            view["head"],
        )
        return None

    # prepare_slots ---------------------------------------------------------------------------

    async def prepare_slots(self, payload: Any) -> dict:
        """``prepare_slots {discard, images, member_id, prepare, trust_domain}``:
        sandbox-api's change to the member's prepared slots, for its trust
        domain's ``warm`` setting. Each token of ``discard`` that names a ready prepared slot is
        torn down and ``slot_discard``-ed; then each ``{class, index}`` of ``prepare`` is
        prepared with ``images`` (``slot_prepare``). Ack ``{discarded, failed, member_id,
        prepared}``: ``discarded`` one entry per token (``{discard, index, status, token}``:
        ``discarded`` or ``teardown_failed`` with its ``slot_discard`` link, null when memberd did
        not append it, or ``not_ready`` with nulls for a token that names no ready prepared slot:
        taken by a start, already discarded or unknown); ``failed`` the slots not prepared
        (``{code, held, index, reason}``, ``held`` when the agent still holds the index: live, or
        quarantined after a failed teardown or an append that may still land); ``prepared``
        every ready prepared slot after it (``{class, cpuset, images, index, prepare, token}``),
        the agent's truth for sandbox-api's copy. A refusal of the whole command
        (``body_invalid``, ``class_refused``, ``domain_mismatch``, ``member_not_claimed``) changes
        nothing; a failure of a running one (``start_deadline``, ``session_failed``) may have
        prepared or discarded some slots, which the next command's ack lists.

        Commands of this kind run one at a time (``prepare_lock``). A start never waits for a
        slot's preparation or teardown: the member's lock is held only to
        change the slot table and for each ``slot_prepare`` or ``slot_discard`` append, while the
        slot's objects are made (``warm.WarmSlots.prepare``: the units' start up to READY, the
        image fill) or torn down outside it, the slot table holding the index ``preparing`` or
        ``discarding`` meanwhile (held, never taken). The command's deadline (``_bounded``) may
        cut it off at any step: a slot cut off before its record was sent is torn down and its
        index freed; one cut off while its ``slot_prepare`` or ``slot_discard`` was in flight is
        quarantined (memberd may still append it, so the slot table never holds less than the
        ledger does). No step leaves a half-made entry ready."""
        async with self.prepare_lock:
            async with self.lock:
                if not self.claimed or self.table is None or self.warm is None:
                    return error_ack(
                        MemberNotClaimed("the member has not been claimed")
                    )
                if self.release_ack is not None:
                    return error_ack(MemberNotClaimed("the member has been released"))
                try:
                    validate_prepare(
                        payload,
                        member=self.member,
                        shape=self.shape,
                        mirror=self.measured.mirror,
                    )
                except StartError as exc:
                    logger.warning("prepare_slots refused: %s %s", exc.code, exc)
                    return error_ack(exc)
            try:
                detail = await self._bounded(self._prepare_slots(payload))
            except StartError as exc:
                return error_ack(exc)
            except Exception as exc:  # noqa: BLE001 - the command acks a closed code
                logger.exception("prepare_slots failed")
                return error_ack(SessionFailed(f"{type(exc).__name__}: {exc}"))
            return ok_detail_ack(detail)

    def _ready_prepared(self, token: str) -> SlotEntry | None:
        for entry in self.table.prepared():
            if entry.prepared is not None and entry.prepared.token == token:
                return entry
        return None

    def _quarantined_prepared(self, token: str) -> SlotEntry | None:
        """The quarantined slot-table entry of the prepared slot ``token``, if the agent holds
        its index so."""
        for entry in self.table.by_index.values():
            if (
                entry.state == "quarantined"
                and entry.prepared is not None
                and entry.prepared.token == token
            ):
                return entry
        return None

    def _still_member(self) -> None:
        if self.release_ack is not None:
            raise MemberNotClaimed("the member has been released")

    async def _prepare_slots(self, payload: Mapping[str, Any]) -> dict:
        images = list(payload["images"])
        digests = tuple(sorted(image["manifest_digest"] for image in images))
        discarded = [await self._discard_token(token) for token in payload["discard"]]

        async def one(slot: Mapping[str, Any]) -> dict | None:
            index = slot["index"]
            try:
                await self._prepare_one(index, slot["class"], images, digests)
            except MemberNotClaimed:
                raise
            except StartError as exc:
                held = self.table.by_index.get(index)
                logger.warning("slot %d was not prepared: %s %s", index, exc.code, exc)
                return {
                    "code": exc.code,
                    "held": held is not None and held.held,
                    "index": index,
                    "reason": exc.reason,
                }
            return None

        # The command's slots are prepared side by side (each slot's podman in
        # its own cgroup; their control-CPU steps one at a time, ``_control_step``), so a make-up
        # of several slots keeps up with back-to-back takes.
        outcomes = await asyncio.gather(
            *(one(slot) for slot in payload["prepare"]), return_exceptions=True
        )
        for outcome in outcomes:
            if isinstance(outcome, BaseException):
                raise outcome
        failed = [outcome for outcome in outcomes if outcome is not None]
        async with self.lock:
            return {
                "discarded": discarded,
                "failed": failed,
                "member_id": self.claim_payload["member_id"],
                "prepared": self._prepared_list(),
            }

    def _prepared_list(self) -> list[dict]:
        """The ack's ``prepared``: every ready prepared slot, from the slot table. An entry
        marked ready without its ``slot_prepare`` link or a ready slot behind it (never made by
        ``_prepare_one``) is not one: it is quarantined and left out, never failing the ack.
        """
        listed = []
        for entry in self.table.prepared():
            if (
                entry.prepare_link is None
                or entry.prepared is None
                or entry.prepared.state != "ready"
            ):
                logger.error(
                    "slot %d is marked prepared without a recorded ready slot; quarantined",
                    entry.slot.index,
                )
                self.table.quarantine(entry)
                continue
            listed.append(self._prepared_view(entry))
        return listed

    @staticmethod
    def _prepared_view(entry: SlotEntry) -> dict:
        return {
            "class": entry.slot.slot_class,
            "cpuset": entry.slot.cpuset,
            "images": list(entry.images),
            "index": entry.slot.index,
            "prepare": dict(entry.prepare_link),
            "token": entry.prepared.token,
        }

    async def _prepare_one(
        self, index: int, slot_class: str, images: list, digests: tuple
    ) -> None:
        """One prepared slot: its index and capacity held ``preparing`` in the slot table
        (under the member's lock); its objects made under its next token outside the lock
        (``warm.WarmSlots.prepare``); then, under the lock again, ``slot_prepare`` appended and
        the entry ``prepared``. A preparation that fails or is cut off is torn down (by
        ``WarmSlots.prepare``), and its index freed unless its teardown failed (quarantined). A
        slot whose ``slot_prepare`` memberd refused, or that was cut off before it was sent, is
        torn down and its index freed; one whose ``slot_prepare`` got no definitive answer
        (``AppendUnresolved``, or the command's deadline while it was in flight) may still land,
        so its index stays held (quarantined) once the slot is torn down."""
        assert self.warm is not None
        async with self.lock:
            self._still_member()
            entry = self.table.prepare(index, slot_class)
        try:
            prepared = await self.warm.prepare(
                index=index,
                slot_class=slot_class,
                cpuset=entry.slot.cpuset,
                images=images,
            )
        except BaseException:
            if any(slot.index == index for slot in self.warm.live()):
                self.table.quarantine(entry)
            else:
                self.table.free(entry)
            raise
        entry.prepared = prepared
        entry.images = digests
        sent = False
        try:
            async with self.lock:
                self._still_member()
                slot = entry.slot
                data = {
                    "class": slot.slot_class,
                    # The container made ahead (warm step 4b): its image, or null, and its
                    # image reference as created (what the take compares).
                    "container_image": (
                        prepared.container.manifest_digest
                        if prepared.container is not None
                        else None
                    ),
                    "container_reference": (
                        prepared.container.reference
                        if prepared.container is not None
                        else None
                    ),
                    "cpuset": slot.cpuset,
                    "images": list(digests),
                    "port": slot.port,
                    "project_quota_id": slot.project_quota_id,
                    "slot": index,
                    "token": prepared.token,
                    "trust_domain_id": self.claim_payload["trust_domain"]["id"],
                    "uid_base": slot.uid_base,
                }
                if self.member_version == 2:
                    data["oci_runtime"] = self.runtime_name
                sent = True
                entry.prepare_link = await self._append_record("slot_prepare", data)
                entry.state = "prepared"
        except BaseException as exc:
            # Not sent, or refused: the ledger holds no slot_prepare. Sent with no definitive
            # answer (lost, or cut off by the deadline): it may still land.
            unresolved = sent and (
                isinstance(exc, AppendUnresolved) or not isinstance(exc, SessionFailed)
            )
            await self._abandon_prepared(entry, unresolved=unresolved)
            raise
        logger.info(
            "slot %d: prepared %s (%s, CPUs %s, images %s, slot_prepare seq %d)",
            index,
            prepared.token,
            slot_class,
            slot.cpuset,
            list(digests),
            entry.prepare_link["seq"],
        )

    async def _abandon_prepared(self, entry: SlotEntry, *, unresolved: bool) -> None:
        """Tear down a prepared slot whose ``slot_prepare`` was not appended (or may land:
        ``unresolved``, its index then stays quarantined). The table holds the index until the
        teardown ends; a teardown cut off or failed leaves it quarantined."""
        if unresolved:
            self.table.quarantine(entry)
        else:
            entry.state = "discarding"
        try:
            teardown = await self.warm.discard(entry.prepared)
        except BaseException:
            # Cut off (the command's deadline) or failed: the slot's objects may remain, so its
            # index stays held, quarantined as a failed teardown's.
            self.table.quarantine(entry)
            raise
        entry.teardown = teardown
        if not unresolved:
            if "failed" in teardown.values():
                self.table.quarantine(entry)
            else:
                self.table.free(entry)

    async def _discard_token(self, token: str) -> dict:
        """One ``discard`` token: a ready prepared slot is marked ``discarding`` under the
        member's lock, torn down outside it (``warm.WarmSlots.discard``), and its ``slot_discard``
        appended under the lock again (``_append_discard``). A token that names no ready
        prepared slot is ``not_ready``, unless the agent holds the token's index quarantined (a
        discard or a preparation cut off with its record in flight, a failed teardown, or a
        warm start that failed before its ``slot_open`` and whose ``slot_discard`` was not
        appended): that token is ``teardown_failed`` with its index (and its ``slot_discard``
        link when memberd appended one), so sandbox-api keeps the index held as the agent does.
        A discard cut off before memberd answered its ``slot_discard`` (the
        command's deadline) leaves the index quarantined: the ledger still holds the prepared
        slot, or may."""
        assert self.warm is not None
        async with self.lock:
            self._still_member()
            entry = self._ready_prepared(token)
            if entry is None:
                held = self._quarantined_prepared(token)
                if held is not None:
                    return {
                        "discard": (
                            None
                            if held.discard_link is None
                            else dict(held.discard_link)
                        ),
                        "index": held.slot.index,
                        "status": "teardown_failed",
                        "token": token,
                    }
                return {
                    "discard": None,
                    "index": None,
                    "status": "not_ready",
                    "token": token,
                }
            entry.state = "discarding"
        try:
            entry.teardown = await self.warm.discard(entry.prepared)
            async with self.lock:
                return await self._append_discard(entry)
        except BaseException:
            if entry.state == "discarding":
                self.table.quarantine(entry)
            raise

    async def _append_discard(self, entry: SlotEntry) -> dict:
        """``slot_discard`` of a prepared slot that never opened (torn down: ``entry.teardown``):
        its index is freed, or stays quarantined when its teardown failed. When memberd did not
        append it the index stays held (quarantined in the slot table), since the ledger still
        holds the prepared slot (or may)."""
        failed = any(value == "failed" for value in entry.teardown.values())
        status = "teardown_failed" if failed else "discarded"
        data = {
            "slot": entry.slot.index,
            "status": status,
            "teardown": dict(entry.teardown),
            "token": entry.prepared.token,
        }
        try:
            entry.discard_link = await self._append_record("slot_discard", data)
        except SessionFailed as exc:
            logger.error(
                "slot %d: prepared slot %s was not discarded in the ledger: %s",
                entry.slot.index,
                entry.prepared.token,
                exc,
            )
            self.table.quarantine(entry)
        else:
            if failed:
                self.table.quarantine(entry)
            else:
                self.table.free(entry)
            logger.info(
                "slot %d: prepared slot %s %s (slot_discard seq %d)",
                entry.slot.index,
                entry.prepared.token,
                status,
                entry.discard_link["seq"],
            )
        return {
            "discard": None if entry.discard_link is None else dict(entry.discard_link),
            "index": entry.slot.index,
            "status": status,
            "token": entry.prepared.token,
        }

    async def _append_record(self, kind: str, data: Mapping[str, Any]) -> dict:
        """One compare-and-append of ``kind`` (``slot_prepare`` or ``slot_discard``) over
        memberd's current head; the link after it. SessionFailed when memberd did not append it;
        AppendUnresolved when its answer was lost and the head does not show it (only the agent
        appends while the ledger is open, under this lock, so a head one past the head the
        append went out over is that record, as ``_resolve_open`` reads it)."""
        for _attempt in range(APPEND_ATTEMPTS):
            view = await self._view()
            try:
                return await self.link.append(kind, data, expect_head=view["head"])
            except StaleHead:
                continue
            except (LedgerSealed, AppendRefused) as exc:
                raise SessionFailed(f"memberd did not append {kind}: {exc}") from exc
            except MemberLinkError as exc:
                try:
                    now = await self.link.head()
                except MemberLinkError:
                    now = None
                if (
                    now is not None
                    and now["state"] == "open"
                    and now["head"]["seq"] == view["head"]["seq"] + 1
                ):
                    logger.warning("memberd appended the unanswered %s", kind)
                    return dict(now["head"])
                raise AppendUnresolved(f"memberd did not answer {kind}: {exc}") from exc
        raise SessionFailed(
            f"the ledger head moved on {APPEND_ATTEMPTS} {kind} attempts"
        )

    # release_member and the lifetime --------------------------------------------------------

    async def release_member(self, payload: Any) -> dict:
        """``release_member {}``: it takes the member exclusively (``MemberGate``), so every start
        and release in flight ends first and none begins until it is done."""
        async with self.gate.exclusive():
            async with self.lock:
                if not self.claimed:
                    return error_ack(
                        MemberNotClaimed("the member has not been claimed")
                    )
                if payload != {}:
                    return error_ack(
                        BodyInvalid("release_member takes an empty object")
                    )
                if self.release_ack is not None:
                    return dict(self.release_ack)
                return await self._release("released")

    async def _release(self, reason: str) -> dict:
        """Stop every live slot (each sandboxd signs its close), seal the ledger
        ``member_close``, then power off."""
        live = self.table.live() if self.table is not None else []
        # A prepared slot's sandboxd still waits for its handoff and exits with nothing
        # recorded; member_close ends the prepared slot in the ledger. An untaken prepared
        # slot quarantined with its teardown cut off may still have its waiting sandboxd too.
        waiting = (
            [
                entry
                for entry in self.table.by_index.values()
                if entry.state == "prepared"
                or (
                    entry.state == "quarantined"
                    and entry.prepared is not None
                    and entry.sandbox_id is None
                )
            ]
            if self.table is not None
            else []
        )
        await self._close_relay()
        await asyncio.gather(
            *(
                launch.stop_sandboxd_bounded(
                    self.host,
                    entry.key,
                    sleep=self.sleep,
                    monotonic=self.monotonic,
                )
                for entry in (*live, *waiting)
            )
        )
        # A prepared slot's egress service waits on its sandboxd's link: it is
        # stopped with that sandboxd (best effort; the VM powers off).
        for entry in waiting:
            try:
                await self.host.run(
                    [
                        "systemctl",
                        "stop",
                        "--no-block",
                        launch.EGRESS_SERVICE.format(entry.key),
                    ],
                    5,
                )
            except (OSError, asyncio.TimeoutError):
                pass
        try:
            link = await self._append(
                "member_close",
                {
                    "egress_slice_oom": read_egress_slice_oom(self.host),
                    "reason": reason,
                },
            )
            ack = ok_detail_ack(
                {"member_close": link, "member_id": self.claim_payload["member_id"]}
            )
        except StartError as exc:
            ack = error_ack(exc)
        except Exception as exc:  # noqa: BLE001 - the VM powers off regardless
            logger.exception("the member's release could not seal its ledger")
            ack = error_ack(SessionFailed(f"{type(exc).__name__}: {exc}"))
        self.release_ack = ack
        try:
            self.state.update(state="released")
        except (OSError, ValueError):
            logger.exception("the member state file could not record the release")
        logger.info("member released (%s): %s", reason, ack)
        self.retire_later()
        return ack

    async def _lifetime(self, seconds: int) -> None:
        await self.sleep(seconds)
        async with self.gate.exclusive():
            async with self.lock:
                if self.release_ack is None:
                    logger.warning("the member reached its lifetime: releasing it")
                    await self._release("lifetime")

    # bounds and retirement --------------------------------------------------------------------

    async def _bounded(self, work: Awaitable[dict]) -> dict:
        """``work`` bounded by the start deadline: a deadline cancels it and raises
        StartDeadline."""
        from .errors import StartDeadline

        task = asyncio.ensure_future(work)
        deadline = asyncio.ensure_future(self.sleep(self.start_deadline))
        try:
            done, _ = await asyncio.wait(
                {task, deadline}, return_when=asyncio.FIRST_COMPLETED
            )
        except asyncio.CancelledError:
            task.cancel()
            deadline.cancel()
            raise
        if task in done:
            deadline.cancel()
            return task.result()
        task.cancel()
        try:
            await task
        except BaseException:  # noqa: BLE001 - the killed step's error is moot
            pass
        raise StartDeadline(f"the command exceeded {int(self.start_deadline)} s")

    def _spawn(self, coroutine: Awaitable[None]) -> None:
        task = asyncio.ensure_future(coroutine)
        self._background.add(task)
        task.add_done_callback(self._background.discard)

    def retire_later(self) -> None:
        """Power off once, ``FAILURE_POWEROFF_DELAY_SECONDS`` after the ack."""
        if self.poweroff_requested:
            return
        self.poweroff_requested = True

        async def retire() -> None:
            await self.sleep(FAILURE_POWEROFF_DELAY_SECONDS)
            await launch.request_poweroff(self.host)

        self._spawn(retire())

    async def drain(self) -> None:
        """Tests: wait for the background retirement (the lifetime timer is cancelled) and
        close the relayed start socket."""
        await self._close_relay()
        while self._background:
            pending = list(self._background)
            for task in pending:
                if task.get_coro().__name__ == "_lifetime":
                    task.cancel()
            await asyncio.gather(*pending, return_exceptions=True)


def check_ksm(host: Host) -> str:
    """KSM is off (``/sys/kernel/mm/ksm/run`` reads ``0``, or the kernel has none);
    ReadbackMismatch otherwise."""
    path = host.paths.sys_root / KSM_RUN
    try:
        value = path.read_text("ascii").strip()
    except FileNotFoundError:
        return "off"
    except (OSError, UnicodeDecodeError) as exc:
        raise ReadbackMismatch(f"KSM's state is unreadable: {exc}") from exc
    if value != "0":
        raise ReadbackMismatch(f"KSM is on ({value!r}): a shared VM never runs with it")
    return "off"


async def retire_after_member_restart(
    host: Host, link: MemberLink | None = None
) -> None:
    """An agent restart after a claim (``dispatch``): stop every sandboxd (each signs its
    ``monitor_lost`` close and its ``cotenancy`` event while memberd still answers), seal the
    ledger ``agent_restart``, stop memberd and power off."""
    link = link or MemberLink()
    await launch.stop_every_sandboxd(host)
    try:
        for _attempt in range(APPEND_ATTEMPTS):
            view = await link.head()
            if view["state"] != "open":
                break
            try:
                await link.append(
                    "member_close",
                    {
                        "egress_slice_oom": read_egress_slice_oom(host),
                        "head_sha256": view["head"]["sha256"],
                        "reason": "agent_restart",
                        "records": view["head"]["seq"] + 1,
                    },
                    expect_head=view["head"],
                )
                break
            except StaleHead:
                continue
    except MemberLinkError as exc:
        logger.error("the restarted agent could not seal the member ledger: %s", exc)
    await launch.stop_member(host)
    await launch.request_poweroff(host)
