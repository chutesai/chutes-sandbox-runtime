"""A cost model of a shared member's real step times, for the latency harness on fakes
(``test_warm_latency_model.py``).

The fakes answer every host command and podman call at once, so on their own they measure only the
agent's Python. ``CostModel`` gives each step the time it takes on the member, as a measured run's
signed records and sandbox-api's events show it:

* **A slot's podman** (every podman of a slot runs in the slot's own cgroup, ``podman.py``) takes
  its CPU time over the slot class's CPU share: a small slot's ``cpu.max`` is 250 of 1000 millis,
  so a podman call needing 40 ms of CPU takes about 160 ms. The measured ``begin`` (``podman start``
  and the main pid's ``inspect``) took 0.41-0.46 s in small TDX slots and 0.15-0.19 s in medium
  ones (0.53-0.63 s and 0.19-0.24 s on SEV-SNP): about 40 ms of CPU per call, the rest fixed.
  The member image store's podman is not modelled (a warm image is held).
* **The control CPUs** (``chutes-control.slice`` and the egress slice: every sandboxd, every
  egress service, memberd and the agent; one CPU on TDX ``c3-standard-8``, two on SEV-SNP
  ``n2d-standard-32``) are a semaphore of that many CPUs: each host command the agent runs, a
  warm sandboxd's work after its handoff, an egress service's start up to its link, a warm
  sandboxd unit's start (a make-up's) and memberd's append hold one for their CPU time. Cycle
  6's cold slots took 0.16-0.21 s from sandboxd's ``open`` to the egress service's first health,
  and 0.28-0.33 s from ``slot_open`` to ``open`` (a sandboxd unit's start).
* **The egress service's link** costs ``egress_link`` once both ends are up: after its start when
  the slot's sandboxd already serves (a cold start's, or an earlier warm start's, which
  started the service after the handoff), or inside the handoff's answer when the service was
  started with the slot and waits on the link (sandboxd answers only once it accepted the
  link).
* **The boot key's check** (``boot_key_check``): a signing's load of the boot key that runs
  OpenSSL's key check holds a control CPU for it, under the member's lock
  (``MemberStarter._commit_open_locked``). The image's key is RSA-4096, whose check took 185 ms on
  the offload host. In the measured bursts each start held the lock for its signing, and the burst's
  ``slot_open`` records went out 0.328 s (TDX) and 0.308 s (SEV-SNP) apart (p50 of the gaps after
  each burst's first), so the profiles take that spacing less the modelled append and a few ms for
  the signatures: 0.32 s and 0.30 s. The model counts the checks as the agent's loads make them
  (``load_pem_private_key`` without ``unsafe_skip_rsa_key_validation`` on an RSA key, during a
  ``slot_open``'s commit), so it charges a check on every start for code that checks at every load,
  and none after the claim's for code that checks each key once (``keys.load_boot_key``). The tests'
  boot key is RSA-2048; the charge is the profile's whatever the key.
* **A namespace command** (``host_command``) is each process the agent runs on the control CPUs,
  ``nsenter`` as ``ip``, ``nft``, ``sysctl`` and ``systemctl``: the model charges the count of
  commands, not the mount namespace copy ``ip -n`` and ``ip netns exec`` made per command (measured
  apart on a real kernel, the record's "Namespace commands").

The profiles are planning values from those records, not measurements of each step: the next
image cycle measures the steps themselves (the record's "Live" section).

**The clock.** The model runs on ``VirtualTimeLoop`` (``run``): an event loop whose clock moves
only when every task waits for a timer, straight to the next one. So the figures are the
profile's step times and the queueing between them, the same on every run: the fakes' own
Python takes no time on it, and the test host's scheduling (a loaded machine, a paused VM) does
not move them. Every peer of the model (memberd's app and ledger, the relay, the agent and its
fakes) is a task of that loop over local sockets, with no thread or subprocess, so a poll that
finds no socket ready (after ``IO_SETTLE_SECONDS`` for the kernel) means every task waits for a
timer.
"""

from __future__ import annotations

import asyncio
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Coroutine, Mapping

from chutes_sandbox import warm
from chutes_sandbox_common import sandbox_session as ss
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

# The real wait for a local socket's readiness before the clock moves.
IO_SETTLE_SECONDS = 0.001


class _VirtualTimeSelector:
    """The loop's selector: a wait for a timer moves the clock instead of sleeping."""

    def __init__(self, selector, loop: "VirtualTimeLoop"):
        self._selector = selector
        self._loop = loop

    def select(self, timeout: float | None = None):
        events = self._selector.select(0)
        if events or timeout == 0:
            return events
        if timeout is None:
            # no timer: only a socket can wake a task
            return self._selector.select(None)
        events = self._selector.select(IO_SETTLE_SECONDS)
        if not events:
            self._loop.advance(timeout)
        return events

    def __getattr__(self, name: str):
        return getattr(self._selector, name)


class VirtualTimeLoop(asyncio.SelectorEventLoop):
    """The model's event loop (the module docstring, "The clock")."""

    def __init__(self) -> None:
        self._now = time.monotonic()
        super().__init__()
        self._selector = _VirtualTimeSelector(self._selector, self)

    def time(self) -> float:
        return self._now

    def advance(self, seconds: float) -> None:
        self._now += max(0.0, seconds)


def run(main: Coroutine[Any, Any, Any]) -> Any:
    """``main`` on a new ``VirtualTimeLoop``, closed afterwards."""
    with asyncio.Runner(loop_factory=VirtualTimeLoop) as runner:
        return runner.run(main)


EGRESS_PREFIX = "chutes-sandbox-egress@"
WARM_PREFIX = "chutes-sandboxd-warm@"


@dataclass(frozen=True)
class Profile:
    name: str
    tee: str
    control_cpus: int
    # CPU seconds of one podman call of a slot, by its command
    podman_cpu: Mapping[str, float]
    # CPU seconds on a control CPU
    host_command: float
    handoff: float
    egress_start: float
    egress_link: float
    sandboxd_unit_start: float
    append: float
    # CPU seconds on a control CPU, under the member's lock: one OpenSSL check of the boot key
    boot_key_check: float = 0.0


TDX = Profile(
    name="TDX c3-standard-8 (1 control CPU)",
    tee="tdx",
    control_cpus=1,
    podman_cpu={
        "create": 0.06,
        "inspect": 0.04,
        "rename": 0.03,
        "rm": 0.04,
        "start": 0.05,
    },
    host_command=0.006,
    handoff=0.06,
    egress_start=0.13,
    egress_link=0.02,
    sandboxd_unit_start=0.25,
    append=0.005,
    boot_key_check=0.32,
)
SNP = Profile(
    name="SEV-SNP n2d-standard-32 (2 control CPUs)",
    tee="sev-snp",
    control_cpus=2,
    podman_cpu={
        "create": 0.08,
        "inspect": 0.055,
        "rename": 0.04,
        "rm": 0.055,
        "start": 0.065,
    },
    host_command=0.008,
    handoff=0.075,
    egress_start=0.165,
    egress_link=0.025,
    sandboxd_unit_start=0.29,
    append=0.006,
    boot_key_check=0.30,
)
PROFILES = {"tdx": TDX, "sev-snp": SNP}


@dataclass
class CostModel:
    """Installs the profile's delays on a ``WarmMemberTD`` and its ``MemberStarter``."""

    td: object
    starter: object
    profile: Profile
    handed_off: set = field(default_factory=set)
    egress_started: set = field(default_factory=set)
    podman_seconds: list = field(default_factory=list)
    # the boot key's checks so far, and each slot_open commit's
    boot_key_checks: int = 0
    commit_checks: list = field(default_factory=list)

    def __post_init__(self):
        self.control = asyncio.Semaphore(self.profile.control_cpus)

    async def control_work(self, seconds: float) -> None:
        async with self.control:
            await asyncio.sleep(seconds)

    def slot_class(self, key: str) -> str | None:
        """The class of the slot an object key names (a token's index, or a sandbox id's)."""
        table = self.starter.table
        if table is None:
            return None
        if key.startswith("slot-"):
            entry = table.by_index.get(int(key.split("-")[1]))
        else:
            entry = table.by_sandbox.get(key)
        return entry.slot.slot_class if entry is not None else None

    def install(self, monkeypatch) -> "CostModel":
        profile = self.profile
        td = self.td
        runner = td.host.runner
        spawner = td.host.podman_spawner

        async def run(argv, timeout=None, input=None):
            argv = list(argv)
            unit = argv[2] if argv[:2] == ["systemctl", "start"] else ""
            if unit.startswith(EGRESS_PREFIX) and unit.endswith(".service"):
                key = unit[len(EGRESS_PREFIX) : -len(".service")]
                if key not in self.egress_started:
                    self.egress_started.add(key)
                    await self.control_work(profile.egress_start)
                    if not key.startswith("slot-") or key in self.handed_off:
                        await self.control_work(profile.egress_link)
            elif unit.startswith(WARM_PREFIX):
                await self.control_work(profile.sandboxd_unit_start)
            elif argv[:1] in (["ip"], ["nft"], ["sysctl"], ["systemctl"], ["nsenter"]):
                await self.control_work(profile.host_command)
            return await runner(argv, timeout, input)

        async def spawn(*argv, **kwargs):
            words = [item for item in argv[1:] if not item.startswith("--")]
            command = words[1] if words[:1] == ["container"] else words[0]
            root = next(
                (item.split("=", 1)[1] for item in argv if item.startswith("--root=")),
                None,
            )
            slot_class = self.slot_class(Path(root).name) if root else None
            cpu = profile.podman_cpu.get(command)
            if cpu and slot_class is not None:
                share = ss.RUNTIME_POLICIES_V3[slot_class]["app"]["cpu_millis"] / 1000
                self.podman_seconds.append((command, cpu / share))
                await asyncio.sleep(cpu / share)
            return await spawner(*argv, **kwargs)

        real_hand_off = warm.hand_off

        async def hand_off(host, slot, credentials, **kwargs):
            await real_hand_off(host, slot, credentials, **kwargs)
            await self.control_work(profile.handoff)
            self.handed_off.add(slot.token)
            if slot.token in self.egress_started:
                # its service waited on the link: sandboxd accepts it before it answers
                await self.control_work(profile.egress_link)

        link = self.starter.link
        real_append = link.append

        async def append(kind, data, *, expect_head):
            await self.control_work(profile.append)
            return await real_append(kind, data, expect_head=expect_head)

        # the boot key's checks (the module docstring), as the agent's loads make them
        real_load = serialization.load_pem_private_key

        def load_pem_private_key(data, password=None, *args, **kwargs):
            key = real_load(data, password, *args, **kwargs)
            if isinstance(key, rsa.RSAPrivateKey) and not kwargs.get(
                "unsafe_skip_rsa_key_validation"
            ):
                self.boot_key_checks += 1
            return key

        real_commit = self.starter._commit_open_locked

        async def commit_open_locked(*args, **kwargs):
            # under the member's lock (``MemberStarter._commit_open``): one commit at a time
            before = self.boot_key_checks
            result = await real_commit(*args, **kwargs)
            checks = self.boot_key_checks - before
            self.commit_checks.append(checks)
            if checks:
                await self.control_work(profile.boot_key_check * checks)
            return result

        td.host.runner = run
        td.host.podman_spawner = spawn
        monkeypatch.setattr(warm, "hand_off", hand_off)
        monkeypatch.setattr(serialization, "load_pem_private_key", load_pem_private_key)
        monkeypatch.setattr(self.starter, "_commit_open_locked", commit_open_locked)
        link.append = append
        return self


def install(td, starter, tee: str, monkeypatch) -> CostModel:
    return CostModel(td, starter, PROFILES[tee]).install(monkeypatch)
