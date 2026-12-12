"""Fakes: a shared member's TD.

``MemberTD`` is the ``SharedTD`` on a shared shape (``c3-standard-8`` or ``n2d-standard-32``): its
CPUs, MemTotal and scratch are the shape's (the v4 vectors' values), its registration names the
shared measurement, KSM reads 0 and every vCPU has a thread-sibling list. Its systemd:

* ``systemctl start chutes-sandbox-member.service`` runs memberd's own launch check
  (``load_member_launch``) over the credentials the agent staged, appends ``member_open`` (with the
  lower-layer mode the agent detected and staged in ``memberd.json``) and serves a real ``Ledger``
  behind memberd's real ``LocalServer`` on ``member_socket`` (every peer taken as the agent: the
  peer check is ``test_memberd.py``'s);
* ``systemctl start chutes-sandboxd@<id>.service`` runs sandboxd's own ``load_launch`` over the
  slot's staged credentials (kept in ``launches``);
* stopping a slot's sandboxd writes its close report as sandboxd does (a close outcome signed by
  its T; ``silent_close`` skips it);
* starting a slice makes its cgroup where systemd puts it (``slice_path``; ``systemctl show -p
  ControlGroup`` answers that path, or ``slice_groups``' override), with ``memory.events`` and
  ``memory.events.local`` at zero, and its ``AllowedCPUs`` becomes its ``cpuset.cpus.effective``
  (``slice_oom`` sets the egress slice's counters, ``slice_cpus`` overrides a slice's effective
  CPUs).

Its podman keeps each created container's argv by name (``container inspect`` by name; renames and
removals follow podman's, ``storage_fakes.SharedTD``), and ``offer_image`` puts a payload's image
on the fake mirror. Nothing here runs a real command.
"""

from __future__ import annotations

import json
import time
from pathlib import Path

from chutes_sandbox import launch, pull
from chutes_sandbox.host import CommandResult
from chutes_sandbox_common import sandbox_session as ss
from chutes_sandbox_member.config import cpu_siblings, load_member_launch, open_data
from chutes_sandbox_member.ledger import Ledger
from chutes_sandbox_member.local import LocalServer
from chutes_sandbox_member.slices import slice_path
from chutes_sandboxd.config import load_launch

from .fakes import START_V4
from .sandboxd.harness import GEN
from .storage_fakes import SharedTD

MACHINES = {"tdx": "c3-standard-8", "sev-snp": "n2d-standard-32"}
# MemTotal at about 97.5% of nominal and the scratch after mkfs.
MEM_TOTAL = {"tdx": 33479016448, "sev-snp": 134003212288}
SCRATCH_TOTAL = {"tdx": 98402902016, "sev-snp": 354334801920}


def claims() -> dict:
    """The v4 start vectors' valid claims by name (``direct_tdx``, ``trial_sev-snp``, ...)."""
    return {item["name"]: item["claim"] for item in START_V4["claims"]["valid"]}


def shared_payload(name: str) -> dict:
    item = next(i for i in START_V4["payloads"]["valid"] if i["name"] == name)
    return json.loads(json.dumps(item["payload"]))


def _events(oom: int, oom_kill: int) -> str:
    """A ``memory.events`` file as cgroup v2 prints it."""
    return (
        f"low 0\nhigh 0\nmax {oom}\noom {oom}\noom_kill {oom_kill}\n"
        "oom_group_kill 0\n"
    )


class MemberTD(SharedTD):
    """A shared member's TD (the module docstring)."""

    def __init__(
        self,
        tmp_path: Path,
        *,
        tee: str = "tdx",
        copies: bool = True,
        supports_shifting: str | None = None,
    ):
        """``copies``: the per-slot copy at create; podman's ``Supports shifting`` follows it
        (``false`` with copies, ``true`` without: the claim detects ``per_slot_copy`` or
        ``idmapped_shared``) unless ``supports_shifting`` names it."""
        self.member_socket = tmp_path / "m.sock"
        if supports_shifting is None:
            supports_shifting = "false" if copies else "true"
        super().__init__(
            tmp_path,
            tee=tee,
            scratch_total=SCRATCH_TOTAL[tee],
            copies=copies,
            supports_shifting=supports_shifting,
        )
        # The agent's relayed start socket, served from the claim on: a short path (AF_UNIX's 108
        # bytes).
        self.paths.agent_socket_path = tmp_path / "a" / "start.sock"
        self.machine = MACHINES[tee]
        self.row = ss.SHAPES_V4[(tee, self.machine)]
        self.cpus = self.row["vcpus"]
        self.launches: dict = {}
        self.ledger: Ledger | None = None
        self.local: LocalServer | None = None
        self.silent_close = False
        self.memberd_starts = 0
        # slice name -> cpuset.cpus.effective the kernel would report instead of AllowedCPUs
        self.slice_cpus: dict[str, str] = {}
        # slice name -> the ControlGroup systemd would report instead of its name's path
        self.slice_groups: dict[str, str] = {}
        self.close_reports: list[str] = []
        registration = START_V4["registrations"][tee]["shared_vm"]
        self._write(
            self.paths.registration,
            json.dumps(
                {
                    "server_id": registration["server_id"],
                    "attested_spki_sha256": "0" * 64,
                    "enrollment_generation": registration["enrollment_generation"],
                    "registration_response": {
                        "measurement_name": registration["measurement_name"]
                    },
                }
            ),
            0o600,
        )
        self._write(
            self.paths.meminfo,
            f"MemTotal:       {MEM_TOTAL[tee] // 1024} kB\nMemFree: 1 kB\n",
        )
        self._write(self.paths.sys_root / "kernel/mm/ksm/run", "0\n")
        half = self.cpus // 2
        for cpu in range(self.cpus):
            self._write(
                self.paths.sys_root
                / f"devices/system/cpu/cpu{cpu}/topology/thread_siblings_list",
                f"{cpu % half},{cpu % half + half}\n",
            )

    # images -----------------------------------------------------------------------------------

    def offer_image(self, image: dict, size: int = 64 * 1024**2, files: int = 1) -> str:
        reference = pull.image_reference(image)
        self.mirror_images[reference] = (size, files)
        return reference

    def offer_payload_images(self, *payloads: dict) -> None:
        for payload in payloads:
            self.offer_image(payload["image"])

    # memberd ----------------------------------------------------------------------------------

    @property
    def view_path(self) -> Path:
        return self.paths.run_root / "member-images" / "view"

    async def _start_memberd(self) -> None:
        creds = launch.member_creds_dir(self.host)
        member = load_member_launch(
            creds, client_cert=self.paths.etc_sandbox / "sandbox-api-client.crt"
        )
        self.member_launch = member
        self.ledger = Ledger(
            member.session,
            member.session_signature,
            member.ledger_key,
            monotonic_ns=time.monotonic_ns,
        )
        self.ledger.open(
            open_data(
                member.session,
                GEN.ISOLATION_V3[self.tee],
                ksm="off",
                siblings=cpu_siblings(
                    self.cpus, cpu_root=self.paths.sys_root / "devices/system/cpu"
                ),
                lower_layers=member.lower_layers,
            )
        )
        self.local = LocalServer(
            self.ledger, self.member_socket, role_of=lambda writer: "agent"
        )
        await self.local.serve()
        self.memberd_starts += 1

    async def stop_memberd(self) -> None:
        if self.local is not None:
            if not self.ledger.sealed:
                self.ledger.close("sigterm")
            await self.local.close()
            self.local = None

    def ledger_check(self) -> dict:
        return ss.check_member_ledger(
            self.ledger.session, self.ledger.session_signature, self.ledger.entries
        )

    # slices -----------------------------------------------------------------------------------

    def slice_dir(self, name: str) -> Path:
        return self.paths.cgroup_root / slice_path(name)

    def _start_slice(self, name: str) -> None:
        directory = self.slice_dir(name)
        directory.mkdir(parents=True, exist_ok=True)
        for events in ("memory.events", "memory.events.local"):
            if not (directory / events).exists():
                self._write(directory / events, _events(0, 0))

    def slice_oom(self, *, oom: int, oom_kill: int, local_oom=0, local_oom_kill=0):
        """The egress slice's counters: ``memory.events`` and ``memory.events.local``."""
        directory = self.slice_dir(launch.EGRESS_SLICE)
        self._write(directory / "memory.events", _events(oom, oom_kill))
        self._write(
            directory / "memory.events.local", _events(local_oom, local_oom_kill)
        )

    def _slice_cpus(self, name: str, allowed: str) -> None:
        self._write(
            self.slice_dir(name) / "cpuset.cpus.effective",
            self.slice_cpus.get(name, allowed) + "\n",
        )

    # sandboxd ---------------------------------------------------------------------------------

    def _launch_sandboxd(self, unit: str) -> None:
        sandbox_id = unit[len("chutes-sandboxd@") : -len(".service")]
        self.launches[sandbox_id] = load_launch(
            sandbox_id,
            self.paths.creds_dir(sandbox_id),
            self.paths.etc_sandbox / "sandbox-api-client.crt",
            image_store_view=self.view_path,
            runtime_file=self.paths.oci_runtime_gvisor,
        )

    def _close_report(self, unit: str) -> None:
        """What sandboxd writes once its close outcome is signed."""
        sandbox_id = unit[len("chutes-sandboxd@") : -len(".service")]
        started = self.launches.get(sandbox_id)
        directory = self.paths.run_root / sandbox_id
        if self.silent_close or started is None or not directory.is_dir():
            return
        record = {
            "schema": ss.RECORD_SCHEMA_V4,
            "sandbox_id": sandbox_id,
            "session_sha256": ss.session_sha256(started.session),
            "seq": 9,
            "op": "close",
            "stage": "outcome",
        }
        signature = ss.sign_record(record, started.transcript_key)
        (directory / "close.json").write_bytes(
            ss.canonical({"record": record, "signature": signature})
        )
        self.close_reports.append(sandbox_id)

    async def run(self, argv, timeout=None, input=None):
        argv = list(argv)
        if argv[:2] == ["systemctl", "start"] and argv[2] == launch.MEMBER_UNIT:
            failed = self._failed(argv)
            self.calls.append(argv)
            if failed is not None:
                return failed
            await self._start_memberd()
            self.units[argv[2]] = "active"
            return CommandResult(0, "", "")
        if argv[:2] == ["systemctl", "start"] and argv[2].startswith(
            "chutes-sandboxd@"
        ):
            failed = self._failed(argv)
            if failed is None:
                self._launch_sandboxd(argv[2])
        if (
            argv[:2] == ["systemctl", "start"]
            and argv[2].endswith(".slice")
            and not self._failed(argv)
        ):
            self._start_slice(argv[2])
        if argv[:3] == ["systemctl", "show", "-pControlGroup"] and argv[-1].endswith(
            ".slice"
        ):
            self.calls.append(argv)
            group = self.slice_groups.get(
                argv[-1], "/" + slice_path(argv[-1]).as_posix()
            )
            return CommandResult(0, f"ControlGroup={group}\n", "")
        if (
            argv[:3] == ["systemctl", "set-property", "--runtime"]
            and argv[3].endswith(".slice")
            and not self._failed(argv)
        ):
            for item in argv[4:]:
                name, _, value = item.partition("=")
                if name == "AllowedCPUs":
                    self._slice_cpus(argv[3], value)
        if argv[:2] == ["systemctl", "stop"] and not self._failed(argv):
            unit = argv[-1]
            if unit == launch.MEMBER_UNIT:
                await self.stop_memberd()
            elif unit == "chutes-sandboxd@*.service":
                for name in [u for u in self.units if u.startswith("chutes-sandboxd@")]:
                    self.units[name] = "inactive"
                    self._close_report(name)
            elif unit.startswith("chutes-sandboxd@"):
                self._close_report(unit)
        return await super().run(argv, timeout, input)
