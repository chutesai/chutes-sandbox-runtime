"""Fakes for the sandbox agent-side tests: a temporary TD tree, a host-command runner that keeps
mount and namespace state, and a podman spawner whose inspect output follows the create argv.

The fake podman keeps a container's OCI spec where podman 5.7.0 does (READBACK-FIX, measured): a
create records it in the store's SQLite state database (``<root>/db.sql``, table
``ContainerConfig``: ``ID``, ``Name``, ``PodID``, ``JSON``, the JSON's ``id``, ``name``, ``runtime``
and ``spec``), and the bundle's ``config.json``
(``<root>/overlay-containers/<id>/userdata/config.json``, inspect's ``.OCIConfigPath``) is written
from that spec only when the container is initialized (``podman container init`` or ``start``):
until then inspect has no ``OCIConfigPath`` (``--format {{.OCIConfigPath}}`` renders it empty) and
no ``config.json`` exists. Inspect reads ``.Id``.

Nothing here runs a real command; the root-only and podman-only behaviour is the host and
real-TD suites'.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import sqlite3
from contextlib import closing
from datetime import datetime, timedelta, timezone
from decimal import Decimal
from pathlib import Path
from types import SimpleNamespace
from typing import Any

from chutes_sandbox.host import CommandResult, Host, HostPaths
from chutes_sandbox.network import EXPECTED_RULESET, NETNS_RUN_DIR, expected_ruleset
from chutes_sandbox_common import sandbox_session as ss
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

REPO = Path(__file__).resolve().parents[3]
FIXTURES = REPO / "tests" / "fixtures"
# The v1 start vectors carry the measured environment (mirror, platform endpoints, the client
# certificate); the registrations are the v3 vectors (a release per TEE); the payloads are
# start payload v3 (the v4 start vectors: the v3 payloads with the boundary, and the shared
# member's).
START = json.loads((FIXTURES / "sandbox_start_v1.json").read_text())
START_V3 = json.loads((FIXTURES / "sandbox_start_v3.json").read_text())
START_V4 = json.loads((FIXTURES / "sandbox_start_v4.json").read_text())
SESSION_V3 = json.loads((FIXTURES / "sandbox_session_v3.json").read_text())
# The fixtures' measured mirror (neutral).
MIRROR = START["mirror"]["endpoint"]
MEMBER_IP = "10.80.0.23"
# The measured api-endpoint.json of the fixtures (the v2 vectors' value).
API_ENDPOINT = {"address": "198.51.100.10", "port": 9443}
IMAGE_CONFIG = {
    "User": "app",
    "WorkingDir": "/srv/app",
    "Env": ["PATH=/usr/local/bin:/usr/bin:/bin", "LANG=C.UTF-8"],
}
# The isolated member shape per TEE the default fake TD is; the image's measured
# platform-shapes.json lists it with the TEE's shared shape.
SHAPES = {
    "tdx": {
        "machine_type": "c3-standard-4",
        "provider": "gcp",
        "tee_type": "tdx",
        "vcpus": 4,
    },
    "sev-snp": {
        "machine_type": "n2d-standard-4",
        "provider": "gcp",
        "tee_type": "sev-snp",
        "vcpus": 4,
    },
}
TEE_NODES = {"tdx": "tdx_guest", "sev-snp": "sev-guest"}
CLOCKSOURCES = {"tdx": "tsc", "sev-snp": "kvm-clock"}
# The scratch filesystem's f_blocks * f_frsize on the fixture member (the v3 vectors' value).
SCRATCH_TOTAL_BYTES = 107374182400
_BOOT_KEYS: dict = {}


def boot_material(kind: str = "rsa"):
    """A boot key and its self-signed certificate (setup-tls-certs.sh profile), cached."""
    if kind not in _BOOT_KEYS:
        key = (
            rsa.generate_private_key(public_exponent=65537, key_size=2048)
            if kind == "rsa"
            else ec.generate_private_key(ec.SECP256R1())
        )
        name = x509.Name(
            [x509.NameAttribute(NameOID.COMMON_NAME, "attestation-service")]
        )
        now = datetime.now(timezone.utc)
        cert = (
            x509.CertificateBuilder()
            .subject_name(name)
            .issuer_name(name)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(days=1))
            .not_valid_after(now + timedelta(days=30))
            .add_extension(
                x509.ExtendedKeyUsage(
                    [ExtendedKeyUsageOID.SERVER_AUTH, ExtendedKeyUsageOID.CLIENT_AUTH]
                ),
                critical=False,
            )
            .sign(key, hashes.SHA256())
        )
        _BOOT_KEYS[kind] = (key, cert)
    return _BOOT_KEYS[kind]


def v3_payload(name: str) -> dict:
    """A valid start payload v3 of the v4 start vectors (``console_tmpfs_tdx``, ...: the
    v3 vector of that name with the isolated boundary, or a shared member's)."""
    item = next(i for i in START_V4["payloads"]["valid"] if i["name"] == name)
    return json.loads(json.dumps(item["payload"]))


def payload(**overrides) -> dict:
    value = v3_payload("console_tmpfs_tdx")
    value.update(overrides)
    return value


class FakeProcess:
    def __init__(self, rc=0, stdout=b"", stderr=b"", hang=False):
        self.returncode = None
        self._rc = rc
        self._stdout = stdout
        self._stderr = stderr
        self._hang = hang
        self.killed = False
        self._done = asyncio.Event()

    async def communicate(self, input=None):
        if self._hang:
            await self._done.wait()
            return b"", b"killed"
        self.returncode = self._rc
        return self._stdout, self._stderr

    def kill(self):
        self.killed = True
        self.returncode = -9
        self._done.set()

    async def wait(self):
        if self._hang:
            await self._done.wait()
        return self.returncode


class FakeSlotCgroup:
    """The kernel's side of a sandbox cgroup whose container holds it at ``pids.max``, as
    files: ``cgroup.kill``, ``cgroup.events`` and, on the parent, ``pids.current``. The
    container's processes are in ``container`` (``libpod-<id>``) and conmon in ``helpers``.
    ``kernel`` (run as a task) kills what a ``1`` written to a ``cgroup.kill`` names: that
    cgroup's processes and those below it. ``at_limit``: the container's processes still hold
    the limit, so no new process can start threads in the cgroup."""

    PIDS_MAX = 2048

    def __init__(self, parent: Path):
        self.parent = parent
        self.container = parent / "libpod-c0ffee"
        self.helpers = parent / "helpers"
        self.groups = (parent, self.container, self.helpers, parent / "pull")
        self.alive = {self.container, self.helpers}
        self.killed: list[Path] = []
        for group in self.groups:
            group.mkdir(parents=True, exist_ok=True)
            (group / "cgroup.kill").write_text("")
        self._write()

    @property
    def at_limit(self) -> bool:
        return self.container in self.alive

    def _write(self) -> None:
        for group in self.groups:
            if not group.is_dir():
                continue
            populated = any(
                group == live or group in live.parents for live in self.alive
            )
            (group / "cgroup.events").write_text(
                f"populated {int(populated)}\nfrozen 0\n"
            )
        if self.parent.is_dir():
            current = self.PIDS_MAX if self.at_limit else len(self.alive)
            (self.parent / "pids.current").write_text(f"{current}\n")

    def settle(self) -> None:
        for group in self.groups:
            try:
                if (group / "cgroup.kill").read_text() != "1":
                    continue
                (group / "cgroup.kill").write_text("")
            except OSError:
                continue
            self.killed.append(group)
            self.alive = {
                live
                for live in self.alive
                if live != group and group not in live.parents
            }
        self._write()

    async def kernel(self) -> None:
        while True:
            self.settle()
            await asyncio.sleep(0.002)


# The linux.seccomp the fake podman writes into every container's OCI config.
OCI_SECCOMP = {
    "defaultAction": "SCMP_ACT_ERRNO",
    "defaultErrnoRet": 38,
    "syscalls": [{"action": "SCMP_ACT_ALLOW", "names": ["read", "write"]}],
}


class FakeTD:
    """A sandbox TD in a temporary directory."""

    def __init__(self, tmp_path: Path, *, boot_kind: str = "rsa", tee: str = "tdx"):
        root = tmp_path / "td"
        self.root = root
        self.tee = tee
        self.paths = HostPaths(
            agent_run=root / "run/chutes-agent",
            registration=root / "run/chutes-agent/model-a-registration.json",
            state_dir=root / "run/chutes-agent/sandbox",
            run_root=root / "run/chutes-sandbox",
            scratch_root=root / "var/lib/containers/sbx",
            cgroup_root=root / "sys/fs/cgroup",
            netns_dir=root / "run/netns",
            etc_sandbox=root / "etc/chutes-sandbox",
            certs_d=root / "etc/containers/certs.d",
            boot_cert=root / "etc/attestation-service/certs/server.crt",
            boot_key=root / "etc/attestation-service/certs/server.key",
            seccomp=root / "etc/chutes-agent/workload-seccomp.json",
            meminfo=root / "proc/meminfo",
            proc_root=root / "proc",
            mountinfo=root / "proc/self/mountinfo",
            sys_root=root / "sys",
            dev_root=root / "dev",
            userns_clone=root / "proc/sys/kernel/unprivileged_userns_clone",
            core_pattern=root / "proc/sys/kernel/core_pattern",
            suid_dumpable=root / "proc/sys/fs/suid_dumpable",
            sysctl_vm=root / "proc/sys/vm",
            oci_runtime_gvisor=root / "etc/chutes-sandbox/oci-runtime-gvisor.json",
            gvisor_helper_dir=root / "etc/chutes-sandbox/bin",
            seccomp_gvisor=root / "etc/chutes-sandbox/workload-seccomp-gvisor.json",
            install_root=root / "opt/chutes-sandbox",
            systemd_run=root / "run/systemd/system",
        )
        self.calls: list[list[str]] = []
        self.podman_calls: list[list[str]] = []
        self.podman_children: list[str] = []
        self.failures: dict[str, tuple[int, str]] = {}
        self.hangs: set[str] = set()
        self.mounts: list[str] = []
        self.netns: set[str] = set()
        self.units: dict[str, str] = {}
        self.pull_digest: str | None = None
        self.pull_platform = ("linux", "amd64")
        self.inspect_overrides: dict = {}
        self.ruleset: Any = None
        self.loaded_tables: list[str] = []
        # systemctl set-property --runtime: unit -> {property: value}
        self.properties: dict[str, dict[str, str]] = {}
        # A started sandboxd unit's main process and its own sets (CapEff and CapPrm, its
        # inheritable and ambient sets empty): it dropped CAP_SYS_RESOURCE, unless a test says
        # otherwise; its bounding set keeps it.
        self.sandboxd_caps = 0x000001FFFEFFFFFF
        self._next_main_pid = 4000
        self.main_pids: dict[str, str] = {}
        self.image_config: dict = dict(IMAGE_CONFIG)
        # The linux.seccomp of the OCI spec a create records (read back for a gVisor container from
        # the store's state database), and spec overrides by key.
        self.oci_seccomp: dict = dict(OCI_SECCOMP)
        self.oci_overrides: dict = {}
        # container name -> {"id", "root", "config"}: its state record's store and the
        # config.json an init wrote (None until then); the ids are serial.
        self.containers: dict[str, dict] = {}
        self._container_serial = 0
        # Paths the image's lowest layer has (name -> "file", "dir" or a symlink's target), read
        # back through the container's GraphDriver layers.
        self.image_paths: dict[str, str] = {}
        self.cpus = 4
        self.boot_key, self.boot_cert = boot_material(boot_kind)
        self._build()
        self.host = Host(
            paths=self.paths,
            runner=self.run,
            podman_spawner=self.spawn,
            cpu_count=lambda: self.cpus,
            rmdir=self._cgroup_rmdir,
            statvfs=self._statvfs,
        )

    # the tree ---------------------------------------------------------------------------------

    def _write(self, path: Path, data: bytes | str, mode: int = 0o644) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data.encode() if isinstance(data, str) else data)
        os.chmod(path, mode)

    def _build(self) -> None:
        p = self.paths
        etc = p.etc_sandbox
        self._write(
            etc / "mirror.json",
            json.dumps({"endpoint": MIRROR, "repository_prefix": "sandbox/"}),
        )
        self._write(
            etc / "platform-endpoints.json", ss.canonical(START["platform_endpoints"])
        )
        self._write(
            etc / "dns-upstreams.json",
            ss.canonical(
                [
                    {
                        "address": "1.1.1.1",
                        "port": 853,
                        "server_name": "cloudflare-dns.com",
                    },
                    {"address": "8.8.8.8", "port": 853, "server_name": "dns.google"},
                ]
            ),
        )
        self._write(etc / "ca-bundle.pem", "fixture ca bundle\n")
        self._write(etc / "sandbox-api-client.crt", START["client_certificate_pem"])
        self._write(
            etc / "egress-manifest.json",
            ss.canonical([{"path": "x", "sha256": "0" * 64}]),
        )
        self._write(etc / "api-endpoint.json", ss.canonical(API_ENDPOINT))
        self._write(
            etc / "platform-shapes.json",
            ss.canonical(START_V4["platform_shapes"][self.tee]),
        )
        self._write(p.dev_root / TEE_NODES[self.tee], b"")
        self._write(
            p.sys_root / "devices/system/clocksource/clocksource0/current_clocksource",
            CLOCKSOURCES[self.tee] + "\n",
        )
        self._write(etc / "sbx_egress.nft", "table inet sbx_egress {}\n")
        self._write(etc / "sbx_egress_runner.nft", "table inet sbx_egress {}\n")
        self._write(p.certs_d / MIRROR / "ca.crt", "fixture validator CA\n")
        self._write(
            p.registration,
            json.dumps(
                {
                    "server_id": START_V3["registrations"][self.tee]["server_id"],
                    "attested_spki_sha256": "0" * 64,
                    "enrollment_generation": START_V3["registrations"][self.tee][
                        "enrollment_generation"
                    ],
                    "registration_response": {
                        "measurement_name": START_V3["registrations"][self.tee][
                            "measurement_name"
                        ]
                    },
                }
            ),
            0o600,
        )
        cg = p.cgroup_root
        self._write(
            cg / "cgroup.controllers", "cpuset cpu io memory hugetlb pids rdma misc\n"
        )
        self._write(cg / "cgroup.subtree_control", "")
        self._write(cg / "cpuset.mems.effective", "0\n")
        self._write(
            p.meminfo, f"MemTotal:       {16 * 1024 * 1024} kB\nMemFree: 1 kB\n"
        )
        self._write(p.seccomp, '{"defaultAction": "SCMP_ACT_ERRNO"}\n')
        self._write(p.userns_clone, "0\n")  # the role's sysctl drop-in
        # The security role's no-core-dump sysctls, re-applied after apport.
        self._write(p.core_pattern, "|/bin/false\n")
        self._write(p.suid_dumpable, "0\n")
        # The kernel's dirty page defaults, which a shared member's claim replaces.
        for name, value in (
            ("dirty_bytes", "0"),
            ("dirty_background_bytes", "0"),
            ("dirty_ratio", "20"),
            ("dirty_background_ratio", "10"),
        ):
            self._write(p.sysctl_vm / name, value + "\n")
        (p.sys_root / "bus/pci/devices").mkdir(parents=True, exist_ok=True)
        self._write(
            p.boot_cert, self.boot_cert.public_bytes(serialization.Encoding.PEM)
        )
        self._write(
            p.boot_key,
            self.boot_key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            ),
            0o600,
        )
        p.run_root.mkdir(parents=True, exist_ok=True)
        # The encrypted scratch is a fresh filesystem each boot: its mount point exists,
        # the sandbox parent (sbx) does not (prepare_storage creates it).
        p.scratch_root.parent.mkdir(parents=True, exist_ok=True)
        self.mounts = [
            "22 1 0:21 / / rw,relatime - ext4 /dev/mapper/root ro",
            "30 22 0:25 / /run rw,nosuid - tmpfs tmpfs rw,size=1638400k,mode=755",
            f"40 22 253:5 / {self.root}/var/lib/containers rw,nosuid,nodev - ext4 "
            "/dev/mapper/chutes-scratch rw",
        ]
        self._write_mounts()

    def _write_mounts(self) -> None:
        self._write(self.paths.mountinfo, "\n".join(self.mounts) + "\n")

    def _statvfs(self, path: Path):
        """The encrypted scratch's size (``SCRATCH_TOTAL_BYTES``) at its mount point."""
        assert path == self.paths.scratch_root.parent, path
        return SimpleNamespace(f_blocks=SCRATCH_TOTAL_BYTES // 4096, f_frsize=4096)

    @staticmethod
    def _cgroup_rmdir(path: Path) -> None:
        """cgroupfs semantics: an empty cgroup goes with its interface files."""
        if any(child.is_dir() for child in path.iterdir()):
            raise OSError(39, "Directory not empty", str(path))
        for child in path.iterdir():
            child.unlink()
        path.rmdir()

    # host commands ----------------------------------------------------------------------------

    def fail(self, prefix: str, rc: int = 1, stderr: str = "failed") -> None:
        self.failures[prefix] = (rc, stderr)

    def _failed(self, argv) -> CommandResult | None:
        line = " ".join(argv)
        for prefix, (rc, stderr) in self.failures.items():
            if line.startswith(prefix):
                return CommandResult(rc, "", stderr)
        return None

    async def run(self, argv, timeout=None, input=None) -> CommandResult:
        argv = list(argv)
        self.calls.append(argv)
        line = " ".join(argv)
        for prefix in self.hangs:
            if line.startswith(prefix):
                await asyncio.Event().wait()
        failed = self._failed(argv)
        if failed is not None:
            return failed
        if argv[:3] == ["mount", "-t", "tmpfs"]:
            size = argv[4].split(",")[0].split("=")[1]
            kib = int(size) // 1024
            self.mounts.append(
                f"50 30 0:40 / {argv[-1]} rw,nosuid,nodev - tmpfs tmpfs rw,size={kib}k,mode=700"
            )
            self._write_mounts()
        elif argv[:3] == ["ip", "netns", "add"]:
            self.netns.add(argv[3])
            self._write(self.paths.netns_dir / argv[3], b"")
        elif argv[:3] == ["ip", "netns", "delete"]:
            self.netns.discard(argv[3])
            try:
                (self.paths.netns_dir / argv[3]).unlink()
            except FileNotFoundError:
                pass
        elif argv[:3] == ["systemctl", "set-property", "--runtime"]:
            unit = self.properties.setdefault(argv[3], {})
            # systemd keeps each property as a runtime drop-in of the unit
            dropins = self.paths.systemd_run.parent / "system.control" / f"{argv[3]}.d"
            for item in argv[4:]:
                name, _, value = item.partition("=")
                unit[name] = value
                self._write(dropins / f"50-{name}.conf", f"[Service]\n{item}\n")
        elif argv[:2] == ["systemctl", "show"]:
            unit = dict(self.properties.get(argv[-1], {}))
            if argv[-1] in self.main_pids:
                unit["MainPID"] = self.main_pids[argv[-1]]
            names = [item[2:] for item in argv[2:-1] if item.startswith("-p")]
            return CommandResult(
                0, "".join(f"{name}={unit.get(name, '')}\n" for name in names), ""
            )
        elif argv[:2] == ["ip", "-j"] and argv[2:4] == ["route", "get"]:
            return CommandResult(
                0, json.dumps([{"dst": argv[4], "prefsrc": MEMBER_IP}]), ""
            )
        elif argv[:1] == ["nsenter"]:
            return self._nsenter(argv)
        elif argv[:2] == ["systemctl", "start"]:
            self.units[argv[2]] = "active"
            if argv[2].startswith(("chutes-sandboxd@", "chutes-sandboxd-warm@")):
                self._sandboxd_process(argv[2])
        elif argv[:2] == ["systemctl", "stop"]:
            # one unit or several (``stop --no-block u1 u2 ...``): every unit named stops
            for unit in [item for item in argv[2:] if not item.startswith("-")]:
                self.units[unit] = "inactive"
        elif argv[:2] == ["systemctl", "is-active"]:
            return CommandResult(0, self.units.get(argv[2], "inactive") + "\n", "")
        return CommandResult(0, "", "")

    def _sandboxd_process(self, unit: str) -> None:
        """A started sandboxd unit's main process: its ``MainPID`` and ``/proc/<pid>/status``."""
        self._next_main_pid += 1
        pid = str(self._next_main_pid)
        self.main_pids[unit] = pid
        self._write(
            self.paths.proc_root / pid / "status",
            "Name:\tpython3\nCapInh:\t0000000000000000\n"
            f"CapPrm:\t{self.sandboxd_caps:016x}\nCapEff:\t{self.sandboxd_caps:016x}\n"
            "CapBnd:\t000001ffffffffff\nCapAmb:\t0000000000000000\n",
        )

    def _ip_json(self, argv) -> str:
        if "link" in argv:
            return json.dumps(
                [{"ifname": "lo", "flags": ["LOOPBACK", "UP", "LOWER_UP"]}]
            )
        if "addr" in argv:
            # Lo with 127.0.0.1/8 and ::1/128 (iproute2 6.19's ``ip -j addr show``)
            return json.dumps(
                [
                    {
                        "ifname": "lo",
                        "flags": ["LOOPBACK", "UP", "LOWER_UP"],
                        "addr_info": [
                            {
                                "family": "inet",
                                "local": "127.0.0.1",
                                "prefixlen": 8,
                                "scope": "host",
                                "label": "lo",
                            },
                            {
                                "family": "inet6",
                                "local": "::1",
                                "prefixlen": 128,
                                "scope": "host",
                                "protocol": "kernel_lo",
                            },
                        ],
                    }
                ]
            )
        if "-6" in argv:
            return json.dumps(
                [
                    {
                        "type": "local",
                        "dst": "::1",
                        "dev": "lo",
                        "table": "local",
                        "protocol": "kernel",
                        "metric": 0,
                        "flags": [],
                        "pref": "medium",
                    }
                ]
            )
        return json.dumps(
            [
                {
                    "type": "local",
                    "dst": "default",
                    "dev": "lo",
                    "table": "local",
                    "scope": "host",
                },
                {"type": "local", "dst": "127.0.0.0/8", "dev": "lo", "table": "local"},
                {"type": "local", "dst": "127.0.0.1", "dev": "lo", "table": "local"},
                {
                    "type": "broadcast",
                    "dst": "127.255.255.255",
                    "dev": "lo",
                    "table": "local",
                },
            ]
        )

    def _nsenter(self, argv) -> CommandResult:
        """``nsenter --net=/run/netns/<name> -- argv`` (``network.in_namespace``): ``argv`` in a
        namespace ``ip netns add`` made, else nsenter's own failure, as the real one opens the
        file before it runs anything."""
        if len(argv) < 4 or not argv[1].startswith("--net=") or argv[2] != "--":
            return CommandResult(1, "", f"nsenter: unexpected arguments {argv[1:3]}")
        path = argv[1][len("--net=") :]
        name = path.rsplit("/", 1)[-1]
        if path != f"{NETNS_RUN_DIR}/{name}" or name not in self.netns:
            return CommandResult(
                1, "", f"nsenter: cannot open {path}: No such file or directory"
            )
        return self._in_netns(argv[3:])

    def _in_netns(self, argv) -> CommandResult:
        if argv[:2] == ["sysctl", "-n"]:
            from chutes_sandbox.network import SYSCTLS

            # one value per line, in the order the keys are given (procps sysctl)
            return CommandResult(
                0, "".join(SYSCTLS[key] + "\n" for key in argv[2:]), ""
            )
        if argv[:1] == ["ip"] and "-j" in argv:
            return CommandResult(0, self._ip_json(argv), "")
        if argv[:2] == ["nft", "-f"]:
            self.loaded_tables.append(argv[2])
        if argv[:2] == ["nft", "-j"]:
            ruleset = self.ruleset
            if ruleset is None:
                items = [{"metainfo": {"version": "1.1.3"}}]
                runner = bool(self.loaded_tables) and self.loaded_tables[-1].endswith(
                    "sbx_egress_runner.nft"
                )
                rules = expected_ruleset(API_ENDPOINT) if runner else EXPECTED_RULESET
                for index, item in enumerate(rules):
                    item = json.loads(json.dumps(item))
                    for value in item.values():
                        value["handle"] = index + 1
                    items.append(item)
                ruleset = {"nftables": items}
            return CommandResult(0, json.dumps(ruleset), "")
        return CommandResult(0, "", "")

    # podman -----------------------------------------------------------------------------------

    async def spawn(
        self,
        *argv,
        stdin=None,
        stdout=None,
        stderr=None,
        env=None,
        preexec_fn=None,
        start_new_session=False,
    ):
        argv = list(argv)
        self.podman_calls.append(argv)
        assert env is not None and "REGISTRY_AUTH_FILE" not in env
        if preexec_fn is not None:
            preexec_fn()  # writes this pid into the fake cgroup leaf
            for child in ("pull", "helpers"):
                procs = self.paths.cgroup_root / "chutes-sandboxes"
                for path in procs.glob(f"*/{child}/cgroup.procs"):
                    if path.read_text() == str(os.getpid()):
                        self.podman_children.append(child)
                        path.write_text("")
        command = [a for a in argv[1:] if not a.startswith("--")][:2]
        line = " ".join(argv)
        for prefix in self.hangs:
            if prefix in line:
                return FakeProcess(hang=True)
        for prefix, (rc, stderr_text) in self.failures.items():
            if prefix.startswith("podman") and prefix[len("podman ") :] in line:
                return FakeProcess(rc=rc, stderr=stderr_text.encode())
        if command[:1] == ["pull"]:
            return FakeProcess()
        if command == ["image", "inspect"]:
            digest = self.pull_digest or argv[-1].rsplit("@", 1)[1]
            return FakeProcess(
                stdout=json.dumps(
                    [
                        {
                            "Digest": digest,
                            "Os": self.pull_platform[0],
                            "Architecture": self.pull_platform[1],
                            "Config": self.image_config,
                        }
                    ]
                ).encode()
            )
        if command[:1] == ["create"]:
            self.created = argv
            self.record_create(argv)
            return FakeProcess()
        if command == ["container", "inspect"]:
            return FakeProcess(stdout=json.dumps([self._inspect()]).encode())
        if command[:1] == ["start"] or command == ["container", "init"]:
            words = [a for a in argv[1:] if not a.startswith("--")]
            self.initialize(words[-1])
        return FakeProcess()

    # podman's state (the module docstring) ----------------------------------------------------

    def created_spec_of(self, argv) -> dict:
        """The OCI spec a create of ``argv`` records: podman's ``/dev`` tmpfs, each
        ``--mount=type=tmpfs`` (read-only, ``notmpcopyup``: the masks' form), the fake's
        ``linux.seccomp``, then ``oci_overrides``."""
        tmpfs = []
        for item in argv:
            if item.startswith("--mount="):
                parts = item[len("--mount=") :].split(",")
                options = dict(part.split("=", 1) for part in parts if "=" in part)
                if options.get("type") == "tmpfs":
                    tmpfs.append(options["destination"])
        spec = {
            "mounts": [
                {"destination": "/dev", "options": ["nosuid"], "type": "tmpfs"},
                *(
                    {
                        "destination": destination,
                        "options": ["ro", "rprivate", "nosuid", "nodev"],
                        "source": "tmpfs",
                        "type": "tmpfs",
                    }
                    for destination in tmpfs
                ),
            ],
            "linux": {"seccomp": self.oci_seccomp},
        }
        # podman writes process.oomScoreAdj only for a create that set --oom-score-adj
        oom = [a for a in argv if a.startswith("--oom-score-adj=")]
        if oom:
            spec["process"] = {"oomScoreAdj": int(oom[-1].split("=", 1)[1])}
        spec.update(self.oci_overrides)
        return spec

    def record_create(self, argv) -> None:
        """A create's state record in ``<root>/db.sql`` (a create of a name the store already
        holds replaces it: the fake's tests create again where podman would refuse). A create
        without a store or a name (a test of podman's flags alone) records nothing."""
        root = next((a.split("=", 1)[1] for a in argv if a.startswith("--root=")), None)
        name = next((a.split("=", 1)[1] for a in argv if a.startswith("--name=")), None)
        if root is None or name is None:
            return
        root = Path(root)
        self._container_serial += 1
        container_id = hashlib.sha256(
            f"{root}/{name}/{self._container_serial}".encode()
        ).hexdigest()
        record = {
            "id": container_id,
            "name": name,
            "runtime": "runsc" if "--runtime=runsc" in argv else "runc",
            "spec": self.created_spec_of(argv),
        }
        root.mkdir(parents=True, exist_ok=True)
        with closing(sqlite3.connect(root / "db.sql")) as connection, connection:
            connection.execute(
                "CREATE TABLE IF NOT EXISTS ContainerConfig (ID TEXT PRIMARY KEY NOT NULL, "
                "Name TEXT UNIQUE NOT NULL, PodID TEXT, JSON TEXT NOT NULL)"
            )
            connection.execute("DELETE FROM ContainerConfig WHERE Name = ?", (name,))
            connection.execute(
                "INSERT INTO ContainerConfig VALUES (?, ?, NULL, ?)",
                (container_id, name, json.dumps(record)),
            )
        self.containers[name] = {"id": container_id, "root": root, "config": None}

    def initialize(self, name: str) -> None:
        """``podman container init`` (or ``start``): the bundle's config.json, written from the
        spec the state record holds."""
        container = self.containers.get(name)
        if container is None:
            return
        with closing(
            sqlite3.connect(container["root"] / "db.sql")
        ) as connection, connection:
            row = connection.execute(
                "SELECT JSON FROM ContainerConfig WHERE ID = ?", (container["id"],)
            ).fetchone()
        if row is None:
            return
        config = (
            container["root"] / "overlay-containers" / container["id"] / "userdata"
        ) / "config.json"
        config.parent.mkdir(parents=True, exist_ok=True)
        config.write_text(json.dumps(json.loads(row[0])["spec"]))
        container["config"] = config

    def renamed_container(self, old: str, new: str) -> None:
        """``podman rename``: the state record's name follows."""
        container = self.containers.pop(old, None)
        if container is None:
            return
        self.containers[new] = container
        with closing(
            sqlite3.connect(container["root"] / "db.sql")
        ) as connection, connection:
            (raw,) = connection.execute(
                "SELECT JSON FROM ContainerConfig WHERE ID = ?", (container["id"],)
            ).fetchone()
            record = {**json.loads(raw), "name": new}
            connection.execute(
                "UPDATE ContainerConfig SET Name = ?, JSON = ? WHERE ID = ?",
                (new, json.dumps(record), container["id"]),
            )

    def removed_container(self, name: str) -> None:
        """``podman rm``: the state record goes."""
        container = self.containers.pop(name, None)
        if container is None or not (container["root"] / "db.sql").is_file():
            return
        with closing(
            sqlite3.connect(container["root"] / "db.sql")
        ) as connection, connection:
            connection.execute(
                "DELETE FROM ContainerConfig WHERE ID = ?", (container["id"],)
            )

    def _inspect(self) -> dict:
        argv = self.created
        flags = {}
        env = {}
        binds = []
        ulimits = []
        security = []
        for item in argv:
            if item.startswith("--ulimit="):
                # podman 5.7 reads --ulimit=core=0:-1 back as {"Name": "RLIMIT_CORE", "Soft": 0,
                # "Hard": -1}, and lists no rlimit a create did not set (the captures read []
                # without one)
                name, _, limits = item[len("--ulimit=") :].partition("=")
                soft, _, hard = limits.partition(":")
                ulimits.append(
                    {
                        "Name": f"RLIMIT_{name.upper()}",
                        "Soft": int(soft),
                        "Hard": int(hard),
                    }
                )
            elif item.startswith("--env="):
                name, _, value = item[len("--env=") :].partition("=")
                env[name] = value
            elif item.startswith("--mount="):
                parts = item[len("--mount=") :].split(",")
                options = dict(part.split("=", 1) for part in parts if "=" in part)
                if options["type"] == "tmpfs":
                    # podman lists binds only in Mounts; a tmpfs mask is in the OCI spec
                    continue
                binds.append(
                    {
                        "Type": options["type"],
                        "Source": options["source"],
                        "Destination": options["destination"],
                        "RW": options.get("ro") != "true",
                    }
                )
            elif item.startswith("--security-opt="):
                value = item[len("--security-opt=") :]
                if not value.startswith("mask="):
                    security.append(value)
            elif item.startswith("--") and "=" in item:
                key, _, value = item[2:].partition("=")
                flags.setdefault(key, value)
        image_env = {}
        if "--unsetenv-all" not in argv:  # podman drops the image's env too
            for entry in self.image_config.get("Env") or []:
                if "=" in entry:
                    name, _, value = entry.partition("=")
                    image_env[name] = value
        merged = {"HOSTNAME": "sandbox", "container": "podman", **image_env, **env}
        sandbox_id = flags["name"][len("sbx-") :]
        runtime = "runsc" if "--runtime=runsc" in argv else "runc"
        container = self.containers.get(flags["name"]) or {}
        entry_index = next(
            index for index, item in enumerate(argv) if item.startswith("--entrypoint=")
        )
        reference = argv[entry_index + 1]
        command = [flags["entrypoint"], *argv[entry_index + 2 :]]
        # podman 5.7.0 reads --init back as HostConfig.Init true, Path /run/podman-init and Args
        # ["--", <entrypoint>, <cmd>...], the init's bind in no Mounts; without it Path is the
        # entrypoint, Args the command and HostConfig has no Init (measured)
        init = "--init" in argv[:entry_index]
        layers = self.root / "layers" / flags["name"]
        for layer in ("l1", "l2", "upper"):
            (layers / layer).mkdir(parents=True, exist_ok=True)
        for name, kind in self.image_paths.items():
            target = layers / "l1" / name
            if not os.path.lexists(target):
                if kind == "dir":
                    target.mkdir(parents=True)
                elif kind == "file":
                    target.write_text("image")
                else:
                    target.symlink_to(kind)
        document = {
            "Id": container.get("id", ""),
            "Name": flags["name"],
            "OCIRuntime": runtime,
            # podman 5.7.0 lists OCIConfigPath only once init has written the bundle's config.json
            **(
                {"OCIConfigPath": str(container["config"])}
                if container.get("config")
                else {}
            ),
            # podman's overlay layers of a created container (podman 5: LowerDir colon-separated)
            "GraphDriver": {
                "Name": "overlay",
                "Data": {
                    "LowerDir": f"{layers / 'l2'}:{layers / 'l1'}",
                    "UpperDir": str(layers / "upper"),
                    "WorkDir": str(layers / "work"),
                },
            },
            "ImageDigest": reference.rsplit("@", 1)[1],
            "Path": "/run/podman-init" if init else command[0],
            "Args": ["--", *command] if init else command[1:],
            "EffectiveCaps": (
                sorted("CAP_" + cap for cap in flags["cap-add"].split(","))
                if "cap-add" in flags
                else []
            ),
            "Config": {
                "Hostname": flags["hostname"],
                "User": flags.get("user", self.image_config.get("User") or ""),
                "WorkingDir": flags.get(
                    "workdir", self.image_config.get("WorkingDir") or "/"
                ),
                "Env": [f"{k}={v}" for k, v in merged.items()],
                "Entrypoint": [flags["entrypoint"]],
                "Cmd": argv[entry_index + 2 :],
                # podman 5.7 reads --no-healthcheck back as Test NONE
                **(
                    {"Healthcheck": {"Test": ["NONE"]}}
                    if "--no-healthcheck" in argv
                    else {}
                ),
            },
            "HostConfig": {
                "NetworkMode": flags["network"],
                "CgroupParent": flags["cgroup-parent"],
                "Privileged": False,
                **({"Init": True} if init else {}),
                # podman 5 reads the default device set back as an empty list (the posture
                # captures)
                "Devices": [],
                "Ulimits": ulimits,
                "ReadonlyRootfs": "--read-only" in argv,
                # podman 5 reads --log-driver back as LogConfig.Type; unset, the image-wide
                # containers.conf default (k8s-file), whose ctr.log is in the store
                "LogConfig": (
                    {"Type": flags["log-driver"], "Path": "", "Size": "0B"}
                    if "log-driver" in flags
                    else {
                        "Type": "k8s-file",
                        "Path": f"/store/{flags['name']}/userdata/ctr.log",
                        "Size": "0B",
                    }
                ),
                **(
                    {"Tmpfs": dict([flags["tmpfs"].split(":", 1)])}
                    if "tmpfs" in flags
                    else {}
                ),
                "Memory": int(flags["memory"]),
                "MemorySwap": int(flags["memory-swap"]),
                "CpusetCpus": flags["cpuset-cpus"],
                "PidsLimit": int(flags["pids-limit"]),
                # podman 5 reads the spec's process.oomScoreAdj back, 0 when the create set none
                "OomScoreAdj": int(flags.get("oom-score-adj", "0")),
                "NanoCpus": int(Decimal(flags["cpus"]) * 1_000_000_000),
                "SecurityOpt": security
                or [
                    "no-new-privileges",
                    "seccomp=/etc/chutes-agent/workload-seccomp.json",
                ],
                "IDMappings": {
                    "UidMap": [flags["uidmap"]],
                    "GidMap": [flags["gidmap"]],
                },
            },
            "Mounts": binds,
        }
        assert sandbox_id
        for path, value in self.inspect_overrides.items():
            target = document
            *parents, last = path.split(".")
            for parent in parents:
                target = target[parent]
            target[last] = value
        return document
