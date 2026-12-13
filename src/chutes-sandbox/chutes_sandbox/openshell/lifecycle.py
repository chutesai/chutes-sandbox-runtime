"""The variant's start and teardown.

At the start (the agent's ``start_sandbox``, after the storage, the pull and the netns, in place
of the standard container's create and read-back):

1. the TD's checks: the installed binaries are the pin's (``release.check_installed``), no
   name-service source can leave the TD (``nss.check``), and the measured platform
   endpoint names include NVIDIA's telemetry names (the fence denies them under every rule);
2. the policy compiled authoritatively (``openshell_policy.compile_policy``) and its fence derived
   against the measured platform endpoints; the start's egress plan must equal that fence, byte
   for byte, and sandbox-api's block must name what the TD computed (the two
   compilers never differ): the received and compiled digests, the fence ``{derivation,
   plan_sha256}``, telemetry names the TD's fence denies, and for a hosted agent sandbox (role
   ``agent``, compiled with ``hosted=True``) the relay of the plan v2 with the runner issuer whose
   certificate is the block's PEM (its SPKI the relay's ``issuer_spki_sha256``); else
   ``sandbox_start_failed`` (reason ``openshell_policy``, or ``openshell_telemetry`` for a name
   the TD does not deny);
3. the image's two measured OpenShell archives loaded into a fresh OpenShell image store of the
   sandbox (``load_images``: both archives held to the image record before podman reads either,
   then the store holds exactly the record's two image ids under their references;
   ``openshell_release`` otherwise, ``openshell_unavailable`` for a store that cannot be made or
   a failed load); the
   configuration files (``configs.render``: that store and the sandbox's own store as the
   service's read-only additional image stores), the gateway's certificates and the CLI's client
   files, the compiled policy and each profile written under the sandbox's ``/run`` directory,
   and a hosted agent's relay CA bundle (the gateway's ``additional_ca_bundle``); every CLI
   process runs as the CLI's own user (``layout.CLI_USER``), which may traverse the base
   directory (group, execute only), owns its home (``cli_home``, 0700, given to it once the
   start wrote it; root writes nothing there afterwards) and reads the policy inputs
   (``policy_dir``, root's, group-readable), and reaches no other entry of the base;
4. the gateway's per-sandbox drop-in (``XDG_DATA_HOME`` on the sandbox's own store, where the
   Podman driver caches the runtime binary it bind-mounts into the workload), the telemetry
   check on the gateway unit's environment, the Podman service started in the egress netns, the
   gateway started there (``Type=exec``), the telemetry and data-directory checks on its
   process, and a bounded wait until it accepts on its port (``wait_for_gateway``);
5. OCSF JSON on and the advisor off, the profiles imported, the sandbox created with an inert
   command and waited for Ready;
6. the runtime qualification (``capability-probe`` in a probe container with the workload's
   posture), the reference seccomp conversion and the read-back of both containers; the loaded
   base policy's gateway version and hash and the supervisor's own hash (its 5019 event).

It returns the session's ``openshell`` block and ``posture`` and what sandboxd needs later (the
container ids, the probe report). ``teardown`` stops and removes all of it, best effort per step,
the OpenShell image store last (``remove_image_store``; sandboxd's close removes it the same way).
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import os
import re
import shutil
import stat
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Awaitable, Callable, Mapping, Sequence

from chutes_sandbox_common import openshell_policy as op
from chutes_sandbox_common import sandbox_session as ss
from chutes_sandboxd.podman import TEMP_DIRECTORY

from ..errors import ReadbackMismatch, SessionFailed
from ..resources import CPUSET
from . import capture, configs, gateway, images
from . import layout as layout_module
from . import nss, readback, release, telemetry
from .layout import Layout

PROBE_SECONDS = 60
READY_SECONDS = 120
SOCKET_SECONDS = 30
# The gateway's listener, polled inside the egress netns after its start.
GATEWAY_READY_SECONDS = 30
GATEWAY_POLL_SECONDS = 0.2
# The gateway's per-sandbox drop-in (``Environment=XDG_DATA_HOME=``), under
# ``/run/systemd/system`` like sandboxd's runner drop-in (``launch.install_runner_dropin``).
SYSTEMD_RUN = Path("/run/systemd/system")
GATEWAY_DROPIN = "50-chutes-openshell-data.conf"
GATEWAY_DATA_NAME = "xdg-data"
_PLAIN_PATH = re.compile(r"/[A-Za-z0-9._/-]+")
LOAD_EVENT_SECONDS = 30
IMAGE_LOAD_SECONDS = 300
IMAGE_LIST_SECONDS = 60

logger = logging.getLogger("chutes_sandbox.openshell")


class VariantFailed(SessionFailed):
    """``sandbox_start_failed`` with the variant's reason (``openshell_policy``,
    ``openshell_telemetry``, ``openshell_metadata_source``, ``openshell_release``,
    ``openshell_unavailable``)."""

    def __init__(self, reason: str, message: str):
        super().__init__(f"{reason}: {message}")
        # Not ``reason``: a start ack names a reason for ``slot_unavailable`` only; the variant's
        # reason leads the failure's message instead.
        self.variant_reason = reason


Systemctl = Callable[..., Awaitable[str]]


@dataclass
class VariantInputs:
    sandbox_id: str
    key: str
    role: str
    policy: bytes
    providers: Sequence[Mapping[str, Any]]
    plan: Mapping[str, Any]
    platform: Mapping[str, Any]
    runtime: Mapping[str, Any]
    image_reference: str
    manifest_digest: str
    # The task image's WorkingDir as the pulled image's config names it ("" for none): the
    # read-back's workspace rule (``readback.workspace_root``).
    image_working_dir: str
    env: Mapping[str, str]
    mask_args: Sequence[str]
    graphroot: Path
    runroot: Path
    tmpdir: Path
    own_store_root: Path
    seccomp_path: Path
    seccomp_sha256: str
    # sandbox-api's block (start payload v4), held to what the TD computes (``compile_for_start``).
    base_policy_sha256: str
    compiled_policy_sha256: str
    fence: Mapping[str, Any]
    telemetry_denied_names: Sequence[str]
    # A hosted agent's ``{address, issuer_spki_sha256, name, port}``, its runner's relay root
    # (PEM) and the admitted runner session with its signature (``{session, signature}``);
    # None all three for a direct sandbox. ``run_id``: the sandbox's own run.
    relay: Mapping[str, Any] | None
    relay_ca_pem: str | None
    relay_runner_session: Mapping[str, Any] | None = None
    run_id: str | None = None
    run_root: Path = layout_module.RUN_ROOT


@dataclass
class VariantState:
    """What the start leaves for sandboxd and the teardown."""

    layout: Layout
    compiled: op.Compiled
    ids: dict = field(default_factory=dict)
    probe: dict = field(default_factory=dict)
    digests: dict = field(default_factory=dict)
    base_load: dict = field(default_factory=dict)
    started_units: list = field(default_factory=list)
    mask_args: list = field(default_factory=list)


RELAY_PLAN_KEYS = ("address", "name", "port")


def _relay_of(inputs: VariantInputs) -> dict | None:
    """A hosted agent's relay ``{address, name, port}`` as plan v2 names it (``check_relay``);
    None for a direct sandbox. A relay on the wrong side, or a malformed one, refuses.
    """
    hosted = inputs.role == "agent"
    if not hosted:
        if (
            inputs.relay is not None
            or inputs.relay_ca_pem is not None
            or inputs.relay_runner_session is not None
        ):
            raise VariantFailed(
                "openshell_policy",
                "a direct sandbox names no relay, no relay CA and no runner session",
            )
        return None
    if not isinstance(inputs.relay, Mapping) or set(inputs.relay) != set(
        ss.OPENSHELL_RELAY_KEYS
    ):
        raise VariantFailed(
            "openshell_policy", "a hosted agent sandbox names its relay"
        )
    try:
        relay = op.check_relay({key: inputs.relay[key] for key in RELAY_PLAN_KEYS})
    except ValueError as exc:
        raise VariantFailed("openshell_policy", str(exc)) from None
    if relay["name"] != op.RELAY_NAME:
        # The one relay name hosted-policy-v1 and the runner's pre-use check know.
        raise VariantFailed(
            "openshell_policy",
            f"the relay is named {op.RELAY_NAME}, not {relay['name']}",
        )
    return relay


def _hosted_grading(plan: Mapping[str, Any]) -> list:
    """The run's grading rules a hosted agent's plan v2 carries (``derive_fence`` takes them as
    given: the TD holds the rest of the plan to its own derivation)."""
    grading = plan.get("grading") if isinstance(plan, Mapping) else None
    rules = grading.get("allow") if isinstance(grading, Mapping) else None
    if not isinstance(rules, list):
        raise VariantFailed(
            "openshell_policy", "a hosted agent's plan v2 has its grading phase"
        )
    return rules


def relay_binding_problem(inputs: VariantInputs) -> str | None:
    """A hosted agent's relay trust (``ss.check_relay_binding``): the runner
    session sandbox-api admitted is a variant run's runner of this sandbox's run, signed by its
    boot key; the relay CA bundle is the relay root it names; the relay names that root and its
    constrained name. The problem, or None when it holds."""
    try:
        ss.check_relay_binding(
            inputs.relay,
            inputs.relay_ca_pem,
            inputs.relay_runner_session,
            run_id=inputs.run_id,
        )
    except ss.SessionError as exc:
        return f"relay binding ({exc})"
    return None


def check_block(
    inputs: VariantInputs,
    compiled: op.Compiled,
    plan: Mapping[str, Any],
    denied_names: Sequence[str] = release.DENIED_NAMES,
) -> None:
    """sandbox-api's block against the TD's own compile: the TD repeats the compile and the
    fence derivation authoritatively and fails the start on any difference."""
    problems = []
    if inputs.base_policy_sha256 != compiled.received_sha256:
        problems.append("base_policy_sha256")
    if inputs.compiled_policy_sha256 != compiled.compiled_sha256:
        problems.append("compiled_policy_sha256")
    if dict(inputs.fence) != {
        "derivation": op.DERIVATION,
        "plan_sha256": op.fence_sha256(plan),
    }:
        problems.append("fence")
    if inputs.role == "agent":
        # Checked before the supervisor's relay CA file is written (``start``).
        binding = relay_binding_problem(inputs)
        if binding is not None:
            problems.append(binding)
    if problems:
        raise VariantFailed(
            "openshell_policy",
            "sandbox-api's block is not the TD's compile: " + ", ".join(problems),
        )
    unfenced = sorted(set(inputs.telemetry_denied_names) - set(denied_names))
    if unfenced:
        raise VariantFailed(
            telemetry.REASON,
            f"sandbox-api's fence denies {unfenced}, which the TD's fence does not",
        )


def compile_for_start(inputs: VariantInputs) -> op.Compiled:
    """Step 2: the TD's compile and fence, equal to the start's plan, and sandbox-api's block
    held to them (``check_block``). A hosted agent sandbox's policy is compiled with
    ``hosted=True`` (its one provider the reserved ``run-relay``) and its fence is plan v2:
    the derived ``agent.allow`` without the ``run-relay`` endpoint, which must be the relay's
    name and port, ``agent.relay`` the relay and ``grading.allow`` the run's grading rules
    (``openshell_policy.derive_fence``, as ``hosted_fence`` builds it)."""
    relay = _relay_of(inputs)
    try:
        compiled = op.compile_policy(
            inputs.policy, inputs.providers, hosted=relay is not None
        )
        plan = op.derive_fence(
            compiled,
            inputs.platform,
            relay=relay,
            grading=_hosted_grading(inputs.plan) if relay is not None else None,
        )
    except (op.PolicyInvalid, op.OutsideFence, ValueError) as exc:
        raise VariantFailed("openshell_policy", str(exc)) from None
    if ss.canonical(plan) != ss.canonical(inputs.plan):
        raise VariantFailed(
            "openshell_policy",
            "the start's egress plan is not the policy's derived fence",
        )
    check_block(inputs, compiled, plan)
    return compiled


def check_td(platform: Mapping[str, Any], bin_dir: Path = release.BIN_DIR) -> None:
    """Step 1."""
    try:
        release.check_installed(bin_dir)
    except release.ReleaseMismatch as exc:
        raise VariantFailed("openshell_release", str(exc)) from None
    try:
        nss.check()
    except nss.MetadataSource as exc:
        raise VariantFailed(nss.REASON, str(exc)) from None
    names = platform.get("names") or []
    for denied in release.DENIED_NAMES:
        if denied not in names:
            raise VariantFailed(
                telemetry.REASON,
                f"the fence does not deny {denied} (not a platform name)",
            )


def read_image_record(path: Path = layout_module.IMAGES_RECORD) -> dict:
    """The image record the build wrote (``images.write_archives``); ``openshell_release`` when
    it is unreadable or not that record."""
    try:
        return images.parse_record(json.loads(Path(path).read_bytes()))
    except (OSError, ValueError) as exc:
        raise VariantFailed("openshell_release", f"{path}: {exc}") from None


def _detail(result) -> str:
    return result.stderr.decode("utf-8", "replace").strip()[:300]


def _store_images(stdout: bytes) -> dict:
    """``podman images --all --no-trunc --format=json`` as ``{image id: sorted names}``; a
    repeated id is no image list."""
    rows = json.loads(stdout)
    if not isinstance(rows, list):
        raise ValueError("not a list")
    listed: dict = {}
    for row in rows:
        image_id = "sha256:" + str(row["Id"]).removeprefix("sha256:")
        if image_id in listed:
            raise ValueError(f"{image_id} is listed twice")
        listed[image_id] = sorted(row.get("Names") or [])
    return listed


def check_image_archives(
    record: Mapping[str, Any] | None = None,
    archives: Path = layout_module.IMAGE_ARCHIVES,
    path: Path = layout_module.IMAGES_RECORD,
) -> dict:
    """The image's two archives against its image record (``images.check_archives``: exactly
    the two, each this user's regular file of mode 0444 with the record's sha256), the record
    read from ``path`` when not given. The start's check before any load; the role runs it at
    build on the measured paths. Returns the record; ``openshell_release`` otherwise."""
    if record is None:
        record = read_image_record(path)
    try:
        images.check_archives(record, archives)
    except (OSError, ValueError) as exc:
        raise VariantFailed(
            "openshell_release", f"the image's OpenShell archives: {exc}"
        ) from None
    return record


IMAGE_STORE_MODE = 0o700


def make_image_store(lay: Layout) -> None:
    """A fresh OpenShell image store, never one left from before (podman
    takes a layer already present under its chain id as it is): ``lay.image_dir`` must not
    exist; it, ``root``, ``root/tmp`` (podman's ``TMPDIR``), ``runroot`` and ``tmp`` are each
    made and read back a directory of this process's user, mode 0700, before any podman runs.
    ``openshell_unavailable`` otherwise; OSError for a failed ``mkdir``."""
    if os.path.lexists(lay.image_dir):
        raise VariantFailed(
            "openshell_unavailable",
            f"{lay.image_dir} exists: the sandbox's OpenShell image store is made fresh",
        )
    for directory in (
        lay.image_dir,
        lay.image_store,
        lay.image_store / "tmp",
        lay.image_runroot,
        lay.image_tmpdir,
    ):
        directory.mkdir(mode=IMAGE_STORE_MODE, exist_ok=False)
        os.chmod(directory, IMAGE_STORE_MODE)
        info = os.lstat(directory)
        if (
            not stat.S_ISDIR(info.st_mode)
            or stat.S_IMODE(info.st_mode) != IMAGE_STORE_MODE
            or info.st_uid != os.geteuid()
        ):
            raise VariantFailed(
                "openshell_unavailable",
                f"{directory} is not this user's directory of mode 0700",
            )


async def load_images(
    podman,
    lay: Layout,
    record: Mapping[str, Any],
    archives: Path = layout_module.IMAGE_ARCHIVES,
) -> dict:
    """Step 3's load: the measured archives into the sandbox's
    OpenShell image store (``podman``: that store's, ``lay.image_store``), fail closed. The
    archives are held to the record before podman reads either (``check_image_archives``:
    ``openshell_release``); the store is made fresh (``make_image_store``); after the loads
    the store must hold exactly the record's two image ids, each under its reference alone
    (``openshell_release``). A failed or timed-out load or listing, or a store that cannot be
    made, is ``openshell_unavailable``. Returns ``{runtime, supervisor}`` image ids."""
    check_image_archives(record, archives)
    try:
        make_image_store(lay)
        for name in images.IMAGE_NAMES:
            archive = Path(archives) / images.archive_file(name)
            loaded = await podman.run(
                "load", f"--input={archive}", timeout=IMAGE_LOAD_SECONDS
            )
            if loaded.rc != 0:
                raise VariantFailed(
                    "openshell_unavailable",
                    f"podman load of the {name} archive failed: {_detail(loaded)}",
                )
        listing = await podman.run(
            "images",
            "--all",
            "--no-trunc",
            "--format=json",
            timeout=IMAGE_LIST_SECONDS,
        )
    except (asyncio.TimeoutError, OSError) as exc:
        raise VariantFailed(
            "openshell_unavailable",
            f"the sandbox's OpenShell image store: {type(exc).__name__}: {exc}",
        ) from None
    if listing.rc != 0:
        raise VariantFailed(
            "openshell_unavailable", f"podman images failed: {_detail(listing)}"
        )
    try:
        held = _store_images(listing.stdout)
    except (ValueError, TypeError, KeyError, AttributeError):
        raise VariantFailed(
            "openshell_unavailable", "podman images gave no image list"
        ) from None
    expected = {
        record[name]["id"]: [images.REFERENCES[name]] for name in images.IMAGE_NAMES
    }
    if held != expected:
        raise VariantFailed(
            "openshell_release",
            f"the sandbox's OpenShell image store holds {held}, not the record's {expected}",
        )
    return {name: record[name]["id"] for name in images.IMAGE_NAMES}


def remove_image_store(lay: Layout) -> bool:
    """The sandbox's OpenShell image store, removed (its units stopped first); True when it is
    gone (read back)."""
    shutil.rmtree(lay.image_dir, ignore_errors=True)
    gone = not os.path.lexists(lay.image_dir)
    if not gone:
        logger.warning("the OpenShell image store %s was not removed", lay.image_dir)
    return gone


def probe_stages(report: Mapping[str, Any]) -> dict:
    """``openshell_ready.probe`` from ``capability-probe``'s JSON report."""
    qualified = report.get("qualified")
    abi = report.get("landlock_abi")
    if qualified is not True or type(abi) is not int or abi < 1:
        raise VariantFailed(
            "openshell_unavailable", f"the runtime is not qualified: {report}"
        )
    stages = sorted(
        name for name, value in report.items() if value is True and name != "qualified"
    )
    return {
        "landlock_abi": abi,
        "qualified": True,
        "stages": stages[: ss.MAX_PROBE_STAGES],
    }


def probe_arguments(inputs: VariantInputs, uid: int, gid: int) -> list:
    """The qualification container: the runtime image as the workload runs it (no capability,
    its own netns, our seccomp profile, the policy's identity, the driver's uid map)."""
    return [
        "run",
        "--rm",
        "--pull=never",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges",
        f"--security-opt=seccomp={inputs.seccomp_path}",
        "--network=none",
        # What the driver gives the workload and the probe needs: its own netns's
        # unprivileged ports from 0 (the DNS relay probe binds :53) and a writable /tmp (the
        # Landlock probe root; the runtime image is FROM scratch).
        "--sysctl=net.ipv4.ip_unprivileged_port_start=0",
        "--tmpfs=/tmp:rw,nosuid,nodev,mode=1777",
        f"--uidmap={layout_module.WORKLOAD_UID_MAP}",
        f"--gidmap={layout_module.WORKLOAD_UID_MAP}",
        f"--user={uid}:{gid}",
        "--annotation=org.chutes.sandbox.openshell-role=reference",
        images.RUNTIME_REFERENCE,
        "capability-probe",
    ]


def session_block(
    inputs: VariantInputs,
    state: VariantState,
    *,
    uid: int,
    gid: int,
    plan_sha256: str,
    gateway_policy: Mapping[str, Any],
    seccomp_oci_sha256: str,
    image_ids: Mapping[str, str],
    relay: Mapping[str, Any] | None = None,
) -> dict:
    """The session's ``openshell`` block (session v5)."""
    compiled = state.compiled
    return {
        "advisor": "off",
        "base_policy_sha256": compiled.received_sha256,
        "binaries": release.session_binaries(),
        "compiled_policy_sha256": compiled.compiled_sha256,
        "fence": {"derivation": op.DERIVATION, "plan_sha256": plan_sha256},
        "gateway_config_sha256": state.digests["gateway_config_sha256"],
        "gateway_policy": dict(gateway_policy),
        "hook_config_sha256": state.digests["hook_config_sha256"],
        "hook_json_sha256": state.digests["hook_json_sha256"],
        "hook_program_sha256": state.digests["hook_program_sha256"],
        "hooks_sha256": state.digests["hooks_sha256"],
        "images": {
            "runtime": image_ids["runtime"],
            "supervisor": image_ids["supervisor"],
        },
        "otlp": {"sink": ss.OPENSHELL_OTLP_SINK},
        "placement": "podman-service-v1",
        "podman_conf_sha256": state.digests["podman_conf_sha256"],
        "providers": [
            {"name": provider.name, "profile_sha256": provider.sha256}
            for provider in compiled.providers
        ],
        "rego_sha256": None,
        "relay": dict(relay) if relay is not None else None,
        "release": release.session_release(),
        "storage_conf_sha256": state.digests["storage_conf_sha256"],
        "supervisor": {
            "capabilities": [],
            "gid": gid,
            "network": "egress",
            "resources": dict(layout_module.SUPERVISOR_RESOURCES),
            "uid": uid,
        },
        "telemetry": telemetry.session_block(release.DENIED_NAMES),
        "version": release.VERSION,
        "workload": {
            "capabilities": [],
            "gid": gid,
            "landlock": compiled.landlock,
            "network": "none",
            "seccomp_oci_sha256": seccomp_oci_sha256,
            "seccomp_sha256": inputs.seccomp_sha256,
            "uid": uid,
        },
    }


def numeric_identity(compiled: op.Compiled, workload: Mapping[str, Any]) -> tuple:
    """The policy's identity as the driver resolved it (the read-back's ``user``): numeric,
    never 0, and equal to a numeric selector when the policy gave one."""
    try:
        uid, gid = (int(part) for part in workload["user"].split(":"))
    except (KeyError, ValueError):
        raise ReadbackMismatch(f"the workload user {workload.get('user')!r}") from None
    for selector, value in zip(compiled.identity, (uid, gid)):
        if value == 0 or (selector != "sandbox" and int(selector) != value):
            raise VariantFailed("openshell_policy", f"the workload runs as {uid}:{gid}")
    return uid, gid


async def wait_for_socket(path: Path, bound: float, sleep=asyncio.sleep) -> None:
    loop = asyncio.get_running_loop()
    deadline = loop.time() + bound
    while not path.exists():
        if loop.time() > deadline:
            raise VariantFailed("openshell_unavailable", f"{path} did not appear")
        await sleep(0.1)


async def first_load_event(log: Path | None, bound: float, sleep=asyncio.sleep) -> dict:
    """The supervisor's first policy-load event (5019) from its k8s-file log: the base's
    ``loaded_at_ms`` and the supervisor's own ``policy_hash``."""
    loop = asyncio.get_running_loop()
    deadline = loop.time() + bound
    tail = capture.LogTail("supervisor", lambda: log, k8s_file=True)
    while True:
        lines, _ = tail.poll()
        for line in lines:
            try:
                event = ss.openshell_capture_event("supervisor", line)
            except ss.SessionError:
                continue
            load = capture.policy_load(event) if event is not None else None
            if load is not None and load["policy_hash"] is not None:
                return load
        if loop.time() > deadline:
            raise VariantFailed(
                "openshell_unavailable", "the supervisor reported no policy load"
            )
        await sleep(0.2)


def gateway_data_dir(graphroot: Path) -> Path:
    """The gateway's ``XDG_DATA_HOME``, on the sandbox's own OpenShell store (its
    tmpfs, ``nosuid,nodev``, or the encrypted scratch): the Podman driver caches the runtime
    binary it extracts from the runtime image under ``$XDG_DATA_HOME/openshell/podman-sandbox/
    <image id>/`` and bind-mounts it into the workload, which execs it, so it cannot be on
    ``/run`` (``noexec``), where the unit's ``HOME`` is."""
    return Path(graphroot) / GATEWAY_DATA_NAME


def gateway_dropin_dir(lay: Layout, systemd_run: Path = SYSTEMD_RUN) -> Path:
    return Path(systemd_run) / f"{lay.gateway_unit}.d"


def gateway_dropin_text(data_dir: Path) -> str:
    if not _PLAIN_PATH.fullmatch(str(data_dir)):
        raise VariantFailed(
            "openshell_unavailable", f"the gateway's data path {data_dir} is not plain"
        )
    return (
        "# chutes-sandbox OpenShell variant: this sandbox's gateway (the agent's, per start)\n"
        f"[Service]\nEnvironment=XDG_DATA_HOME={data_dir}\n"
    )


async def install_gateway_dropin(
    lay: Layout, data_dir: Path, systemctl: Systemctl, systemd_run: Path = SYSTEMD_RUN
) -> None:
    """Write the gateway's drop-in (root 0644 under ``systemd_run``) and reload systemd."""
    directory = gateway_dropin_dir(lay, systemd_run)
    directory.mkdir(mode=0o755, parents=True, exist_ok=True)
    target = directory / GATEWAY_DROPIN
    target.write_text(gateway_dropin_text(data_dir), "ascii")
    os.chmod(target, 0o644)
    await systemctl("daemon-reload")


def remove_gateway_dropin(lay: Layout, systemd_run: Path = SYSTEMD_RUN) -> None:
    shutil.rmtree(gateway_dropin_dir(lay, systemd_run), ignore_errors=True)


def make_private_dir(directory: Path) -> None:
    """A fresh directory of this process's user, mode 0700, read back."""
    try:
        directory.mkdir(mode=0o700, exist_ok=False)
        os.chmod(directory, 0o700)
        info = os.lstat(directory)
    except OSError as exc:
        raise VariantFailed(
            "openshell_unavailable", f"the OpenShell store's {directory}: {exc}"
        ) from None
    if (
        not stat.S_ISDIR(info.st_mode)
        or stat.S_IMODE(info.st_mode) != 0o700
        or info.st_uid != os.geteuid()
    ):
        raise VariantFailed(
            "openshell_unavailable",
            f"{directory} is not this user's directory of mode 0700",
        )


def prepare_service_store(graphroot: Path) -> None:
    """The Podman service's store before the service starts: its graph root (0700) and in it,
    each fresh and read back, podman's ``TMPDIR`` of every podman sandboxd runs on that store
    (``StoragePaths.temp``: ``podman cp`` and the grade handoff fail without it) and
    the gateway's data directory (``gateway_data_dir``)."""
    root = Path(graphroot)
    try:
        root.mkdir(mode=0o700, parents=True, exist_ok=True)
        os.chmod(root, 0o700)
    except OSError as exc:
        raise VariantFailed(
            "openshell_unavailable", f"the OpenShell store's graph root: {exc}"
        ) from None
    make_private_dir(root / TEMP_DIRECTORY)
    make_private_dir(gateway_data_dir(root))


def check_gateway_environ(environ: bytes, data_dir: Path) -> None:
    """The running gateway's ``XDG_DATA_HOME`` is its data directory, once (the drop-in took)."""
    values = [
        entry.split(b"=", 1)[1]
        for entry in environ.split(b"\0")
        if entry.split(b"=", 1)[0] == b"XDG_DATA_HOME" and b"=" in entry
    ]
    if values != [str(data_dir).encode("ascii")]:
        raise VariantFailed(
            "openshell_unavailable",
            f"the gateway's XDG_DATA_HOME is {values!r}, not [{str(data_dir)!r}]",
        )


async def wait_for_gateway(
    lay: Layout,
    run_tool: Callable[[Sequence[str]], Awaitable[int]],
    bound: float = GATEWAY_READY_SECONDS,
    sleep=asyncio.sleep,
) -> None:
    """Poll until the gateway accepts on ``127.0.0.1:<GATEWAY_PORT>`` in the egress
    netns (``gateway.ready_argv``), as ``wait_for_socket`` waits for the Podman service's socket;
    ``openshell_unavailable`` past ``bound`` seconds."""
    loop = asyncio.get_running_loop()
    deadline = loop.time() + bound
    while await run_tool(gateway.ready_argv(lay)) != 0:
        if loop.time() > deadline:
            raise VariantFailed(
                "openshell_unavailable",
                "the gateway did not accept on "
                f"127.0.0.1:{layout_module.GATEWAY_PORT} within {bound:g} s",
            )
        await sleep(GATEWAY_POLL_SECONDS)


async def teardown(
    state: VariantState,
    *,
    cli: gateway.GatewayCli | None,
    systemctl: Systemctl,
    systemd_run: Path = SYSTEMD_RUN,
) -> None:
    """Delete the sandbox through the gateway, then stop the gateway and the Podman service and
    remove the sandbox's OpenShell image store and the gateway's drop-in (best effort, each step
    on its own)."""
    lay = state.layout
    steps: list = []
    if cli is not None:
        steps.append(cli.delete)
    steps.append(lambda: systemctl("stop", lay.gateway_unit))
    steps.append(lambda: systemctl("stop", lay.podman_unit))
    for step in steps:
        try:
            await step()
        except Exception:  # noqa: BLE001 - every later step still runs
            pass
    remove_image_store(lay)
    remove_gateway_dropin(lay, systemd_run)


def write_inputs(lay: Layout, compiled: op.Compiled, group: int) -> dict:
    """The compiled policy and the profiles (JSON, which the CLI reads as YAML) on /run, root's
    and readable by the CLI's group ``group`` (``private_dirs`` gave ``policy_dir`` the same).
    """
    paths: dict = {}
    base = lay.policy_dir / "base.json"
    configs.write_private(base, compiled.compiled_bytes, 0o640, group=group)
    paths["base"] = base
    for provider in compiled.providers:
        path = lay.policy_dir / f"profile-{provider.name}.json"
        configs.write_private(
            path, ss.canonical(dict(provider.profile)), 0o640, group=group
        )
        paths[provider.name] = path
    return paths


def write_client_files(lay: Layout, uid: int, gid: int) -> None:
    """The CLI's client configuration, written by root into its fresh home, then the whole home
    given to the CLI's user (directories 0700, files 0600, never following a link); root
    writes nothing there afterwards."""
    for path, data in gateway.client_files(lay).items():
        configs.write_private(path, data)
    for directory, subdirectories, files in os.walk(
        lay.cli_home, topdown=False, followlinks=False
    ):
        for name in [*files, *subdirectories]:
            _give_to_cli(os.path.join(directory, name), uid, gid)
    _give_to_cli(str(lay.cli_home), uid, gid)


def _give_to_cli(path: str, uid: int, gid: int) -> None:
    info = os.lstat(path)
    if stat.S_ISDIR(info.st_mode):
        mode = 0o700
    elif stat.S_ISREG(info.st_mode):
        mode = 0o600
    else:
        raise VariantFailed(
            "openshell_unavailable", f"{path} in the CLI's home is not a plain file"
        )
    os.chmod(path, mode)
    os.chown(path, uid, gid, follow_symlinks=False)


def gateway_policy_of(loaded: Mapping[str, Any], load: Mapping[str, Any]) -> dict:
    return {
        "policy_hash": loaded["hash"],
        "supervisor_policy_hash": load["policy_hash"],
        "version": loaded["version"],
    }


def masks_for_readback(mask_args: Sequence[str]) -> tuple:
    return configs.split_masks(mask_args)


def environment_allowed(env: Mapping[str, str]) -> dict:
    """The create's ``env`` (reaches the workload's processes only)."""
    return {str(name): str(value) for name, value in sorted(env.items())}


def json_report(stdout: bytes) -> dict:
    try:
        lines = [line for line in stdout.decode("utf-8").splitlines() if line.strip()]
        return json.loads(lines[-1])
    except (UnicodeDecodeError, IndexError, ValueError):
        raise VariantFailed(
            "openshell_unavailable", "capability-probe gave no report"
        ) from None


def private_dirs(lay: Layout, cli_gid: int) -> None:
    """The sandbox's directories, root's: the base traversable by the CLI's group only (0710),
    the policy inputs readable by it (0750), every other directory 0700 (``cli_home`` is given to
    the CLI's user by ``write_client_files``)."""
    for directory in (
        lay.base,
        lay.gateway_dir,
        lay.cli_home,
        lay.capture_dir,
        lay.policy_dir,
    ):
        directory.mkdir(parents=True, exist_ok=True, mode=0o700)
        os.chmod(directory, 0o700)
    for directory, mode in ((lay.base, 0o710), (lay.policy_dir, 0o750)):
        os.chown(directory, -1, cli_gid)
        os.chmod(directory, mode)
    lay.hooks_dir.mkdir(parents=True, exist_ok=True, mode=0o755)


@dataclass
class Drivers:
    """The start's effects, injected (the agent's own in the TD; fakes in tests)."""

    systemctl: Systemctl
    cli: gateway.GatewayCli
    service: Any  # ServicePodman of the sandbox
    run_gateway_tool: Callable[[Sequence[str]], Awaitable[int]]
    # The Podman of the sandbox's OpenShell image store (``load_images``).
    image_store: Any
    supervisor_log: Callable[[str], Path]
    egress_netns_inode: Callable[[], int]
    host_netns_inode: Callable[[], int]
    host_userns_inode: Callable[[], int]
    read_back: Callable[..., Awaitable[dict]] = readback.read_back
    reference_seccomp: Callable[..., Awaitable[str]] = readback.reference_seccomp
    sleep: Callable[[float], Awaitable[None]] = asyncio.sleep
    hook_program: Path = layout_module.HOOK_PROGRAM
    bin_dir: Path = release.BIN_DIR
    images_record: Path = layout_module.IMAGES_RECORD
    image_archives: Path = layout_module.IMAGE_ARCHIVES
    systemd_run: Path = SYSTEMD_RUN
    # The CLI's own user and group (``layout.cli_identity``).
    cli_identity: Callable[[], tuple] = layout_module.cli_identity


async def start(inputs: VariantInputs, drivers: Drivers) -> tuple:
    """Steps 1-6; returns ``(state, openshell_block, posture)``. Raises VariantFailed or
    ReadbackMismatch; the caller's cleanup runs ``teardown``."""
    check_td(inputs.platform, drivers.bin_dir)
    compiled = compile_for_start(inputs)
    try:
        cli_uid, cli_gid = drivers.cli_identity()
    except KeyError as exc:
        raise VariantFailed("openshell_unavailable", f"the CLI's user: {exc}") from None
    lay = Layout(inputs.key, inputs.run_root)
    state = VariantState(
        layout=lay, compiled=compiled, mask_args=list(inputs.mask_args)
    )
    private_dirs(lay, cli_gid)
    ids = await load_images(
        drivers.image_store,
        lay,
        read_image_record(drivers.images_record),
        drivers.image_archives,
    )
    hosted = inputs.relay is not None
    if hosted:
        # The runner's relay root, exactly as sandbox-api sent it and as ``check_block`` held it
        # to the signed runner session (its sha256 names the export blob): the supervisor
        # verifies the relay against it and nothing else.
        configs.write_private(
            lay.relay_ca, (inputs.relay_ca_pem or "").encode("ascii"), 0o644
        )
    app = inputs.runtime["app"]
    state.digests = configs.render(
        lay,
        pids_max=app["pids_max"],
        graphroot=inputs.graphroot,
        runroot=inputs.runroot,
        tmpdir=inputs.tmpdir,
        image_stores=[lay.image_store, inputs.own_store_root],
        mask_args=inputs.mask_args,
        cpuset=CPUSET,
        workload_memory=app["memory_bytes"],
        supervisor_image=ids["supervisor"],
        runtime_image=ids["runtime"],
        relay_ca=hosted,
        hook_program=drivers.hook_program,
    )
    paths = write_inputs(lay, compiled, cli_gid)
    if await drivers.run_gateway_tool(gateway.generate_certs_argv(lay)) != 0:
        raise VariantFailed("openshell_unavailable", "generate-certs failed")
    write_client_files(lay, cli_uid, cli_gid)
    data_dir = gateway_data_dir(inputs.graphroot)
    await install_gateway_dropin(lay, data_dir, drivers.systemctl, drivers.systemd_run)
    try:
        telemetry.check_unit_environment(
            await drivers.systemctl("show", "-p", "Environment", lay.gateway_unit)
        )
    except telemetry.TelemetryRefused as exc:
        raise VariantFailed(telemetry.REASON, str(exc)) from None
    prepare_service_store(inputs.graphroot)
    await drivers.systemctl("start", lay.podman_unit)
    state.started_units.append(lay.podman_unit)
    await wait_for_socket(lay.podman_socket, SOCKET_SECONDS, drivers.sleep)
    # The service's socket is root's alone, whatever mode it was made with: the CLI's group may
    # traverse the base directory it sits in.
    os.chmod(lay.podman_socket, 0o600)
    # The unit is Type=exec, so ``systemctl start`` returns once the gateway binary
    # was exec'd and MainPID's environ is the gateway's own.
    await drivers.systemctl("start", lay.gateway_unit)
    state.started_units.append(lay.gateway_unit)
    pid_text = await drivers.systemctl(
        "show", "-p", "MainPID", "--value", lay.gateway_unit
    )
    try:
        pid = int(pid_text.strip())
        if pid <= 0:
            raise ValueError(pid_text)
        environ = telemetry.read_process_environ(pid)
        telemetry.check_process_environ(environ)
    except (ValueError, telemetry.TelemetryRefused) as exc:
        await drivers.systemctl("stop", lay.gateway_unit)
        raise VariantFailed(
            telemetry.REASON, f"the gateway's environment: {exc}"
        ) from None
    check_gateway_environ(environ, data_dir)
    await wait_for_gateway(lay, drivers.run_gateway_tool, sleep=drivers.sleep)
    cli = drivers.cli
    try:
        await cli.configure()
        for provider in compiled.providers:
            await cli.import_profile(paths[provider.name])
        await cli.create(
            image=inputs.image_reference,
            policy=paths["base"],
            cpu_millis=app["cpu_millis"],
            memory_bytes=app["memory_bytes"],
            env=environment_allowed(inputs.env),
        )
        row = await cli.wait_ready(READY_SECONDS)
    except gateway.GatewayError as exc:
        raise VariantFailed("openshell_unavailable", str(exc)) from None
    sandbox_uuid = row.get("id")
    if not isinstance(sandbox_uuid, str) or not sandbox_uuid:
        raise VariantFailed("openshell_unavailable", "the sandbox has no id")
    seccomp_oci = await drivers.reference_seccomp(
        drivers.service,
        runtime_image=ids["runtime"],
        profile=inputs.seccomp_path,
        graphroot=inputs.graphroot,
    )
    masks, tmpfs = masks_for_readback(inputs.mask_args)
    # The identity first comes from the bundle's process user; the read-back holds both sides to
    # it and the policy's numeric selectors are checked against it below.
    ids_by_role = await readback.containers(drivers.service, sandbox_uuid)
    first = await readback.inspect(drivers.service, ids_by_role["workload"])
    bundle = readback.read_bundle(inputs.graphroot, ids_by_role["workload"])
    user = (bundle.get("process") or {}).get("user") or {}
    uid, gid = numeric_identity(
        compiled, {"user": f"{user.get('uid')}:{user.get('gid')}"}
    )
    if first.get("Id") not in (None, ids_by_role["workload"]):
        raise ReadbackMismatch("the workload container changed during the read-back")
    expected = readback.Expected(
        task_manifest_digest=inputs.manifest_digest,
        supervisor_image_id=ids["supervisor"],
        uid=uid,
        gid=gid,
        masks=masks,
        tmpfs_masks=tmpfs,
        workload_limits={
            "memory_bytes": app["memory_bytes"],
            "nano_cpus": app["cpu_millis"] * 1_000_000,
            "cpuset": CPUSET,
            "pids_limit": app["pids_max"],
        },
        supervisor_limits={
            "memory_bytes": layout_module.SUPERVISOR_RESOURCES["memory_bytes"],
            "nano_cpus": layout_module.SUPERVISOR_RESOURCES["cpu_millis"] * 1_000_000,
            "pids_limit": layout_module.SUPERVISOR_RESOURCES["pids_max"],
        },
        egress_netns_inode=drivers.egress_netns_inode(),
        host_netns_inode=drivers.host_netns_inode(),
        host_userns_inode=drivers.host_userns_inode(),
        seccomp_oci_sha256=seccomp_oci,
        runtime_binary_sha256=release.session_binaries()["sandbox"],
        relay_ca_sha256=(
            hashlib.sha256((inputs.relay_ca_pem or "").encode("ascii")).hexdigest()
            if hosted
            else None
        ),
        volume_root=Path(inputs.graphroot) / "volumes",
        image_working_dir=inputs.image_working_dir,
    )
    result = await drivers.read_back(
        drivers.service,
        sandbox_id=sandbox_uuid,
        graphroot=inputs.graphroot,
        expected=expected,
    )
    state.ids = dict(result["ids"]) | {"openshell_sandbox": sandbox_uuid}
    probe = await drivers.service.run(
        *probe_arguments(inputs, uid, gid), timeout=PROBE_SECONDS
    )
    if probe.rc != 0:
        raise VariantFailed("openshell_unavailable", "capability-probe failed")
    state.probe = probe_stages(json_report(probe.stdout))
    try:
        loaded = await cli.loaded()
    except gateway.GatewayError as exc:
        raise VariantFailed("openshell_unavailable", str(exc)) from None
    state.base_load = await first_load_event(
        drivers.supervisor_log(state.ids["supervisor"]),
        LOAD_EVENT_SECONDS,
        drivers.sleep,
    )
    block = session_block(
        inputs,
        state,
        uid=uid,
        gid=gid,
        plan_sha256=op.fence_sha256(inputs.plan),
        gateway_policy=gateway_policy_of(loaded, state.base_load),
        seccomp_oci_sha256=seccomp_oci,
        image_ids=ids,
        relay=inputs.relay,
    )
    posture = {
        "maintenance_access": False,
        "supervisor": result["supervisor"],
        "version": ss.OPENSHELL_POSTURE_VERSION,
        "workload": result["workload"],
    }
    return state, block, posture
