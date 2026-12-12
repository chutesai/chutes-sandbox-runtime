"""The v3 fixtures, written by ``generate_sandbox_fixtures.py``. Test-only material: every key
is derived from a fixed label, so a re-run yields identical bytes and no private key is committed.

* ``sandbox_session_v3.json``: signed ``chutes.sandbox-session.v3`` sessions for every role
  (console, agent, grader, runner) and both TEEs (``tdx``, ``sev-snp``); one invalid session per
  rule (each re-signed, so the rule is the only defect); the runtime policies v2 and the
  ``resources`` they imply; and v3 sandbox transcripts with their verdicts (the clock and process
  rules, ``process_exit``, the ``open`` isolation data).
* ``sandbox_start_v3.json``: SL-07 start payloads for v3 members (runtime policy v2, each TEE's
  release), valid and invalid.
* ``sandbox_runner_v3/``: the runner corpus (``sandbox_runner_goldens.build_corpus()``)
  with v3 sessions and records, run spec v8 and the J12 goldens and mutations.

The values are neutral (documentation addresses, placeholder release ids); shared constants come
from the v1 generator so one change regenerates every file.
"""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
for _path in (
    HERE,
    REPO / "src" / "chutes-sandbox-common",
    REPO / "src" / "chutes-sandbox",
    REPO / "src" / "chutes-sandbox" / "tools",
):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))

import generate_sandbox_fixtures as v1  # noqa: E402
import sandbox_runner_corpus as corpus  # noqa: E402
from chutes_sandbox.serving_leaf import build_serving_leaf  # noqa: E402
from chutes_sandbox_common import sandbox_egress_plan as plan_module  # noqa: E402
from chutes_sandbox_common import sandbox_session as ss  # noqa: E402

GENERATOR = v1.GENERATOR
TEES = ss.TEE_TYPES_V3
ROLES = ss.ROLES_V3
RUN_ID = "run-0b5e"
TRIAL_ID = "trial-0b5e-1"
CONSOLE_IMAGE = {
    "mirror": v1.MIRROR_ENDPOINT,
    "repository": "sandbox/library/python",
    "manifest_digest": v1.MANIFEST_DIGEST,
    "platform": "linux/amd64",
    "build_record_sha256": None,
    "upstream_reference": "docker.io/library/python:3.12-slim",
}
TASK_IMAGE = {
    "mirror": v1.MIRROR_ENDPOINT,
    "repository": "sandbox/tasks/swebench-verified/django__django-11099/agent_ready",
    "manifest_digest": v1.MANIFEST_DIGEST,
    "platform": "linux/amd64",
    "build_record_sha256": v1.BUILD_RECORD_SHA256,
    "upstream_reference": None,
}


def _copy(value):
    return json.loads(json.dumps(value))


# --- sessions ------------------------------------------------------------------------------------


def sandbox_session(role: str, tee: str, *, label: str | None = None) -> dict:
    """A signed v3 session of a console, agent or grader TD: ``{session, signature, payload,
    leaf, transcript_key, boot_key}``. The agent runs on scratch storage, the others on tmpfs.
    """
    label = label or f"session-v3/{role}/{tee}"
    sandbox_id = corpus.uuid_from(label)
    boot_key = v1.ec_key(f"{label}/boot")
    boot_cert = v1.boot_certificate(boot_key, f"{label}/boot")
    transcript_key = v1.ed25519_key(f"{label}/transcript")
    serving_key = v1.ec_key(f"{label}/serving")
    console = role == "console"
    runtime = v1.RUNTIME_SCRATCH_V2 if role == "agent" else v1.RUNTIME_TMPFS_V2
    plan = v1.graded_plan() if role == "agent" else v1.agent_plan()
    if role == "grader":
        plan = {**v1.agent_plan(), "agent": {"allow": []}}
    process = {"user": None, "workdir": None, "env": {"EXTRA": "1"}}
    image = CONSOLE_IMAGE if console else TASK_IMAGE
    payload = v1.start_payload(
        sandbox_id=sandbox_id,
        run_id=None if console else RUN_ID,
        trial_id=None if console else TRIAL_ID,
        role=role,
        caller_kind="password" if console else "runner",
        image=dict(image),
        process=process,
        runtime=runtime,
        egress_plan=plan,
        **v1.payload_v3(tee),
    )
    start_request_sha256 = ss.canonical_sha256(payload)
    leaf = build_serving_leaf(
        issuer_certificate=boot_cert,
        issuer_private_key=boot_key,
        leaf_public_key=serving_key.public_key(),
        sandbox_id=sandbox_id,
        start_request_sha256=start_request_sha256,
        now=v1.ISSUED_AT,
        serial_number=0x5E53,
        deterministic=True,
    )
    session = {
        "schema": ss.SESSION_SCHEMA,
        "sandbox_id": sandbox_id,
        "run_id": payload["run_id"],
        "trial_id": payload["trial_id"],
        "role": role,
        "caller_kind": payload["caller_kind"],
        "start_request_sha256": start_request_sha256,
        "service_nonce": v1.SERVICE_NONCE,
        "server_id": v1.SERVER_ID,
        "measurement_name": payload["measurement_name"],
        "enrollment_generation": v1.ENROLLMENT_GENERATION,
        "release_id": payload["release_id"],
        "provider": "gcp",
        "tee_type": tee,
        "image_sha256": None,
        "task_image": {**image, "mirror_ca_sha256": v1.MIRROR_CA_SHA256},
        "process": {
            "requested": ss.requested_process(process),
            "effective": ss.effective_summary(v1.IMAGE_CONFIG, process),
        },
        "runtime": None,  # session_v3 writes it from ``runtime``
        "posture": {
            "version": ss.POSTURE_VERSION,
            "uid_map": "0:200000:65536",
            "gid_map": "0:200000:65536",
            "capabilities": [
                "CAP_CHOWN",
                "CAP_DAC_OVERRIDE",
                "CAP_FOWNER",
                "CAP_SETGID",
                "CAP_SETUID",
            ],
            "no_new_privileges": True,
            "seccomp_sha256": v1.SECCOMP_SHA256,
            "healthcheck": "disabled",
            "maintenance_access": False,
        },
        "egress": {
            "plan": plan,
            "plan_sha256": plan_module.plan_sha256(plan),
            "mechanism": ss.EGRESS_MECHANISM,
            "dns_upstreams": v1.DNS_UPSTREAMS,
            "platform_endpoints_sha256": ss.canonical_sha256(v1.platform_endpoints()),
            "ca_bundle_sha256": v1.CA_BUNDLE_SHA256,
        },
        "keys": {
            "transcript_ed25519": ss.transcript_public_hex(transcript_key),
            "serving_leaf_spki_sha256": ss.spki_sha256(serving_key.public_key()),
            "client_spki_sha256": payload["client_spki_sha256"],
            "issuer_spki_sha256": ss.spki_sha256(boot_cert),
            "issuer_cert_pem": v1.pem(boot_cert),
        },
        "agent_version": "sandbox-agent-v3",
        "sandboxd_version": "sandboxd-v3",
        "egress_service_sha256": v1.EGRESS_SERVICE_SHA256,
        "issued_at": ss.wall_time(v1.ISSUED_AT),
        "monotonic_anchor_ns": 1_000_000_000,
        "lifetime_max_seconds": payload["lifetime_max_seconds"],
        "bootstrap_deadline_seconds": payload["bootstrap_deadline_seconds"],
    }
    session = v1.session_v3(session, runtime=runtime, tee=tee)
    return {
        "session": session,
        "signature": ss.sign_session(session, boot_key, deterministic=True),
        "payload": payload,
        "leaf": leaf,
        "transcript_key": transcript_key,
        "boot_key": boot_key,
    }


def runner_session(tee: str) -> dict:
    """A signed v3 runner session (``sandbox_runner_corpus.make_runner_session``)."""
    label = f"session-v3/runner/{tee}"
    session, signature, payload, transcript_key, release_key = (
        corpus.make_runner_session(
            sandbox_id=corpus.uuid_from(label), label=label, version=3, tee=tee
        )
    )
    return {
        "session": session,
        "signature": signature,
        "payload": payload,
        "leaf": None,
        "transcript_key": transcript_key,
        "boot_key": v1.ec_key(f"{label}/boot"),
        "release_key": release_key,
    }


def all_sessions() -> dict:
    """``{"<role>_<tee>": built session}`` for every role and TEE."""
    return {
        f"{role}_{tee}": (
            runner_session(tee)
            if role == ss.RUNNER_ROLE
            else sandbox_session(role, tee)
        )
        for role in ROLES
        for tee in TEES
    }


def _set(value: dict, path: str, item) -> dict:
    target = value
    parts = path.split(".")
    for part in parts[:-1]:
        target = target[part]
    if item is _DELETE:
        del target[parts[-1]]
    else:
        target[parts[-1]] = item
    return value


class _Delete:
    def __repr__(self) -> str:  # pragma: no cover - debugging aid
        return "<delete>"


_DELETE = _Delete()
# (name, base session, rule, {dotted path: value}, recompute egress.policy_sha256)
INVALID_SESSIONS = [
    (
        "tdx_on_an_n2d_shape",
        "console_tdx",
        "platform.machine_type is a shape of the session's TEE",
        {"platform.machine_type": "n2d-standard-4"},
        True,
    ),
    (
        "snp_on_a_c3_shape",
        "console_sev-snp",
        "platform.machine_type is a shape of the session's TEE",
        {"platform.machine_type": "c3-standard-4"},
        True,
    ),
    (
        "vcpus_not_the_shapes",
        "console_tdx",
        "platform.vcpus is the shape's",
        {"platform.vcpus": 8},
        True,
    ),
    (
        "tee_unknown",
        "console_tdx",
        "tee_type is tdx or sev-snp",
        {"tee_type": "sev"},
        True,
    ),
    (
        "tdx_without_tsc_protection",
        "console_tdx",
        "platform.tsc_protection is the TEE's",
        {"platform.tsc_protection": "none"},
        True,
    ),
    (
        "snp_claiming_tsc_protection",
        "console_sev-snp",
        "platform.tsc_protection is the TEE's",
        {"platform.tsc_protection": "tdx-module"},
        True,
    ),
    (
        "mem_total_below_the_policy_and_reserve",
        "console_tdx",
        "platform.mem_total_bytes covers the app and the control reserve",
        {"platform.mem_total_bytes": 15032385535},
        True,
    ),
    (
        "clocksource_empty",
        "console_tdx",
        "platform.clocksource is 1..32 printable characters",
        {"platform.clocksource": ""},
        True,
    ),
    (
        "clocksource_too_long",
        "console_tdx",
        "platform.clocksource is 1..32 printable characters",
        {"platform.clocksource": "c" * 33},
        True,
    ),
    (
        "platform_extra_key",
        "console_tdx",
        "platform is closed",
        {"platform.zone": "us-central1-a"},
        True,
    ),
    (
        "provider_not_gcp",
        "console_sev-snp",
        "provider is gcp",
        {"provider": "baremetal"},
        True,
    ),
    (
        "image_sha256_present",
        "console_tdx",
        "the session key set is closed (v3 has no image_sha256)",
        {"image_sha256": None},
        True,
    ),
    (
        "resources_cpu_quota",
        "console_tdx",
        "resources equal the policy",
        {"resources.cpu.quota_millis": 4000},
        True,
    ),
    (
        "resources_cpuset",
        "console_tdx",
        "resources equal the policy",
        {"resources.cpu.cpuset": "0-3"},
        True,
    ),
    (
        "resources_cpu_period",
        "console_tdx",
        "resources equal the policy",
        {"resources.cpu.period_us": 50000},
        True,
    ),
    (
        "resources_memory",
        "console_sev-snp",
        "resources equal the policy",
        {"resources.memory.max_bytes": 10737418241},
        True,
    ),
    (
        "resources_swap",
        "console_tdx",
        "resources equal the policy",
        {"resources.memory.swap_max_bytes": 1},
        True,
    ),
    (
        "resources_swap_false_is_not_zero",
        "console_tdx",
        "resources equal the policy (type-strict)",
        {"resources.memory.swap_max_bytes": False},
        True,
    ),
    (
        "resources_pids",
        "console_tdx",
        "resources equal the policy",
        {"resources.pids_max": 4097},
        True,
    ),
    (
        "resources_control_reserve",
        "console_tdx",
        "resources equal the policy",
        {"resources.control_reserve.cpus": "0-1"},
        True,
    ),
    (
        "resources_exec_timeout_limit",
        "console_tdx",
        "resources equal the policy",
        {"resources.limits.exec_timeout_max_seconds": 86401},
        True,
    ),
    (
        "resources_output",
        "console_tdx",
        "resources equal the policy",
        {"resources.output.inline_bytes": 33554432},
        True,
    ),
    (
        "resources_tmpfs_bytes",
        "console_tdx",
        "resources equal the policy",
        {"resources.storage.tmpfs_bytes": 4294967296},
        True,
    ),
    (
        "resources_storage_mode",
        "console_tdx",
        "resources equal the policy of runtime.storage_mode",
        {"resources.storage.mode": "scratch"},
        True,
    ),
    (
        "resources_extra_key",
        "console_tdx",
        "resources are closed",
        {"resources.gpus": 0},
        True,
    ),
    (
        "scratch_total_in_tmpfs_mode",
        "console_tdx",
        "storage.scratch_total_bytes is null in tmpfs mode",
        {"resources.storage.scratch_total_bytes": 1},
        True,
    ),
    (
        "scratch_total_missing_in_scratch_mode",
        "agent_tdx",
        "storage.scratch_total_bytes is an integer >= 1 in scratch mode",
        {"resources.storage.scratch_total_bytes": None},
        True,
    ),
    (
        "scratch_total_zero",
        "agent_sev-snp",
        "storage.scratch_total_bytes is an integer >= 1 in scratch mode",
        {"resources.storage.scratch_total_bytes": 0},
        True,
    ),
    (
        "runtime_names_a_v1_policy",
        "console_tdx",
        "runtime names a static runtime policy v2",
        {"runtime.runtime_policy_sha256": ss.canonical_sha256(v1.RUNTIME_TMPFS)},
        True,
    ),
    (
        "runtime_tmpfs_bytes",
        "console_tdx",
        "runtime names a static runtime policy v2",
        {"runtime.tmpfs_bytes": 4294967296},
        True,
    ),
    (
        "policy_sha256_wrong",
        "console_tdx",
        "egress.policy_sha256 is the recomputed digest",
        {"egress.policy_sha256": "0" * 64},
        False,
    ),
    (
        "policy_sha256_stale_after_a_dns_change",
        "console_sev-snp",
        "egress.policy_sha256 is the recomputed digest",
        {"egress.dns_upstreams": v1.DNS_UPSTREAMS[:1]},
        False,
    ),
    (
        "policy_sha256_missing",
        "console_tdx",
        "egress is closed",
        {"egress.policy_sha256": _DELETE},
        False,
    ),
    (
        "console_with_run_spec_sha256",
        "console_tdx",
        "run_spec_sha256 is null except for the runner",
        {"run_spec_sha256": "a" * 64},
        True,
    ),
    (
        "console_with_api_endpoint",
        "console_tdx",
        "egress.api_endpoint is null except for the runner",
        {"egress.api_endpoint": dict(corpus.API_ENDPOINT)},
        True,
    ),
    (
        "agent_with_key_release",
        "agent_tdx",
        "keys.key_release_x25519 is null except for the runner",
        {"keys.key_release_x25519": "b" * 64},
        True,
    ),
    (
        "grader_with_argv",
        "grader_sev-snp",
        "process.argv is null except for the runner",
        {"process.argv": ["/bin/sh"]},
        True,
    ),
    (
        "runner_without_run_spec_sha256",
        "runner_tdx",
        "run_spec_sha256 is 64 hex for the runner",
        {"run_spec_sha256": None},
        True,
    ),
    (
        "runner_without_api_endpoint",
        "runner_sev-snp",
        "egress.api_endpoint is set for the runner",
        {"egress.api_endpoint": None},
        True,
    ),
    (
        "runner_without_key_release",
        "runner_tdx",
        "keys.key_release_x25519 is set for the runner",
        {"keys.key_release_x25519": None},
        True,
    ),
    (
        "runner_without_argv",
        "runner_tdx",
        "process.argv is the runner's",
        {"process.argv": None},
        True,
    ),
    (
        "runner_with_a_trial",
        "runner_tdx",
        "trial_id is null for the runner",
        {"trial_id": TRIAL_ID},
        True,
    ),
    (
        "console_with_a_run",
        "console_tdx",
        "a console names no run or trial",
        {"run_id": RUN_ID},
        True,
    ),
    (
        "agent_without_a_trial",
        "agent_tdx",
        "trial_id names the trial",
        {"trial_id": None},
        True,
    ),
    (
        "console_caller_runner",
        "console_tdx",
        "caller_kind is password for console",
        {"caller_kind": "runner"},
        True,
    ),
    (
        "agent_caller_password",
        "agent_sev-snp",
        "caller_kind is runner for agent, grader and runner",
        {"caller_kind": "password"},
        True,
    ),
    (
        "role_unknown",
        "console_tdx",
        "role is console, agent, grader or runner",
        {"role": "builder"},
        True,
    ),
    (
        "oversized",
        "console_tdx",
        "the canonical session is at most 65536 bytes",
        {"agent_version": "a" * 128, "egress.plan.padding": "p" * 70000},
        True,
    ),
]


def build_invalid_sessions(built: dict) -> list:
    out = []
    for name, base, rule, changes, recompute in INVALID_SESSIONS:
        session = _copy(built[base]["session"])
        for path, item in changes.items():
            _set(session, path, item)
        if "egress.plan.padding" in changes:
            session["egress"]["plan_sha256"] = ss.canonical_sha256(
                session["egress"]["plan"]
            )
        if recompute:
            session["egress"]["policy_sha256"] = ss.egress_policy_sha256(session)
        out.append(
            {
                "name": name,
                "base": base,
                "rule": rule,
                "session": session,
                # Re-signed by the base session's boot key: the rule is the only defect.
                "signature": ss.sign_session(
                    session, built[base]["boot_key"], deterministic=True
                ),
            }
        )
    return out


# --- transcripts -----------------------------------------------------------------------------------


def _rid(label: str) -> str:
    return "key:" + hashlib.sha256(f"v3/{label}".encode()).hexdigest()


def stream(data: bytes, total: int | None = None) -> dict:
    total = len(data) if total is None else total
    return {
        "sha256": hashlib.sha256(data).hexdigest(),
        "bytes": len(data),
        "total_bytes": total,
        "truncated": total > len(data),
    }


def start(t, pid: str = "p-1", *, status: str = "completed", label: str = "start"):
    """A ``process_start`` accept and its outcome (``status`` completed names ``pid``)."""
    rid = _rid(f"{label}/{pid}")
    t.add(
        "process_start",
        "accept",
        {
            "argv": ["python3", "-m", "http.server", "8000"],
            "cwd": None,
            "user": None,
            "env_names": [],
            "env_sha256": ss.env_sha256({}),
            "log_path": "/tmp/server.log",
        },
        request_id=rid,
        caller_kind="password",
    )
    if status == "completed":
        data = {"status": "completed", "process_id": pid}
    elif status == "failed":
        data = {"status": "failed", "error_code": "invalid_request"}
    else:
        t.unknown += 1
        data = {"status": "outcome_unknown"}
    return t.add(
        "process_start", "outcome", data, request_id=rid, caller_kind="password"
    )


def exit_(
    t,
    pid: str = "p-1",
    *,
    status: str = "exited",
    drained: bool = True,
    stdout: dict | None = None,
    **over,
):
    """``process_exit`` (sandboxd): ``exited`` with code 0, or ``killed`` by SIGKILL."""
    killed = status == "killed"
    data = {
        "drained": drained,
        "duration_ms": 1500,
        "exit_code": None if killed else 0,
        "process_id": pid,
        "signal": 9 if killed else None,
        "status": status,
        "stderr": stream(b""),
        "stdout": stdout or stream(b"Serving HTTP on 0.0.0.0 port 8000\n"),
    }
    return t.add("process_exit", "outcome", data, **over)


def stop(t, pid: str = "p-1", *, killed: bool = True, exit_between: bool = True):
    """``process_stop``: the accept, sandboxd's ``process_exit`` (``killed``) and the stop
    outcome; ``exit_between`` False writes no ``process_exit`` (an exited process, or a stop
    of an exec)."""
    rid = _rid(f"stop/{pid}")
    t.add(
        "process_stop",
        "accept",
        {"process_id": pid},
        request_id=rid,
        caller_kind="password",
    )
    if exit_between:
        exit_(t, pid, status="killed")
    return t.add(
        "process_stop",
        "outcome",
        {"status": "completed", "process_id": pid, "killed": killed},
        request_id=rid,
        caller_kind="password",
    )


def boot(t):
    t.open()
    t.health()
    t.begin()


def close(t, *, kill: tuple = (), reason="deleted", self_close=False, drained=True):
    """The running close; each process in ``kill`` gets its ``process_exit`` (``killed``)
    after the close accept and before the final summary."""
    _, rid, caller = t.close_accept(reason=reason, self_close=self_close)
    for pid in kill:
        exit_(t, pid, status="killed", drained=drained)
    t.summary()
    t.health()
    t.close_outcome(rid, caller, reason)


def _minimal(t):
    boot(t)
    t.exec_accept()
    t.exec_outcome()
    close(t)


def _process_exits_by_itself(t):
    boot(t)
    start(t)
    exit_(t)
    close(t)


def _process_stopped(t):
    boot(t)
    start(t)
    stop(t)
    close(t)


def _exited_before_stop(t):
    boot(t)
    start(t)
    exit_(t)
    stop(t, killed=False, exit_between=False)
    close(t)


def _killed_at_close(t):
    boot(t)
    start(t)
    start(t, "p-2")
    close(t, kill=("p-1", "p-2"))


def _sigterm_drain_cut(t):
    boot(t)
    start(t)
    close(t, kill=("p-1",), reason="monitor_lost", self_close=True, drained=False)


def _past_the_cap(t):
    boot(t)
    start(t)
    cap = (
        b"x" * 1024
    )  # the stored prefix (its digest); the stream counts every byte read
    exit_(t, stdout=stream(cap, total=83886080))
    close(t)


def _start_unknown(t):
    boot(t)
    start(t, status="outcome_unknown")
    close(t)


def _start_failed(t):
    boot(t)
    start(t, status="failed")
    close(t)


def _stop_of_an_exec(t):
    boot(t)
    t.exec_accept("e-long")
    stop(t, "e-long", exit_between=False)
    t.exec_outcome("e-long")
    close(t)


def _equal_mono_end(t):
    boot(t)
    t.add(
        "egress_health",
        "outcome",
        {"restarts": 0, "dot_failures": 0, "fenced": False},
        mono_start_ns=t.entries[-1]["record"]["mono_end_ns"],
        mono_end_ns=t.entries[-1]["record"]["mono_end_ns"],
    )
    close(t)


def _wall_steps_back(t):
    boot(t)
    t.add(
        "egress_health",
        "outcome",
        {"restarts": 0, "dot_failures": 0, "fenced": False},
        wall_time=ss.wall_time(v1.ISSUED_AT),
    )
    close(t)


def _bootstrap_delete(t):
    t.open()
    t.health()
    _, rid, caller = t.close_accept(reason="deleted", caller="service")
    t.summary("bootstrap")
    t.health()
    t.close_outcome(rid, caller, "deleted")


def _live_process(t):
    boot(t)
    start(t)


def _clock_decreases(t):
    boot(t)
    previous = t.entries[-1]["record"]["mono_end_ns"]
    t.add(
        "egress_health",
        "outcome",
        {"restarts": 0, "dot_failures": 0, "fenced": False},
        mono_start_ns=previous - 10,
        mono_end_ns=previous - 1,
    )


def _clock_before_anchor(t):
    anchor = t.session["monotonic_anchor_ns"]
    t.add(
        "open",
        "outcome",
        v1.open_data_v3(t.session["tee_type"]),
        mono_start_ns=anchor - 100,
        mono_end_ns=anchor - 1,
    )


def _unsettled(t):
    boot(t)
    start(t)
    close(t)


def _exit_unknown_process(t):
    boot(t)
    start(t)
    exit_(t, "p-9")


def _exit_twice(t):
    boot(t)
    start(t)
    exit_(t)
    exit_(t)


def _started_twice(t):
    boot(t)
    start(t)
    start(t, label="again")


def _stop_before_exit(t):
    boot(t)
    start(t)
    stop(t, exit_between=False)


def _exit_after_final_summary(t):
    boot(t)
    start(t)
    t.close_accept()
    t.summary()
    exit_(t, status="killed")


def _truncated_inconsistent(t):
    boot(t)
    start(t)
    bad = stream(b"abc")
    bad["truncated"] = True
    exit_(t, stdout=bad)


def _exit_with_request(t):
    boot(t)
    start(t)
    exit_(t, request_id=_rid("exit"), caller_kind="password")


def _exit_by_egress(t):
    boot(t)
    start(t)
    exit_(t, observer="egress")


def _open_without_isolation(t):
    t.add("open", "outcome", {"state": "bootstrap"})


def _open_device_visible(t):
    data = v1.open_data_v3(t.session["tee_type"])
    data["isolation"]["devices"]["/dev/tpmrm0"] = "visible"
    t.add("open", "outcome", data)


def _v1_record(t):
    boot(t)
    t.add(
        "egress_health",
        "outcome",
        {"restarts": 0, "dot_failures": 0, "fenced": False},
        schema=ss.RECORD_SCHEMA,
    )


def _exit_for_a_failed_start(t):
    boot(t)
    start(t, status="failed")
    exit_(t)


def _exit_after_close(t):
    _process_exits_by_itself(t)
    exit_(t)


def _exit_before_begin(t):
    t.open()
    exit_(t)


# (name, session, builder, expected)
TRANSCRIPTS = [
    (
        "valid_minimal_running",
        "console_tdx",
        _minimal,
        {"state": "complete", "close_reason": "deleted"},
    ),
    (
        "valid_minimal_running_snp",
        "console_sev-snp",
        _minimal,
        {"state": "complete", "close_reason": "deleted"},
    ),
    (
        "valid_delete_before_begin",
        "console_sev-snp",
        _bootstrap_delete,
        {"state": "complete", "close_reason": "deleted"},
    ),
    (
        "valid_process_exits_by_itself",
        "console_tdx",
        _process_exits_by_itself,
        {"state": "complete", "processes": {"started": 1, "exited": 1}},
    ),
    (
        "valid_process_stopped",
        "console_sev-snp",
        _process_stopped,
        {"state": "complete", "processes": {"started": 1, "exited": 1}},
    ),
    (
        "valid_process_exited_before_its_stop",
        "console_tdx",
        _exited_before_stop,
        {"state": "complete", "processes": {"started": 1, "exited": 1}},
    ),
    (
        "valid_processes_killed_at_the_close",
        "console_tdx",
        _killed_at_close,
        {"state": "complete", "processes": {"started": 2, "exited": 2}},
    ),
    (
        "valid_sigterm_close_with_a_cut_drain",
        "console_sev-snp",
        _sigterm_drain_cut,
        {"state": "complete", "close_reason": "monitor_lost"},
    ),
    (
        "valid_process_output_past_the_stored_cap",
        "console_tdx",
        _past_the_cap,
        {"state": "complete", "processes": {"started": 1, "exited": 1}},
    ),
    (
        "valid_process_start_outcome_unknown_has_no_exit",
        "console_tdx",
        _start_unknown,
        {"state": "complete", "processes": {"started": 0, "exited": 0}},
    ),
    (
        "valid_process_start_failed_has_no_exit",
        "console_sev-snp",
        _start_failed,
        {"state": "complete", "processes": {"started": 0, "exited": 0}},
    ),
    (
        "valid_stop_of_an_exec_has_no_process_exit",
        "console_tdx",
        _stop_of_an_exec,
        {"state": "complete", "processes": {"started": 0, "exited": 0}},
    ),
    (
        "valid_equal_mono_end_is_in_order",
        "console_tdx",
        _equal_mono_end,
        {"state": "complete"},
    ),
    (
        "valid_wall_time_stepped_back_is_reported_not_ordered",
        "console_sev-snp",
        _wall_steps_back,
        {"state": "complete"},
    ),
    (
        "incomplete_live_process_without_close",
        "console_tdx",
        _live_process,
        {"state": "incomplete", "processes": {"started": 1, "exited": 0}},
    ),
    (
        "invalid_clock_mono_end_decreases",
        "console_tdx",
        _clock_decreases,
        {"state": "invalid", "failure": "clock"},
    ),
    (
        "invalid_clock_first_record_before_the_anchor",
        "console_sev-snp",
        _clock_before_anchor,
        {"state": "invalid", "failure": "clock"},
    ),
    (
        "invalid_process_unsettled_at_the_close",
        "console_tdx",
        _unsettled,
        {"state": "invalid", "failure": "process_unsettled"},
    ),
    (
        "invalid_process_exit_for_an_unknown_process",
        "console_tdx",
        _exit_unknown_process,
        {"state": "invalid", "failure": "schema"},
    ),
    (
        "invalid_second_process_exit",
        "console_tdx",
        _exit_twice,
        {"state": "invalid", "failure": "schema"},
    ),
    (
        "invalid_process_id_started_twice",
        "console_sev-snp",
        _started_twice,
        {"state": "invalid", "failure": "schema"},
    ),
    (
        "invalid_stop_outcome_before_the_process_exit",
        "console_tdx",
        _stop_before_exit,
        {"state": "invalid", "failure": "schema"},
    ),
    (
        "invalid_process_exit_after_the_final_summary",
        "console_tdx",
        _exit_after_final_summary,
        {"state": "invalid", "failure": "close_grammar"},
    ),
    (
        "invalid_process_exit_truncated_inconsistent",
        "console_sev-snp",
        _truncated_inconsistent,
        {"state": "invalid", "failure": "schema"},
    ),
    (
        "invalid_process_exit_with_a_request",
        "console_tdx",
        _exit_with_request,
        {"state": "invalid", "failure": "schema"},
    ),
    (
        "invalid_process_exit_observed_by_egress",
        "console_tdx",
        _exit_by_egress,
        {"state": "invalid", "failure": "schema"},
    ),
    (
        "invalid_open_without_isolation",
        "console_tdx",
        _open_without_isolation,
        {"state": "invalid", "failure": "schema"},
    ),
    (
        "invalid_open_device_visible",
        "console_sev-snp",
        _open_device_visible,
        {"state": "invalid", "failure": "schema"},
    ),
    (
        "invalid_v1_record_in_a_v3_chain",
        "console_tdx",
        _v1_record,
        {"state": "invalid", "failure": "schema"},
    ),
    (
        "invalid_process_exit_for_a_failed_start",
        "console_tdx",
        _exit_for_a_failed_start,
        {"state": "invalid", "failure": "schema"},
    ),
    (
        "invalid_process_exit_after_the_close_outcome",
        "console_tdx",
        _exit_after_close,
        {"state": "invalid", "failure": "record_after_close"},
    ),
    (
        "invalid_process_exit_before_begin",
        "console_sev-snp",
        _exit_before_begin,
        {"state": "invalid", "failure": "schema"},
    ),
]


def build_transcripts(built: dict) -> list:
    out = []
    for name, base, builder, expected in TRANSCRIPTS:
        t = v1.Transcript(built[base]["session"], built[base]["transcript_key"])
        builder(t)
        result = ss.check_bundle_v3(
            built[base]["session"], built[base]["signature"], t.entries
        )
        for key, value in expected.items():  # generator self-check
            assert result[key] == value, (name, key, result)
        out.append(
            {
                "name": name,
                "session": base,
                "records": t.entries,
                "expected": expected,
            }
        )
    return out


def build_session_v3() -> dict:
    built = all_sessions()
    sessions = []
    for name, item in built.items():
        session = item["session"]
        vector = {
            "name": name,
            "role": session["role"],
            "tee_type": session["tee_type"],
            "scheme": "ecdsa-p256-sha256",
            "session": session,
            "signature": item["signature"],
            "session_sha256": ss.session_sha256(session),
            "start_payload": item["payload"],
            "n_hex": ss.quote_nonce(session, item["signature"]),
            "egress_policy_sha256": ss.egress_policy_sha256(session),
            "serving_cert_pem": (
                None if item["leaf"] is None else v1.pem(item["leaf"])
            ),
        }
        if "release_key" in item:
            vector["key_release_x25519"] = corpus.x25519_public_hex(item["release_key"])
        sessions.append(vector)
    return {
        "schema": "chutes.sandbox-session-vectors.v3",
        "generator": GENERATOR,
        "constants": {
            "session_schema_v3": ss.SESSION_SCHEMA_V3,
            "record_schema_v3": ss.RECORD_SCHEMA_V3,
            "runtime_schema_v2": ss.RUNTIME_SCHEMA_V2,
            "session_keys_v3": list(ss.SESSION_KEYS_V3),
            "platform_keys": list(ss.PLATFORM_KEYS),
            "resource_keys": list(ss.RESOURCE_KEYS),
            "shapes_v3": [
                {"tee_type": tee, "machine_type": machine, "vcpus": vcpus}
                for (tee, machine), vcpus in sorted(ss.SHAPES_V3.items())
            ],
            "tsc_protection_v3": ss.TSC_PROTECTION_V3,
            "isolation_device_paths": list(ss.ISOLATION_DEVICE_PATHS),
            "process_exit_keys": list(ss.PROCESS_EXIT_KEYS),
            "max_session_bytes": ss.MAX_SESSION_BYTES_V3,
        },
        "runtime_policies": ss.RUNTIME_POLICIES_V2,
        "runtime_policy_sha256": {
            mode: ss.canonical_sha256(policy)
            for mode, policy in ss.RUNTIME_POLICIES_V2.items()
        },
        "resources": {
            "tmpfs": ss.resources_from_policy(
                ss.RUNTIME_POLICIES_V2["tmpfs"], scratch_total_bytes=None
            ),
            "scratch": ss.resources_from_policy(
                ss.RUNTIME_POLICIES_V2["scratch"],
                scratch_total_bytes=v1.SCRATCH_TOTAL_BYTES,
            ),
        },
        "isolation": v1.ISOLATION_V3,
        "sessions": sessions,
        "invalid_sessions": build_invalid_sessions(built),
        "transcripts": build_transcripts(built),
    }


# --- start payloads ------------------------------------------------------------------------------


def build_start_v3() -> dict:
    """SL-07 payloads for v3 members: runtime policy v2 and each TEE's release; the payload key
    sets are v1's (non-runner) and payload v2's (runner). Every invalid payload is refused
    ``body_invalid``."""

    def console(tee="tdx", **changes):
        return v1.start_payload(
            **{"runtime": v1.RUNTIME_TMPFS_V2, **v1.payload_v3(tee), **changes}
        )

    valid = [
        {"name": "console_tmpfs_tdx", "payload": console()},
        {"name": "console_tmpfs_snp", "payload": console("sev-snp")},
        {
            "name": "run_owned_scratch_agent_snp",
            "payload": console(
                "sev-snp",
                run_id=RUN_ID,
                trial_id=TRIAL_ID,
                role="agent",
                caller_kind="runner",
                image=dict(TASK_IMAGE),
                runtime=v1.RUNTIME_SCRATCH_V2,
                egress_plan=v1.graded_plan(),
            ),
        },
        {
            "name": "runner_model_run_tdx",
            "payload": corpus.runner_start_payload(version=3, tee="tdx"),
        },
        {
            "name": "runner_oracle_run_snp",
            "payload": corpus.runner_start_payload(
                provider=None, version=3, tee="sev-snp"
            ),
        },
    ]
    for item in valid:
        item["start_request_sha256"] = ss.canonical_sha256(item["payload"])
    invalid = [
        ("runtime_v1_policy", console(runtime=v1.RUNTIME_TMPFS)),
        (
            "runtime_v2_with_a_shape",
            console(runtime={**v1.RUNTIME_TMPFS_V2, "shape": "c3-standard-4"}),
        ),
        (
            "runtime_v1_schema_without_a_shape",
            console(runtime={**v1.RUNTIME_TMPFS_V2, "schema": ss.RUNTIME_SCHEMA}),
        ),
        (
            "runtime_v2_non_static_memory",
            console(
                runtime={
                    **v1.RUNTIME_TMPFS_V2,
                    "app": {
                        **v1.RUNTIME_TMPFS_V2["app"],
                        "memory_bytes": 12884901888,
                    },
                }
            ),
        ),
        (
            "runtime_v2_non_static_tmpfs_size",
            console(
                runtime={
                    **v1.RUNTIME_TMPFS_V2,
                    "storage": {"mode": "tmpfs", "tmpfs_bytes": 4294967296},
                }
            ),
        ),
        (
            "runner_on_scratch",
            corpus.runner_start_payload(
                version=3, tee="tdx", runtime=v1.RUNTIME_SCRATCH_V2
            ),
        ),
    ]
    return {
        "schema": "chutes.sandbox-start-vectors.v3",
        "generator": GENERATOR,
        "command": "start_sandbox",
        "runtime_policies": ss.RUNTIME_POLICIES_V2,
        "runtime_policy_sha256": {
            mode: ss.canonical_sha256(policy)
            for mode, policy in ss.RUNTIME_POLICIES_V2.items()
        },
        "payload_keys": sorted(console()),
        "runner_payload_keys": sorted(corpus.runner_start_payload(version=3)),
        "registrations": {
            tee: {
                "server_id": v1.SERVER_ID,
                "enrollment_generation": v1.ENROLLMENT_GENERATION,
                **v1.payload_v3(tee),
            }
            for tee in TEES
        },
        "payloads": {
            "valid": valid,
            "invalid": [
                {"name": name, "payload": payload, "code": "body_invalid"}
                for name, payload in invalid
            ],
        },
    }


# --- the files -----------------------------------------------------------------------------------


def build_v3() -> dict:
    """``{relative path: bytes}`` for every v3 fixture file."""
    import sandbox_runner_goldens

    return {
        "sandbox_session_v3.json": v1._dump(build_session_v3()),
        "sandbox_start_v3.json": v1._dump(build_start_v3()),
        **{
            f"sandbox_runner_v3/{name}": v1._dump(document)
            for name, document in sandbox_runner_goldens.build_corpus().items()
        },
    }
