"""Hosted-run runner-TD fixtures, written by ``generate_sandbox_fixtures.py``. Test-only material:
every key is derived from a fixed label, so a re-run yields identical bytes and no private key is
committed.

* ``sandbox_start_v2_runner.json``: SL-07 payload v2 (role ``runner`` only), valid and invalid;
* ``sandbox_session_v2_runner.json``: signed ``chutes.sandbox-session.v2`` sessions, the
  absent-field rule (a v1 session carrying any v2 key, even as null, is refused) and invalid v2
  sessions.

The values below are neutral (documentation address ``198.51.100.10``); shared constants come
from the v1 generator so one change regenerates every file.
"""

from __future__ import annotations

import hashlib
import json
import sys
from datetime import timedelta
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
from chutes_sandbox_common import sandbox_egress_plan as plan_module  # noqa: E402
from chutes_sandbox_common import sandbox_session as ss  # noqa: E402
from cryptography.hazmat.primitives import serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import x25519  # noqa: E402

GENERATOR = v1.GENERATOR
API_ENDPOINT = {"address": "198.51.100.10", "port": 9443}
RUNNER_RECORD_SHA256 = hashlib.sha256(b"fixture runner build record harbor").hexdigest()
RUNNER_MANIFEST_DIGEST = (
    "sha256:" + hashlib.sha256(b"fixture runner image harbor").hexdigest()
)
RUNNER_REPOSITORY = "sandbox/runner/harbor"
RUNNER_SECCOMP_SHA256 = hashlib.sha256(b"fixture runner seccomp").hexdigest()
RUNNER_SANDBOX_ID = "6a1b2c3d-4e5f-4a6b-8c7d-8e9f0a1b2c3d"
RUNNER_RUN_ID = "run-7f3e"
RUNNER_SPEC_SHA256 = hashlib.sha256(b"fixture run spec").hexdigest()


def uuid_from(label: str) -> str:
    """A deterministic lowercase uuid4 string."""
    raw = bytearray(hashlib.sha256(f"uuid/{label}".encode()).digest()[:16])
    raw[6] = (raw[6] & 0x0F) | 0x40
    raw[8] = (raw[8] & 0x3F) | 0x80
    text = raw.hex()
    return f"{text[:8]}-{text[8:12]}-{text[12:16]}-{text[16:20]}-{text[20:]}"


def x25519_key(label: str) -> x25519.X25519PrivateKey:
    return x25519.X25519PrivateKey.from_private_bytes(
        hashlib.sha256(f"{label}/x25519".encode()).digest()
    )


def x25519_public_hex(key) -> str:
    public = key.public_key() if isinstance(key, x25519.X25519PrivateKey) else key
    return public.public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    ).hex()


def runner_start_payload(
    *,
    sandbox_id: str = RUNNER_SANDBOX_ID,
    run_id: str = RUNNER_RUN_ID,
    run_spec_sha256: str = RUNNER_SPEC_SHA256,
    provider: str | None = "chutes",
    repository: str = RUNNER_REPOSITORY,
    manifest_digest: str = RUNNER_MANIFEST_DIGEST,
    build_record_sha256: str = RUNNER_RECORD_SHA256,
    lifetime_max_seconds: int = 86400,
    version: int = 2,
    tee: str = "tdx",
    **overrides,
) -> dict:
    """SL-07 payload v2: v1's closed key set plus ``run_spec_sha256``, role ``runner`` only.
    ``version`` 3: the payload for a v3 session (runtime policy v2, the TEE's release).
    """
    if version == 3:
        overrides = {
            "runtime": v1.RUNTIME_TMPFS_V2,
            **v1.payload_v3(tee),
            **overrides,
        }
    payload = v1.start_payload(
        sandbox_id=sandbox_id,
        run_id=run_id,
        trial_id=None,
        role="runner",
        caller_kind="runner",
        image={
            "mirror": v1.MIRROR_ENDPOINT,
            "repository": repository,
            "manifest_digest": manifest_digest,
            "platform": "linux/amd64",
            "build_record_sha256": build_record_sha256,
            "upstream_reference": None,
        },
        process={"user": None, "workdir": None, "env": {}},
        runtime=v1.RUNTIME_TMPFS,
        egress_plan=ss.runner_plan(provider),
        lifetime_max_seconds=lifetime_max_seconds,
    )
    payload["run_spec_sha256"] = run_spec_sha256
    payload.update(overrides)
    return payload


def make_runner_session(
    *,
    sandbox_id: str = RUNNER_SANDBOX_ID,
    run_id: str = RUNNER_RUN_ID,
    run_spec_sha256: str = RUNNER_SPEC_SHA256,
    provider: str | None = "chutes",
    repository: str = RUNNER_REPOSITORY,
    manifest_digest: str = RUNNER_MANIFEST_DIGEST,
    build_record_sha256: str = RUNNER_RECORD_SHA256,
    api_endpoint: dict | None = None,
    label: str | None = None,
    lifetime_max_seconds: int = 86400,
    version: int = 2,
    tee: str = "tdx",
):
    """A signed v2 runner session: ``(session, signature, payload, transcript_key, release_key)``.
    ``version`` 3: the v3 runner session of a ``tee`` member.

    Every TD gets its own boot key, transcript key T and key-release key R, derived from
    ``label`` (default: the sandbox id)."""
    label = label or sandbox_id
    boot_key = v1.ec_key(f"{label}/boot")
    boot_cert = v1.boot_certificate(boot_key, f"{label}/boot")
    transcript_key = v1.ed25519_key(f"{label}/transcript")
    release_key = x25519_key(f"{label}/release")
    serving_key = v1.ec_key(f"{label}/serving")
    payload = runner_start_payload(
        sandbox_id=sandbox_id,
        run_id=run_id,
        run_spec_sha256=run_spec_sha256,
        provider=provider,
        repository=repository,
        manifest_digest=manifest_digest,
        build_record_sha256=build_record_sha256,
        lifetime_max_seconds=lifetime_max_seconds,
        version=version,
        tee=tee,
    )
    plan = payload["egress_plan"]
    session = {
        "schema": ss.SESSION_SCHEMA_V2,
        "sandbox_id": sandbox_id,
        "run_id": run_id,
        "trial_id": None,
        "role": "runner",
        "caller_kind": "runner",
        "run_spec_sha256": run_spec_sha256,
        "start_request_sha256": ss.canonical_sha256(payload),
        "service_nonce": v1.SERVICE_NONCE,
        "server_id": v1.SERVER_ID,
        "measurement_name": v1.MEASUREMENT_NAME,
        "enrollment_generation": v1.ENROLLMENT_GENERATION,
        "release_id": v1.RELEASE_ID,
        "provider": "gcp",
        "tee_type": "tdx",
        "image_sha256": None,
        "task_image": {
            "mirror": v1.MIRROR_ENDPOINT,
            "repository": repository,
            "manifest_digest": manifest_digest,
            "platform": "linux/amd64",
            "mirror_ca_sha256": v1.MIRROR_CA_SHA256,
            "build_record_sha256": build_record_sha256,
            "upstream_reference": None,
        },
        "process": {
            "requested": ss.runner_process_requested(),
            "effective": ss.runner_process_effective(),
            "argv": list(ss.RUNNER_ARGV),
        },
        "runtime": {
            "runtime_policy_sha256": ss.canonical_sha256(v1.RUNTIME_TMPFS),
            "storage_mode": "tmpfs",
            "tmpfs_bytes": v1.RUNTIME_TMPFS["storage"]["tmpfs_bytes"],
        },
        "posture": {
            "version": ss.RUNNER_POSTURE_VERSION,
            "uid_map": "0:300000:65536",
            "gid_map": "0:300000:65536",
            "capabilities": [],
            "no_new_privileges": True,
            "seccomp_sha256": RUNNER_SECCOMP_SHA256,
            "healthcheck": "disabled",
            "maintenance_access": False,
            "read_only_root": True,
            "runner_socket": ss.RUNNER_SOCKET_PATH,
        },
        "egress": {
            "plan": plan,
            "plan_sha256": plan_module.plan_sha256(plan),
            "mechanism": ss.EGRESS_MECHANISM,
            "dns_upstreams": v1.DNS_UPSTREAMS,
            "platform_endpoints_sha256": ss.canonical_sha256(v1.platform_endpoints()),
            "ca_bundle_sha256": v1.CA_BUNDLE_SHA256,
            "api_endpoint": dict(api_endpoint or API_ENDPOINT),
        },
        "keys": {
            "transcript_ed25519": ss.transcript_public_hex(transcript_key),
            "serving_leaf_spki_sha256": ss.spki_sha256(serving_key.public_key()),
            "client_spki_sha256": payload["client_spki_sha256"],
            "issuer_spki_sha256": ss.spki_sha256(boot_cert),
            "issuer_cert_pem": v1.pem(boot_cert),
            "key_release_x25519": x25519_public_hex(release_key),
        },
        "agent_version": "sandbox-agent-v2",
        "sandboxd_version": "sandboxd-v2",
        "egress_service_sha256": v1.EGRESS_SERVICE_SHA256,
        "issued_at": ss.wall_time(v1.ISSUED_AT),
        "monotonic_anchor_ns": 1_000_000_000,
        "lifetime_max_seconds": payload["lifetime_max_seconds"],
        "bootstrap_deadline_seconds": payload["bootstrap_deadline_seconds"],
    }
    if version == 3:
        session = v1.session_v3(session, runtime=payload["runtime"], tee=tee)
    signature = ss.sign_session(session, boot_key, deterministic=True)
    return session, signature, payload, transcript_key, release_key


def build_start_v2() -> dict:
    """SL-07 payload v2 vectors. Every invalid payload is refused ``body_invalid``."""
    valid = [
        {"name": "runner_model_run", "payload": runner_start_payload()},
        {
            "name": "runner_oracle_run",
            "payload": runner_start_payload(provider=None),
        },
    ]
    for item in valid:
        item["start_request_sha256"] = ss.canonical_sha256(item["payload"])

    def runner(**changes):
        return runner_start_payload(**changes)

    def without(key):
        payload = runner_start_payload()
        del payload[key]
        return payload

    def image(**changes):
        value = dict(runner_start_payload()["image"])
        value.update(changes)
        return runner_start_payload(image=value)

    agent = v1.start_payload(
        run_id="run-0b5e",
        trial_id="trial-0b5e-1",
        role="agent",
        caller_kind="runner",
    )
    invalid = [
        ("missing_run_spec_sha256", without("run_spec_sha256")),
        ("run_spec_sha256_not_hex", runner(run_spec_sha256="0" * 63)),
        (
            "process_not_empty",
            runner(process={"user": "root", "workdir": None, "env": {}}),
        ),
        (
            "process_env_not_empty",
            runner(process={"user": None, "workdir": None, "env": {"A": "1"}}),
        ),
        ("runtime_scratch", runner(runtime=v1.RUNTIME_SCRATCH)),
        ("image_under_tasks", image(repository="sandbox/tasks/harbor")),
        ("image_without_runner_record", image(build_record_sha256=None)),
        (
            "image_with_upstream_reference",
            image(upstream_reference="docker.io/library/python:3.12-slim"),
        ),
        ("trial_id_set", runner(trial_id="trial-0b5e-1")),
        ("run_id_null", runner(run_id=None)),
        ("caller_kind_password", runner(caller_kind="password")),
        (
            "plan_with_two_hosts",
            runner(
                egress_plan={
                    **ss.runner_plan("chutes"),
                    "agent": {
                        "allow": [
                            {"host": "llm.chutes.ai", "ports": [443]},
                            {"host": "pypi.org", "ports": [443]},
                        ]
                    },
                }
            ),
        ),
        (
            "plan_with_a_setup_phase",
            runner(
                egress_plan={
                    **ss.runner_plan("chutes"),
                    "setup": {"allow": [{"host": "pypi.org"}]},
                }
            ),
        ),
        (
            "plan_other_port",
            runner(
                egress_plan={
                    **ss.runner_plan("chutes"),
                    "agent": {"allow": [{"host": "llm.chutes.ai", "ports": [80]}]},
                }
            ),
        ),
        # A chutes runner plan is exactly its five hosts in order; the
        # earlier one-host form, another order, a missing host or an extra one is refused.
        (
            "plan_chutes_one_host",
            runner(
                egress_plan={
                    **ss.runner_plan("chutes"),
                    "agent": {"allow": [{"host": "llm.chutes.ai", "ports": [443]}]},
                }
            ),
        ),
        (
            "plan_chutes_hosts_unsorted",
            runner(
                egress_plan={
                    **ss.runner_plan("chutes"),
                    "agent": {
                        "allow": list(
                            reversed(ss.runner_plan("chutes")["agent"]["allow"])
                        )
                    },
                }
            ),
        ),
        (
            "plan_chutes_hosts_without_api",
            runner(
                egress_plan={
                    **ss.runner_plan("chutes"),
                    "agent": {
                        "allow": [
                            rule
                            for rule in ss.runner_plan("chutes")["agent"]["allow"]
                            if rule["host"] != "api.chutes.ai"
                        ]
                    },
                }
            ),
        ),
        (
            "plan_chutes_hosts_and_pypi",
            runner(
                egress_plan={
                    **ss.runner_plan("chutes"),
                    "agent": {
                        "allow": [
                            *ss.runner_plan("chutes")["agent"]["allow"],
                            {"host": "pypi.org", "ports": [443]},
                        ]
                    },
                }
            ),
        ),
        (
            "v1_agent_payload_with_run_spec_sha256",
            {**agent, "run_spec_sha256": "a" * 64},
        ),
        (
            "v1_console_payload_with_run_spec_sha256",
            {**v1.start_payload(), "run_spec_sha256": "a" * 64},
        ),
        (
            "v1_agent_payload_with_null_run_spec_sha256",
            {**agent, "run_spec_sha256": None},
        ),
    ]
    return {
        "schema": "chutes.sandbox-start-vectors.v2",
        "generator": GENERATOR,
        "command": "start_sandbox",
        "role": "runner",
        "payload_keys": sorted(runner_start_payload()),
        "runner_repository_prefix": ss.RUNNER_REPOSITORY_PREFIX,
        "runner_plans": {
            "chutes": ss.runner_plan("chutes"),
            "openrouter": ss.runner_plan("openrouter"),
            "oracle": ss.runner_plan(None),
        },
        "api_endpoint_file": {
            "path": "/etc/chutes-sandbox/api-endpoint.json",
            "document": API_ENDPOINT,
        },
        "payloads": {
            "valid": valid,
            "invalid": [
                {"name": name, "payload": payload, "code": "body_invalid"}
                for name, payload in invalid
            ],
        },
    }


def build_session_v2() -> dict:
    """Signed v2 runner sessions, the absent-field rule and invalid sessions."""
    sessions = []
    named = {}
    for name, provider in (("runner_model_run", "chutes"), ("runner_oracle_run", None)):
        sandbox_id = uuid_from(f"session-v2/{name}")
        session, signature, payload, transcript_key, release_key = make_runner_session(
            sandbox_id=sandbox_id, provider=provider
        )
        named[name] = (session, signature)
        sessions.append(
            {
                "name": name,
                "scheme": "ecdsa-p256-sha256",
                "session": session,
                "signature": signature,
                "session_sha256": ss.session_sha256(session),
                "start_payload": payload,
                "n_hex": ss.quote_nonce(session, signature),
                "transcript_ed25519": ss.transcript_public_hex(transcript_key),
                "key_release_x25519": x25519_public_hex(release_key),
            }
        )
    session, signature = named["runner_model_run"]

    def changed(**changes):
        value = json.loads(json.dumps(session))
        for path, item in changes.items():
            target = value
            parts = path.split("__")
            for part in parts[:-1]:
                target = target[part]
            if item is _DELETE:
                del target[parts[-1]]
            else:
                target[parts[-1]] = item
        return value

    invalid_v2 = [
        ("missing_key_release_x25519", changed(keys__key_release_x25519=_DELETE)),
        ("null_key_release_x25519", changed(keys__key_release_x25519=None)),
        ("missing_api_endpoint", changed(egress__api_endpoint=_DELETE)),
        (
            "api_endpoint_hostname",
            changed(
                egress__api_endpoint={"address": "sandbox-api.example", "port": 9443}
            ),
        ),
        ("missing_run_spec_sha256", changed(run_spec_sha256=_DELETE)),
        ("role_agent", changed(role="agent")),
        ("trial_id_set", changed(trial_id="trial-0b5e-1")),
        ("caller_kind_password", changed(caller_kind="password")),
        ("posture_v1", changed(posture__version=ss.POSTURE_VERSION)),
        ("posture_with_capabilities", changed(posture__capabilities=["CAP_CHOWN"])),
        ("posture_writable_root", changed(posture__read_only_root=False)),
        (
            "process_requested_not_empty",
            changed(process__requested=ss.process_summary("root", None, {})),
        ),
        (
            "process_effective_other_user",
            changed(
                process__effective=ss.process_summary(
                    "root", "/work", ss.RUNNER_PROCESS_ENV
                )
            ),
        ),
        ("repository_under_tasks", changed(task_image__repository="sandbox/tasks/x")),
        (
            "storage_scratch",
            changed(runtime__storage_mode="scratch", runtime__tmpfs_bytes=0),
        ),
        ("unknown_field", {**session, "model_key": "x"}),
    ]
    v1_session = v1.make_session(
        v1.ec_key("boot-ec"), v1.boot_certificate(v1.ec_key("boot-ec"), "boot-ec")
    )[0]

    def v1_with(path, item):
        value = json.loads(json.dumps(v1_session))
        target = value
        parts = path.split("__")
        for part in parts[:-1]:
            target = target[part]
        target[parts[-1]] = item
        return value

    absent_field_rule = []
    for field, item in (
        ("run_spec_sha256", "a" * 64),
        ("run_spec_sha256", None),
        ("keys__key_release_x25519", "b" * 64),
        ("keys__key_release_x25519", None),
        ("egress__api_endpoint", dict(API_ENDPOINT)),
        ("egress__api_endpoint", None),
    ):
        suffix = "null" if item is None else "set"
        absent_field_rule.append(
            {
                "name": f"v1_with_{field.split('__')[-1]}_{suffix}",
                "session": v1_with(field, item),
            }
        )
    return {
        "schema": "chutes.sandbox-session-vectors.v2",
        "generator": GENERATOR,
        "constants": {
            "session_schema_v2": ss.SESSION_SCHEMA_V2,
            "record_schema_v2": ss.RECORD_SCHEMA_V2,
            "runner_posture_version": ss.RUNNER_POSTURE_VERSION,
            "runner_socket_path": ss.RUNNER_SOCKET_PATH,
            "runner_argv": list(ss.RUNNER_ARGV),
            "runner_process_env": ss.RUNNER_PROCESS_ENV,
            "session_keys_v2": list(ss.SESSION_KEYS_V2),
            "v1_absent_fields": [
                "run_spec_sha256",
                "keys.key_release_x25519",
                "egress.api_endpoint",
            ],
        },
        "sessions": sessions,
        "invalid_v2_sessions": [
            {"name": name, "session": value, "signature": signature}
            for name, value in invalid_v2
        ],
        "v1_sessions_carrying_a_v2_field": absent_field_rule,
    }


# --- chain writers ----------------------------------------------------------------------------

WORK_EVENTS = {"oom_kill": 0, "pids_max": 0, "enospc": 0}
PROVIDER_ADDRESS = "203.0.113.7"


class RunnerChain:
    """A writer for a v2 runner TD's chain (independent of sandboxd's sequencer). Time is a
    monotonic nanosecond clock from the session's anchor; each record takes 1 ms unless the
    clock is moved; ``wall_time`` is ``issued_at`` plus the same elapsed time."""

    def __init__(self, session, transcript_key, *, step_ns: int = 1_000_000):
        self.session = session
        self.sandbox_id = session["sandbox_id"]
        self.digest = ss.session_sha256(session)
        self.key = transcript_key
        self.entries: list = []
        self.prev = ss.ZERO_SHA256
        self.phase, self.revision, self.started = "bootstrap", 0, False
        self.unknown = 0
        self.anchor = session["monotonic_anchor_ns"]
        self.now = self.anchor + 1_000_000
        self.step_ns = step_ns
        self.open_calls: dict = {}
        self.exit_cause = None
        self.conn = 0
        self.accepted = 0
        # A v3 runner session's chain is record v3 with v3's ``open``.
        self.v3 = session["schema"] == ss.SESSION_SCHEMA_V3

    # clock -------------------------------------------------------------------------------------

    def wait(self, seconds: int = 0, ns: int = 0) -> None:
        self.now += seconds * 1_000_000_000 + ns

    def at(self, ns: int) -> None:
        assert ns >= self.now, "the monotonic clock does not go back"
        self.now = ns

    def wall(self, mono_ns: int) -> str:
        return ss.wall_time(
            v1.ISSUED_AT + timedelta(microseconds=(mono_ns - self.anchor) // 1000)
        )

    # records -----------------------------------------------------------------------------------

    def add(
        self, op, stage, data, *, observer, request_id=None, caller_kind=None, **over
    ):
        start = self.now
        record = {
            "schema": ss.RECORD_SCHEMA_V3 if self.v3 else ss.RECORD_SCHEMA_V2,
            "sandbox_id": self.sandbox_id,
            "session_sha256": self.digest,
            "seq": len(self.entries),
            "prev_sha256": self.prev,
            "op": op,
            "stage": stage,
            "request_id": request_id,
            "caller_kind": caller_kind,
            "egress_phase": self.phase,
            "egress_revision": self.revision,
            "candidate_started": self.started,
            "observer": observer,
            "mono_start_ns": start,
            "mono_end_ns": start + 500,
            "wall_time": self.wall(start),
            "data": data,
        }
        record.update(over)
        self.now = start + self.step_ns
        signature = ss.sign_record(record, self.key)
        self.entries.append({"record": record, "signature": signature})
        self.prev = ss.record_link(record, signature)
        return record

    def open(self):
        data = (
            v1.open_data_v3(self.session["tee_type"])
            if self.v3
            else {"state": "bootstrap"}
        )
        return self.add("open", "outcome", data, observer="sandboxd")

    def health(self):
        return self.add(
            "egress_health",
            "outcome",
            {"restarts": 0, "dot_failures": 0, "fenced": False},
            observer="egress",
        )

    def begin(
        self, release=None, *, provider="chutes", key_generation=1, status="completed"
    ):
        rid = f"begin:{self.sandbox_id}"
        self.add(
            "begin",
            "accept",
            {
                "if_session_sha256": self.digest,
                "release_sha256": (
                    ss.release_sha256(release) if release is not None else "e" * 64
                ),
                "provider": provider,
                "key_generation": key_generation if provider else None,
            },
            observer="sandboxd",
            request_id=rid,
            caller_kind="service",
        )
        if status == "completed":
            self.phase, self.revision, self.started = "agent", self.revision + 1, True
            data = {
                "status": "completed",
                "phase": "agent",
                "candidate_started": True,
                "error_code": None,
            }
        else:
            data = {
                "status": "failed",
                "phase": None,
                "candidate_started": False,
                "error_code": "sandbox_not_running",
            }
        return self.add(
            "begin",
            "outcome",
            data,
            observer="sandboxd",
            request_id=rid,
            caller_kind="service",
        )

    def start(self, release=None, *, provider="chutes"):
        """``open``, health, a completed ``begin``: the runner process starts."""
        self.open()
        self.health()
        self.begin(release, provider=provider)

    def event(self, kind, data):
        return self.add(kind, "event", data, observer="runner")

    def accept(self, kind, data):
        record = self.add(kind, "accept", data, observer="runner")
        self.open_calls[data["call_id"]] = kind
        return record

    def outcome(self, kind, data):
        self.open_calls.pop(data["call_id"], None)
        return self.add(kind, "outcome", data, observer="runner")

    def relay(self, *, end=True):
        """A relayed connection to the session's API endpoint (``route: "api"``)."""
        self.conn += 1
        self.accepted += 1
        conn = self.conn
        self.add(
            "egress_accept",
            "accept",
            {
                "conn_id": conn,
                "route": "api",
                "dest": ss.api_endpoint_dest(self.session["egress"]["api_endpoint"]),
                "phase": self.phase,
            },
            observer="egress",
        )
        if end:
            self.end(conn)
        return conn

    def provider_conn(self, name="llm.chutes.ai", *, end=True):
        self.conn += 1
        self.accepted += 1
        conn = self.conn
        self.add(
            "egress_accept",
            "accept",
            {
                "conn_id": conn,
                "phase": self.phase,
                "name": name,
                "port": 443,
                "rule_index": 0,
                "authority": name,
                "dialled_address": PROVIDER_ADDRESS,
            },
            observer="egress",
        )
        if end:
            self.end(conn)
        return conn

    def end(self, conn, outcome="closed"):
        return self.add(
            "egress_end",
            "outcome",
            {"conn_id": conn, "bytes_up": 517, "bytes_down": 4096, "outcome": outcome},
            observer="egress",
        )

    def runner_exit(self, cause, *, exit_code=0, oom_kill=False):
        self.exit_cause = cause
        return self.add(
            "runner_exit",
            "event",
            {
                "exit_code": exit_code if cause == "exited" else None,
                "oom_kill": oom_kill,
                "cause": cause,
            },
            observer="sandboxd",
        )

    def settle(self):
        """One sandboxd settlement per open runner accept, in accept order."""
        cause = "runner_exit" if self.exit_cause == "exited" else "close"
        for call_id, kind in list(self.open_calls.items()):
            self.add(
                kind,
                "outcome",
                {
                    "call_id": call_id,
                    "status": "outcome_unknown",
                    "settled_by": "sandboxd",
                    "cause": cause,
                },
                observer="sandboxd",
            )
            self.unknown += 1
        self.open_calls.clear()

    def _fence_and_close(self, rid, caller, reason):
        self.add(
            "egress_summary",
            "outcome",
            {
                "phase": self.phase,
                "accepted": self.accepted,
                "denied_total": 0,
                "denied": [],
                "udp_drops": 0,
                "icmp_drops": 0,
            },
            observer="egress",
        )
        self.health()
        return self.add(
            "close",
            "outcome",
            {
                "status": "completed",
                "records": len(self.entries),
                "head_sha256": self.prev,
                "unknown_outcomes": self.unknown,
                "work_events": dict(WORK_EVENTS),
                "egress": {
                    "accepted": self.accepted,
                    "denied_total": 0,
                    "udp_drops": 0,
                    "icmp_drops": 0,
                },
                "reason": reason,
            },
            observer="sandboxd",
            request_id=rid,
            caller_kind=caller,
        )

    def close_s1(self, *, exit_code=0, oom_kill=False):
        """The runner exits; ``runner_exit {exited}``, the self-close ``runner_exited``,
        settlements, the egress fence and the close outcome."""
        self.runner_exit("exited", exit_code=exit_code, oom_kill=oom_kill)
        rid = f"self:{self.sandbox_id}"
        self.add(
            "close",
            "accept",
            {"reason": "runner_exited"},
            observer="sandboxd",
            request_id=rid,
        )
        self.settle()
        return self._fence_and_close(rid, None, "runner_exited")

    def close_s2(self, *, reason="deleted", before_exit=None):
        """A requested close (or the lifetime) while the runner lives: the close accept,
        ``runner_exit {close}``, settlements, the egress fence and the close outcome.
        ``before_exit`` writes runner records between the close accept and the exit."""
        lifetime = reason == "lifetime_expired"
        rid = f"{'self' if lifetime else 'close'}:{self.sandbox_id}"
        caller = None if lifetime else "service"
        self.add(
            "close",
            "accept",
            {"reason": reason},
            observer="sandboxd",
            request_id=rid,
            caller_kind=caller,
        )
        if before_exit is not None:
            before_exit(self)
        self.runner_exit("close")
        self.settle()
        return self._fence_and_close(rid, caller, reason)

    def close_bootstrap(self, *, reason="start_failed"):
        """A runner TD that never started its runner (a failed ``begin``)."""
        rid = f"self:{self.sandbox_id}"
        self.add(
            "close", "accept", {"reason": reason}, observer="sandboxd", request_id=rid
        )
        self.add(
            "egress_summary",
            "outcome",
            {
                "phase": "bootstrap",
                "accepted": 0,
                "denied_total": 0,
                "denied": [],
                "udp_drops": 0,
                "icmp_drops": 0,
            },
            observer="egress",
        )
        self.health()
        return self.add(
            "close",
            "outcome",
            {
                "status": "completed",
                "records": len(self.entries),
                "head_sha256": self.prev,
                "unknown_outcomes": self.unknown,
                "work_events": dict(WORK_EVENTS),
                "egress": {
                    "accepted": 0,
                    "denied_total": 0,
                    "udp_drops": 0,
                    "icmp_drops": 0,
                },
                "reason": reason,
            },
            observer="sandboxd",
            request_id=rid,
        )


# --- the release envelope vectors (canary keys only) -----------------------------------------

CANARY_CREDENTIAL = "canary-runner-credential-3f9d2c1a7b6e"
CANARY_PROVIDER_KEY = "canary-provider-key-8e7d6c5b4a39"


def _release_sessions() -> dict:
    """Runner TDs for the envelope vectors: two of one run (the replay case), one of another
    run, an oracle run, and a re-issued session of the first TD (another session digest).
    """
    specs = {
        "runner_a": dict(label="release/runner_a"),
        "runner_b_same_run": dict(label="release/runner_b"),
        "runner_other_run": dict(label="release/runner_c", run_id="run-9a1c"),
        "runner_oracle": dict(label="release/runner_oracle", provider=None),
        "runner_a_reissued": dict(
            label="release/runner_a",
            lifetime_max_seconds=43200,
            sandbox_from="runner_a",
        ),
    }
    out = {}
    for name, spec in specs.items():
        spec = dict(spec)
        label = spec.pop("label")
        source = spec.pop("sandbox_from", None)
        sandbox_id = out[source][0]["sandbox_id"] if source else uuid_from(label)
        out[name] = make_runner_session(sandbox_id=sandbox_id, label=label, **spec)
    return out


def _x25519_private_hex(key) -> str:
    return key.private_bytes(
        serialization.Encoding.Raw,
        serialization.PrivateFormat.Raw,
        serialization.NoEncryption(),
    ).hex()


def _reseal(release, recipient_session, recipient_key, *, header=None, plaintext=None):
    """An envelope built outside ``seal_release`` (for refusals ``seal_release`` cannot
    produce): ``header`` replaces the header and ``plaintext`` the sealed bytes."""
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    header = dict(header or release["header"])
    ephemeral = x25519_key("release/ephemeral/resealed")
    header["ephemeral_x25519"] = x25519_public_hex(ephemeral)
    recipient = x25519.X25519PublicKey.from_public_bytes(
        bytes.fromhex(header["recipient_x25519"])
    )
    key = ss._release_key(ephemeral.exchange(recipient), header)
    ciphertext = AESGCM(key).encrypt(b"\0" * 12, plaintext, ss.canonical(header))
    import base64

    return {
        "header": header,
        "ciphertext": base64.b64encode(ciphertext).decode("ascii"),
    }


def build_release_vectors() -> dict:
    sessions = _release_sessions()
    a_session, _, _, _, a_key = sessions["runner_a"]
    b_session, _, _, _, b_key = sessions["runner_b_same_run"]
    ephemeral = {
        name: x25519_key(f"release/ephemeral/{name}") for name in ("chutes", "oracle")
    }
    sealed = ss.seal_release(
        a_session,
        credential=CANARY_CREDENTIAL,
        provider="chutes",
        provider_key=CANARY_PROVIDER_KEY,
        key_generation=3,
        ephemeral=ephemeral["chutes"],
    )
    oracle_session = sessions["runner_oracle"][0]
    oracle = ss.seal_release(
        oracle_session,
        credential=CANARY_CREDENTIAL,
        provider=None,
        provider_key=None,
        key_generation=None,
        ephemeral=ephemeral["oracle"],
    )

    def with_header(**changes):
        value = json.loads(json.dumps(sealed))
        value["header"].update(changes)
        return value

    def flipped():
        import base64

        value = json.loads(json.dumps(sealed))
        raw = bytearray(base64.b64decode(value["ciphertext"]))
        raw[0] ^= 1
        value["ciphertext"] = base64.b64encode(bytes(raw)).decode("ascii")
        return value

    b_header = dict(sealed["header"])
    b_header.update(
        {
            "sandbox_id": b_session["sandbox_id"],
            "session_sha256": ss.session_sha256(b_session),
            "recipient_x25519": b_session["keys"]["key_release_x25519"],
        }
    )
    replay_rebound = json.loads(json.dumps(sealed))
    replay_rebound["header"] = b_header
    good_plain = {
        "credential": CANARY_CREDENTIAL,
        "provider": "chutes",
        "provider_key": CANARY_PROVIDER_KEY,
    }
    refused = [
        # (name, release, open with session, open with key, reason)
        ("open_in_a_v1_agent_session", sealed, "v1_agent", "runner_a", "role"),
        (
            "header_role_agent",
            with_header(role="agent"),
            "runner_a",
            "runner_a",
            "role",
        ),
        (
            "wrong_session_same_td",
            sealed,
            "runner_a_reissued",
            "runner_a",
            "session_sha256",
        ),
        (
            "header_schema_changed",
            with_header(schema="chutes.runner-key-release.v2"),
            "runner_a",
            "runner_a",
            "malformed",
        ),
        (
            "ciphertext_not_base64",
            {**sealed, "ciphertext": "not base64!"},
            "runner_a",
            "runner_a",
            "malformed",
        ),
        (
            "extra_envelope_key",
            {**sealed, "note": None},
            "runner_a",
            "runner_a",
            "malformed",
        ),
        (
            "replayed_to_a_second_runner_td",
            sealed,
            "runner_b_same_run",
            "runner_b_same_run",
            "sandbox",
        ),
        ("wrong_run", sealed, "runner_other_run", "runner_other_run", "sandbox"),
        (
            "header_run_changed",
            with_header(run_id="run-9a1c"),
            "runner_a",
            "runner_a",
            "run",
        ),
        (
            "header_session_changed",
            with_header(session_sha256="0" * 64),
            "runner_a",
            "runner_a",
            "session_sha256",
        ),
        (
            "header_run_spec_changed",
            with_header(run_spec_sha256="1" * 64),
            "runner_a",
            "runner_a",
            "run_spec",
        ),
        ("wrong_recipient_key", sealed, "runner_a", "runner_b_same_run", "recipient"),
        (
            "replay_rebound_to_the_second_td",
            replay_rebound,
            "runner_b_same_run",
            "runner_b_same_run",
            "decrypt",
        ),
        (
            "header_provider_changed",
            with_header(provider="openrouter"),
            "runner_a",
            "runner_a",
            "decrypt",
        ),
        (
            "header_key_generation_changed",
            with_header(key_generation=4),
            "runner_a",
            "runner_a",
            "decrypt",
        ),
        ("ciphertext_flipped", flipped(), "runner_a", "runner_a", "decrypt"),
        (
            "plaintext_provider_mismatch",
            _reseal(
                sealed,
                a_session,
                a_key,
                plaintext=ss.canonical({**good_plain, "provider": "openrouter"}),
            ),
            "runner_a",
            "runner_a",
            "plaintext",
        ),
        (
            "plaintext_not_canonical",
            _reseal(
                sealed, a_session, a_key, plaintext=json.dumps(good_plain).encode()
            ),
            "runner_a",
            "runner_a",
            "plaintext",
        ),
    ]
    v1_session = v1.make_session(
        v1.ec_key("boot-ec"),
        v1.boot_certificate(v1.ec_key("boot-ec"), "boot-ec"),
        caller_kind="runner",
    )[0]
    return {
        "schema": "chutes.runner-key-release-vectors.v1",
        "generator": GENERATOR,
        "note": (
            "Synthetic canary keys and values derived from fixed labels; never real "
            "credentials. Recipient and ephemeral X25519 private keys are listed so the API's "
            "and sandboxd's tests can reproduce sealing and opening."
        ),
        "constants": {
            "release_schema": ss.RELEASE_SCHEMA,
            "header_keys": list(ss.RELEASE_HEADER_KEYS),
            "plaintext_keys": list(ss.RELEASE_PLAINTEXT_KEYS),
            "info_prefix": ss.RELEASE_INFO_PREFIX.decode("ascii"),
            "refusals": list(ss.RELEASE_REFUSALS),
            "canaries": [CANARY_CREDENTIAL, CANARY_PROVIDER_KEY],
        },
        "sessions": {
            **{
                name: {
                    "session": session,
                    "signature": signature,
                    "recipient_private_x25519": _x25519_private_hex(key),
                }
                for name, (session, signature, _, _, key) in sessions.items()
            },
            "v1_agent": {
                "session": v1_session,
                "signature": None,
                "recipient_private_x25519": None,
            },
        },
        "valid": [
            {
                "name": "chutes_model_run",
                "session": "runner_a",
                "ephemeral_private_x25519": _x25519_private_hex(ephemeral["chutes"]),
                "seal": {"provider": "chutes", "key_generation": 3},
                "release": sealed,
                "release_sha256": ss.release_sha256(sealed),
                "plaintext": good_plain,
            },
            {
                "name": "oracle_run",
                "session": "runner_oracle",
                "ephemeral_private_x25519": _x25519_private_hex(ephemeral["oracle"]),
                "seal": {"provider": None, "key_generation": None},
                "release": oracle,
                "release_sha256": ss.release_sha256(oracle),
                "plaintext": {
                    "credential": CANARY_CREDENTIAL,
                    "provider": None,
                    "provider_key": None,
                },
            },
        ],
        "refused": [
            {
                "name": name,
                "release": release,
                "open_with_session": session_name,
                "open_with_key": key_name,
                "reason": reason,
            }
            for name, release, session_name, key_name, reason in refused
        ],
    }


# --- SL-19 intake lines (legal, illegal order, oversize, malformed) ---------------

H0 = hashlib.sha256(b"fixture body").hexdigest()


def _append(kind, stage, data) -> str:
    return json.dumps(
        {"op": "append", "kind": kind, "stage": stage, "data": data}, sort_keys=True
    )


def _run_open_data(**over):
    data = {
        "run_id": RUNNER_RUN_ID,
        "run_spec_sha256": RUNNER_SPEC_SHA256,
        "runner_version": {"version": "0.4.0", "commit": "a" * 40},
        "harness": "harbor",
        "agent": "terminus-2",
        "provider": "chutes",
        "model": "moonshotai/Kimi-K2.6-TEE",
        "claim": {"sent_ns": 2_000_000_000, "received_ns": 2_100_000_000},
    }
    data.update(over)
    return data


def _run_call(call_id, route="trial_upsert", trial_id="trial-1"):
    return _append(
        "run_call",
        "accept",
        {"call_id": call_id, "route": route, "trial_id": trial_id, "body_sha256": H0},
    )


def _run_call_outcome(call_id, status="completed"):
    return _append(
        "run_call",
        "outcome",
        {"call_id": call_id, "status": status, "http_status": 200},
    )


def _padded_run_open(total: int) -> str:
    """A ``run_open`` append line of exactly ``total`` bytes (content is not checked)."""
    base = _append("run_open", "event", _run_open_data(pad=""))
    return _append("run_open", "event", _run_open_data(pad="x" * (total - len(base))))


def build_intake_lines() -> bytes:
    """``intake_lines.jsonl``: one step per line. A step is ``{case, step, line | line_b64 |
    event, expect}``: ``line`` (UTF-8) or ``line_b64`` is one SL-19 request without its
    newline; ``event: "runner_exit"`` is sandboxd's exit and ``expect`` then lists the open
    accepts to settle ``[[call_id, kind, accept_seq]]`` in order. ``expect`` for a line is
    ``ok``, ``invalid_record`` or ``closed``. Each case starts a fresh intake; an accepted
    append takes the step number as its seq. Record content is never checked at intake.
    """
    handover = json.dumps({"op": "handover"})
    run_open = _append("run_open", "event", _run_open_data())
    trial_open = _append(
        "trial_open",
        "event",
        {
            "trial_id": "trial-1",
            "task_id": "terminal-bench/regex-log",
            "attempt": 1,
            "set_id": "terminal_bench_2",
            "grading_mode": "shared",
        },
    )
    raw_argv_accept = _append(
        "sandbox_call",
        "accept",
        {
            "call_id": "c-raw",
            "trial_id": "trial-1",
            "sandbox_id": uuid_from("intake/agent"),
            "op": "exec",
            "request_id": "exec:e1",
            "params": {"exec_id": "e1", "argv": ["bash", "-c", "echo hi"]},
            "body": None,
        },
    )
    finish = _append(
        "run_finish",
        "event",
        {"run_id": RUNNER_RUN_ID, "status": "completed", "manifest_sha256": H0},
    )
    trial_result = _append(
        "trial_result",
        "event",
        {
            "trial_id": "trial-1",
            "attempt": 1,
            "result_sha256": H0,
            "class": "completed",
            "reward_micros": 1_000_000,
            "detail_codes": [],
        },
    )
    cases = {
        "legal_run": [
            (handover, "ok"),
            (run_open, "ok"),
            (
                _append(
                    "run_limits",
                    "event",
                    {
                        "max_input_tokens": 262144,
                        "max_output_tokens": 16384,
                        "source_call_id": None,
                    },
                ),
                "ok",
            ),
            (trial_open, "ok"),
            (_run_call("r-1"), "ok"),
            (_run_call_outcome("r-1"), "ok"),
            (raw_argv_accept, "ok"),
            (_append("sandbox_call", "outcome", {"call_id": "c-raw"}), "ok"),
            (trial_result, "ok"),
            (_append("run_deadline", "event", {"source": "watchdog"}), "ok"),
            (finish, "ok"),
            (_run_call("r-fin", route="finish", trial_id=None), "ok"),
            (_run_call_outcome("r-fin"), "ok"),
            ("runner_exit", []),
            (trial_open, "closed"),
            (handover, "closed"),
            ("{", "closed"),
        ],
        "open_accepts_settled_at_exit": [
            (run_open, "ok"),
            (_run_call("r-1"), "ok"),
            (_append("model_call", "accept", {"call_id": "m-1"}), "ok"),
            (_run_call_outcome("r-1"), "ok"),
            (_append("sandbox_call", "accept", {"call_id": "c-1"}), "ok"),
            ("runner_exit", [["m-1", "model_call", 2], ["c-1", "sandbox_call", 4]]),
            (_append("model_call", "outcome", {"call_id": "m-1"}), "closed"),
        ],
        "run_open_first": [(trial_open, "invalid_record"), (run_open, "ok")],
        "run_open_once": [(run_open, "ok"), (run_open, "invalid_record")],
        "outcome_without_accept": [
            (run_open, "ok"),
            (_run_call_outcome("r-1"), "invalid_record"),
        ],
        "outcome_of_another_kind": [
            (run_open, "ok"),
            (_run_call("r-1"), "ok"),
            (_append("model_call", "outcome", {"call_id": "r-1"}), "invalid_record"),
            (_run_call_outcome("r-1"), "ok"),
        ],
        "call_id_used_once": [
            (run_open, "ok"),
            (_run_call("r-1"), "ok"),
            (_run_call("r-1"), "invalid_record"),
            (_run_call_outcome("r-1"), "ok"),
            (_run_call("r-1"), "invalid_record"),
            (_run_call_outcome("r-1"), "invalid_record"),
        ],
        "at_most_256_open_accepts": (
            [(run_open, "ok")]
            + [(_run_call(f"r-{index}"), "ok") for index in range(256)]
            + [
                (_run_call("r-256"), "invalid_record"),
                (_run_call_outcome("r-0"), "ok"),
                (_run_call("r-256"), "ok"),
            ]
        ),
        "after_run_finish_only_the_finish_pair": [
            (run_open, "ok"),
            (finish, "ok"),
            (trial_result, "invalid_record"),
            (_run_call("r-1"), "invalid_record"),
            (finish, "invalid_record"),
            (_run_call("r-fin", route="finish", trial_id=None), "ok"),
            (_run_call("r-fin2", route="finish", trial_id=None), "invalid_record"),
            (_run_call_outcome("r-other"), "invalid_record"),
            (_run_call_outcome("r-fin"), "ok"),
            (_run_call("r-fin3", route="finish", trial_id=None), "invalid_record"),
        ],
        "line_bound": [
            (_padded_run_open(ss.MAX_RUNNER_LINE_BYTES), "ok"),
            (_padded_run_open(ss.MAX_RUNNER_LINE_BYTES + 1), "invalid_record"),
        ],
        "malformed": [
            ("not json", "invalid_record"),
            ("[]", "invalid_record"),
            ('{"op": "append"}', "invalid_record"),
            ('{"op": "handover", "x": 1}', "invalid_record"),
            (
                '{"op": "read", "kind": "run_open", "stage": "event", "data": {}}',
                "invalid_record",
            ),
            (
                '{"op": "append", "kind": "run_open", "stage": "event", "data": {}, "x": 1}',
                "invalid_record",
            ),
            (
                '{"op": "append", "kind": "run_open", "stage": "event", "data": []}',
                "invalid_record",
            ),
            (
                '{"op": "append", "kind": "runner_exit", "stage": "event", "data": {}}',
                "invalid_record",
            ),
            (
                '{"op": "append", "kind": "close", "stage": "accept", "data": {}}',
                "invalid_record",
            ),
            (
                '{"op": "append", "kind": "run_open", "stage": "accept", "data": {}}',
                "invalid_record",
            ),
            (
                '{"op": "append", "kind": "run_call", "stage": "accept", "data": {}}',
                "invalid_record",
            ),
            (_append("run_call", "accept", {"call_id": "c" * 65}), "invalid_record"),
            (_append("run_call", "accept", {"call_id": 7}), "invalid_record"),
            (_append("run_call", "accept", {"call_id": ""}), "invalid_record"),
            (
                '{"op": "append", "op": "append", "kind": "run_open", "stage": "event", '
                '"data": {}}',
                "invalid_record",
            ),
            (
                '{"op": "append", "kind": "run_open", "stage": "event", "data": {"x": NaN}}',
                "invalid_record",
            ),
            (
                '{"op": "append", "kind": "run_open", "stage": "event", "data": {"x": 1.5}}',
                "invalid_record",
            ),
            (b'{"op": "handover", "\xff": 1}', "invalid_record"),
            (run_open, "ok"),
        ],
    }
    lines = []
    for case, steps in cases.items():
        for index, (line, expect) in enumerate(steps):
            step = {"case": case, "step": index, "expect": expect}
            if line == "runner_exit":
                step["event"] = "runner_exit"
            elif isinstance(line, bytes):
                import base64

                step["line_b64"] = base64.b64encode(line).decode("ascii")
            else:
                step["line"] = line
            lines.append(json.dumps(step, sort_keys=True, ensure_ascii=True))
    return ("\n".join(lines) + "\n").encode("ascii")


class _Delete:
    def __repr__(self) -> str:  # pragma: no cover - debugging aid
        return "<delete>"


_DELETE = _Delete()


def build_v2() -> dict:
    """``{relative path: bytes}`` for every hosted-run fixture file."""
    return {
        "sandbox_start_v2_runner.json": v1._dump(build_start_v2()),
        "sandbox_session_v2_runner.json": v1._dump(build_session_v2()),
        "sandbox_runner_v1/release_envelope.json": v1._dump(build_release_vectors()),
        "sandbox_runner_v1/intake_lines.jsonl": build_intake_lines(),
    }
