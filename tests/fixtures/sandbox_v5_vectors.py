"""OpenShell variant fixtures: signed ``chutes.sandbox-session.v5`` sessions of a direct (console)
and a hosted agent variant sandbox on TDX, built from the isolated v4 sessions of
``sandbox_v4_vectors``, and a record v5 writer with the variant's records. Test-only material:
every key is derived from a fixed label, so a re-run yields identical bytes and no private key is
committed; the provider values are dummies.
"""

from __future__ import annotations

import copy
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
import sandbox_v4_vectors as v4  # noqa: E402
from chutes_sandbox_common import openshell_policy  # noqa: E402
from chutes_sandbox_common import sandbox_egress_plan as plan_module  # noqa: E402
from chutes_sandbox_common import sandbox_session as ss  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import x25519  # noqa: E402


def digest(label: str) -> str:
    return hashlib.sha256(f"openshell fixture/{label}".encode()).hexdigest()


def image_id(label: str) -> str:
    return "sha256:" + digest(f"image/{label}")


AGENT_IDS = (1000, 1000)
RELAY = {
    "address": "10.128.0.7",
    "name": "model-relay.sandbox.chutes.internal",
    "port": 8443,
}
SUPERVISOR_RESOURCES = {"cpu_millis": 500, "memory_bytes": 536870912, "pids_max": 512}
SECCOMP_OCI_SHA256 = digest("seccomp-oci")
UID_MAP = "0:200000:65536"
ECHO_PROFILE = {
    "id": "echo",
    "display_name": "echo",
    "description": "fixture profile (dummy values only)",
    "category": "other",
    "credentials": [
        {
            "name": "key",
            "description": "dummy",
            "env_vars": ["ECHO_TOKEN"],
            "required": True,
            "auth_style": "bearer",
            "header_name": "authorization",
        },
        {
            "name": "extra",
            "description": "dummy",
            "env_vars": ["ECHO_EXTRA_KEY"],
            "required": False,
            "auth_style": "header",
            "header_name": "x-extra",
        },
    ],
    "endpoints": [
        {
            "host": "echo.example.org",
            "port": 443,
            "protocol": "rest",
            "access": "read-write",
            "enforcement": "enforce",
        }
    ],
    "binaries": ["/usr/bin/curl"],
}
GITHUB_PROFILE = {
    **copy.deepcopy(ECHO_PROFILE),
    "id": "github",
    "credentials": [
        {
            "name": "token",
            "description": "dummy",
            "env_vars": ["GITHUB_TOKEN"],
            "required": True,
            "auth_style": "bearer",
            "header_name": "authorization",
        }
    ],
}
RELAY_PROFILE = {
    "id": "run-relay",
    "display_name": "run-relay",
    "description": "fixture relay profile",
    "category": "other",
    "credentials": [
        {
            "name": "key",
            "description": "the per-trial relay token",
            "env_vars": ["ANTHROPIC_API_KEY"],
            "required": True,
            "auth_style": "header",
            "header_name": "x-api-key",
        }
    ],
    "endpoints": [
        {
            "host": RELAY["name"],
            "port": RELAY["port"],
            "protocol": "rest",
            "access": "read-write",
            "enforcement": "enforce",
        }
    ],
    "binaries": [
        "/usr/local/lib/node_modules/@anthropic-ai/claude-code/bin/claude.exe"
    ],
}
DIRECT_PROFILES = {"echo": ECHO_PROFILE, "github": GITHUB_PROFILE}
HOSTED_PROFILES = {ss.OPENSHELL_RELAY_PROVIDER: RELAY_PROFILE}
AUDIT_ENDPOINT = {
    "enforcement": "audit",
    "host": "registry.npmjs.org",
    "ports": [443],
    "rule": "npm_audit",
}


def direct_plan() -> dict:
    """A direct variant sandbox's plan v1: the derived agent phase only, rules sorted by host."""
    return {
        "schema": plan_module.PLAN_SCHEMA,
        "setup": None,
        "agent": {
            "allow": [
                {"host": "api.github.com", "ports": [443]},
                {"host": "echo.example.org", "ports": [443]},
                {"host": "registry.npmjs.org", "ports": [443]},
            ]
        },
        "grading": None,
    }


def hosted_plan() -> dict:
    """A hosted agent sandbox's plan v2: the task's rule, the relay rule and a grading phase."""
    return {
        "schema": ss.EGRESS_PLAN_SCHEMA_V2,
        "setup": None,
        "agent": {
            "allow": [{"host": "pypi.org", "ports": [443]}],
            "relay": dict(RELAY),
        },
        "grading": {"allow": []},
    }


def readback(side: str, session: dict, **changes) -> dict:
    """One container's read-back as ``podman-service-v1`` gives it."""
    resources = session["resources"]
    workload = side == "workload"
    out = {
        "apparmor": "containers-default-0.66.0",
        "binds_sha256": digest(f"{side}/binds"),
        "capabilities": [],
        "cgroup_parent": "",
        "container": f"openshell-{side}-{session['sandbox_id']}",
        "cpuset": resources["cpu"]["cpuset"] if workload else "0",
        "devices": [],
        "gid_map": UID_MAP if workload else "",
        "image_id": image_id("task") if workload else image_id("supervisor"),
        "masked_paths_sha256": digest(f"{side}/masked"),
        "memory_bytes": (
            resources["memory"]["max_bytes"]
            if workload
            else SUPERVISOR_RESOURCES["memory_bytes"]
        ),
        "memory_swap_bytes": (
            resources["memory"]["max_bytes"]
            if workload
            else SUPERVISOR_RESOURCES["memory_bytes"]
        ),
        "nano_cpus": (resources["cpu"]["quota_millis"] if workload else 500) * 1000000,
        "network_mode": "none" if workload else "host",
        "no_new_privileges": True,
        "pids_limit": (
            resources["pids_max"] if workload else SUPERVISOR_RESOURCES["pids_max"]
        ),
        "privileged": False,
        "readback_sha256": digest(f"{side}/readback/{session['sandbox_id']}"),
        "readonly_paths_sha256": digest(f"{side}/readonly"),
        "seccomp_oci_sha256": SECCOMP_OCI_SHA256,
        "uid_map": UID_MAP if workload else "",
        "user": "%d:%d" % AGENT_IDS,
    }
    out.update(changes)
    return out


def grader_readback(session: dict, **changes) -> dict:
    out = readback("workload", session)
    out.update(
        {
            "capabilities": sorted(
                [
                    "CAP_CHOWN",
                    "CAP_DAC_OVERRIDE",
                    "CAP_FOWNER",
                    "CAP_FSETID",
                    "CAP_KILL",
                    "CAP_NET_BIND_SERVICE",
                    "CAP_SETFCAP",
                    "CAP_SETGID",
                    "CAP_SETPCAP",
                    "CAP_SETUID",
                ]
            ),
            "container": f"grader-{session['sandbox_id']}",
            "image_id": image_id("grader"),
            "network_mode": f"ns:/run/netns/sbx-{session['sandbox_id'][:8]}",
            "readback_sha256": digest(f"grader/readback/{session['sandbox_id']}"),
            "seccomp_oci_sha256": digest("grader/seccomp-oci"),
            "user": "0:0",
        }
    )
    out.update(changes)
    return out


def openshell_block(role: str, session: dict) -> dict:
    profiles = DIRECT_PROFILES if role == "console" else HOSTED_PROFILES
    return {
        "advisor": "off",
        "base_policy_sha256": digest(f"{role}/policy"),
        "binaries": {
            "gateway": digest("bin/gateway"),
            "sandbox": digest("bin/sandbox"),
            "supervisor": digest("bin/supervisor"),
        },
        "compiled_policy_sha256": digest(f"{role}/compiled"),
        "fence": {
            "derivation": ss.OPENSHELL_FENCE_DERIVATION,
            "plan_sha256": session["egress"]["plan_sha256"],
        },
        "gateway_config_sha256": digest("gateway.toml"),
        "gateway_policy": {
            "policy_hash": digest(f"{role}/gateway-hash"),
            "supervisor_policy_hash": digest(f"{role}/supervisor-hash"),
            "version": 2,
        },
        # Shared wave 3: each exported file named by its own digest.
        "hook_config_sha256": digest("hook-config.json"),
        "hook_json_sha256": digest("chutes-openshell-masks.json"),
        "hook_program_sha256": digest("hook.py"),
        # The canonical list of the three hook files.
        "hooks_sha256": ss.openshell_hooks_sha256(
            digest("chutes-openshell-masks.json"),
            digest("hook-config.json"),
            digest("hook.py"),
        ),
        "images": {
            "runtime": image_id("runtime"),
            "supervisor": image_id("supervisor"),
        },
        "otlp": {"sink": ss.OPENSHELL_OTLP_SINK},
        "placement": "podman-service-v1",
        "podman_conf_sha256": digest("containers.conf"),
        "providers": [
            {"name": name, "profile_sha256": ss.openshell_profile_sha256(profile)}
            for name, profile in sorted(profiles.items())
        ],
        "rego_sha256": None,
        "relay": (
            None
            if role == "console"
            else {**RELAY, "issuer_spki_sha256": digest("runner-issuer")}
        ),
        "release": {
            "checksum_files": {
                f"openshell-{part}-x86_64-unknown-linux-musl.tar.gz.sha256": digest(
                    f"sum/{part}"
                )
                for part in ("cli", "gateway", "sandbox", "supervisor")
            },
            "tarballs": {
                f"openshell-{part}-x86_64-unknown-linux-musl.tar.gz": digest(
                    f"tar/{part}"
                )
                for part in ("cli", "gateway", "sandbox", "supervisor")
            },
        },
        "storage_conf_sha256": digest("storage.conf"),
        "supervisor": {
            "capabilities": [],
            "gid": AGENT_IDS[1],
            "network": "egress",
            "resources": dict(SUPERVISOR_RESOURCES),
            "uid": AGENT_IDS[0],
        },
        "telemetry": {
            "checked": True,
            "denied_names": [ss.OPENSHELL_TELEMETRY_NAME],
            "enabled": False,
            "setting": ss.OPENSHELL_TELEMETRY_SETTING,
        },
        "version": "0.1.9",
        "workload": {
            "capabilities": [],
            "gid": AGENT_IDS[1],
            "landlock": "hard_requirement",
            "network": "none",
            "seccomp_oci_sha256": SECCOMP_OCI_SHA256,
            "seccomp_sha256": v1.SECCOMP_SHA256,
            "uid": AGENT_IDS[0],
        },
    }


def finish(session: dict) -> dict:
    """Recompute the digests a v5 session derives from its own fields."""
    session["egress"]["plan_sha256"] = plan_module.plan_sha256(
        session["egress"]["plan"]
    )
    session["egress"]["policy_sha256"] = ss.egress_policy_sha256(session)
    if isinstance(session.get("openshell"), dict) and isinstance(
        session["openshell"].get("fence"), dict
    ):
        session["openshell"]["fence"]["plan_sha256"] = session["egress"]["plan_sha256"]
    return session


def variant_session(role: str = "console", *, label: str | None = None) -> dict:
    """A signed v5 session: ``{session, signature, boot_key, transcript_key, release_key,
    profiles}``. ``role`` is ``console`` (direct) or ``agent`` (hosted); TDX, isolated.
    """
    label = label or f"session-v5/{role}"
    built = v4.td_session(role, "tdx", label=label)
    session = copy.deepcopy(built["session"])
    release_key = x25519.X25519PrivateKey.from_private_bytes(
        hashlib.sha256(f"{label}/key-release".encode()).digest()
    )
    session["schema"] = ss.SESSION_SCHEMA_V5
    session["egress"]["plan"] = direct_plan() if role == "console" else hosted_plan()
    finish(session)
    session["keys"]["key_release_x25519"] = ss.x25519_public_hex(release_key)
    session["sandbox_variant"] = ss.OPENSHELL_VARIANT
    session["openshell"] = openshell_block(role, session)
    # Shared wave 3: every v5 session names its OCI runtime; the variant's is null.
    session["oci_runtime"] = None
    session["posture"] = {
        "maintenance_access": False,
        "supervisor": readback("supervisor", session),
        "version": ss.OPENSHELL_POSTURE_VERSION,
        "workload": readback("workload", session),
    }
    out = {
        "session": session,
        "boot_key": built["boot_key"],
        "transcript_key": built["transcript_key"],
        "release_key": release_key,
        "profiles": DIRECT_PROFILES if role == "console" else HOSTED_PROFILES,
    }
    return sign(out)


def sign(built: dict) -> dict:
    built["signature"] = ss.sign_session(
        built["session"], built["boot_key"], deterministic=True
    )
    return built


def resigned(built: dict, session: dict) -> dict:
    """``built`` with ``session`` in place of its own, signed by the same boot key."""
    return sign({**built, "session": session})


def key_id(label: str) -> str:
    return "key:" + hashlib.sha256(label.encode()).hexdigest()


class TranscriptV5(v4.TranscriptV4):
    """``TranscriptV4`` writing record v5: ``exec`` with ``via`` and ``runtime_pid``, and the
    variant's records. ``owner`` is the session's caller kind."""

    def __init__(self, built: dict):
        super().__init__(built["session"], built["transcript_key"])
        self.built = built
        self.owner = built["session"]["caller_kind"]
        self.decided: list = []
        self.via = "openshell"
        self.ocsf_time = 1794974053600

    def add(self, op, stage, data, **over):
        over.setdefault("schema", ss.RECORD_SCHEMA_V5)
        return super().add(op, stage, data, **over)

    def exec_accept(self, exec_id="e1", caller=None, argv=None, via=None):
        record = {
            "exec_id": exec_id,
            "argv": argv or ["bash", "-c", "echo hi"],
            "cwd": None,
            "user": None,
            "env_names": [],
            "env_sha256": ss.env_sha256({}),
            "timeout_seconds": 60,
            "via": via or self.via,
        }
        return self.add(
            "exec",
            "accept",
            record,
            request_id=f"exec:{exec_id}",
            caller_kind=caller or self.owner,
        )

    def exec_outcome(self, exec_id="e1", caller=None, unknown=False, runtime_pid=4242):
        if unknown:
            self.unknown += 1
            data = {"status": "outcome_unknown"}
        else:
            out = b"hi\n"
            data = {
                "status": "completed",
                "exit_code": 0,
                "signal": None,
                "timed_out": False,
                "output_limit_exceeded": False,
                "stdout": {
                    "sha256": hashlib.sha256(out).hexdigest(),
                    "bytes": len(out),
                    "total_bytes": len(out),
                    "truncated": False,
                },
                "stderr": {
                    "sha256": hashlib.sha256(b"").hexdigest(),
                    "bytes": 0,
                    "total_bytes": 0,
                    "truncated": False,
                },
                "work_events": {"oom_kill": 0, "pids_max": 0, "enospc": 0},
                "duration_ms": 12,
                "runtime_pid": runtime_pid,
            }
        return self.add(
            "exec",
            "outcome",
            data,
            request_id=f"exec:{exec_id}",
            caller_kind=caller or self.owner,
        )

    # the variant's records -----------------------------------------------------------------

    def ready_data(self) -> dict:
        shell, posture = self.session["openshell"], self.session["posture"]
        return {
            "base": {
                "audit_endpoints": (
                    [dict(AUDIT_ENDPOINT)] if self.session["role"] == "console" else []
                ),
                "compiled_sha256": shell["compiled_policy_sha256"],
                "gateway_policy_hash": shell["gateway_policy"]["policy_hash"],
                "gateway_version": shell["gateway_policy"]["version"],
                "policy_sha256": shell["base_policy_sha256"],
                "supervisor_policy_hash": shell["gateway_policy"][
                    "supervisor_policy_hash"
                ],
            },
            "ocsf_sources": [
                {"path_kind": "gateway-ocsf-file", "source": "gateway"},
                {"path_kind": "k8s-file-stderr", "source": "supervisor"},
            ],
            "posture": {
                "supervisor": posture["supervisor"]["readback_sha256"],
                "workload": posture["workload"]["readback_sha256"],
            },
            "probe": {
                "landlock_abi": 8,
                "qualified": True,
                "stages": ["landlock", "seccomp-notify", "capability-launch"],
            },
            "telemetry": {"checked": True, "enabled": False},
        }

    def ready(self, **changes):
        data = self.ready_data()
        data.update(changes)
        return self.add("openshell_ready", "outcome", data)

    def policy_accept(self, revision, label=None, **changes):
        rid = key_id(label or f"policy-{revision}")
        data = {
            "added": [
                {
                    "enforcement": "enforce",
                    "host": "api.github.com",
                    "ports": [443],
                    "rule": "github_rw",
                }
            ],
            "audit_endpoints": [],
            "compiled_sha256": digest(f"revision/{revision}/compiled"),
            "note_sha256": None,
            "policy_sha256": digest(f"revision/{revision}/policy"),
            "removed": [],
            "requester": {"caller_kind": self.owner, "owner": "user-fixture"},
            "revision": revision,
            "within_fence": True,
        }
        data.update(changes)
        self.add(
            "openshell_policy", "accept", data, request_id=rid, caller_kind=self.owner
        )
        return rid

    def policy_outcome(
        self, rid, status="completed", *, version=3, loaded=None, **changes
    ):
        if status == "completed":
            data = {
                "connections_closed": 1,
                "error_code": None,
                "gateway_policy_hash": digest(f"gateway/{version}"),
                "gateway_version": version,
                "loaded_at_ms": loaded if loaded is not None else self.ocsf_time + 1000,
                "status": "completed",
                "supervisor_policy_hash": digest(f"supervisor/{version}"),
            }
        elif status == "failed":
            data = {
                "connections_closed": None,
                "error_code": "openshell_outside_fence",
                "gateway_policy_hash": None,
                "gateway_version": None,
                "loaded_at_ms": None,
                "status": "failed",
                "supervisor_policy_hash": None,
            }
        else:
            self.unknown += 1
            data = {name: None for name in ss.POLICY_OUTCOME_KEYS}
            data["status"] = "outcome_unknown"
        data.update(changes)
        return self.add(
            "openshell_policy", "outcome", data, request_id=rid, caller_kind=self.owner
        )

    def credentials(self, providers=None, status="completed", label="cred", **changes):
        names = providers or [p["name"] for p in self.session["openshell"]["providers"]]
        rid = key_id(label)
        self.add(
            "openshell_credentials",
            "accept",
            {
                "envelope_sha256": digest(f"envelope/{label}"),
                "providers": sorted(names),
                "recipient_x25519": self.session["keys"]["key_release_x25519"],
                "replace": False,
            },
            request_id=rid,
            caller_kind=self.owner,
        )
        data = {
            "error_code": None,
            "installed": sorted(names),
            "refusal": None,
            "status": status,
        }
        if status == "failed":
            data.update(
                installed=[], error_code="credential_release_refused", refusal="decrypt"
            )
        data.update(changes)
        return self.add(
            "openshell_credentials",
            "outcome",
            data,
            request_id=rid,
            caller_kind=self.owner,
        )

    def decision(self, **changes):
        self.ocsf_time += 10
        data = {
            "binary": "/usr/bin/curl",
            "binary_sha256": None,
            "binary_source": "event",
            "decision": "allow",
            "enforcement": "enforce",
            "engine": "opa",
            "host": "api.github.com",
            "method": None,
            "ocsf_time_ms": self.ocsf_time,
            "path": None,
            "policy": "github_ro",
            "port": 443,
            "protocol": "tcp",
            "reason": None,
            "relay": False,
            "revision": 0,
            "revision_window": False,
            "source_line_sha256": digest(f"line/{len(self.entries)}"),
        }
        data.update(changes)
        self.decided.append(data)
        return self.add("openshell_decision", "outcome", data)

    def gap(self, **changes):
        data = {"count": 1, "detail": None, "kind": "restarted", "source": "supervisor"}
        data.update(changes)
        return self.add("openshell_log_gap", "outcome", data)

    def summary_data(self, *, beyond_cap=0, extra=()):
        counts: dict = {}
        for item in list(self.decided) + list(extra):
            key = ss.summary_count_key(item)
            entry = counts.setdefault(
                key,
                {
                    "binary": item["binary"],
                    "count": 0,
                    "decision": item["decision"],
                    "enforcement": item["enforcement"],
                    "host": item["host"],
                    "method": item["method"],
                },
            )
            entry["count"] += 1
        relay = sum(1 for d in self.decided if d["relay"] and d["decision"] == "allow")
        return {
            "beyond_cap": beyond_cap,
            "counts": [counts[key] for key in sorted(counts)],
            "ocsf_files": [
                {
                    "bytes": 4096,
                    "name": "gateway-ocsf.jsonl",
                    "sha256": digest("capture/gateway"),
                    "source": "gateway",
                    "truncated": False,
                },
                {
                    "bytes": 8192,
                    "name": "supervisor-stderr.log",
                    "sha256": digest("capture/supervisor"),
                    "source": "supervisor",
                    "truncated": False,
                },
            ],
            "otlp_files": [
                {
                    "bytes": 1024,
                    "name": "otlp-0001.bin",
                    "sha256": digest("otlp/1"),
                    "truncated": False,
                }
            ],
            "recorded": len(self.decided) - relay,
            "relay_recorded": relay,
        }

    def decision_summary(self, **changes):
        data = self.summary_data()
        data.update(changes)
        return self.add("openshell_decision_summary", "outcome", data)

    def grading_advance(
        self, handoff="completed", *, summary=True, settle=True, outcome=None
    ):
        """The hosted advance to ``grading``: accept, the grade handoff, the decision summary,
        the agent phase's egress summary and the advance outcome (``outcome``: completed after
        a completed handoff, refused otherwise)."""
        rid = key_id("advance-grading")
        before, old = self.started, self.phase
        self.add(
            "egress_advance",
            "accept",
            {"from": old, "to": "grading", "if_revision": self.revision},
            request_id=rid,
            caller_kind=self.owner,
        )
        if handoff is not None:
            self.add(
                "grade_handoff",
                "accept",
                {
                    "workload_container": self.session["posture"]["workload"][
                        "container"
                    ]
                },
                request_id=rid,
                caller_kind=self.owner,
            )
            self.add(
                "grade_handoff",
                "outcome",
                self.handoff_data(handoff),
                request_id=rid,
                caller_kind=self.owner,
            )
        if handoff == "completed" and summary:
            self.decision_summary()
        if not settle:
            return rid
        outcome = outcome or ("completed" if handoff == "completed" else "failed")
        if outcome == "completed":
            self.summary(old, accepted=0)
            self.phase, self.revision = "grading", self.revision + 1
            return self.add(
                "egress_advance",
                "outcome",
                {
                    "status": "completed",
                    "from": old,
                    "to": "grading",
                    "revision": self.revision,
                    "candidate_started_before": before,
                    "candidate_started_after": self.started,
                    "cut_connections": [],
                },
                request_id=rid,
                caller_kind=self.owner,
            )
        return self.add(
            "egress_advance",
            "outcome",
            {"status": "failed", "error_code": "egress_transition_refused"},
            request_id=rid,
            caller_kind=self.owner,
        )

    def handoff_data(self, status="completed") -> dict:
        if status == "completed":
            return {
                "diff_entries": 119,
                "diff_sha256": digest("diff"),
                "error_code": None,
                "grader_posture": grader_readback(self.session),
                "image_id": image_id("committed"),
                "status": "completed",
                "stopped": list(ss.HANDOFF_STOPPED),
                "workspace_sha256": digest("workspace"),
            }
        return {
            "diff_entries": None,
            "diff_sha256": None,
            "error_code": "grade_handoff_failed",
            "grader_posture": None,
            "image_id": None,
            "status": "failed",
            "stopped": ["supervisor", "workload"],
            "workspace_sha256": None,
        }

    def close(self, *, summary=True, reason="deleted", self_close=False):
        """The running close: the accept, the decision summary (unless a handoff gave it), the
        final egress summary and health, and the outcome."""
        caller = None if self_close else self.owner
        _, rid, caller = self.close_accept(
            reason=reason, self_close=self_close, caller=caller
        )
        if summary:
            self.decision_summary()
        self.summary()
        self.health()
        return self.close_outcome(rid, caller, reason)


def running(built: dict) -> TranscriptV5:
    """open, health, begin, openshell_ready, one exec: a variant chain ready for its records."""
    t = TranscriptV5(built)
    t.open()
    t.health()
    t.begin()
    t.ready()
    t.exec_accept()
    t.exec_outcome()
    return t


def direct_chain(built: dict | None = None) -> TranscriptV5:
    """A complete direct chain: credentials, decisions of each label, one revision, a gap and the
    close with its summary."""
    built = built or variant_session("console")
    t = running(built)
    t.credentials()
    t.decision()
    t.decision(
        protocol="rest",
        method="PUT",
        path="/-/user/x",
        engine="l7",
        host="registry.npmjs.org",
        policy="npm_audit",
        decision="audit",
        enforcement="audit",
        binary=None,
        binary_source="unknown",
        reason="PUT /-/user/x not permitted by policy",
    )
    t.decision(decision="deny", enforcement=None, engine=None, policy=None)
    rid = t.policy_accept(1)
    t.policy_outcome(rid, loaded=t.ocsf_time + 5)
    t.ocsf_time += 100
    t.decision(revision=1)
    t.gap()
    t.close()
    return t


def hosted_chain(built: dict | None = None) -> TranscriptV5:
    """A complete hosted agent chain: the relay credential, relay decisions, the grade handoff
    (with the summary), a grader exec and the close."""
    built = built or variant_session("agent")
    t = running(built)
    t.credentials()
    relay = {"host": RELAY["name"], "port": RELAY["port"], "relay": True}
    t.decision(
        **relay,
        binary="/usr/local/lib/node_modules/@anthropic-ai/claude-code/bin/claude.exe",
        policy="_provider_run_relay",
    )
    t.decision(
        **relay,
        protocol="rest",
        method="POST",
        path="/v1/messages",
        engine="l7",
        binary=None,
        binary_source="unknown",
        policy="_provider_run_relay",
    )
    t.decision(
        host="unlisted.example.com",
        port=None,
        protocol="dns",
        engine="policy-dns",
        decision="deny",
        enforcement=None,
        binary=None,
        binary_source="unknown",
        policy=None,
        reason="policy_dns_ineligible",
    )
    t.grading_advance()
    t.via = "grader"
    t.exec_accept(exec_id="g1")
    t.exec_outcome(exec_id="g1", runtime_pid=None)
    t.close(summary=False)
    return t


def entries(t: TranscriptV5) -> list:
    return copy.deepcopy(t.entries)


def check(built: dict, records: list) -> dict:
    return ss.check_bundle_v5(built["session"], built["signature"], records)


def stderr_line(event: dict, moment: str = "2026-11-18T03:54:13.515Z") -> bytes:
    """A supervisor stderr capture line carrying ``event``."""
    return moment.encode() + ss.OCSF_JSON_MARK + json.dumps(event).encode()


# --- run spec v7 (v4's shape, the id producers emit for it): a variant run's view -------------

VARIANT_AGENT = "codex"


def variant_run_spec(**changes) -> dict:
    """A run spec v7 (run spec v4's shape: the OpenShell variant): isolated, TDX, an installed
    agent CLI on the run relay (its policy template and run-relay profile digests), a model
    through the relay's provider; ``changes`` replace top-level fields."""
    spec = v4.run_spec(
        agent=VARIANT_AGENT, boundary={"mode": "isolated"}, grading_mode="shared"
    )
    spec["schema"] = ss.RUN_SPEC_SCHEMA_V7
    spec["sandbox_variant"] = ss.OPENSHELL_VARIANT
    spec["openshell"] = {
        "policy_template_sha256": openshell_policy.policy_template_sha256(VARIANT_AGENT),
        "run_relay_profile_sha256": openshell_policy.run_relay_profile_sha256(
            VARIANT_AGENT, RELAY["port"]
        ),
    }
    spec["model"] = {
        "provider": "openrouter",
        "model": "vendor/model",
        "max_turns": None,
        "max_output_tokens": 16384,
        "max_input_tokens": None,
    }
    spec["egress"]["plans"] = {
        "agent": {
            "schema": plan_module.PLAN_SCHEMA,
            "setup": None,
            "agent": {"allow": [{"host": "pypi.org", "ports": [443]}]},
            "grading": {"allow": []},
        },
        "grader": None,
    }
    spec.update(changes)
    return spec


class RunnerChainV5(v4.RunnerChainV4):
    """``sandbox_v4_vectors.RunnerChainV4`` writing record v5 (a variant run's runner)."""

    def add(self, op, stage, data, **kw):
        kw.setdefault("schema", ss.RECORD_SCHEMA_V5)
        return super().add(op, stage, data, **kw)


def variant_runner(spec: dict, tee: str = "tdx") -> dict:
    """The variant run's runner TD: v4's isolated runner session as session v5 with the variant
    and its relay root, bound to ``spec``'s digest, signed."""
    import sandbox_gvisor_vectors as w3

    label = f"run-spec-v7/runner/{tee}"
    built = v4.runner_session_v4(
        tee,
        label=label,
        run_id=v4.RUN_ID,
        run_spec_sha256=ss.canonical_sha256(spec),
        provider="openrouter",
    )
    session = copy.deepcopy(built["session"])
    session.update(
        {
            "schema": ss.SESSION_SCHEMA_V5,
            "sandbox_variant": ss.OPENSHELL_VARIANT,
            "openshell": None,
            "oci_runtime": None,
        }
    )
    session = w3.with_relay_root(
        session, w3.relay_root(session, label=f"{label}/relay-root")[1]
    )
    return {
        **built,
        "session": session,
        "signature": ss.sign_session(session, built["boot_key"], deterministic=True),
    }


def variant_run_view(spec: dict) -> dict:
    """A variant run's cross-check view under ``spec``: the runner TD (``variant_runner``) starts,
    opens the run and its trial and closes (S1); the trial's hosted agent TD
    (``variant_session("agent")``, ``hosted_chain``)."""
    runner = variant_runner(spec)
    ch = RunnerChainV5(runner["session"], runner["transcript_key"])
    ch.start(provider="openrouter")
    ch.event(
        "run_open",
        corpus._run_open_data(
            run_id=v4.RUN_ID,
            run_spec_sha256=ss.canonical_sha256(spec),
            agent=VARIANT_AGENT,
            provider="openrouter",
            model="vendor/model",
        ),
    )
    ch.event(
        "trial_open",
        {
            "trial_id": v4.TRIAL_ID,
            "task_id": spec["tasks"][0]["task_id"],
            "attempt": 1,
            "set_id": spec["set"]["set_id"],
            "grading_mode": spec["set"]["grading_mode"],
        },
    )
    ch.close_s1()
    agent = variant_session("agent")
    return {
        "schema": ss.VIEW_SCHEMA,
        "run_id": v4.RUN_ID,
        "spec": spec,
        "manifest": None,
        "claims": {},
        "results": {},
        "runner": {
            "sandbox_id": runner["session"]["sandbox_id"],
            "admitted": True,
            "session": runner["session"],
            "session_signature": runner["signature"],
            "records": ch.entries,
            "collateral": None,
        },
        "sandboxes": {
            agent["session"]["sandbox_id"]: {
                "row": {"role": "agent", "run_id": v4.RUN_ID, "trial_id": v4.TRIAL_ID},
                "session": agent["session"],
                "session_signature": agent["signature"],
                "records": entries(hosted_chain(agent)),
                "collateral": None,
            }
        },
        "members": {},
        "tds_without_transcript": [],
        "body_refs": [],
        "blobs": {},
        "bodies": {},
        "builds": {},
        "imports": {},
    }
