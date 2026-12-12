"""Shared-VM fixtures, written by ``generate_sandbox_fixtures.py``. Test-only material: every key
is derived from a fixed label, so a re-run yields identical bytes and no private key is committed.

* ``sandbox_session_v4.json``: the shapes table, the slot classes (runtime policy v3) and the slot
  constants; signed ``chutes.sandbox-session.v4`` sessions for every role and TEE on the isolated
  shapes and for every non-runner role, slot class and TEE on the shared shapes (each with its
  start payload v3 and serving leaf, and for a shared session the member it started on); one
  invalid session per rule (each re-signed, so the rule is the only defect); and v4 transcripts
  with ``check_bundle_v4``'s verdicts (the boundary in ``open``, the ``cotenancy`` event).
* ``sandbox_member_v1.json``: member sessions v1 for each TEE and trust-domain kind, each with its
  claim, quote nonce and report data, memberd's leaf and its ledger; one invalid member session
  per rule; a ledger corpus (one invalid ledger per rule, with ``check_member_ledger``'s
  verdict); co-tenancy cases (a member's ledger and one TD's session and chain, with
  ``cotenants_of``'s answer or refusal); trust domain ids and documents; and J14 run views over
  run spec v9 (v3's shape) with their J14 rows.
* ``sandbox_run_spec_vectors_v1.json``: J14 run views of run specs v6 and v7 (the ids producers
  emit for v5's and v4's shapes): v6's accepted view and refused v6 and v7 specs over it.

The values are neutral (documentation addresses, placeholder release ids); shared constants come
from the v1 and v3 generators so one change regenerates every file.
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
import sandbox_runner_corpus as corpus  # noqa: E402
import sandbox_v3_vectors as v3  # noqa: E402
from chutes_sandbox.serving_leaf import build_serving_leaf  # noqa: E402
from chutes_sandbox_common import sandbox_egress_plan as plan_module  # noqa: E402
from chutes_sandbox_common import sandbox_session as ss  # noqa: E402
from cryptography import x509  # noqa: E402
from cryptography.hazmat.primitives import hashes  # noqa: E402
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID  # noqa: E402

GENERATOR = v1.GENERATOR
TEES = ss.TEE_TYPES_V3
CLASSES = ss.SLOT_CLASSES
RUN_ID = v3.RUN_ID
TRIAL_ID = v3.TRIAL_ID
OTHER_TRIAL_ID = "trial-0b5e-2"
OTHER_RUN_ID = "run-7c2d"
DIRECT_UUID = corpus.uuid_from("trust-domain/direct")
DIRECT_NAME = "fixture-graders"
SHARED_MACHINES = {"tdx": "c3-standard-8", "sev-snp": "n2d-standard-32"}
# MemTotal at about 97.5% of nominal, as a shared member reads it back.
PLATFORMS_V4 = {
    "tdx": {
        "clocksource": "tsc",
        "machine_type": "c3-standard-8",
        "mem_total_bytes": 33479016448,
        "tsc_protection": "tdx-module",
        "vcpus": 8,
    },
    "sev-snp": {
        "clocksource": "kvm-clock",
        "machine_type": "n2d-standard-32",
        "mem_total_bytes": 134003212288,
        "tsc_protection": "none",
        "vcpus": 32,
    },
}
# The shared shapes' scratch filesystem after encryption and mkfs (above scratch_min_bytes).
SCRATCH_TOTAL_V4 = {"tdx": 98402902016, "sev-snp": 354334801920}
# One image per TEE carries both classes (decision 3): the release is the TEE's; the shared shape
# has its own measurement name.
MEASUREMENT_NAMES_SHARED = {
    "tdx": "cpu-gcp-tdx-1.16.0-8vcpu-pd1",
    "sev-snp": "cpu-gcp-snp-milan-sbx-1.16.0-32vcpu",
}
# A CPU group per class on each shared shape's app CPUs.
GROUPS = {
    "tdx": {"small": "1", "medium": "2", "large": "3-5"},
    "sev-snp": {"small": "2", "medium": "3", "large": "4-6"},
}
DOMAIN_PARTS = {
    "direct": (DIRECT_UUID,),
    "run": (RUN_ID,),
    "trial": (RUN_ID, TRIAL_ID),
}
ANCHOR_NS = 1_000_000_000
# The egress slice's OOM counters a close reads (none of the slice's own; one broker
# OOM-killed below it).
EGRESS_SLICE_OOM = {"local_oom": 0, "oom": 1, "oom_kill": 1}


def _copy(value):
    return json.loads(json.dumps(value))


def control_cpus_effective(row) -> dict:
    """What a ``slot_open`` reads of the control and egress slices on a member that holds the
    control CPU rule: both on the shape's control CPUs."""
    return {"control_slice": row["control_cpus"], "egress_slice": row["control_cpus"]}


def domain_ref(kind: str, *parts: str) -> dict:
    parts = parts or DOMAIN_PARTS[kind]
    return {"id": ss.trust_domain_id(kind, *parts), "kind": kind}


def thread_siblings(vcpus: int) -> list:
    """GCP's SMT pairs as ``thread_siblings_list`` reads them: CPU i with i +- vcpus/2."""
    half = vcpus // 2
    return [ss.cpuset_text({cpu % half, cpu % half + half}) for cpu in range(vcpus)]


def member_isolation(tee: str) -> dict:
    return {**_copy(v1.ISOLATION_V3[tee]), "ksm": "off"}


def member_leaf(member: "Member") -> x509.Certificate:
    """memberd's serving leaf: a P-256 ``serverAuth`` end-entity leaf signed by the member's boot
    key, carrying the member's claims under SANDBOX_MEMBER_LEAF_OID (the member agent builds it in
    the product; this is its fixture form)."""
    boot_cert, serving = member.boot_cert, member.serving_key.public_key()
    name = f"member-{member.member_id}"
    builder = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)]))
        .issuer_name(boot_cert.subject)
        .public_key(serving)
        .serial_number(0x4D454D)
        .not_valid_before(v1.ISSUED_AT - timedelta(minutes=5))
        .not_valid_after(boot_cert.not_valid_after_utc)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False
        )
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName(name)]), critical=False
        )
        .add_extension(
            x509.UnrecognizedExtension(
                x509.ObjectIdentifier(ss.SANDBOX_MEMBER_LEAF_OID),
                ss.member_leaf_claims(
                    member.member_id,
                    member.session["claim_request_sha256"],
                    ss.spki_sha256(boot_cert),
                ),
            ),
            critical=False,
        )
    )
    return builder.sign(member.boot_key, hashes.SHA256(), ecdsa_deterministic=True)


# --- members and their ledgers -----------------------------------------------------------------


class Member:
    """A shared VM of the fixtures: its boot key and certificate, the claim, the signed member
    session, the ledger key L and the ledger (``member_open`` appended at construction).
    """

    def __init__(
        self,
        label: str,
        tee: str,
        kind: str,
        parts: tuple = (),
        *,
        open_data: dict | None = None,
    ):
        self.label, self.tee = label, tee
        self.machine = SHARED_MACHINES[tee]
        self.row = ss.SHAPES_V4[(tee, self.machine)]
        self.domain = domain_ref(kind, *parts)
        self.kind = kind
        self.parts = parts or DOMAIN_PARTS[kind]
        self.boot_key = v1.ec_key(f"{label}/boot")
        self.boot_cert = v1.boot_certificate(self.boot_key, f"{label}/boot")
        self.ledger_key = v1.ed25519_key(f"{label}/ledger")
        self.serving_key = v1.ec_key(f"{label}/serving")
        self.member_id = corpus.uuid_from(f"{label}/member")
        client = v1.start_payload()["client_spki_sha256"]
        self.claim = {
            "member_id": self.member_id,
            "server_id": v1.SERVER_ID,
            "release_id": v1.RELEASE_IDS_V3[tee],
            "measurement_name": MEASUREMENT_NAMES_SHARED[tee],
            "enrollment_generation": v1.ENROLLMENT_GENERATION,
            "trust_domain": dict(self.domain),
            "client_spki_sha256": client,
            "service_nonce": hashlib.sha256(
                f"member nonce/{label}".encode()
            ).hexdigest(),
            "lifetime_max_seconds": 86400,
        }
        self.session = {
            "schema": ss.MEMBER_SESSION_SCHEMA_V1,
            "member_id": self.member_id,
            "claim_request_sha256": ss.canonical_sha256(self.claim),
            "service_nonce": self.claim["service_nonce"],
            "server_id": v1.SERVER_ID,
            "measurement_name": MEASUREMENT_NAMES_SHARED[tee],
            "enrollment_generation": v1.ENROLLMENT_GENERATION,
            "release_id": v1.RELEASE_IDS_V3[tee],
            "provider": "gcp",
            "tee_type": tee,
            "platform": dict(PLATFORMS_V4[tee]),
            "shape": ss.member_shape(
                tee, self.machine, scratch_total_bytes=SCRATCH_TOTAL_V4[tee]
            ),
            "trust_domain": dict(self.domain),
            "keys": {
                "ledger_ed25519": ss.transcript_public_hex(self.ledger_key),
                "serving_leaf_spki_sha256": ss.spki_sha256(
                    self.serving_key.public_key()
                ),
                "client_spki_sha256": client,
                "issuer_spki_sha256": ss.spki_sha256(self.boot_cert),
                "issuer_cert_pem": v1.pem(self.boot_cert),
            },
            "agent_version": "sandbox-agent-v4",
            "memberd_version": "memberd-v1",
            "issued_at": ss.wall_time(v1.ISSUED_AT),
            "monotonic_anchor_ns": ANCHOR_NS,
            "lifetime_max_seconds": 86400,
        }
        self.signature = ss.sign_member_session(
            self.session, self.boot_key, deterministic=True
        )
        self.digest = ss.session_sha256(self.session)
        self.entries: list = []
        self.prev = ss.ZERO_SHA256
        self.mono = ANCHOR_NS
        self.open: dict = {}  # sandbox_id -> slot index
        self.append(
            "member_open",
            open_data
            or {
                "cpu_siblings": thread_siblings(PLATFORMS_V4[tee]["vcpus"]),
                "isolation": member_isolation(tee),
                # The measured mode; a ledger vector signs the other
                "lower_layers": "idmapped_shared",
                "shape": _copy(self.session["shape"]),
                "trust_domain": dict(self.domain),
            },
        )

    def append(self, kind: str, data: dict, *, signer=None, **over) -> dict:
        seq = over.pop("seq", len(self.entries))
        self.mono += 1000
        record = {
            "schema": ss.MEMBER_RECORD_SCHEMA_V1,
            "member_id": self.member_id,
            "member_session_sha256": self.digest,
            "seq": seq,
            "prev_sha256": over.pop("prev_sha256", self.prev),
            "kind": kind,
            "mono_ns": self.mono,
            "wall_time": ss.wall_time(v1.ISSUED_AT + timedelta(seconds=1 + seq)),
            "data": data,
        }
        record.update(over)
        signature = ss.sign_member_record(record, signer or self.ledger_key)
        self.entries.append({"record": record, "signature": signature})
        self.prev = ss.record_link(record, signature)
        return record

    def head(self) -> dict:
        return {"seq": len(self.entries) - 1, "sha256": self.prev}

    def live(self) -> int:
        return len(self.open)

    def open_slot(self, built: dict, **changes) -> dict:
        """``slot_open`` for a built TD session (``changes`` override its data); returns the
        link after it (the ``open`` record's ``ledger_head``)."""
        session = built["session"]
        boundary = session["boundary"]
        data = {
            "class": boundary["slot"]["class"],
            "control_cpus_effective": control_cpus_effective(self.row),
            "cpuset": session["resources"]["cpu"]["cpuset"],
            "image_manifest_digest": session["task_image"]["manifest_digest"],
            "inode_limit": ss.slot_inode_limit(self.row, boundary["slot"]["class"]),
            "port": boundary["slot"]["port"],
            "project_quota_id": boundary["slot"]["project_quota_id"],
            "role": session["role"],
            "run_id": session["run_id"],
            "sandbox_id": session["sandbox_id"],
            "session_sha256": ss.session_sha256(session),
            "slot": boundary["slot"]["index"],
            "start_request_sha256": session["start_request_sha256"],
            "trial_id": session["trial_id"],
            "trust_domain_id": boundary["trust_domain"]["id"],
            "uid_base": boundary["slot"]["uid_base"],
            **changes,
        }
        self.append("slot_open", data)
        self.open[data["sandbox_id"]] = data["slot"]
        return self.head()

    def close_slot(
        self,
        built: dict,
        *,
        status: str = "released",
        failed: tuple = (),
        close: dict | None = None,
        egress_slice_oom: dict | None = EGRESS_SLICE_OOM,
    ) -> dict:
        session = built["session"]
        index = self.open.pop(session["sandbox_id"])
        self.append(
            "slot_close",
            {
                "close": close,
                "egress_slice_oom": _copy(egress_slice_oom),
                "sandbox_id": session["sandbox_id"],
                "slot": index,
                "status": status,
                "teardown": {
                    name: "failed" if name in failed else "removed"
                    for name in ss.SLOT_TEARDOWN_KEYS
                },
            },
        )
        return self.head()

    def close(self, reason: str = "released") -> dict:
        self.append(
            "member_close",
            {
                "egress_slice_oom": _copy(EGRESS_SLICE_OOM),
                "head_sha256": self.prev,
                "reason": reason,
                "records": len(self.entries),
            },
        )
        return self.head()

    def view_entry(self) -> dict:
        return {
            "session": self.session,
            "session_signature": self.signature,
            "records": _copy(self.entries),
        }


# --- TD sessions -------------------------------------------------------------------------------


def td_session(
    role: str,
    tee: str,
    *,
    label: str,
    member: Member | None = None,
    slot: int | None = None,
    slot_class: str | None = None,
    cpuset: str | None = None,
    run_id: str | None = RUN_ID,
    trial_id: str | None = TRIAL_ID,
) -> dict:
    """A signed v4 session of a console, agent or grader TD: ``{session, signature, payload,
    leaf, transcript_key, boot_key, member}``. Without ``member`` the TD runs on an isolated
    shape with its own boot key (runtime policy v2: scratch for the agent, tmpfs otherwise);
    with one it runs in slot ``slot`` of that member's VM (the member's boot key, its next
    ledger head and live count, the class's runtime policy v3 and CPU group ``cpuset``).
    """
    sandbox_id = corpus.uuid_from(label)
    shared = member is not None
    if shared:
        boot_key, boot_cert = member.boot_key, member.boot_cert
    else:
        boot_key = v1.ec_key(f"{label}/boot")
        boot_cert = v1.boot_certificate(boot_key, f"{label}/boot")
    transcript_key = v1.ed25519_key(f"{label}/transcript")
    serving_key = v1.ec_key(f"{label}/serving")
    console = role == "console"
    if console:
        run_id = trial_id = None
    plan = v1.graded_plan() if role == "agent" else v1.agent_plan()
    if role == "grader":
        plan = {**v1.agent_plan(), "agent": {"allow": []}}
    process = {"user": None, "workdir": None, "env": {"EXTRA": "1"}}
    image = v3.CONSOLE_IMAGE if console else v3.TASK_IMAGE
    if shared:
        runtime_policy = ss.RUNTIME_POLICIES_V3[slot_class]
        cpuset = cpuset or GROUPS[tee][slot_class]
        payload_boundary = {
            "member_id": member.member_id,
            "mode": "shared_vm",
            "slot": {"class": slot_class, "index": slot},
            "trust_domain": dict(member.domain),
        }
        registration = {
            "release_id": v1.RELEASE_IDS_V3[tee],
            "measurement_name": MEASUREMENT_NAMES_SHARED[tee],
        }
    else:
        runtime_policy = (
            v1.RUNTIME_SCRATCH_V2 if role == "agent" else v1.RUNTIME_TMPFS_V2
        )
        payload_boundary = {"mode": "isolated"}
        registration = v1.payload_v3(tee)
    payload = v1.start_payload(
        sandbox_id=sandbox_id,
        run_id=run_id,
        trial_id=trial_id,
        role=role,
        caller_kind="password" if console else "runner",
        image=dict(image),
        process=process,
        runtime=runtime_policy,
        egress_plan=plan,
        boundary=payload_boundary,
        **registration,
    )
    start_request_sha256 = ss.canonical_sha256(payload)
    leaf = build_serving_leaf(
        issuer_certificate=boot_cert,
        issuer_private_key=boot_key,
        leaf_public_key=serving_key.public_key(),
        sandbox_id=sandbox_id,
        start_request_sha256=start_request_sha256,
        now=v1.ISSUED_AT,
        serial_number=0x5E54,
        deterministic=True,
    )
    if shared:
        platform = dict(PLATFORMS_V4[tee])
        runtime = ss.slot_runtime(slot_class)
        resources = ss.slot_resources(
            tee,
            SHARED_MACHINES[tee],
            slot_class,
            cpuset=cpuset,
            scratch_total_bytes=SCRATCH_TOTAL_V4[tee],
        )
        id_map = ss.slot_id_map(slot)
        boundary = {
            "member": {
                "cotenants_at_start": member.live(),
                "ledger_head_at_start": member.head(),
                "member_id": member.member_id,
                "member_session_sha256": member.digest,
            },
            "mode": "shared_vm",
            "slot": ss.slot_block(slot, slot_class),
            "trust_domain": dict(member.domain),
        }
    else:
        mode = runtime_policy["storage"]["mode"]
        platform = dict(v1.PLATFORMS_V3[tee])
        runtime = {
            "runtime_policy_sha256": ss.canonical_sha256(runtime_policy),
            "storage_mode": mode,
            "tmpfs_bytes": runtime_policy["storage"]["tmpfs_bytes"],
        }
        resources = ss.resources_v4(
            runtime_policy,
            scratch_total_bytes=v1.SCRATCH_TOTAL_BYTES if mode == "scratch" else None,
        )
        id_map = "0:200000:65536"
        boundary = dict(ss.ISOLATED_BOUNDARY)
    session = {
        "schema": ss.SESSION_SCHEMA_V4,
        "sandbox_id": sandbox_id,
        "run_id": run_id,
        "trial_id": trial_id,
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
        "platform": platform,
        "task_image": {**image, "mirror_ca_sha256": v1.MIRROR_CA_SHA256},
        "process": {
            "requested": ss.requested_process(process),
            "effective": ss.effective_summary(v1.IMAGE_CONFIG, process),
            "argv": None,
        },
        "runtime": runtime,
        "resources": resources,
        "posture": {
            "version": ss.POSTURE_VERSION,
            "uid_map": id_map,
            "gid_map": id_map,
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
            "api_endpoint": None,
        },
        "keys": {
            "transcript_ed25519": ss.transcript_public_hex(transcript_key),
            "serving_leaf_spki_sha256": ss.spki_sha256(serving_key.public_key()),
            "client_spki_sha256": payload["client_spki_sha256"],
            "issuer_spki_sha256": ss.spki_sha256(boot_cert),
            "issuer_cert_pem": v1.pem(boot_cert),
            "key_release_x25519": None,
        },
        "agent_version": "sandbox-agent-v4",
        "sandboxd_version": "sandboxd-v4",
        "egress_service_sha256": v1.EGRESS_SERVICE_SHA256,
        "issued_at": ss.wall_time(v1.ISSUED_AT),
        "monotonic_anchor_ns": ANCHOR_NS,
        "lifetime_max_seconds": payload["lifetime_max_seconds"],
        "bootstrap_deadline_seconds": payload["bootstrap_deadline_seconds"],
        "run_spec_sha256": None,
        "boundary": boundary,
    }
    session["egress"]["policy_sha256"] = ss.egress_policy_sha256(session)
    return {
        "session": session,
        "signature": ss.sign_session(session, boot_key, deterministic=True),
        "payload": payload,
        "leaf": leaf,
        "transcript_key": transcript_key,
        "boot_key": boot_key,
        "member": member,
    }


def runner_session_v4(
    tee: str,
    *,
    label: str | None = None,
    run_id: str = corpus.RUNNER_RUN_ID,
    run_spec_sha256: str = corpus.RUNNER_SPEC_SHA256,
    provider: str | None = "chutes",
) -> dict:
    """A signed v4 runner session (isolated): the v3 runner session of
    ``sandbox_runner_corpus.make_runner_session`` with the isolated ``boundary``, its start
    payload v3 (``boundary {"mode": "isolated"}``) and ``storage.quota_bytes`` null."""
    label = label or f"session-v4/runner/{tee}"
    session, _, payload, transcript_key, release_key = corpus.make_runner_session(
        sandbox_id=corpus.uuid_from(label),
        label=label,
        run_id=run_id,
        run_spec_sha256=run_spec_sha256,
        provider=provider,
        version=3,
        tee=tee,
    )
    payload = {**payload, "boundary": {"mode": "isolated"}}
    session = {
        **session,
        "schema": ss.SESSION_SCHEMA_V4,
        "start_request_sha256": ss.canonical_sha256(payload),
        "boundary": dict(ss.ISOLATED_BOUNDARY),
    }
    session["resources"] = {
        **session["resources"],
        "storage": {**session["resources"]["storage"], "quota_bytes": None},
    }
    boot_key = v1.ec_key(f"{label}/boot")
    return {
        "session": session,
        "signature": ss.sign_session(session, boot_key, deterministic=True),
        "payload": payload,
        "leaf": None,
        "transcript_key": transcript_key,
        "boot_key": boot_key,
        "release_key": release_key,
        "member": None,
    }


def replanned(runner: dict, plan: dict) -> dict:
    """``runner`` (``runner_session_v4``'s) carrying ``plan`` as its egress plan: the start payload,
    the session's plan, plan and policy digests and its signature follow (shared wave 6: a QA run
    whose judge is on the other provider carries the dual-provider plan,
    ``runner_plan_for_spec``)."""
    payload = {**runner["payload"], "egress_plan": plan}
    session = {
        **runner["session"],
        "start_request_sha256": ss.canonical_sha256(payload),
        "egress": {
            **runner["session"]["egress"],
            "plan": plan,
            "plan_sha256": plan_module.plan_sha256(plan),
        },
    }
    session["egress"]["policy_sha256"] = ss.egress_policy_sha256(session)
    ss.validate_any_session(session)
    return {
        **runner,
        "payload": payload,
        "session": session,
        "signature": ss.sign_session(session, runner["boot_key"], deterministic=True),
    }


class TranscriptV4(v1.Transcript):
    """``generate_sandbox_fixtures.Transcript`` writing record v4: ``open`` names the boundary
    (``ledger_open``, the ``slot_open`` link, for a shared session) and ``cotenancy`` is the
    shared close path's event before the close outcome."""

    def __init__(self, session, transcript_key, *, ledger_open: dict | None = None):
        super().__init__(session, transcript_key)
        self.ledger_open = ledger_open

    def add(self, op, stage, data, **over):
        over.setdefault("schema", ss.RECORD_SCHEMA_V4)
        return super().add(op, stage, data, **over)

    def open(self):
        data = v1.open_data_v3(self.session["tee_type"])
        if self.session["boundary"]["mode"] == "isolated":
            data["boundary"] = {"mode": "isolated"}
        else:
            data["boundary"] = {"ledger_head": self.ledger_open, "mode": "shared_vm"}
        return self.add("open", "outcome", data)

    def cotenancy(self, head: dict | None, *, stopped: bool = True):
        return self.add(
            "cotenancy",
            "outcome",
            {"container_stopped": stopped, "ledger_head": head},
        )


def chain(built: dict, ledger_open: dict | None = None) -> TranscriptV4:
    return TranscriptV4(
        built["session"], built["transcript_key"], ledger_open=ledger_open
    )


def run_and_close(t: TranscriptV4, head: dict | None = None, **kw) -> None:
    """Boot, one exec by the session's owner, then ``close_path``."""
    owner = t.session["caller_kind"]
    t.open()
    t.health()
    t.begin()
    t.exec_accept(caller=owner)
    t.exec_outcome(caller=owner)
    close_path(t, head, **kw)


def close_path(
    t: TranscriptV4, head: dict | None, *, stopped: bool = True, **kw
) -> None:
    """The running close (requested by the session's owner unless ``self_close``): a shared
    chain appends ``cotenancy`` (the ledger head ``head`` read after the kill, or null) between
    the final health and the close outcome."""
    kw.setdefault("caller", t.session["caller_kind"])
    _, rid, caller = t.close_accept(**kw)
    t.summary()
    t.health()
    if t.session["boundary"]["mode"] == "shared_vm":
        t.cotenancy(head, stopped=stopped)
    t.close_outcome(rid, caller, kw.get("reason", "deleted"))


# --- sandbox_session_v4.json ---------------------------------------------------------------------

# (role, trust-domain kind) of each shared member of the session vectors: consoles in a direct
# domain, agents in their trial's domain, graders in their run's domain.
SHARED_ROLES = (("console", "direct"), ("agent", "trial"), ("grader", "run"))


def all_sessions() -> tuple[dict, dict]:
    """``({vector name: built session}, {member name: Member})``: ``isolated_<role>_<tee>`` for
    every role and TEE, and ``shared_<role>_<class>_<tee>`` for every non-runner role, class and
    TEE, each in slot 0, 1 or 2 of its member (one member per TEE and role), whose ledger opens
    them in order."""
    sessions: dict = {}
    members: dict = {}
    for tee in TEES:
        for role in ss.ROLES_V3:
            sessions[f"isolated_{role}_{tee}"] = (
                runner_session_v4(tee)
                if role == ss.RUNNER_ROLE
                else td_session(role, tee, label=f"session-v4/isolated/{role}/{tee}")
            )
        for role, kind in SHARED_ROLES:
            name = f"{kind}_{tee}"
            member = members[name] = Member(f"member-v4/{kind}/{tee}", tee, kind)
            for index, slot_class in enumerate(CLASSES):
                built = td_session(
                    role,
                    tee,
                    label=f"session-v4/shared/{role}/{slot_class}/{tee}",
                    member=member,
                    slot=index,
                    slot_class=slot_class,
                )
                built["member_name"] = name
                built["ledger_open"] = member.open_slot(built)
                sessions[f"shared_{role}_{slot_class}_{tee}"] = built
    return sessions, members


_DELETE = v3._DELETE
_TDX_ROW = ss.SHAPES_V4[("tdx", "c3-standard-8")]
_SNP_ROW = ss.SHAPES_V4[("sev-snp", "n2d-standard-32")]
# (name, base session, rule, {dotted path: value}); every invalid session is re-signed by its
# base's boot key with its egress policy digest recomputed, so the rule is the only defect.
INVALID_SESSIONS = [
    (
        "isolated_on_a_shared_shape",
        "isolated_console_tdx",
        "boundary.mode is the class of the session's shape",
        {
            "platform.machine_type": "c3-standard-8",
            "platform.vcpus": 8,
            "platform.mem_total_bytes": PLATFORMS_V4["tdx"]["mem_total_bytes"],
        },
    ),
    (
        "isolated_on_the_snp_shared_shape",
        "isolated_agent_sev-snp",
        "boundary.mode is the class of the session's shape",
        {
            "platform.machine_type": "n2d-standard-32",
            "platform.vcpus": 32,
            "platform.mem_total_bytes": PLATFORMS_V4["sev-snp"]["mem_total_bytes"],
        },
    ),
    (
        "shared_on_an_isolated_shape",
        "shared_console_small_tdx",
        "boundary.mode is the class of the session's shape",
        {"platform.machine_type": "c3-standard-4", "platform.vcpus": 4},
    ),
    (
        "runner_in_shared_vm",
        "isolated_runner_tdx",
        "boundary.mode is isolated for the runner",
        {"boundary.mode": "shared_vm"},
    ),
    (
        "shared_vcpus_not_the_shapes",
        "shared_console_small_tdx",
        "platform.vcpus is the shape's",
        {"platform.vcpus": 4},
    ),
    (
        "shared_shape_of_the_other_tee",
        "shared_console_small_tdx",
        "platform.machine_type is a shape of the session's TEE",
        {"platform.machine_type": "n2d-standard-32", "platform.vcpus": 32},
    ),
    (
        "slot_port_not_the_indexs",
        "shared_agent_medium_tdx",
        "slot port follows from the index",
        {"boundary.slot.port": ss.slot_port(1) + 1},
    ),
    (
        "slot_uid_base_not_the_indexs",
        "shared_agent_medium_tdx",
        "slot uid_base follows from the index",
        {"boundary.slot.uid_base": ss.slot_uid_base(2)},
    ),
    (
        "slot_project_quota_id_not_the_indexs",
        "shared_agent_medium_sev-snp",
        "slot project_quota_id follows from the index",
        {"boundary.slot.project_quota_id": ss.slot_project_quota_id(0)},
    ),
    (
        "slot_index_at_slots_max",
        "shared_console_small_tdx",
        "slot index is below the shape's slots_max",
        {
            "boundary.slot": ss.slot_block(_TDX_ROW["slots_max"], "small"),
            "posture.uid_map": ss.slot_id_map(_TDX_ROW["slots_max"]),
            "posture.gid_map": ss.slot_id_map(_TDX_ROW["slots_max"]),
        },
    ),
    (
        "slot_index_at_slots_max_snp",
        "shared_console_small_sev-snp",
        "slot index is below the shape's slots_max",
        {
            "boundary.slot": ss.slot_block(_SNP_ROW["slots_max"], "small"),
            "posture.uid_map": ss.slot_id_map(_SNP_ROW["slots_max"]),
            "posture.gid_map": ss.slot_id_map(_SNP_ROW["slots_max"]),
        },
    ),
    (
        "slot_class_unknown",
        "shared_console_small_tdx",
        "slot class is a class of the shape",
        {"boundary.slot.class": "xlarge"},
    ),
    (
        "cpuset_on_the_control_cpu",
        "shared_console_small_tdx",
        "the cpuset is inside the shape's app CPUs",
        {"resources.cpu.cpuset": "0"},
    ),
    (
        "cpuset_on_an_snp_control_cpu",
        "shared_console_medium_sev-snp",
        "the cpuset is inside the shape's app CPUs",
        {"resources.cpu.cpuset": "1"},
    ),
    (
        "cpuset_past_the_vcpus",
        "shared_agent_small_tdx",
        "the cpuset is inside the shape's app CPUs",
        {"resources.cpu.cpuset": "8"},
    ),
    (
        "cpuset_not_canonical",
        "shared_console_large_tdx",
        "the cpuset is in the kernel's canonical form",
        {"resources.cpu.cpuset": "3,4,5"},
    ),
    (
        "cpuset_large_of_two_cpus",
        "shared_console_large_tdx",
        "a large slot's group is three CPUs",
        {"resources.cpu.cpuset": "3-4"},
    ),
    (
        "cpuset_medium_of_two_cpus",
        "shared_agent_medium_tdx",
        "a medium slot's group is one CPU",
        {"resources.cpu.cpuset": "2-3"},
    ),
    (
        "agent_trust_domain_of_another_trial",
        "shared_agent_small_tdx",
        "trust_domain.id is trust_domain_id over the session's own run and trial",
        {
            "boundary.trust_domain.id": ss.trust_domain_id(
                "trial", RUN_ID, OTHER_TRIAL_ID
            )
        },
    ),
    (
        "agent_of_another_trial_in_the_domain",
        "shared_agent_small_sev-snp",
        "trust_domain.id is trust_domain_id over the session's own run and trial",
        {"trial_id": OTHER_TRIAL_ID},
    ),
    (
        "grader_trust_domain_of_another_run",
        "shared_grader_small_tdx",
        "trust_domain.id is trust_domain_id over the session's own run",
        {"boundary.trust_domain.id": ss.trust_domain_id("run", OTHER_RUN_ID)},
    ),
    (
        "agent_with_a_direct_domain",
        "shared_agent_small_tdx",
        "an agent's trust domain is its run or trial",
        {"boundary.trust_domain": domain_ref("direct")},
    ),
    (
        "console_with_a_trial_domain",
        "shared_console_small_tdx",
        "a console's trust domain is direct",
        {"boundary.trust_domain": domain_ref("trial")},
    ),
    (
        "trust_domain_kind_unknown",
        "shared_console_small_tdx",
        "trust_domain.kind is direct, run or trial",
        {"boundary.trust_domain.kind": "account"},
    ),
    (
        "trust_domain_id_not_hex",
        "shared_console_small_sev-snp",
        "trust_domain.id is 64 lowercase hex",
        {"boundary.trust_domain.id": "F" * 64},
    ),
    (
        "resources_memory_not_the_classs",
        "shared_console_medium_tdx",
        "resources equal the slot class's",
        {"resources.memory.max_bytes": 1073741824},
    ),
    (
        "resources_cpu_quota_not_the_classs",
        "shared_console_medium_tdx",
        "resources equal the slot class's",
        {"resources.cpu.quota_millis": 3000},
    ),
    (
        "resources_pids_not_the_classs",
        "shared_grader_small_sev-snp",
        "resources equal the slot class's",
        {"resources.pids_max": 4096},
    ),
    (
        "resources_quota_not_the_classs",
        "shared_console_medium_tdx",
        "resources equal the slot class's",
        {"resources.storage.quota_bytes": 2147483648},
    ),
    (
        "resources_control_reserve_of_an_isolated_shape",
        "shared_agent_large_sev-snp",
        "resources equal the slot class's",
        {"resources.control_reserve": dict(ss.CONTROL_RESERVE_V3)},
    ),
    (
        "resources_tmpfs_on_a_shared_slot",
        "shared_console_small_tdx",
        "resources equal the slot class's",
        {"resources.storage.tmpfs_bytes": 1073741824},
    ),
    (
        "resources_storage_mode_tmpfs",
        "shared_console_small_tdx",
        "resources equal the slot class's",
        {"resources.storage.mode": "tmpfs"},
    ),
    (
        "resources_scratch_total_zero",
        "shared_console_small_tdx",
        "storage.scratch_total_bytes is an integer >= 1",
        {"resources.storage.scratch_total_bytes": 0},
    ),
    (
        "resources_storage_without_quota_bytes",
        "shared_console_small_tdx",
        "storage is closed (v4 adds quota_bytes)",
        {"resources.storage.quota_bytes": _DELETE},
    ),
    (
        "runtime_of_another_class",
        "shared_console_small_tdx",
        "runtime is the slot class's runtime policy v3",
        {
            "runtime.runtime_policy_sha256": ss.canonical_sha256(
                ss.RUNTIME_POLICIES_V3["large"]
            )
        },
    ),
    (
        "runtime_v2_on_a_shared_slot",
        "shared_console_small_tdx",
        "runtime is the slot class's runtime policy v3",
        {
            "runtime": {
                "runtime_policy_sha256": ss.canonical_sha256(v1.RUNTIME_SCRATCH_V2),
                "storage_mode": "scratch",
                "tmpfs_bytes": 0,
            }
        },
    ),
    (
        "runtime_v3_on_an_isolated_shape",
        "isolated_console_tdx",
        "runtime names a static runtime policy v2",
        {"runtime": ss.slot_runtime("large")},
    ),
    (
        "posture_uid_map_not_the_slots",
        "shared_console_medium_tdx",
        "posture.uid_map and gid_map are the slot's",
        {"posture.uid_map": "0:200000:65536"},
    ),
    (
        "posture_gid_map_of_another_slot",
        "shared_grader_medium_tdx",
        "posture.uid_map and gid_map are the slot's",
        {"posture.gid_map": ss.slot_id_map(5)},
    ),
    (
        "mem_total_below_reserved_and_class",
        "shared_console_large_tdx",
        "platform.mem_total_bytes covers the reserved memory and the class",
        {
            "platform.mem_total_bytes": _TDX_ROW["reserved_memory_bytes"]
            + ss.RUNTIME_POLICIES_V3["large"]["app"]["memory_bytes"]
            - 1
        },
    ),
    (
        "isolated_with_a_quota",
        "isolated_console_tdx",
        "an isolated session's storage.quota_bytes is null",
        {"resources.storage.quota_bytes": 0},
    ),
    (
        "isolated_boundary_names_a_domain",
        "isolated_console_sev-snp",
        "an isolated boundary names no member, slot or trust domain",
        {"boundary.trust_domain": domain_ref("direct")},
    ),
    (
        "isolated_boundary_names_a_slot",
        "isolated_agent_tdx",
        "an isolated boundary names no member, slot or trust domain",
        {"boundary.slot": ss.slot_block(0, "small")},
    ),
    (
        "boundary_missing",
        "isolated_console_tdx",
        "the session key set is closed (v4 has boundary)",
        {"boundary": _DELETE},
    ),
    (
        "boundary_extra_key",
        "shared_console_small_tdx",
        "boundary is closed",
        {"boundary.label": "Shared VM"},
    ),
    (
        "boundary_mode_shared",
        "shared_console_small_tdx",
        "boundary.mode is isolated or shared_vm (never the grading mode shared)",
        {"boundary.mode": "shared"},
    ),
    (
        "cotenants_at_start_negative",
        "shared_console_small_tdx",
        "cotenants_at_start is an integer >= 0",
        {"boundary.member.cotenants_at_start": -1},
    ),
    (
        "cotenants_at_start_at_slots_max",
        "shared_console_small_tdx",
        "cotenants_at_start is below slots_max",
        {"boundary.member.cotenants_at_start": _TDX_ROW["slots_max"]},
    ),
    (
        "member_id_not_a_uuid4",
        "shared_console_small_tdx",
        "member.member_id is a lowercase uuid4",
        {"boundary.member.member_id": "member-1"},
    ),
    (
        "member_session_sha256_not_hex",
        "shared_agent_small_tdx",
        "member.member_session_sha256 is 64 lowercase hex",
        {"boundary.member.member_session_sha256": "0" * 63},
    ),
    (
        "ledger_head_at_start_negative",
        "shared_console_small_tdx",
        "ledger_head_at_start.seq is an integer >= 0",
        {"boundary.member.ledger_head_at_start.seq": -1},
    ),
    (
        "ledger_head_at_start_without_sha256",
        "shared_console_small_tdx",
        "ledger_head_at_start is {seq, sha256}",
        {"boundary.member.ledger_head_at_start.sha256": _DELETE},
    ),
    (
        "schema_v3_with_a_boundary",
        "shared_console_small_tdx",
        "session.schema is v4",
        {"schema": ss.SESSION_SCHEMA_V3},
    ),
    (
        "oversized",
        "shared_console_small_tdx",
        "the canonical session is at most 65536 bytes",
        {"egress.plan.padding": "p" * 70000},
    ),
]


def build_invalid_sessions(built: dict) -> list:
    out = []
    for name, base, rule, changes in INVALID_SESSIONS:
        session = _copy(built[base]["session"])
        for path, item in changes.items():
            v3._set(session, path, item)
        if "egress.plan.padding" in changes:
            session["egress"]["plan_sha256"] = ss.canonical_sha256(
                session["egress"]["plan"]
            )
        session["egress"]["policy_sha256"] = ss.egress_policy_sha256(session)
        try:  # generator self-check: the mutation is refused
            ss.validate_session_v4(session)
        except ss.SessionError:
            pass
        else:  # pragma: no cover - a fixture defect
            raise AssertionError(f"invalid session {name} validates")
        out.append(
            {
                "name": name,
                "base": base,
                "rule": rule,
                "session": session,
                "signature": ss.sign_session(
                    session, built[base]["boot_key"], deterministic=True
                ),
            }
        )
    return out


# Transcripts: builders over (TranscriptV4, built session); a shared session's ``open`` names its
# ``slot_open`` link, and its ``cotenancy`` the member's head after the session vectors' opens.


def _b(built: dict) -> dict | None:
    member = built["member"]
    return None if member is None else member.head()


def _running(t, built):
    run_and_close(t, _b(built))


def _bootstrap_delete(t, built):
    t.open()
    t.health()
    _, rid, caller = t.close_accept(reason="deleted", caller="service")
    t.summary("bootstrap")
    t.health()
    t.cotenancy(_b(built))
    t.close_outcome(rid, caller, "deleted")


def _stop_not_recorded(t, built):
    run_and_close(t, _b(built), stopped=False)


def _head_unread(t, built):
    run_and_close(t, None)


def _self_close_monitor_lost(t, built):
    run_and_close(t, _b(built), reason="monitor_lost", self_close=True)


def _incomplete(t, built):
    t.open()
    t.health()
    t.begin()


def _without_cotenancy(t, built):
    t.open()
    t.health()
    t.begin()
    _, rid, caller = t.close_accept()
    t.summary()
    t.health()
    t.close_outcome(rid, caller, "deleted")


def _cotenancy_before_the_final_summary(t, built):
    t.open()
    t.health()
    t.begin()
    t.close_accept()
    t.cotenancy(_b(built))


def _cotenancy_between_summary_and_health(t, built):
    t.open()
    t.health()
    t.begin()
    t.close_accept()
    t.summary()
    t.cotenancy(_b(built))


def _cotenancy_while_running(t, built):
    t.open()
    t.health()
    t.begin()
    t.cotenancy(_b(built))


def _two_cotenancy_events(t, built):
    t.open()
    t.health()
    t.begin()
    t.close_accept()
    t.summary()
    t.health()
    t.cotenancy(_b(built))
    t.cotenancy(_b(built))


def _cotenancy_in_an_isolated_chain(t, built):
    t.open()
    t.health()
    t.begin()
    t.close_accept()
    t.summary()
    t.health()
    t.cotenancy(None)


def _cotenancy_head_before_the_open(t, built):
    t.open()
    t.health()
    t.begin()
    t.close_accept()
    t.summary()
    t.health()
    t.cotenancy({"seq": t.ledger_open["seq"] - 1, "sha256": "c" * 64})


def _cotenancy_after_the_close_outcome(t, built):
    run_and_close(t, _b(built))
    t.cotenancy(_b(built))


def _cotenancy_with_a_request(t, built):
    t.open()
    t.health()
    t.begin()
    t.close_accept()
    t.summary()
    t.health()
    t.add(
        "cotenancy",
        "outcome",
        {"container_stopped": True, "ledger_head": _b(built)},
        request_id="key:" + "c" * 64,
        caller_kind="password",
    )


def _cotenancy_by_egress(t, built):
    t.open()
    t.health()
    t.begin()
    t.close_accept()
    t.summary()
    t.health()
    t.add(
        "cotenancy",
        "outcome",
        {"container_stopped": True, "ledger_head": _b(built)},
        observer="egress",
    )


def _open_with(boundary):
    def build(t, built):
        data = v1.open_data_v3(t.session["tee_type"])
        if boundary is not _DELETE:
            data["boundary"] = boundary(t) if callable(boundary) else boundary
        t.add("open", "outcome", data)

    return build


def _v3_record(t, built):
    t.open()
    t.add(
        "egress_health",
        "outcome",
        {"restarts": 0, "dot_failures": 0, "fenced": False},
        schema=ss.RECORD_SCHEMA_V3,
    )


# (name, session, builder, expected): ``expected`` keys are checked against check_bundle_v4.
TRANSCRIPTS = [
    (
        "valid_isolated_running",
        "isolated_console_tdx",
        _running,
        {"state": "complete", "close_reason": "deleted"},
    ),
    (
        "valid_isolated_running_snp",
        "isolated_console_sev-snp",
        _running,
        {"state": "complete", "close_reason": "deleted"},
    ),
    (
        "valid_shared_running",
        "shared_console_small_tdx",
        _running,
        {"state": "complete", "close_reason": "deleted"},
    ),
    (
        "valid_shared_running_snp",
        "shared_console_large_sev-snp",
        _running,
        {"state": "complete", "close_reason": "deleted"},
    ),
    (
        "valid_shared_delete_before_begin",
        "shared_console_medium_tdx",
        _bootstrap_delete,
        {"state": "complete", "close_reason": "deleted"},
    ),
    (
        "valid_shared_self_close",
        "shared_console_medium_sev-snp",
        _self_close_monitor_lost,
        {"state": "complete", "close_reason": "monitor_lost"},
    ),
    (
        "valid_shared_stop_not_recorded",
        "shared_console_small_sev-snp",
        _stop_not_recorded,
        {"state": "complete"},
    ),
    (
        "valid_shared_head_unread",
        "shared_console_large_tdx",
        _head_unread,
        {"state": "complete"},
    ),
    (
        "incomplete_shared_without_close",
        "shared_console_small_tdx",
        _incomplete,
        {"state": "incomplete"},
    ),
    (
        "invalid_shared_close_without_cotenancy",
        "shared_console_small_tdx",
        _without_cotenancy,
        {"state": "invalid", "failure": "schema"},
    ),
    (
        "invalid_cotenancy_before_the_final_summary",
        "shared_console_small_tdx",
        _cotenancy_before_the_final_summary,
        {"state": "invalid", "failure": "close_grammar"},
    ),
    (
        "invalid_cotenancy_between_summary_and_health",
        "shared_console_medium_tdx",
        _cotenancy_between_summary_and_health,
        {"state": "invalid", "failure": "close_grammar"},
    ),
    (
        "invalid_cotenancy_while_running",
        "shared_console_large_sev-snp",
        _cotenancy_while_running,
        {"state": "invalid", "failure": "close_grammar"},
    ),
    (
        "invalid_two_cotenancy_events",
        "shared_console_small_tdx",
        _two_cotenancy_events,
        {"state": "invalid", "failure": "schema"},
    ),
    (
        "invalid_cotenancy_in_an_isolated_chain",
        "isolated_console_tdx",
        _cotenancy_in_an_isolated_chain,
        {"state": "invalid", "failure": "schema"},
    ),
    (
        "invalid_cotenancy_head_before_the_open",
        "shared_console_large_tdx",
        _cotenancy_head_before_the_open,
        {"state": "invalid", "failure": "schema"},
    ),
    (
        "invalid_cotenancy_after_the_close_outcome",
        "shared_console_small_tdx",
        _cotenancy_after_the_close_outcome,
        {"state": "invalid", "failure": "record_after_close"},
    ),
    (
        "invalid_cotenancy_with_a_request",
        "shared_console_small_tdx",
        _cotenancy_with_a_request,
        {"state": "invalid", "failure": "schema"},
    ),
    (
        "invalid_cotenancy_observed_by_egress",
        "shared_console_small_sev-snp",
        _cotenancy_by_egress,
        {"state": "invalid", "failure": "schema"},
    ),
    (
        "invalid_open_isolated_in_a_shared_chain",
        "shared_console_small_tdx",
        _open_with({"mode": "isolated"}),
        {"state": "invalid", "failure": "schema"},
    ),
    (
        "invalid_open_shared_in_an_isolated_chain",
        "isolated_console_tdx",
        _open_with(
            {"ledger_head": {"seq": 1, "sha256": "a" * 64}, "mode": "shared_vm"}
        ),
        {"state": "invalid", "failure": "schema"},
    ),
    (
        "invalid_open_ledger_head_not_after_the_start_head",
        "shared_console_medium_tdx",
        _open_with(
            lambda t: {
                "ledger_head": {
                    "seq": t.ledger_open["seq"] + 1,
                    "sha256": t.ledger_open["sha256"],
                },
                "mode": "shared_vm",
            }
        ),
        {"state": "invalid", "failure": "schema"},
    ),
    (
        "invalid_open_without_boundary",
        "shared_console_small_tdx",
        _open_with(_DELETE),
        {"state": "invalid", "failure": "schema"},
    ),
    (
        "invalid_v3_record_in_a_v4_chain",
        "shared_console_small_tdx",
        _v3_record,
        {"state": "invalid", "failure": "schema"},
    ),
]


def build_transcripts(built: dict) -> list:
    out = []
    for name, base, builder, expected in TRANSCRIPTS:
        item = built[base]
        t = chain(item, item.get("ledger_open"))
        builder(t, item)
        result = ss.check_bundle_v4(item["session"], item["signature"], t.entries)
        for key, value in expected.items():  # generator self-check
            assert result[key] == value, (name, key, result)
        out.append(
            {
                "name": name,
                "session": base,
                "records": t.entries,
                "expected": {**expected, "boundary": result["boundary"]},
            }
        )
    return out


def build_session_v4() -> dict:
    built, members = all_sessions()
    sessions = []
    for name, item in built.items():
        session = item["session"]
        vector = {
            "name": name,
            "role": session["role"],
            "tee_type": session["tee_type"],
            "mode": session["boundary"]["mode"],
            "slot_class": (session["boundary"]["slot"] or {}).get("class"),
            "member": item.get("member_name"),
            "session": session,
            "signature": item["signature"],
            "session_sha256": ss.session_sha256(session),
            "start_payload": item["payload"],
            "serving_cert_pem": (
                None if item["leaf"] is None else v1.pem(item["leaf"])
            ),
            "ledger_open": item.get("ledger_open"),
        }
        if session["boundary"]["mode"] == "isolated":
            vector["n_hex"] = ss.quote_nonce(session, item["signature"])
        sessions.append(vector)
    return {
        "schema": "chutes.sandbox-session-vectors.v4",
        "generator": GENERATOR,
        "constants": {
            "session_schema_v4": ss.SESSION_SCHEMA_V4,
            "record_schema_v4": ss.RECORD_SCHEMA_V4,
            "runtime_schema_v3": ss.RUNTIME_SCHEMA_V3,
            "session_keys_v4": list(ss.SESSION_KEYS_V4),
            "boundary_modes": list(ss.BOUNDARY_MODES),
            "trust_domain_kinds": list(ss.TRUST_DOMAIN_KINDS),
            "slot_classes": list(ss.SLOT_CLASSES),
            "slot_control_bytes": ss.SLOT_CONTROL_BYTES,
            "slot_egress_bytes": ss.SLOT_EGRESS_BYTES,
            "slot_overhead_bytes": ss.SLOT_OVERHEAD_BYTES,
            "slot_port_base": ss.SLOT_PORT_BASE,
            "slot_uid_base": ss.SLOT_UID_BASE,
            "slot_uid_count": ss.SLOT_UID_COUNT,
            "slot_project_quota_base": ss.SLOT_PROJECT_QUOTA_BASE,
            "small_slots_per_cpu": ss.SMALL_SLOTS_PER_CPU,
            "shapes_v4": [
                {"tee_type": tee, "machine_type": machine, **row}
                for (tee, machine), row in sorted(ss.SHAPES_V4.items())
            ],
            "isolated_boundary": ss.ISOLATED_BOUNDARY,
        },
        "runtime_policies": ss.RUNTIME_POLICIES_V3,
        "runtime_policy_sha256": {
            name: ss.canonical_sha256(policy)
            for name, policy in ss.RUNTIME_POLICIES_V3.items()
        },
        "slot_resources": {
            tee: {
                slot_class: ss.slot_resources(
                    tee,
                    SHARED_MACHINES[tee],
                    slot_class,
                    cpuset=GROUPS[tee][slot_class],
                    scratch_total_bytes=SCRATCH_TOTAL_V4[tee],
                )
                for slot_class in CLASSES
            }
            for tee in TEES
        },
        "sessions": sessions,
        "invalid_sessions": build_invalid_sessions(built),
        "transcripts": build_transcripts(built),
    }


# --- sandbox_member_v1.json: member sessions --------------------------------------------------


def member_vector(name: str, member: Member) -> dict:
    session, signature = member.session, member.signature
    n_hex = ss.quote_nonce(session, signature)
    return {
        "name": name,
        "tee_type": member.tee,
        "kind": member.kind,
        "claim": member.claim,
        "session": session,
        "signature": signature,
        "session_sha256": member.digest,
        "n_hex": n_hex,
        "report_data_hex": ss.report_data(
            n_hex, ss.spki_der(member.boot_cert.public_key())
        ).hex(),
        "leaf_pem": v1.pem(member_leaf(member)),
        "ledger": _copy(member.entries),
    }


# (name, base member, rule, {dotted path: value}); re-signed by the base's boot key.
INVALID_MEMBER_SESSIONS = [
    (
        "isolated_shape",
        "trial_tdx",
        "platform.machine_type is a shared_vm shape",
        {"platform.machine_type": "c3-standard-4", "platform.vcpus": 4},
    ),
    (
        "shape_of_the_other_tee",
        "trial_sev-snp",
        "platform.machine_type is a shared_vm shape of the member's TEE",
        {"platform.machine_type": "c3-standard-8", "platform.vcpus": 8},
    ),
    (
        "vcpus_not_the_shapes",
        "trial_tdx",
        "platform.vcpus is the shape's",
        {"platform.vcpus": 4},
    ),
    (
        "mem_total_below_reserved_and_large",
        "direct_tdx",
        "platform.mem_total_bytes covers the reserved memory and the largest class",
        {"platform.mem_total_bytes": 19730006015},
    ),
    (
        "scratch_below_scratch_min",
        "run_tdx",
        "shape.scratch_total_bytes is at least scratch_min_bytes",
        {
            "shape.scratch_total_bytes": _TDX_ROW["scratch_min_bytes"] - 1,
        },
    ),
    (
        "shape_slots_max_widened",
        "trial_sev-snp",
        "shape is the SHAPES_V4 row",
        {"shape.slots_max": 121},
    ),
    (
        "shape_control_memory_not_the_slices",
        "trial_tdx",
        "shape is the SHAPES_V4 row",
        {"shape.control_memory_bytes": 4294967296},
    ),
    (
        "shape_egress_memory_fixed_384m",
        "trial_tdx",
        "shape is the SHAPES_V4 row",
        {"shape.egress_memory_bytes": 402653184},
    ),
    (
        "shape_topology_boot_disk_only",
        "direct_sev-snp",
        "shape is the SHAPES_V4 row",
        {"shape.topology": None},
    ),
    (
        "trust_domain_kind_unknown",
        "trial_tdx",
        "trust_domain.kind is direct, run or trial",
        {"trust_domain.kind": "account"},
    ),
    (
        "ledger_key_not_hex",
        "trial_tdx",
        "keys.ledger_ed25519 is 64 lowercase hex",
        {"keys.ledger_ed25519": "z" * 64},
    ),
    (
        "lifetime_past_a_day",
        "trial_tdx",
        "lifetime_max_seconds <= 86400",
        {"lifetime_max_seconds": 86401},
    ),
    (
        "member_id_not_a_uuid4",
        "run_sev-snp",
        "member_id is a lowercase uuid4",
        {"member_id": "member-1"},
    ),
    (
        "extra_key",
        "trial_tdx",
        "the member session is closed",
        {"slots": []},
    ),
    (
        "schema_of_a_session",
        "trial_tdx",
        "schema is chutes.sandbox-member-session.v1",
        {"schema": ss.SESSION_SCHEMA_V4},
    ),
]


def build_invalid_member_sessions(members: dict) -> list:
    out = []
    for name, base, rule, changes in INVALID_MEMBER_SESSIONS:
        member = members[base]
        session = _copy(member.session)
        for path, item in changes.items():
            v3._set(session, path, item)
        try:  # generator self-check
            ss.validate_member_session_v1(session)
        except ss.SessionError:
            pass
        else:  # pragma: no cover - a fixture defect
            raise AssertionError(f"invalid member session {name} validates")
        out.append(
            {
                "name": name,
                "base": base,
                "rule": rule,
                "session": session,
                "signature": ss.sign_member_session(
                    session, member.boot_key, deterministic=True
                ),
            }
        )
    return out


# --- the ledger corpus ----------------------------------------------------------------------------

# The corpus's members (fresh ledgers per case: the same label gives the same member session).
LEDGER_MEMBERS = {
    "tdx_trial": ("ledger-v1/tdx/trial", "tdx", "trial"),
    "tdx_direct": ("ledger-v1/tdx/direct", "tdx", "direct"),
    "snp_run": ("ledger-v1/snp/run", "sev-snp", "run"),
}


def slot_data(
    member: Member, label: str, index: int, slot_class: str, cpuset: str, **changes
) -> dict:
    """A ``slot_open``'s data for a sandbox of the member's domain (no TD session behind it:
    the ledger corpus checks the ledger alone)."""
    console = member.kind == "direct"
    run_id, trial_id = (None, None) if console else (RUN_ID, TRIAL_ID)
    data = {
        "class": slot_class,
        "control_cpus_effective": control_cpus_effective(member.row),
        "cpuset": cpuset,
        "image_manifest_digest": v1.MANIFEST_DIGEST,
        "inode_limit": ss.slot_inode_limit(member.row, slot_class),
        "port": ss.slot_port(index),
        "project_quota_id": ss.slot_project_quota_id(index),
        "role": "console" if console else "agent",
        "run_id": run_id,
        "sandbox_id": corpus.uuid_from(f"{member.label}/{label}"),
        "session_sha256": hashlib.sha256(f"session/{label}".encode()).hexdigest(),
        "slot": index,
        "start_request_sha256": hashlib.sha256(f"start/{label}".encode()).hexdigest(),
        "trial_id": trial_id,
        "trust_domain_id": member.domain["id"],
        "uid_base": ss.slot_uid_base(index),
    }
    data.update(changes)
    return data


def _open(m: Member, label: str, index: int, slot_class: str, cpuset: str, **changes):
    data = slot_data(m, label, index, slot_class, cpuset, **changes)
    m.append("slot_open", data)
    m.open[data["sandbox_id"]] = index
    return data


def _close(m: Member, data: dict, status: str = "released", failed: tuple = ()):
    m.open.pop(data["sandbox_id"], None)
    m.append(
        "slot_close",
        {
            "close": {"seq": 12, "sha256": "d" * 64} if status == "released" else None,
            "egress_slice_oom": _copy(EGRESS_SLICE_OOM),
            "sandbox_id": data["sandbox_id"],
            "slot": data["slot"],
            "status": status,
            "teardown": {
                name: "failed" if name in failed else "removed"
                for name in ss.SLOT_TEARDOWN_KEYS
            },
        },
    )


def _l_sealed(m):
    a = _open(m, "a", 0, "small", "1")
    b = _open(m, "b", 1, "medium", "2")
    _close(m, a)
    c = _open(m, "c", 0, "small", "1")
    _close(m, b, "teardown_failed", ("container",))
    _close(m, c, "lost")
    m.close("released")


def _l_open(m):
    _open(m, "a", 0, "large", "2-4")
    _open(m, "b", 1, "large", "5-7")
    _open(m, "c", 2, "medium", "8")


def _l_direct(m):
    _open(m, "a", 0, "small", "1")
    _open(m, "b", 1, "small", "1")
    _open(m, "c", 2, "medium", "2")


def _l_small_group_of_four(m):
    for index in range(4):
        _open(m, f"s{index}", index, "small", "1")


def _l_full_tdx(m):
    _open(m, "l1", 0, "large", "1-3")
    _open(m, "m4", 1, "medium", "4")
    _open(m, "m5", 2, "medium", "5")
    for index in range(4):
        _open(m, f"s{index}", 3 + index, "small", "6")


def _l_gap(m):
    _open(m, "a", 0, "small", "1")
    _open(m, "b", 1, "small", "1")
    del m.entries[1]


def _l_fork(m):
    _open(m, "a", 0, "small", "1")
    m.entries.append(_copy(m.entries[1]))


def _l_signature(m):
    m.append(
        "slot_open",
        slot_data(m, "a", 0, "small", "1"),
        signer=v1.ed25519_key("another ledger key"),
    )


def _l_prev(m):
    _open(m, "a", 0, "small", "1")
    m.append("slot_open", slot_data(m, "b", 1, "small", "1"), prev_sha256="e" * 64)


def _l_other_member_session(m):
    m.append(
        "slot_open",
        slot_data(m, "a", 0, "small", "1"),
        member_session_sha256="f" * 64,
    )


def _l_other_member_id(m):
    m.append(
        "slot_open",
        slot_data(m, "a", 0, "small", "1"),
        member_id=corpus.uuid_from("another member"),
    )


def _l_seq0_not_member_open(m):
    m.entries.clear()
    m.prev = ss.ZERO_SHA256
    _open(m, "a", 0, "small", "1")


def _l_second_member_open(m):
    m.append("member_open", _copy(m.entries[0]["record"]["data"]))


def _l_reopened_while_live(m):
    _open(m, "a", 0, "small", "1")
    _open(m, "b", 0, "small", "1")


def _l_quarantined_reopened(m):
    a = _open(m, "a", 0, "small", "1")
    _close(m, a, "teardown_failed", ("storage",))
    _open(m, "b", 0, "small", "1")


def _l_lost_reopened(m):
    a = _open(m, "a", 0, "small", "1")
    _close(m, a, "lost")
    _open(m, "b", 0, "small", "1")


def _l_sandbox_twice(m):
    a = _open(m, "a", 0, "small", "1")
    _close(m, a)
    _open(m, "a", 1, "small", "1")


def _l_close_not_live(m):
    data = slot_data(m, "a", 0, "small", "1")
    _close(m, data)


def _l_close_other_sandbox(m):
    a = _open(m, "a", 0, "small", "1")
    _close(m, {**a, "sandbox_id": corpus.uuid_from("someone else")})


def _l_memory(m):
    _open(m, "l1", 0, "large", "1-3")
    _open(m, "l2", 1, "large", "4-6")
    _open(m, "m7", 2, "medium", "7")


def _l_exclusive_shared(m):
    _open(m, "a", 0, "medium", "2")
    _open(m, "b", 1, "large", "2-4")


def _l_small_on_exclusive(m):
    _open(m, "a", 0, "medium", "2")
    _open(m, "b", 1, "small", "2")


def _l_exclusive_on_small(m):
    _open(m, "a", 0, "small", "3")
    _open(m, "b", 1, "medium", "3")


def _l_five_small(m):
    for index in range(5):
        _open(m, f"s{index}", index, "small", "1")


def _l_quarantined_cpu_reused(m):
    a = _open(m, "a", 0, "medium", "2")
    _close(m, a, "teardown_failed", ("cgroup",))
    _open(m, "b", 1, "medium", "2")


def _l_released_cpu_reused(m):
    a = _open(m, "a", 0, "medium", "2")
    _close(m, a)
    _open(m, "b", 1, "medium", "2")


def _l_foreign_domain(m):
    _open(
        m,
        "a",
        0,
        "small",
        "1",
        trust_domain_id=domain_ref("trial", RUN_ID, OTHER_TRIAL_ID)["id"],
    )


def _l_runner(m):
    _open(m, "a", 0, "small", "1", role="runner", trial_id=None)


def _l_console_in_trial(m):
    _open(m, "a", 0, "small", "1", role="console", run_id=None, trial_id=None)


def _l_agent_in_direct(m):
    _open(m, "a", 0, "small", "1", role="agent", run_id=RUN_ID, trial_id=TRIAL_ID)


def _l_console_with_a_run(m):
    _open(m, "a", 0, "small", "1", run_id=RUN_ID)


def _l_other_trial(m):
    a = _open(m, "a", 0, "small", "1", trial_id=OTHER_TRIAL_ID)
    _close(m, a)
    _open(m, "k", 1, "small", "1")


def _l_other_run(m):
    _open(m, "a", 0, "small", "2", run_id=OTHER_RUN_ID)


def _l_grader_without_trial(m):
    _open(m, "a", 0, "small", "2", trial_id=None)


def _l_port(m):
    _open(m, "a", 0, "small", "1", port=8101)


def _l_cpuset_control(m):
    _open(m, "a", 0, "small", "0")


def _l_index_at_slots_max(m):
    index = m.row["slots_max"]
    _open(
        m,
        "a",
        index,
        "small",
        "1",
        port=ss.slot_port(index),
        uid_base=ss.slot_uid_base(index),
        project_quota_id=ss.slot_project_quota_id(index),
    )


def _l_teardown_inconsistent(m):
    a = _open(m, "a", 0, "small", "1")
    m.append(
        "slot_close",
        {
            "close": None,
            "egress_slice_oom": None,
            "sandbox_id": a["sandbox_id"],
            "slot": 0,
            "status": "released",
            "teardown": {
                **{name: "removed" for name in ss.SLOT_TEARDOWN_KEYS},
                "netns": "failed",
            },
        },
    )


def _l_ksm_on(m):
    data = _copy(m.entries[0]["record"]["data"])
    data["isolation"]["ksm"] = "on"
    m.entries.clear()
    m.prev = ss.ZERO_SHA256
    m.append("member_open", data)


def _l_shape_differs(m):
    data = _copy(m.entries[0]["record"]["data"])
    data["shape"]["slots_max"] = 27
    m.entries.clear()
    m.prev = ss.ZERO_SHA256
    m.append("member_open", data)


def _l_member_open_lower_layers(value):
    """A member_open whose ``lower_layers`` is ``value`` (``...``: none)."""

    def mutate(m):
        data = _copy(m.entries[0]["record"]["data"])
        if value is ...:
            del data["lower_layers"]
        else:
            data["lower_layers"] = value
        m.entries.clear()
        m.prev = ss.ZERO_SHA256
        m.append("member_open", data)
        if value == "per_slot_copy":
            _open(m, "a", 0, "small", "1")

    return mutate


def _l_member_open_other_domain(m):
    data = _copy(m.entries[0]["record"]["data"])
    data["trust_domain"] = domain_ref("run")
    m.entries.clear()
    m.prev = ss.ZERO_SHA256
    m.append("member_open", data)


def _l_siblings_short(m):
    data = _copy(m.entries[0]["record"]["data"])
    data["cpu_siblings"] = data["cpu_siblings"][:-1]
    m.entries.clear()
    m.prev = ss.ZERO_SHA256
    m.append("member_open", data)


def _l_after_member_close(m):
    m.close("sigterm")
    _open(m, "a", 0, "small", "1")


def _l_member_close_miscounts(m):
    _open(m, "a", 0, "small", "1")
    m.append(
        "member_close",
        {
            "egress_slice_oom": None,
            "head_sha256": m.prev,
            "reason": "lifetime",
            "records": len(m.entries) + 1,
        },
    )


def _l_member_close_head(m):
    _open(m, "a", 0, "small", "1")
    m.append(
        "member_close",
        {
            "egress_slice_oom": None,
            "head_sha256": "9" * 64,
            "reason": "agent_restart",
            "records": len(m.entries),
        },
    )


def _l_mono_decreases(m):
    _open(m, "a", 0, "small", "1")
    m.mono -= 5000
    _open(m, "b", 1, "small", "1")


def _l_mono_before_anchor(m):
    data = _copy(m.entries[0]["record"]["data"])
    m.entries.clear()
    m.prev = ss.ZERO_SHA256
    m.append("member_open", data, mono_ns=ANCHOR_NS - 1)


# Prepared slots.
WARM_IMAGES = [v1.MANIFEST_DIGEST]
# The prepared container's image reference, as the agent created it.
WARM_REFERENCE = (
    f"{v3.TASK_IMAGE['mirror']}/{v3.TASK_IMAGE['repository']}@{WARM_IMAGES[0]}"
)


def prepare_data(
    member: Member,
    index: int,
    slot_class: str,
    cpuset: str,
    generation: int = 0,
    **changes,
) -> dict:
    """A ``slot_prepare``'s data for a prepared slot of the member's domain (holding a container
    of its first warm image)."""
    data = {
        "class": slot_class,
        "container_image": WARM_IMAGES[0],
        "container_reference": WARM_REFERENCE,
        "cpuset": cpuset,
        "images": list(WARM_IMAGES),
        "port": ss.slot_port(index),
        "project_quota_id": ss.slot_project_quota_id(index),
        "slot": index,
        "token": f"slot-{index}-{generation}",
        "trust_domain_id": member.domain["id"],
        "uid_base": ss.slot_uid_base(index),
    }
    if changes.get("container_image", data["container_image"]) is None:
        data["container_reference"] = None
    data.update(changes)
    return data


def _prepare(
    m: Member, index: int, slot_class: str, cpuset: str, generation=0, **changes
):
    data = prepare_data(m, index, slot_class, cpuset, generation, **changes)
    m.append("slot_prepare", data)
    return data


def _discard(m: Member, data: dict, status: str = "discarded", failed: tuple = ()):
    m.append(
        "slot_discard",
        {
            "slot": data["slot"],
            "status": status,
            "teardown": {
                name: "failed" if name in failed else "removed"
                for name in ss.SLOT_TEARDOWN_KEYS
            },
            "token": data["token"],
        },
    )


def _l_prepared_taken_and_discarded(m):
    """Two prepared slots: index 0's is taken by a start, index 1's discarded unused; index 1
    is prepared again (generation 1) and still ready at the head."""
    _prepare(m, 0, "small", "1")
    one = _prepare(m, 1, "medium", "2")
    a = _open(m, "warm-a", 0, "small", "1")
    _discard(m, one)
    _prepare(m, 1, "medium", "2", generation=1)
    _close(m, a)


def _l_prepared_then_sealed(m):
    _prepare(m, 0, "small", "1")
    # A prepared slot that holds no container (its create failed ahead)
    _prepare(m, 1, "small", "1", container_image=None)
    m.close("released")


def _l_prepared_discard_failed_quarantines(m):
    zero = _prepare(m, 0, "small", "1")
    _discard(m, zero, "teardown_failed", ("storage",))
    _open(m, "after", 0, "small", "1")


def _l_prepared_index_held(m):
    _prepare(m, 0, "small", "1")
    _open(m, "a", 1, "small", "1")
    _prepare(m, 1, "small", "1")


def _l_prepared_token_reused(m):
    zero = _prepare(m, 0, "small", "1")
    _discard(m, zero)
    _prepare(m, 0, "small", "1")


def _l_prepared_open_other_class(m):
    _prepare(m, 0, "small", "1")
    _open(m, "a", 0, "medium", "2")


def _l_prepared_open_other_cpuset(m):
    _prepare(m, 0, "small", "1")
    _open(m, "a", 0, "small", "3")


def _l_prepared_capacity(m):
    """A prepared slot holds its exclusive CPU: a start of another index cannot take it."""
    _prepare(m, 0, "medium", "2")
    _open(m, "a", 1, "medium", "2")


def _l_prepared_small_group_full(m):
    for index in range(4):
        _prepare(m, index, "small", "1")
    _open(m, "a", 4, "small", "1")


def _l_prepared_other_domain(m):
    _prepare(m, 0, "small", "1", trust_domain_id="e" * 64)


def _l_discard_not_ready(m):
    zero = _prepare(m, 0, "small", "1")
    _open(m, "a", 0, "small", "1")
    _discard(m, zero)


def _l_discard_other_token(m):
    zero = _prepare(m, 0, "small", "1")
    _discard(m, {**zero, "token": "slot-0-1"})


def _l_prepare_token_not_its_index(m):
    _prepare(m, 0, "small", "1", token="slot-1-0")


def _l_prepare_images_unsorted(m):
    _prepare(m, 0, "small", "1", images=["sha256:" + "b" * 64, "sha256:" + "a" * 64])


def _l_prepare_container_image_not_held(m):
    # The container's image is one of the slot's images, or null
    _prepare(
        m,
        0,
        "small",
        "1",
        container_image="sha256:" + "c" * 64,
        container_reference=WARM_REFERENCE.rsplit("@", 1)[0] + "@sha256:" + "c" * 64,
    )


def _l_prepare_container_reference_of_another_image(m):
    # The reference names the container's image
    _prepare(
        m,
        0,
        "small",
        "1",
        container_reference=WARM_REFERENCE.rsplit("@", 1)[0] + "@sha256:" + "d" * 64,
    )


def _l_prepare_container_reference_without_its_image(m):
    # Null exactly when container_image is
    _prepare(
        m, 0, "small", "1", container_image=None, container_reference=WARM_REFERENCE
    )


def _l_prepare_container_reference_not_a_reference(m):
    _prepare(m, 0, "small", "1", container_reference=WARM_IMAGES[0])


# (name, member, builder, expected): ``expected`` keys are checked against check_member_ledger.
# The control CPU rule, the slot's inode limit and the egress slice's OOM counters.


def _l_close_counters_unread(m):
    a = _open(m, "a", 0, "small", "1")
    m.open.pop(a["sandbox_id"], None)
    m.append(
        "slot_close",
        {
            "close": None,
            "egress_slice_oom": None,
            "sandbox_id": a["sandbox_id"],
            "slot": 0,
            "status": "released",
            "teardown": {name: "removed" for name in ss.SLOT_TEARDOWN_KEYS},
        },
    )


def _l_egress_slice_on_app_cpus(m):
    """The egress slice not pinned (step 1's slice: every CPU), as a run without root cannot
    observe."""
    _open(
        m,
        "a",
        0,
        "small",
        "1",
        control_cpus_effective={"control_slice": "0", "egress_slice": "0-7"},
    )


def _l_control_slice_on_an_app_cpu(m):
    _open(m, "a", 0, "small", "1")
    _open(
        m,
        "b",
        1,
        "small",
        "1",
        control_cpus_effective={"control_slice": "0-1", "egress_slice": "0"},
    )


def _l_control_cpus_outside_the_vm(m):
    _open(
        m,
        "a",
        0,
        "small",
        "1",
        control_cpus_effective={"control_slice": "0", "egress_slice": "0,8"},
    )


def _l_control_cpus_not_canonical(m):
    _open(
        m,
        "a",
        0,
        "small",
        "1",
        control_cpus_effective={"control_slice": "0-0", "egress_slice": "0"},
    )


def _l_inode_limit(m):
    _open(m, "a", 0, "small", "1", inode_limit=ss.slot_inode_limit(m.row, "medium"))


def _l_no_inode_limit(m):
    _open(m, "a", 0, "small", "1", inode_limit=None)


def _l_slice_oom_local_above(m):
    a = _open(m, "a", 0, "small", "1")
    m.open.pop(a["sandbox_id"], None)
    m.append(
        "slot_close",
        {
            "close": None,
            "egress_slice_oom": {
                "local_oom": 2,
                "oom": 1,
                "oom_kill": 0,
            },
            "sandbox_id": a["sandbox_id"],
            "slot": 0,
            "status": "released",
            "teardown": {name: "removed" for name in ss.SLOT_TEARDOWN_KEYS},
        },
    )


def _l_slice_oom_local_oom_kill(m):
    """The slice's own ``oom_kill`` is not a counter of the record (a slice
    holds no process, so it always read 0)."""
    a = _open(m, "a", 0, "small", "1")
    m.open.pop(a["sandbox_id"], None)
    m.append(
        "slot_close",
        {
            "close": None,
            "egress_slice_oom": {**EGRESS_SLICE_OOM, "local_oom_kill": 0},
            "sandbox_id": a["sandbox_id"],
            "slot": 0,
            "status": "released",
            "teardown": {name: "removed" for name in ss.SLOT_TEARDOWN_KEYS},
        },
    )


def _l_member_close_without_counters(m):
    _open(m, "a", 0, "small", "1")
    m.append(
        "member_close",
        {"head_sha256": m.prev, "reason": "released", "records": len(m.entries)},
    )


LEDGERS = [
    ("valid_sealed", "tdx_trial", _l_sealed, {"state": "sealed", "records": 8}),
    (
        "valid_close_counters_unread",
        "tdx_trial",
        _l_close_counters_unread,
        {"state": "open", "records": 3},
    ),
    (
        "invalid_egress_slice_on_the_app_cpus",
        "tdx_trial",
        _l_egress_slice_on_app_cpus,
        {"state": "invalid", "failure": "control_cpus"},
    ),
    (
        "invalid_control_slice_on_an_app_cpu",
        "tdx_trial",
        _l_control_slice_on_an_app_cpu,
        {"state": "invalid", "failure": "control_cpus"},
    ),
    (
        "invalid_control_cpus_outside_the_vm",
        "tdx_trial",
        _l_control_cpus_outside_the_vm,
        {"state": "invalid", "failure": "schema"},
    ),
    (
        "invalid_control_cpus_not_canonical",
        "tdx_trial",
        _l_control_cpus_not_canonical,
        {"state": "invalid", "failure": "schema"},
    ),
    (
        "invalid_inode_limit_not_the_classs",
        "tdx_trial",
        _l_inode_limit,
        {"state": "invalid", "failure": "schema"},
    ),
    (
        "invalid_slot_open_without_an_inode_limit",
        "snp_run",
        _l_no_inode_limit,
        {"state": "invalid", "failure": "schema"},
    ),
    (
        "invalid_egress_slice_own_oom_above_its_tree",
        "tdx_trial",
        _l_slice_oom_local_above,
        {"state": "invalid", "failure": "schema"},
    ),
    (
        "invalid_egress_slice_counters_with_a_local_oom_kill",
        "tdx_trial",
        _l_slice_oom_local_oom_kill,
        {"state": "invalid", "failure": "schema"},
    ),
    (
        "invalid_member_close_without_slice_counters",
        "tdx_trial",
        _l_member_close_without_counters,
        {"state": "invalid", "failure": "schema"},
    ),
    ("valid_open", "snp_run", _l_open, {"state": "open", "records": 4}),
    ("valid_direct_consoles", "tdx_direct", _l_direct, {"state": "open"}),
    (
        "valid_a_small_group_of_four",
        "tdx_trial",
        _l_small_group_of_four,
        {"state": "open"},
    ),
    ("valid_a_full_tdx_member", "tdx_trial", _l_full_tdx, {"state": "open"}),
    (
        "valid_a_released_cpu_reused",
        "tdx_trial",
        _l_released_cpu_reused,
        {"state": "open"},
    ),
    (
        "valid_member_open_only",
        "snp_run",
        lambda m: None,
        {"state": "open", "records": 1, "lower_layers": "idmapped_shared"},
    ),
    (
        "valid_member_open_per_slot_copy",
        "tdx_trial",
        _l_member_open_lower_layers("per_slot_copy"),
        {"state": "open", "records": 2, "lower_layers": "per_slot_copy"},
    ),
    (
        "invalid_gap",
        "tdx_trial",
        _l_gap,
        {"state": "invalid", "failure": "chain_break"},
    ),
    ("invalid_fork", "tdx_trial", _l_fork, {"state": "invalid", "failure": "fork"}),
    (
        "invalid_wrong_signature",
        "tdx_trial",
        _l_signature,
        {"state": "invalid", "failure": "signature"},
    ),
    (
        "invalid_prev_link",
        "tdx_trial",
        _l_prev,
        {"state": "invalid", "failure": "chain_break"},
    ),
    (
        "invalid_another_member_session",
        "tdx_trial",
        _l_other_member_session,
        {"state": "invalid", "failure": "chain_break"},
    ),
    (
        "invalid_another_member_id",
        "tdx_trial",
        _l_other_member_id,
        {"state": "invalid", "failure": "schema"},
    ),
    (
        "invalid_seq0_not_member_open",
        "tdx_trial",
        _l_seq0_not_member_open,
        {"state": "invalid", "failure": "schema"},
    ),
    (
        "invalid_second_member_open",
        "tdx_trial",
        _l_second_member_open,
        {"state": "invalid", "failure": "schema"},
    ),
    (
        "invalid_member_open_ksm_on",
        "tdx_trial",
        _l_ksm_on,
        {"state": "invalid", "failure": "schema"},
    ),
    (
        "invalid_member_open_shape_differs",
        "snp_run",
        _l_shape_differs,
        {"state": "invalid", "failure": "schema"},
    ),
    (
        "invalid_member_open_siblings_short",
        "snp_run",
        _l_siblings_short,
        {"state": "invalid", "failure": "schema"},
    ),
    (
        "invalid_member_open_without_lower_layers",
        "tdx_trial",
        _l_member_open_lower_layers(...),
        {"state": "invalid", "failure": "schema", "lower_layers": None},
    ),
    (
        "invalid_member_open_unknown_lower_layers",
        "snp_run",
        _l_member_open_lower_layers("idmapped"),
        {"state": "invalid", "failure": "schema", "lower_layers": None},
    ),
    (
        "invalid_member_open_lower_layers_not_a_string",
        "tdx_trial",
        _l_member_open_lower_layers(True),
        {"state": "invalid", "failure": "schema", "lower_layers": None},
    ),
    (
        "invalid_member_open_another_domain",
        "tdx_trial",
        _l_member_open_other_domain,
        {"state": "invalid", "failure": "trust_domain"},
    ),
    (
        "invalid_slot_reopened_while_live",
        "tdx_trial",
        _l_reopened_while_live,
        {"state": "invalid", "failure": "slot_state"},
    ),
    (
        "invalid_teardown_failed_index_reopened",
        "tdx_trial",
        _l_quarantined_reopened,
        {"state": "invalid", "failure": "slot_state"},
    ),
    (
        "invalid_lost_index_reopened",
        "tdx_trial",
        _l_lost_reopened,
        {"state": "invalid", "failure": "slot_state"},
    ),
    (
        "invalid_sandbox_opened_twice",
        "tdx_trial",
        _l_sandbox_twice,
        {"state": "invalid", "failure": "slot_state"},
    ),
    (
        "invalid_close_of_no_live_slot",
        "tdx_trial",
        _l_close_not_live,
        {"state": "invalid", "failure": "slot_state"},
    ),
    (
        "invalid_close_of_another_sandbox",
        "tdx_trial",
        _l_close_other_sandbox,
        {"state": "invalid", "failure": "slot_state"},
    ),
    (
        "invalid_capacity_memory",
        "tdx_trial",
        _l_memory,
        {"state": "invalid", "failure": "capacity"},
    ),
    (
        "invalid_capacity_exclusive_cpu_shared",
        "tdx_trial",
        _l_exclusive_shared,
        {"state": "invalid", "failure": "capacity"},
    ),
    (
        "invalid_capacity_small_on_an_exclusive_cpu",
        "tdx_trial",
        _l_small_on_exclusive,
        {"state": "invalid", "failure": "capacity"},
    ),
    (
        "invalid_capacity_exclusive_on_a_small_group",
        "tdx_trial",
        _l_exclusive_on_small,
        {"state": "invalid", "failure": "capacity"},
    ),
    (
        "invalid_capacity_five_small_in_one_group",
        "tdx_trial",
        _l_five_small,
        {"state": "invalid", "failure": "capacity"},
    ),
    (
        "invalid_capacity_quarantined_cpu_reused",
        "tdx_trial",
        _l_quarantined_cpu_reused,
        {"state": "invalid", "failure": "capacity"},
    ),
    (
        "invalid_foreign_domain_id",
        "tdx_trial",
        _l_foreign_domain,
        {"state": "invalid", "failure": "trust_domain"},
    ),
    (
        "invalid_runner_slot_open",
        "tdx_trial",
        _l_runner,
        {"state": "invalid", "failure": "trust_domain"},
    ),
    (
        "invalid_console_in_a_trial_domain",
        "tdx_trial",
        _l_console_in_trial,
        {"state": "invalid", "failure": "trust_domain"},
    ),
    (
        "invalid_agent_in_a_direct_domain",
        "tdx_direct",
        _l_agent_in_direct,
        {"state": "invalid", "failure": "trust_domain"},
    ),
    (
        "invalid_direct_slot_with_a_run",
        "tdx_direct",
        _l_console_with_a_run,
        {"state": "invalid", "failure": "trust_domain"},
    ),
    (
        "invalid_predecessor_of_another_trial",
        "tdx_trial",
        _l_other_trial,
        {"state": "invalid", "failure": "trust_domain"},
    ),
    (
        "invalid_slot_of_another_run",
        "snp_run",
        _l_other_run,
        {"state": "invalid", "failure": "trust_domain"},
    ),
    (
        "invalid_agent_without_its_trial",
        "snp_run",
        _l_grader_without_trial,
        {"state": "invalid", "failure": "trust_domain"},
    ),
    (
        "invalid_port_not_the_slots",
        "tdx_trial",
        _l_port,
        {"state": "invalid", "failure": "schema"},
    ),
    (
        "invalid_cpuset_on_the_control_cpu",
        "tdx_trial",
        _l_cpuset_control,
        {"state": "invalid", "failure": "schema"},
    ),
    (
        "invalid_slot_index_at_slots_max",
        "tdx_trial",
        _l_index_at_slots_max,
        {"state": "invalid", "failure": "schema"},
    ),
    (
        "invalid_teardown_status_inconsistent",
        "tdx_trial",
        _l_teardown_inconsistent,
        {"state": "invalid", "failure": "schema"},
    ),
    (
        "invalid_record_after_member_close",
        "tdx_trial",
        _l_after_member_close,
        {"state": "invalid", "failure": "record_after_close"},
    ),
    (
        "invalid_member_close_miscounts",
        "tdx_trial",
        _l_member_close_miscounts,
        {"state": "invalid", "failure": "member_close"},
    ),
    (
        "invalid_member_close_head",
        "tdx_trial",
        _l_member_close_head,
        {"state": "invalid", "failure": "member_close"},
    ),
    (
        "invalid_mono_decreases",
        "tdx_trial",
        _l_mono_decreases,
        {"state": "invalid", "failure": "clock"},
    ),
    (
        "invalid_mono_before_the_anchor",
        "snp_run",
        _l_mono_before_anchor,
        {"state": "invalid", "failure": "clock"},
    ),
    # Prepared slots (slot_prepare, slot_discard).
    (
        "valid_prepared_slots_taken_and_discarded",
        "tdx_trial",
        _l_prepared_taken_and_discarded,
        {"state": "open", "records": 7},
    ),
    (
        "valid_prepared_slots_closed_with_the_member",
        "tdx_direct",
        _l_prepared_then_sealed,
        {"state": "sealed", "records": 4},
    ),
    (
        "invalid_prepared_teardown_failed_index_reopened",
        "tdx_trial",
        _l_prepared_discard_failed_quarantines,
        {"state": "invalid", "failure": "slot_state"},
    ),
    (
        "invalid_prepared_while_the_index_is_live",
        "tdx_trial",
        _l_prepared_index_held,
        {"state": "invalid", "failure": "slot_state"},
    ),
    (
        "invalid_prepared_token_used_twice",
        "tdx_trial",
        _l_prepared_token_reused,
        {"state": "invalid", "failure": "slot_state"},
    ),
    (
        "invalid_prepared_slot_opened_with_another_class",
        "tdx_trial",
        _l_prepared_open_other_class,
        {"state": "invalid", "failure": "slot_state"},
    ),
    (
        "invalid_prepared_slot_opened_on_another_cpu",
        "tdx_trial",
        _l_prepared_open_other_cpuset,
        {"state": "invalid", "failure": "slot_state"},
    ),
    (
        "invalid_capacity_prepared_exclusive_cpu_shared",
        "tdx_trial",
        _l_prepared_capacity,
        {"state": "invalid", "failure": "capacity"},
    ),
    (
        "invalid_capacity_prepared_small_group_full",
        "tdx_trial",
        _l_prepared_small_group_full,
        {"state": "invalid", "failure": "capacity"},
    ),
    (
        "invalid_prepared_in_another_domain",
        "tdx_trial",
        _l_prepared_other_domain,
        {"state": "invalid", "failure": "trust_domain"},
    ),
    (
        "invalid_discard_of_a_taken_slot",
        "tdx_trial",
        _l_discard_not_ready,
        {"state": "invalid", "failure": "slot_state"},
    ),
    (
        "invalid_discard_names_another_token",
        "tdx_trial",
        _l_discard_other_token,
        {"state": "invalid", "failure": "slot_state"},
    ),
    (
        "invalid_prepare_token_of_another_index",
        "tdx_trial",
        _l_prepare_token_not_its_index,
        {"state": "invalid", "failure": "schema"},
    ),
    (
        "invalid_prepare_images_unsorted",
        "tdx_trial",
        _l_prepare_images_unsorted,
        {"state": "invalid", "failure": "schema"},
    ),
    (
        "invalid_prepare_container_image_not_held",
        "tdx_trial",
        _l_prepare_container_image_not_held,
        {"state": "invalid", "failure": "schema"},
    ),
    (
        "invalid_prepare_container_reference_of_another_image",
        "tdx_trial",
        _l_prepare_container_reference_of_another_image,
        {"state": "invalid", "failure": "schema"},
    ),
    (
        "invalid_prepare_container_reference_without_its_image",
        "tdx_trial",
        _l_prepare_container_reference_without_its_image,
        {"state": "invalid", "failure": "schema"},
    ),
    (
        "invalid_prepare_container_reference_not_a_reference",
        "tdx_trial",
        _l_prepare_container_reference_not_a_reference,
        {"state": "invalid", "failure": "schema"},
    ),
]
PREPARED_FIELDS = (
    "token",
    "slot",
    "container_image",
    "container_reference",
    "state",
    "sandbox_id",
    "prepare_seq",
    "open_seq",
    "end_seq",
)


def ledger_member(key: str) -> Member:
    label, tee, kind = LEDGER_MEMBERS[key]
    return Member(label, tee, kind)


def build_ledgers() -> list:
    out = []
    for name, key, builder, expected in LEDGERS:
        member = ledger_member(key)
        builder(member)
        result = ss.check_member_ledger(
            member.session, member.signature, member.entries
        )
        for field, value in expected.items():  # generator self-check
            assert result[field] == value, (name, field, result)
        out.append(
            {
                "name": name,
                "member": key,
                "records": _copy(member.entries),
                "expected": {
                    **expected,
                    "seq": result["seq"],
                    "head": result["head"],
                    "slots": [
                        {
                            field: slot[field]
                            for field in (
                                "slot",
                                "sandbox_id",
                                "session_sha256",
                                "open_seq",
                                "close_seq",
                                "status",
                            )
                        }
                        for slot in result["slots"]
                    ],
                    "prepared": [
                        {field: entry[field] for field in PREPARED_FIELDS}
                        for entry in result["prepared"]
                    ],
                },
            }
        )
    return out


# --- co-tenancy cases (cotenants_of) ------------------------------------------------------------


def _resign_td(built: dict, member: Member, path: str, value) -> None:
    """Change one field of a built shared session and re-sign it with the member's boot key."""
    v3._set(built["session"], path, value)
    built["signature"] = ss.sign_session(
        built["session"], member.boot_key, deterministic=True
    )


def _td(
    m: Member,
    name: str,
    label: str,
    role: str,
    slot: int,
    slot_class: str,
    cpuset: str,
    **kw,
):
    """A TD in slot ``slot`` of ``m``; ``cpuset`` is written for TDX's app CPUs (1-7) and moved
    to the member's (SEV-SNP's start at 2)."""
    offset = min(ss.cpuset_cpus(m.row["app_cpus"])) - 1
    cpuset = ss.cpuset_text(cpu + offset for cpu in ss.cpuset_cpus(cpuset))
    return td_session(
        role,
        m.tee,
        label=f"{m.label}/{label}",
        member=m,
        slot=slot,
        slot_class=slot_class,
        cpuset=cpuset,
        **kw,
    )


def _c_predecessor_reuse_and_b(m: Member) -> tuple:
    """A (slot 0) opens and is released; K reuses slot 0; B opens during K at exactly K's ``b``
    (listed: ``slot_open seq <= b``); C opens after ``b`` (not listed)."""
    a = _td(m, "A", "a", "agent", 0, "small", "1")
    m.open_slot(a)
    m.close_slot(a)
    k = _td(m, "K", "k", "grader", 0, "medium", "2")
    ledger_open = m.open_slot(k)
    b = _td(m, "B", "b", "agent", 1, "small", "1")
    m.open_slot(b)
    t = chain(k, ledger_open)
    run_and_close(t, m.head())
    c = _td(m, "C", "c", "agent", 2, "small", "1")
    m.open_slot(c)
    m.close_slot(k)
    return k, t


def _c_quarantined(m: Member) -> tuple:
    """A slot closed ``teardown_failed`` before K opened is a co-tenant ``during``: its container
    may still be alive."""
    a = _td(m, "A", "a", "agent", 0, "small", "1")
    m.open_slot(a)
    m.close_slot(a, status="teardown_failed", failed=("container", "cgroup"))
    k = _td(m, "K", "k", "agent", 1, "medium", "2")
    ledger_open = m.open_slot(k)
    t = chain(k, ledger_open)
    run_and_close(t, m.head())
    return k, t


def _c_slot_close_fallback(m: Member) -> tuple:
    """K's chain has no cotenancy record (incomplete): ``b`` is its ``slot_close``."""
    k = _td(m, "K", "k", "agent", 0, "small", "1")
    ledger_open = m.open_slot(k)
    t = chain(k, ledger_open)
    t.open()
    t.health()
    t.begin()
    x = _td(m, "X", "x", "grader", 1, "small", "1")
    m.open_slot(x)
    m.close_slot(k, status="lost")
    y = _td(m, "Y", "y", "grader", 2, "small", "1")
    m.open_slot(y)
    return k, t


def _c_export_head_fallback(m: Member) -> tuple:
    """No cotenancy record and no ``slot_close``: ``b`` is the export's head."""
    k = _td(m, "K", "k", "agent", 0, "small", "1")
    ledger_open = m.open_slot(k)
    t = chain(k, ledger_open)
    t.open()
    t.health()
    x = _td(m, "X", "x", "grader", 1, "large", "3-5")
    m.open_slot(x)
    return k, t


def _c_head_unread(m: Member) -> tuple:
    """``ledger_head: null``: ``b`` is K's ``slot_close``."""
    k = _td(m, "K", "k", "agent", 0, "medium", "2")
    ledger_open = m.open_slot(k)
    t = chain(k, ledger_open)
    run_and_close(t, None)
    x = _td(m, "X", "x", "grader", 1, "small", "1")
    m.open_slot(x)
    m.close_slot(k)
    return k, t


def _c_not_stopped(m: Member) -> tuple:
    """``container_stopped: false``: the stated head is not the bound; ``b`` is K's
    ``slot_close``, so X (opened after the stated head) is listed."""
    k = _td(m, "K", "k", "agent", 0, "medium", "2")
    ledger_open = m.open_slot(k)
    t = chain(k, ledger_open)
    run_and_close(t, m.head(), stopped=False)
    x = _td(m, "X", "x", "grader", 1, "small", "1")
    m.open_slot(x)
    m.close_slot(k)
    return k, t


def _c_run_scope(m: Member) -> tuple:
    """A run domain on SEV-SNP: two trials' sandboxes before and during K."""
    a = _td(m, "A", "a", "agent", 0, "large", "1-3")
    m.open_slot(a)
    g = _td(m, "G", "g", "grader", 1, "small", "4")
    m.open_slot(g)
    m.close_slot(a)
    k = _td(m, "K", "k", "agent", 2, "medium", "5", trial_id=OTHER_TRIAL_ID)
    ledger_open = m.open_slot(k)
    m.close_slot(g)
    t = chain(k, ledger_open)
    run_and_close(t, m.head())
    m.close_slot(k)
    m.close("released")
    return k, t


def _c_open_head_unbound(m: Member) -> tuple:
    k = _td(m, "K", "k", "agent", 0, "small", "1")
    ledger_open = m.open_slot(k)
    t = chain(k, {"seq": ledger_open["seq"], "sha256": "1" * 64})
    run_and_close(t, m.head())
    return k, t


def _c_cotenants_at_start_miscounted(m: Member) -> tuple:
    a = _td(m, "A", "a", "agent", 0, "small", "1")
    m.open_slot(a)
    k = _td(m, "K", "k", "agent", 1, "small", "1")
    _resign_td(k, m, "boundary.member.cotenants_at_start", 0)
    ledger_open = m.open_slot(k)
    t = chain(k, ledger_open)
    run_and_close(t, m.head())
    return k, t


def _c_slot_open_other_session(m: Member) -> tuple:
    k = _td(m, "K", "k", "agent", 0, "small", "1")
    ledger_open = m.open_slot(k, session_sha256="a" * 64)
    t = chain(k, ledger_open)
    run_and_close(t, m.head())
    return k, t


def _c_slot_open_cpuset_differs(m: Member) -> tuple:
    k = _td(m, "K", "k", "agent", 0, "small", "1")
    ledger_open = m.open_slot(k, cpuset="3")
    t = chain(k, ledger_open)
    run_and_close(t, m.head())
    return k, t


def _c_not_on_the_start_head(m: Member) -> tuple:
    """K's session names the head before X's ``slot_open``; K's own ``slot_open`` comes after
    X's, so its chain's ``open`` (seq start + 1) names X's link."""
    k = _td(m, "K", "k", "agent", 0, "small", "1")
    x = _td(m, "X", "x", "grader", 1, "small", "1")
    after_x = m.open_slot(x)
    m.open_slot(k)
    t = chain(k, after_x)
    run_and_close(t, m.head())
    return k, t


def _c_b_not_a_link(m: Member) -> tuple:
    k = _td(m, "K", "k", "agent", 0, "small", "1")
    ledger_open = m.open_slot(k)
    x = _td(m, "X", "x", "grader", 1, "small", "1")
    m.open_slot(x)
    t = chain(k, ledger_open)
    run_and_close(t, {"seq": m.head()["seq"], "sha256": "2" * 64})
    return k, t


def _c_b_beyond_the_export(m: Member) -> tuple:
    """The stop was recorded at X's ``slot_open``, but the open ledger prefix stops before it:
    the set the prefix shows is not the whole one (``ledger_short``)."""
    k = _td(m, "K", "k", "agent", 0, "small", "1")
    ledger_open = m.open_slot(k)
    x = _td(m, "X", "x", "grader", 1, "small", "1")
    m.open_slot(x)
    t = chain(k, ledger_open)
    run_and_close(t, m.head())
    del m.entries[-1]  # the export stops before b
    return k, t


def _c_b_beyond_the_seal(m: Member) -> tuple:
    """A sealed ledger (nothing follows its ``member_close``) that ends before the head K's
    chain records: the two signed sources disagree, so the TD is not bound to the ledger.
    """
    k = _td(m, "K", "k", "agent", 0, "small", "1")
    ledger_open = m.open_slot(k)
    x = _td(m, "X", "x", "grader", 1, "small", "1")
    m.open_slot(x)
    t = chain(k, ledger_open)
    run_and_close(t, {"seq": 9, "sha256": "4" * 64})
    m.close_slot(k)
    m.close_slot(x)
    m.close("released")
    return k, t


def _c_not_stopped_short_of_the_slot_close(m: Member) -> tuple:
    """``container_stopped: false`` and an open ledger prefix that ends before K's
    ``slot_close``: the fallback takes the export's head, and the set is incomplete for both
    reasons."""
    k = _td(m, "K", "k", "agent", 0, "medium", "2")
    ledger_open = m.open_slot(k)
    x = _td(m, "X", "x", "grader", 1, "small", "1")
    m.open_slot(x)
    t = chain(k, ledger_open)
    run_and_close(t, m.head(), stopped=False)
    return k, t


def _c_sealed_without_the_slot_close(m: Member) -> tuple:
    """No ``cotenancy`` record, and the member closed (``agent_restart``) with K's slot still
    live: the sealed ledger is whole, so only the stop is missing."""
    k = _td(m, "K", "k", "agent", 0, "small", "1")
    ledger_open = m.open_slot(k)
    t = chain(k, ledger_open)
    t.open()
    t.health()
    t.begin()
    x = _td(m, "X", "x", "grader", 1, "small", "1")
    m.open_slot(x)
    m.close("agent_restart")
    return k, t


def _c_another_member(m: Member) -> tuple:
    k = _td(m, "K", "k", "agent", 0, "small", "1")
    _resign_td(k, m, "boundary.member.member_id", corpus.uuid_from("another member"))
    ledger_open = m.open_slot(k)
    t = chain(k, ledger_open)
    run_and_close(t, m.head())
    return k, t


# (name, tee, kind, builder): ``expected`` is cotenants_of's answer, or {"error": <message>}.
COTENANCY = [
    (
        "predecessor_reuse_and_a_slot_opened_at_b",
        "tdx",
        "trial",
        _c_predecessor_reuse_and_b,
    ),
    ("quarantined_slot_is_during", "tdx", "trial", _c_quarantined),
    (
        "no_cotenancy_falls_back_to_the_slot_close",
        "sev-snp",
        "trial",
        _c_slot_close_fallback,
    ),
    (
        "no_slot_close_falls_back_to_the_export_head",
        "tdx",
        "trial",
        _c_export_head_fallback,
    ),
    ("ledger_head_null_falls_back", "tdx", "trial", _c_head_unread),
    ("container_not_stopped_falls_back", "sev-snp", "trial", _c_not_stopped),
    (
        "container_not_stopped_ledger_short_of_the_slot_close",
        "tdx",
        "trial",
        _c_not_stopped_short_of_the_slot_close,
    ),
    (
        "no_cotenancy_sealed_without_the_slot_close",
        "tdx",
        "trial",
        _c_sealed_without_the_slot_close,
    ),
    ("ledger_short_of_the_recorded_b", "tdx", "trial", _c_b_beyond_the_export),
    ("run_scope_two_trials", "sev-snp", "run", _c_run_scope),
    ("refused_open_head_not_the_slot_open_link", "tdx", "trial", _c_open_head_unbound),
    (
        "refused_cotenants_at_start_miscounted",
        "tdx",
        "trial",
        _c_cotenants_at_start_miscounted,
    ),
    (
        "refused_slot_open_of_another_session",
        "tdx",
        "trial",
        _c_slot_open_other_session,
    ),
    ("refused_slot_open_cpuset_differs", "tdx", "trial", _c_slot_open_cpuset_differs),
    (
        "refused_slot_open_not_on_the_start_head",
        "tdx",
        "trial",
        _c_not_on_the_start_head,
    ),
    ("refused_cotenancy_head_not_a_link", "tdx", "trial", _c_b_not_a_link),
    ("refused_sealed_ledger_short_of_b", "tdx", "trial", _c_b_beyond_the_seal),
    ("refused_another_member", "tdx", "trial", _c_another_member),
]


def build_cotenancy() -> list:
    out = []
    for name, tee, kind, builder in COTENANCY:
        member = Member(f"cotenancy-v1/{name}", tee, kind)
        built, t = builder(member)
        ledger = ss.check_member_ledger(
            member.session, member.signature, member.entries
        )
        assert ledger["state"] != "invalid", (name, ledger)
        session = built["session"]
        assert ss.check_bundle_v4(session, built["signature"], t.entries)["state"] != (
            "invalid"
        ), name
        records = [entry["record"] for entry in t.entries]
        try:
            expected = ss.cotenants_of(ledger, session, records)
        except ss.SessionError as exc:
            expected = {"error": str(exc)}
        assert name.startswith("refused_") == ("error" in expected), (name, expected)
        out.append(
            {
                "name": name,
                "member": {
                    "session": member.session,
                    "signature": member.signature,
                    "records": _copy(member.entries),
                },
                "session": session,
                "signature": built["signature"],
                "records": t.entries,
                "expected": expected,
            }
        )
    return out


# --- trust domains ---------------------------------------------------------------------------------


def build_trust_domain_ids() -> dict:
    valid = [
        {"kind": "direct", "parts": [DIRECT_UUID]},
        {"kind": "run", "parts": [RUN_ID]},
        {"kind": "trial", "parts": [RUN_ID, TRIAL_ID]},
        {"kind": "trial", "parts": [RUN_ID, OTHER_TRIAL_ID]},
        {"kind": "run", "parts": ["run-é"]},
    ]
    for item in valid:
        item["id"] = ss.trust_domain_id(item["kind"], *item["parts"])
        item["preimage_hex"] = (
            ss.TRUST_DOMAIN_TAG
            + item["kind"].encode("ascii")
            + b"\0"
            + b"\0".join(part.encode("utf-8") for part in item["parts"])
        ).hex()
    invalid = [
        {"kind": "account", "parts": [RUN_ID]},
        {"kind": "direct", "parts": ["not-a-uuid"]},
        {"kind": "direct", "parts": [DIRECT_UUID.upper()]},
        {"kind": "run", "parts": []},
        {"kind": "run", "parts": [RUN_ID, TRIAL_ID]},
        {"kind": "trial", "parts": [RUN_ID]},
        {"kind": "trial", "parts": [RUN_ID, ""]},
        {"kind": "trial", "parts": [f"{RUN_ID}\u0000x", TRIAL_ID]},
    ]
    for item in invalid:
        try:
            ss.trust_domain_id(item["kind"], *item["parts"])
        except ss.SessionError:
            continue
        raise AssertionError(item)  # pragma: no cover - a fixture defect
    return {"tag_hex": ss.TRUST_DOMAIN_TAG.hex(), "valid": valid, "invalid": invalid}


def trust_domain_document(kind: str, tee: str = "tdx", **changes) -> dict:
    parts = DOMAIN_PARTS[kind]
    document = {
        "created_at": ss.wall_time(v1.ISSUED_AT - timedelta(minutes=10)),
        "id": ss.trust_domain_id(kind, *parts),
        "kind": kind,
        "name": DIRECT_NAME if kind == "direct" else None,
        "run_id": None if kind == "direct" else RUN_ID,
        "schema": ss.TRUST_DOMAIN_SCHEMA_V1,
        "tee_type": tee,
        "trial_id": TRIAL_ID if kind == "trial" else None,
        "uuid": DIRECT_UUID if kind == "direct" else None,
    }
    document.update(changes)
    return document


def build_trust_domain_documents() -> list:
    # (name, member of the session vectors, document, refused)
    cases = [
        ("direct", "direct_tdx", trust_domain_document("direct"), False),
        ("run", "run_tdx", trust_domain_document("run"), False),
        ("trial", "trial_sev-snp", trust_domain_document("trial", "sev-snp"), False),
        (
            "id_not_recomputed",
            "direct_tdx",
            trust_domain_document("direct", id=domain_ref("run")["id"]),
            True,
        ),
        (
            "uuid_of_another_domain",
            "direct_tdx",
            trust_domain_document("direct", uuid=corpus.uuid_from("another domain")),
            True,
        ),
        (
            "trial_of_another_trial",
            "trial_tdx",
            trust_domain_document("trial", trial_id=OTHER_TRIAL_ID),
            True,
        ),
        (
            "run_with_a_uuid",
            "run_tdx",
            trust_domain_document("run", uuid=DIRECT_UUID),
            True,
        ),
        (
            "run_with_a_trial",
            "run_tdx",
            trust_domain_document("run", trial_id=TRIAL_ID),
            True,
        ),
        (
            "direct_name_not_a_name",
            "direct_tdx",
            trust_domain_document("direct", name="Fixture Graders"),
            True,
        ),
        (
            "direct_with_a_run",
            "direct_tdx",
            trust_domain_document("direct", run_id=RUN_ID),
            True,
        ),
        (
            "kind_not_the_member_sessions",
            "trial_tdx",
            trust_domain_document("run"),
            True,
        ),
        (
            "tee_not_the_member_sessions",
            "direct_tdx",
            trust_domain_document("direct", "sev-snp"),
            True,
        ),
        (
            "schema_unknown",
            "direct_tdx",
            trust_domain_document("direct", schema="chutes.sandbox-trust-domain.v2"),
            True,
        ),
        (
            "created_at_not_a_wall_time",
            "run_tdx",
            trust_domain_document("run", created_at="2026-10-08T11:50:00Z"),
            True,
        ),
    ]
    return [
        {"name": name, "member": member, "document": document, "refused": refused}
        for name, member, document, refused in cases
    ]


# --- J14 run views over run spec v9 ------------------------------------------------------------

PHASE_BUDGETS = {
    "capacity_wait": 600,
    "create_request": 30,
    "finalize_allowance": 600,
    "grader_start": 1200,
    "model_call_deadline": 540,
    "pre_trial": 60,
    "result_post": 150,
    "run_overhead_seconds": 2580,
    "session_start": 1650,
    "setup": 360,
    "teardown": 300,
}
TASK_IDENTITY = {
    "build_record_sha256": v1.BUILD_RECORD_SHA256,
    "kind": "build",
    "manifest_digest": v1.MANIFEST_DIGEST,
    "repository": v3.TASK_IMAGE["repository"],
}


def run_spec(
    *,
    agent: str,
    boundary,
    grading_mode: str = "patch_transfer",
    tee: str = "tdx",
    schema: str = ss.RUN_SPEC_SCHEMA_V9,
) -> dict:
    """A run spec v9 (v3's shape: run spec v8 plus the signed ``boundary``), or v8 without it."""
    spec = {
        "schema": schema,
        "run_id": RUN_ID,
        "created_at": ss.wall_time(v1.ISSUED_AT - timedelta(minutes=1)),
        "client_nonce": None,
        "set": {
            "set_id": "terminal_bench_2",
            "harness": "harbor",
            "grading_mode": grading_mode,
            "catalog_sha256": None,
            "candidate_catalog_sha256": None,
            "catalog_statement_sha256": None,
        },
        "agent": agent,
        "tasks": [
            {
                "task_id": "regex-log",
                "order": 0,
                "attempts_allowed": 1,
                "timeouts": {"build": 600, "setup": 360, "agent": 900, "verifier": 900},
                "budget": {"attempt_seconds": 4470, "failed_attempt_seconds": 2070},
                "tree_sha256": None,
                "images": {"agent": dict(TASK_IDENTITY), "grader": dict(TASK_IDENTITY)},
            }
        ],
        "egress": {
            "allow": [{"host": "pypi.org", "ports": [443]}],
            "plans": {
                "agent": v1.graded_plan(),
                "grader": {**v1.agent_plan(), "agent": {"allow": []}},
            },
        },
        "model": (
            None
            if agent == "oracle"
            else {
                "provider": "chutes",
                "model": "moonshotai/Kimi-K2.6-TEE",
                "max_turns": None,
                "max_output_tokens": 16384,
                "max_input_tokens": None,
            }
        ),
        "budget": None,
        "parallel_trials": 1,
        "limits": {
            "lifetime_seconds": 86400,
            "max_sandbox_members": 6,
            "run_deadline_seconds": 3600,
            "worst_case_seconds": 5880,
        },
        "phase_budgets": dict(PHASE_BUDGETS),
        "runner_image": {
            "build_record_sha256": corpus.RUNNER_RECORD_SHA256,
            "manifest_digest": corpus.RUNNER_MANIFEST_DIGEST,
            "repository": corpus.RUNNER_REPOSITORY,
        },
        "tee_requested": "any",
        "tee_type": tee,
    }
    if schema == ss.RUN_SPEC_SCHEMA_V9:
        spec["boundary"] = boundary
    return spec


def shared_boundary(scope: str = "trial", slot_class: str = "small", opt_in=False):
    return {
        "agent_grader_opt_in": opt_in,
        "mode": "shared_vm",
        "scope": scope,
        "slot_class": slot_class,
    }


class RunnerChainV4(corpus.RunnerChain):
    """``sandbox_runner_corpus.RunnerChain`` for a v4 runner session: walked as v3 over record
    v4, whose ``open`` names the isolated boundary."""

    def __init__(self, session, transcript_key):
        super().__init__(session, transcript_key)
        self.v3 = True

    def add(self, op, stage, data, **kw):
        kw.setdefault("schema", ss.RECORD_SCHEMA_V4)
        return super().add(op, stage, data, **kw)

    def open(self):
        data = v1.open_data_v3(self.session["tee_type"])
        data["boundary"] = {"mode": "isolated"}
        return self.add("open", "outcome", data, observer="sandboxd")


class RunView:
    """A cross-check view of one run: the v4 runner TD and its chain, its sandbox TDs and their
    members. The runner chain starts, opens the run, and opens each trial and disposes of each
    sandbox the run named (``dispose``: ``sandbox_bound`` unless told otherwise), in that
    order; it is closed (S1) only when ``runner_closed`` is set."""

    def __init__(
        self, name: str, spec: dict, *, tee: str = "tdx", runner: dict | None = None
    ):
        self.name, self.spec, self.tee = name, spec, tee
        self.runner = runner or runner_session_v4(
            tee,
            label=f"j14-v1/{name}/runner",
            run_id=RUN_ID,
            run_spec_sha256=ss.canonical_sha256(spec),
            provider=None if spec["agent"] == "oracle" else "chutes",
        )
        self.sandboxes: dict = {}
        self.members: dict = {}
        # (kind, data) of each disposition, in the order the runner appends them.
        self.dispositions: list = []
        self.runner_closed = False

    def member(self, kind: str, *parts: str) -> Member:
        member = Member(
            f"j14-v1/{self.name}/member-{len(self.members)}", self.tee, kind, parts
        )
        self.members[member.member_id] = member
        return member

    def dispose(self, session: dict, kind: str = "sandbox_bound", **changes) -> None:
        """The runner's disposition of ``session``'s sandbox (``changes`` override its data)."""
        if kind == "sandbox_bound":
            data = {
                "trial_id": session["trial_id"],
                "sandbox_id": session["sandbox_id"],
                "role": session["role"],
                "caller_kind": session["caller_kind"],
                "session_sha256": ss.session_sha256(session),
                "image": dict(TASK_IDENTITY),
                "plan_sha256": session["egress"]["plan_sha256"],
            }
        else:
            data = {
                "trial_id": session["trial_id"],
                "sandbox_id": session["sandbox_id"],
                "reason": "binding_mismatch",
                "observed_state": None,
                "error_code": None,
            }
        data.update(changes)
        self.dispositions.append((kind, data))

    def runner_records(self) -> list:
        session = self.runner["session"]
        writer = (
            RunnerChainV4
            if session["schema"] == ss.SESSION_SCHEMA_V4
            else corpus.RunnerChain
        )
        ch = writer(session, self.runner["transcript_key"])
        model = self.spec.get("model")
        provider = None if model is None else model["provider"]
        ch.start(provider=provider)
        ch.event(
            "run_open",
            corpus._run_open_data(
                run_id=RUN_ID,
                run_spec_sha256=ss.canonical_sha256(self.spec),
                agent=self.spec["agent"],
                provider=provider,
                model=None if model is None else model["model"],
            ),
        )
        opened: set = set()
        for kind, data in self.dispositions:
            if data["trial_id"] not in opened:
                opened.add(data["trial_id"])
                ch.event(
                    "trial_open",
                    {
                        "trial_id": data["trial_id"],
                        "task_id": self.spec["tasks"][0]["task_id"],
                        "attempt": 1,
                        "set_id": self.spec["set"]["set_id"],
                        "grading_mode": self.spec["set"]["grading_mode"],
                    },
                )
            ch.event(kind, data)
        if self.runner_closed:
            ch.close_s1()
        return ch.entries

    def add(
        self,
        built: dict,
        t: TranscriptV4,
        *,
        disposition: str | None = "sandbox_bound",
        **changes,
    ) -> None:
        """The TD in the view, disposed of by the runner (``disposition`` None: none so far)."""
        session = built["session"]
        if disposition is not None:
            self.dispose(session, disposition, **changes)
        self.sandboxes[session["sandbox_id"]] = {
            "row": {
                "role": session["role"],
                "run_id": session["run_id"],
                "trial_id": session["trial_id"],
            },
            "session": session,
            "session_signature": built["signature"],
            "records": t.entries,
            "collateral": None,
        }

    def shared(
        self,
        member: Member,
        role: str,
        slot: int,
        slot_class: str,
        cpuset: str,
        trial_id: str = TRIAL_ID,
    ) -> tuple:
        """A TD in ``member``'s slot (``_td``: ``cpuset`` written for TDX's app CPUs), with
        its ``slot_open`` appended; returns the built session and its ``open`` head."""
        built = _td(
            member,
            role,
            f"{role}-{slot}",
            role,
            slot,
            slot_class,
            cpuset,
            trial_id=trial_id,
        )
        return built, member.open_slot(built)

    def isolated(self, role: str, trial_id=TRIAL_ID) -> None:
        built = td_session(
            role, self.tee, label=f"j14-v1/{self.name}/{role}", trial_id=trial_id
        )
        t = chain(built)
        run_and_close(t)
        self.add(built, t)

    def view(self) -> dict:
        session = self.runner["session"]
        return {
            "schema": ss.VIEW_SCHEMA,
            "run_id": RUN_ID,
            "spec": self.spec,
            "manifest": None,
            "claims": {},
            "results": {},
            "runner": {
                "sandbox_id": session["sandbox_id"],
                "admitted": True,
                "session": session,
                "session_signature": self.runner["signature"],
                "records": self.runner_records(),
                "collateral": None,
            },
            "sandboxes": self.sandboxes,
            "members": {
                member_id: member.view_entry()
                for member_id, member in sorted(self.members.items())
            },
            "tds_without_transcript": [],
            "body_refs": [],
            "blobs": {},
            "bodies": {},
            "builds": {},
            "imports": {},
        }


def _trial_pair(
    rv: RunView,
    *,
    member: Member | None = None,
    slot_class: str = "small",
    cpusets: tuple = ("1", "1"),
    agent_head: bool = True,
    agent_stopped: bool = True,
    grader_disposition: str | None = "sandbox_bound",
    **grader_changes,
) -> None:
    """The trial's agent and grader in one member of the trial's domain (``member``, or a new
    one), both closed. The agent's ``cotenancy`` names the head read after the kill (null
    without ``agent_head``) with ``container_stopped`` ``agent_stopped``; the runner disposes of
    the grader by ``grader_disposition`` (``grader_changes`` override its data)."""
    member = member or rv.member("trial", RUN_ID, TRIAL_ID)
    agent, agent_open = rv.shared(member, "agent", 0, slot_class, cpusets[0])
    grader, grader_open = rv.shared(member, "grader", 1, slot_class, cpusets[1])
    t = chain(agent, agent_open)
    run_and_close(t, member.head() if agent_head else None, stopped=agent_stopped)
    rv.add(agent, t)
    member.close_slot(agent)
    t = chain(grader, grader_open)
    run_and_close(t, member.head())
    rv.add(grader, t, disposition=grader_disposition, **grader_changes)
    member.close_slot(grader)


def _j_model_opted_in(rv):
    _trial_pair(rv)


def _j_oracle_trial(rv):
    _trial_pair(rv, slot_class="medium", cpusets=("2", "3"))


def _j_oracle_run(rv):
    member = rv.member("run", RUN_ID)
    first, first_open = rv.shared(member, "agent", 0, "small", "1")
    grader, grader_open = rv.shared(member, "grader", 1, "small", "1")
    t = chain(first, first_open)
    run_and_close(t, member.head())
    rv.add(first, t)
    member.close_slot(first)
    second, second_open = rv.shared(
        member, "agent", 2, "small", "1", trial_id=OTHER_TRIAL_ID
    )
    t = chain(grader, grader_open)
    run_and_close(t, member.head())
    rv.add(grader, t)
    t = chain(second, second_open)
    run_and_close(t, member.head())
    rv.add(second, t)


def _j_isolated(rv):
    rv.isolated("agent")
    rv.isolated("grader")


def _j_isolated_td_in_a_shared_run(rv):
    member = rv.member("trial", RUN_ID, TRIAL_ID)
    agent, agent_open = rv.shared(member, "agent", 0, "small", "1")
    t = chain(agent, agent_open)
    run_and_close(t, member.head())
    rv.add(agent, t)
    rv.isolated("grader")


def _j_predecessor_of_another_trial(rv):
    member = rv.member("trial", RUN_ID, TRIAL_ID)
    other = _open(member, "other-trial", 0, "small", "1", trial_id=OTHER_TRIAL_ID)
    _close(member, other)
    agent, agent_open = rv.shared(member, "agent", 1, "small", "1")
    t = chain(agent, agent_open)
    run_and_close(t, member.head())
    rv.add(agent, t)


def _j_cotenant_of_another_run(rv):
    member = rv.member("run", RUN_ID)
    agent, agent_open = rv.shared(member, "agent", 0, "small", "1")
    _open(member, "other-run", 1, "small", "1", run_id=OTHER_RUN_ID)
    t = chain(agent, agent_open)
    run_and_close(t, member.head())
    rv.add(agent, t)


def _j_open_head_unbound(rv):
    member = rv.member("trial", RUN_ID, TRIAL_ID)
    agent, agent_open = rv.shared(member, "agent", 0, "small", "1")
    t = chain(agent, {"seq": agent_open["seq"], "sha256": "3" * 64})
    run_and_close(t, member.head())
    rv.add(agent, t)


def _j_agent_not_stopped(rv):
    """The agent's kill-wait timed out (``container_stopped: false``): its co-tenants are
    bounded by its ``slot_close``, a set not proven to be the whole one."""
    _trial_pair(rv, agent_stopped=False)


def _j_agent_head_unread(rv):
    _trial_pair(rv, agent_head=False)


def _j_agent_still_running(rv):
    """The agent's chain has no ``cotenancy`` record yet (it still runs, its slot is live) and
    the grader ran and closed beside it: the agent's set is bounded by the export's head.
    """
    member = rv.member("trial", RUN_ID, TRIAL_ID)
    agent, agent_open = rv.shared(member, "agent", 0, "small", "1")
    grader, grader_open = rv.shared(member, "grader", 1, "small", "1")
    t = chain(agent, agent_open)
    t.open()
    t.health()
    t.begin()
    rv.add(agent, t)
    t = chain(grader, grader_open)
    run_and_close(t, member.head())
    rv.add(grader, t)
    member.close_slot(grader)


def _j_not_stopped_ledger_short_of_the_slot_close(rv):
    """The agent's kill-wait timed out (``container_stopped: false``) and the view's member
    ledger is synced only to the grader's ``slot_open``, before the agent's ``slot_close``; the
    grader still runs. Without the rule this passed on the prefix's co-tenants alone."""
    member = rv.member("trial", RUN_ID, TRIAL_ID)
    agent, agent_open = rv.shared(member, "agent", 0, "small", "1")
    grader, grader_open = rv.shared(member, "grader", 1, "small", "1")
    t = chain(agent, agent_open)
    run_and_close(t, member.head(), stopped=False)
    rv.add(agent, t)
    t = chain(grader, grader_open)
    t.open()
    t.health()
    t.begin()
    rv.add(grader, t)


def _stray_predecessor(rv) -> Member:
    """A trial member whose first slot held a released sandbox stamped with the run's and the
    trial's ids that is not in the view (sandbox-api started it; the runner never asked).
    """
    member = rv.member("trial", RUN_ID, TRIAL_ID)
    stray = _open(member, "stray", 0, "small", "1", role="grader")
    _close(member, stray)
    return member


def _j_stray_predecessor_runner_closed(rv):
    _trial_pair(rv, member=_stray_predecessor(rv))
    rv.runner_closed = True


def _j_stray_predecessor_runner_open(rv):
    _trial_pair(rv, member=_stray_predecessor(rv))


def _j_grader_bound_as_another_session(rv):
    _trial_pair(rv, session_sha256="b" * 64)


def _j_grader_bound_in_another_trial(rv):
    _trial_pair(rv, trial_id=OTHER_TRIAL_ID)


def _j_grader_unadmitted(rv):
    """The runner refused the grader (``sandbox_unadmitted``): still a TD of the run."""
    _trial_pair(rv, grader_disposition="sandbox_unadmitted")
    rv.runner_closed = True


def _without_members(builder):
    def build(rv):
        builder(rv)
        rv.members.clear()

    return build


def _with_runner_v3(builder):
    def build(rv):
        session, signature, _, transcript_key, _ = corpus.make_runner_session(
            sandbox_id=corpus.uuid_from(f"j14-v1/{rv.name}/runner-v3"),
            label=f"j14-v1/{rv.name}/runner-v3",
            run_id=RUN_ID,
            run_spec_sha256=ss.canonical_sha256(rv.spec),
            provider=None,
            version=3,
        )
        rv.runner = {
            "session": session,
            "signature": signature,
            "transcript_key": transcript_key,
        }
        builder(rv)

    return build


MODEL = "terminus-2"
ORACLE = "oracle"
# Full views: (name, spec, tee, builder, expected J14 result).
RUNS = [
    (
        "pass_model_agent_trial_scope_opted_in",
        run_spec(agent=MODEL, boundary=shared_boundary(opt_in=True)),
        "tdx",
        _j_model_opted_in,
        "pass",
    ),
    (
        "pass_oracle_trial_scope_without_opt_in",
        run_spec(
            agent=ORACLE, boundary=shared_boundary(slot_class="medium"), tee="sev-snp"
        ),
        "sev-snp",
        _j_oracle_trial,
        "pass",
    ),
    (
        "pass_oracle_run_scope_two_trials",
        run_spec(agent=ORACLE, boundary=shared_boundary(scope="run")),
        "tdx",
        _j_oracle_run,
        "pass",
    ),
    (
        "pass_isolated",
        run_spec(agent=MODEL, boundary={"mode": "isolated"}),
        "tdx",
        _j_isolated,
        "pass",
    ),
    (
        "fail_runner_td_v3",
        run_spec(agent=ORACLE, boundary={"mode": "isolated"}),
        "tdx",
        _with_runner_v3(_j_isolated),
        "fail",
    ),
    (
        "fail_isolated_td_in_a_shared_run",
        run_spec(agent=ORACLE, boundary=shared_boundary()),
        "tdx",
        _j_isolated_td_in_a_shared_run,
        "fail",
    ),
    (
        "fail_predecessor_of_another_trial",
        run_spec(agent=ORACLE, boundary=shared_boundary()),
        "tdx",
        _j_predecessor_of_another_trial,
        "fail",
    ),
    (
        "fail_cotenant_of_another_run",
        run_spec(agent=ORACLE, boundary=shared_boundary(scope="run")),
        "tdx",
        _j_cotenant_of_another_run,
        "fail",
    ),
    (
        "fail_td_open_not_bound_to_its_ledger",
        run_spec(agent=ORACLE, boundary=shared_boundary()),
        "tdx",
        _j_open_head_unbound,
        "fail",
    ),
    # J14 never passes on missing evidence: a stop that was not recorded, or a ledger prefix
    # that stops before the b the fallback would take, leaves the set unproven.
    (
        "unproven_container_not_stopped",
        run_spec(agent=ORACLE, boundary=shared_boundary()),
        "tdx",
        _j_agent_not_stopped,
        "unproven",
    ),
    (
        "unproven_ledger_head_null",
        run_spec(agent=ORACLE, boundary=shared_boundary(), tee="sev-snp"),
        "sev-snp",
        _j_agent_head_unread,
        "unproven",
    ),
    (
        "unproven_no_cotenancy_record",
        run_spec(agent=ORACLE, boundary=shared_boundary()),
        "tdx",
        _j_agent_still_running,
        "unproven",
    ),
    (
        "unproven_not_stopped_ledger_short_of_the_slot_close",
        run_spec(agent=MODEL, boundary=shared_boundary(opt_in=True)),
        "tdx",
        _j_not_stopped_ledger_short_of_the_slot_close,
        "unproven",
    ),
    # Rule 5: a co-tenant is a TD the run's runner disposed of.
    (
        "fail_cotenant_no_runner_disposition_names",
        run_spec(agent=MODEL, boundary=shared_boundary(opt_in=True)),
        "tdx",
        _j_stray_predecessor_runner_closed,
        "fail",
    ),
    (
        "unproven_cotenant_not_yet_disposed_of",
        run_spec(agent=MODEL, boundary=shared_boundary(opt_in=True)),
        "tdx",
        _j_stray_predecessor_runner_open,
        "unproven",
    ),
    (
        "fail_cotenant_bound_as_another_session",
        run_spec(agent=ORACLE, boundary=shared_boundary()),
        "tdx",
        _j_grader_bound_as_another_session,
        "fail",
    ),
    (
        "fail_cotenant_disposed_of_in_another_trial",
        run_spec(agent=ORACLE, boundary=shared_boundary()),
        "tdx",
        _j_grader_bound_in_another_trial,
        "fail",
    ),
    (
        "pass_cotenant_unadmitted_by_the_runner",
        run_spec(agent=ORACLE, boundary=shared_boundary()),
        "tdx",
        _j_grader_unadmitted,
        "pass",
    ),
]
# Derived views: a full view's TDs and members under another spec (J14 reads the spec; these
# runners still name their base spec's sha256, which is J8's concern, not J14's), and with
# ``members`` dropped or cut short (``derived_view``): (name, base, spec, drop_members, expected).
DERIVED_RUNS = [
    (
        "fail_model_agent_trial_scope_without_opt_in",
        "pass_model_agent_trial_scope_opted_in",
        run_spec(agent=MODEL, boundary=shared_boundary()),
        False,
        "fail",
    ),
    (
        "fail_model_agent_run_scope_even_opted_in",
        "pass_oracle_run_scope_two_trials",
        run_spec(agent=MODEL, boundary=shared_boundary(scope="run", opt_in=True)),
        False,
        "fail",
    ),
    (
        "fail_nothing_to_share",
        "pass_model_agent_trial_scope_opted_in",
        run_spec(agent=ORACLE, boundary=shared_boundary(), grading_mode="shared"),
        False,
        "fail",
    ),
    (
        "fail_boundary_malformed",
        "pass_model_agent_trial_scope_opted_in",
        run_spec(agent=ORACLE, boundary={"mode": "shared_vm", "scope": "trial"}),
        False,
        "fail",
    ),
    (
        "fail_shared_tds_in_an_isolated_run",
        "pass_model_agent_trial_scope_opted_in",
        run_spec(agent=ORACLE, boundary={"mode": "isolated"}),
        False,
        "fail",
    ),
    (
        "fail_slot_class_not_the_specs",
        "pass_model_agent_trial_scope_opted_in",
        run_spec(agent=ORACLE, boundary=shared_boundary(slot_class="medium")),
        False,
        "fail",
    ),
    (
        "fail_scope_not_the_tds_domain",
        "pass_model_agent_trial_scope_opted_in",
        run_spec(agent=ORACLE, boundary=shared_boundary(scope="run")),
        False,
        "fail",
    ),
    (
        "fail_unknown_run_spec_schema",
        "pass_isolated",
        run_spec(
            agent=ORACLE,
            boundary={"mode": "isolated"},
            schema="chutes.sandbox-run-spec.v10",
        ),
        False,
        "fail",
    ),
    (
        "unproven_member_ledger_not_in_the_view",
        "pass_model_agent_trial_scope_opted_in",
        run_spec(agent=MODEL, boundary=shared_boundary(opt_in=True)),
        True,
        "unproven",
    ),
    (
        "unproven_member_ledger_short_of_b",
        "pass_model_agent_trial_scope_opted_in",
        run_spec(agent=MODEL, boundary=shared_boundary(opt_in=True)),
        "short",
        "unproven",
    ),
    (
        "unproven_ledger_short_of_a_tds_own_slot_open",
        "unproven_not_stopped_ledger_short_of_the_slot_close",
        run_spec(agent=MODEL, boundary=shared_boundary(opt_in=True)),
        "short",
        "unproven",
    ),
    (
        "no_row_for_run_spec_v8",
        "pass_isolated",
        run_spec(agent=ORACLE, boundary=None, schema=ss.RUN_SPEC_SCHEMA_V8),
        False,
        None,
    ),
]


def derived_view(base: dict, spec: dict, drop_members) -> dict:
    """A derived run's view: its base view with ``spec``, and with no ``members`` when
    ``drop_members`` is true, or each member's ledger cut to its first two records when it is
    ``"short"`` (an export or sync that stops before the TDs' ``b``)."""
    view = {**base, "spec": spec}
    if drop_members == "short":
        view["members"] = {
            member_id: {**entry, "records": entry["records"][:2]}
            for member_id, entry in base["members"].items()
        }
    elif drop_members:
        view["members"] = {}
    return view


def _j14_row(name: str, view: dict, expected: str | None) -> dict | None:
    rows = [rule for rule in ss.crosscheck(view)["rules"] if rule["id"] == "J14"]
    if expected is None:  # generator self-check
        assert rows == [], (name, rows)
        return None
    assert [rule["result"] for rule in rows] == [expected], (name, rows)
    return rows[0]


def build_runs() -> dict:
    views: dict = {}
    full = []
    for name, spec, tee, builder, expected in RUNS:
        rv = RunView(name, spec, tee=tee)
        builder(rv)
        view = views[name] = rv.view()
        full.append(
            {
                "name": name,
                "view": view,
                "expected": {"j14": _j14_row(name, view, expected)},
            }
        )
    derived = []
    for name, base, spec, drop_members, expected in DERIVED_RUNS:
        view = derived_view(views[base], spec, drop_members)
        derived.append(
            {
                "name": name,
                "base": base,
                "spec": spec,
                "drop_members": drop_members,
                "expected": {"j14": _j14_row(name, view, expected)},
            }
        )
    return {"views": full, "derived": derived}


def build_member_v1() -> dict:
    _, members = all_sessions()
    return {
        "schema": "chutes.sandbox-member-vectors.v1",
        "generator": GENERATOR,
        "constants": {
            "member_session_schema_v1": ss.MEMBER_SESSION_SCHEMA_V1,
            "member_record_schema_v1": ss.MEMBER_RECORD_SCHEMA_V1,
            "trust_domain_schema_v1": ss.TRUST_DOMAIN_SCHEMA_V1,
            "run_spec_schema_v3": ss.RUN_SPEC_SCHEMA_V3,
            "member_session_signature_domain_hex": ss.MEMBER_SESSION_SIGNATURE_DOMAIN.hex(),
            "member_record_signature_domain_hex": ss.MEMBER_RECORD_SIGNATURE_DOMAIN.hex(),
            "member_leaf_oid": ss.SANDBOX_MEMBER_LEAF_OID,
            "member_session_keys_v1": list(ss.MEMBER_SESSION_KEYS_V1),
            "member_shape_keys": list(ss.MEMBER_SHAPE_KEYS),
            "member_record_keys_v1": list(ss.MEMBER_RECORD_KEYS_V1),
            "member_record_kinds": list(ss.MEMBER_RECORD_KINDS),
            "slot_close_statuses": list(ss.SLOT_CLOSE_STATUSES),
            "member_close_reasons": list(ss.MEMBER_CLOSE_REASONS),
            "ledger_failures": list(ss.LEDGER_FAILURES),
            "run_boundary_refusals": list(ss.RUN_BOUNDARY_REFUSALS),
        },
        "members": [member_vector(name, member) for name, member in members.items()],
        "invalid_member_sessions": build_invalid_member_sessions(members),
        "ledger_members": {
            key: member_vector(key, ledger_member(key)) for key in LEDGER_MEMBERS
        },
        "ledgers": build_ledgers(),
        "cotenancy": build_cotenancy(),
        "trust_domain_ids": build_trust_domain_ids(),
        "trust_domain_documents": build_trust_domain_documents(),
        "runs": build_runs(),
    }


# --- run specs v6 and v7: generator-made J14 views of the ids producers emit for v5's and v4's
# shapes ------------------------------------------------------------------------------------------


def run_spec_v6(**changes) -> dict:
    """A run spec v6 (run spec v5's shape) for an isolated Harbor model run: run spec v9's fields
    plus v5's (no QA blocks; ``parallel_trials``); ``changes`` replace top-level fields."""
    spec = run_spec(agent=MODEL, boundary={"mode": "isolated"})
    spec["schema"] = ss.RUN_SPEC_SCHEMA_V6
    spec["set"]["qa"] = None
    spec["qa"] = None
    spec.update(changes)
    return spec


def build_run_spec_vectors() -> dict:
    """``views``: an accepted run view (J14 ``pass``) of run spec v6, an isolated Harbor run as
    ``pass_isolated``. ``derived``, refused specs over it (J14 ``fail``): v6 with
    ``parallel_trials`` out of range, and v7 (``sandbox_v5_vectors.variant_run_spec``) over its
    standard v4 TDs. A derived view is its base view with ``spec``.

    v7's accepted view is built at test time (``sandbox_v5_vectors.variant_run_view``): a variant
    runner session names its relay root, a certificate name-constrained to the relay's in-sandbox
    DNS name, which no stored fixture carries."""
    import sandbox_v5_vectors as v5

    rv = RunView("pass_run_spec_v6_isolated", run_spec_v6())
    _j_isolated(rv)
    bases = {"pass_run_spec_v6_isolated": rv.view()}
    views = [
        {
            "name": name,
            "schema": view["spec"]["schema"],
            "shape": ss.run_spec_shape(view["spec"]),
            "view": view,
            "expected": {"j14": _j14_row(name, view, "pass")},
        }
        for name, view in bases.items()
    ]
    derived = []
    for name, base, spec in (
        (
            "fail_run_spec_v6_parallel_trials_out_of_range",
            "pass_run_spec_v6_isolated",
            run_spec_v6(parallel_trials=21),
        ),
        (
            "fail_run_spec_v7_over_v4_tds",
            "pass_run_spec_v6_isolated",
            v5.variant_run_spec(),
        ),
    ):
        view = {**bases[base], "spec": spec}
        derived.append(
            {
                "name": name,
                "base": base,
                "schema": spec["schema"],
                "shape": ss.run_spec_shape(spec),
                "spec": spec,
                "expected": {"j14": _j14_row(name, view, "fail")},
            }
        )
    return {
        "schema": "chutes.sandbox-run-spec-vectors.v1",
        "generator": GENERATOR,
        "constants": {
            "run_spec_schemas_emitted": list(ss.RUN_SPEC_SCHEMAS_EMITTED),
            "shapes": {
                schema: ss.run_spec_shape({"schema": schema})
                for schema in (ss.RUN_SPEC_SCHEMA_V6, ss.RUN_SPEC_SCHEMA_V7)
            },
        },
        "views": views,
        "derived": derived,
    }


# --- the files -------------------------------------------------------------------------------------


def build_v4() -> dict:
    """``{relative path: bytes}`` for every shared-VM fixture file (the SL-07 member contract,
    ``sandbox_start_v4.json``, from ``sandbox_start_v4_vectors.py``)."""
    import sandbox_start_v4_vectors

    return {
        "sandbox_session_v4.json": v1._dump(build_session_v4()),
        "sandbox_member_v1.json": v1._dump(build_member_v1()),
        "sandbox_run_spec_vectors_v1.json": v1._dump(build_run_spec_vectors()),
        **sandbox_start_v4_vectors.build(),
    }
