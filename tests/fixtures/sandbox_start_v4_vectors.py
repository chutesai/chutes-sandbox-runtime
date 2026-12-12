"""SL-07's shared-member contract, written by ``generate_sandbox_fixtures.py`` as
``sandbox_start_v4.json``.

* The agent's five commands: ``start_sandbox`` (start payload v3: v1's key set, v2's for the
  runner, plus ``boundary``), ``claim_member``, ``prepare_slots``, ``release_slot`` and
  ``release_member``, each with its payload keys and its ok ack's detail keys; and memberd's
  relay of a warm start (``relay``: ``POST /slots/start`` on 8001, its errors and the statuses
  after which the same bytes are sent again).
* The closed failure codes (step 1's twelve and the shared member's five), the failed ack's
  detail keys (``slot_unavailable`` adds ``reason``) and ``slot_unavailable``'s reasons.
* Each TEE's ``platform-shapes.json`` rows (``ss.SHAPES_V4``) and the registration a TD of each
  class saves (the image's release; the shape's measurement name).
* Valid and invalid ``claim_member`` payloads, and valid and invalid start payloads v3 with the
  code the agent answers, on the class of TD each names (and, for a shared TD, whether it was
  claimed, and by which claim).

Every payload is built from the v1, v3 and v4 generators' constants, so one change regenerates
this file with the others; no key is committed.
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
):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))

import generate_sandbox_fixtures as v1  # noqa: E402
import sandbox_runner_corpus as corpus  # noqa: E402
import sandbox_v3_vectors as v3  # noqa: E402
import sandbox_v4_vectors as v4  # noqa: E402
from chutes_sandbox_common import sandbox_session as ss  # noqa: E402

TEES = ss.TEE_TYPES_V3
ISOLATED_FAILURE_CODES = v1.FAILURE_CODES
SHARED_FAILURE_CODES = [
    "class_refused",
    "member_not_claimed",
    "already_claimed",
    "domain_mismatch",
    "slot_unavailable",
]
PREPARED_SLOTS_MAX = 8
SLOT_UNAVAILABLE_REASONS = [
    "slot_live",
    "slot_quarantined",
    "cpu_unavailable",
    "memory_unavailable",
    "disk_unavailable",
    "image_store_full",
    "image_exceeds_slot_class",
    "image_too_many_files",
]
CLAIM_KEYS = [
    "member_id",
    "server_id",
    "release_id",
    "measurement_name",
    "enrollment_generation",
    "trust_domain",
    "client_spki_sha256",
    "service_nonce",
    "lifetime_max_seconds",
]
ISOLATED_BOUNDARY = {"mode": "isolated"}


def _copy(value):
    return json.loads(json.dumps(value))


def platform_shapes(tee: str) -> list:
    """The image's ``platform-shapes.json`` for ``tee``: every ``SHAPES_V4`` row of the TEE,
    ascending by vCPUs then machine type."""
    rows = [
        {
            "machine_type": machine,
            "provider": "gcp",
            "tee_type": tee,
            "vcpus": row["vcpus"],
        }
        for (shape_tee, machine), row in ss.SHAPES_V4.items()
        if shape_tee == tee
    ]
    return sorted(rows, key=lambda row: (row["vcpus"], row["machine_type"]))


def registration(tee: str, shape_class: str) -> dict:
    """What a TD of ``shape_class`` saves at registration: one release per TEE; the shared
    shape's own measurement name."""
    names = v1.MEASUREMENT_NAMES_V3 if shape_class == "isolated" else None
    return {
        "server_id": v1.SERVER_ID,
        "enrollment_generation": v1.ENROLLMENT_GENERATION,
        "release_id": v1.RELEASE_IDS_V3[tee],
        "measurement_name": (
            names[tee] if names is not None else v4.MEASUREMENT_NAMES_SHARED[tee]
        ),
    }


def claim(tee: str, kind: str, **changes) -> dict:
    """A ``claim_member`` payload for a shared ``tee`` member of a ``kind`` trust domain."""
    shared = registration(tee, "shared_vm")
    payload = {
        "member_id": corpus.uuid_from(f"start-v4/{tee}/{kind}/member"),
        "server_id": shared["server_id"],
        "release_id": shared["release_id"],
        "measurement_name": shared["measurement_name"],
        "enrollment_generation": shared["enrollment_generation"],
        "trust_domain": v4.domain_ref(kind),
        "client_spki_sha256": v1.start_payload()["client_spki_sha256"],
        "service_nonce": hashlib.sha256(
            f"start-v4/{tee}/{kind}/claim nonce".encode()
        ).hexdigest(),
        "lifetime_max_seconds": 86400,
    }
    payload.update(changes)
    return payload


def isolated(name: str, **changes) -> dict:
    """A valid v3 start vector of ``sandbox_start_v3.json`` as start payload v3."""
    item = next(
        i for i in v3.build_start_v3()["payloads"]["valid"] if i["name"] == name
    )
    payload = {**_copy(item["payload"]), "boundary": dict(ISOLATED_BOUNDARY)}
    payload.update(changes)
    return payload


def shared(
    tee: str,
    role: str,
    slot_class: str,
    index: int,
    member: dict,
    *,
    label: str | None = None,
    **changes,
) -> dict:
    """A start payload v3 for slot ``index`` of ``member`` (a claim), role ``role``."""
    console = role == "console"
    shared_registration = registration(tee, "shared_vm")
    payload = v1.start_payload(
        sandbox_id=corpus.uuid_from(
            label or f"start-v4/{tee}/{role}/{slot_class}/{index}"
        ),
        run_id=None if console else v4.RUN_ID,
        trial_id=None if console else v4.TRIAL_ID,
        role=role,
        caller_kind="password" if console else "runner",
        image=dict(v3.CONSOLE_IMAGE if console else v3.TASK_IMAGE),
        runtime=_copy(ss.RUNTIME_POLICIES_V3[slot_class]),
        egress_plan=v1.agent_plan(),
        release_id=shared_registration["release_id"],
        measurement_name=shared_registration["measurement_name"],
        boundary={
            "member_id": member["member_id"],
            "mode": "shared_vm",
            "slot": {"class": slot_class, "index": index},
            "trust_domain": dict(member["trust_domain"]),
        },
    )
    payload.update(changes)
    return payload


def _boundary(payload: dict, **changes) -> dict:
    """``payload`` with its shared boundary changed (``slot`` merged)."""
    boundary = _copy(payload["boundary"])
    slot = changes.pop("slot", None)
    boundary.update(changes)
    if slot is not None:
        boundary["slot"] = {**boundary["slot"], **slot}
    return {**payload, "boundary": boundary}


def build_start_v4() -> dict:
    members = {
        f"{kind}_{tee}": claim(tee, kind)
        for tee in TEES
        for kind in ("direct", "trial")
    }
    shared_valid = []
    for tee in TEES:
        direct, trial = members[f"direct_{tee}"], members[f"trial_{tee}"]
        shared_valid += [
            {
                "name": f"shared_console_small_{tee}",
                "tee": tee,
                "member": f"direct_{tee}",
                "payload": shared(tee, "console", "small", 0, direct),
            },
            {
                "name": f"shared_console_large_{tee}",
                "tee": tee,
                "member": f"direct_{tee}",
                "payload": shared(tee, "console", "large", 1, direct),
            },
            {
                "name": f"shared_agent_medium_{tee}",
                "tee": tee,
                "member": f"trial_{tee}",
                "payload": shared(tee, "agent", "medium", 0, trial),
            },
            {
                "name": f"shared_grader_small_{tee}",
                "tee": tee,
                "member": f"trial_{tee}",
                "payload": shared(tee, "grader", "small", 1, trial),
            },
        ]
    isolated_valid = [
        {"name": name, "tee": tee, "payload": isolated(name)}
        for name, tee in (
            ("console_tmpfs_tdx", "tdx"),
            ("console_tmpfs_snp", "sev-snp"),
            ("run_owned_scratch_agent_snp", "sev-snp"),
            ("runner_model_run_tdx", "tdx"),
            ("runner_oracle_run_snp", "sev-snp"),
        )
    ]
    valid = []
    for item in isolated_valid:
        valid.append({**item, "shape_class": "isolated", "member": None})
    for item in shared_valid:
        valid.append({**item, "shape_class": "shared_vm"})
    for item in valid:
        item["start_request_sha256"] = ss.canonical_sha256(item["payload"])

    direct = members["direct_tdx"]
    trial = members["trial_tdx"]
    console = shared("tdx", "console", "small", 0, direct)
    agent = shared("tdx", "agent", "medium", 0, trial)
    isolated_console = isolated("console_tmpfs_tdx")
    shared_registration = registration("tdx", "shared_vm")
    isolated_on_shared = {
        **isolated_console,
        "release_id": shared_registration["release_id"],
        "measurement_name": shared_registration["measurement_name"],
    }
    isolated_registration = registration("tdx", "isolated")
    shared_on_isolated = {
        **console,
        "release_id": isolated_registration["release_id"],
        "measurement_name": isolated_registration["measurement_name"],
    }
    runner = corpus.runner_start_payload(version=3, tee="tdx")
    runner_on_shared = {
        **runner,
        "release_id": shared_registration["release_id"],
        "measurement_name": shared_registration["measurement_name"],
        "boundary": _copy(console["boundary"]),
    }
    other_domain = v4.domain_ref("direct", corpus.uuid_from("start-v4/another domain"))
    slots_max = ss.SHAPES_V4[("tdx", "c3-standard-8")]["slots_max"]
    # (name, the TD's class, claimed by, payload, code)
    invalid = [
        (
            "isolated_without_a_boundary",
            "isolated",
            None,
            {k: v for k, v in isolated_console.items() if k != "boundary"},
            "body_invalid",
        ),
        (
            "isolated_boundary_with_more_keys",
            "isolated",
            None,
            {**isolated_console, "boundary": {"mode": "isolated", "slot": None}},
            "body_invalid",
        ),
        (
            "boundary_mode_shared",
            "isolated",
            None,
            {**isolated_console, "boundary": {"mode": "shared"}},
            "body_invalid",
        ),
        (
            "shared_vm_on_an_isolated_shape",
            "isolated",
            None,
            shared_on_isolated,
            "class_refused",
        ),
        (
            "isolated_on_a_claimed_shared_member",
            "shared_vm",
            "direct_tdx",
            isolated_on_shared,
            "class_refused",
        ),
        (
            "isolated_on_an_unclaimed_shared_member",
            "shared_vm",
            None,
            isolated_on_shared,
            "class_refused",
        ),
        (
            "runner_on_a_shared_member",
            "shared_vm",
            "direct_tdx",
            runner_on_shared,
            "class_refused",
        ),
        (
            "slot_class_the_shape_does_not_offer",
            "shared_vm",
            "direct_tdx",
            _boundary(console, slot={"class": "xlarge"}),
            "class_refused",
        ),
        (
            "runtime_not_the_slot_classs",
            "shared_vm",
            "direct_tdx",
            {**console, "runtime": _copy(ss.RUNTIME_POLICIES_V3["medium"])},
            "body_invalid",
        ),
        (
            "runtime_policy_v2_on_a_shared_member",
            "shared_vm",
            "direct_tdx",
            {**console, "runtime": _copy(v1.RUNTIME_TMPFS_V2)},
            "body_invalid",
        ),
        (
            "slot_index_at_slots_max",
            "shared_vm",
            "direct_tdx",
            _boundary(console, slot={"index": slots_max}),
            "body_invalid",
        ),
        (
            "another_members_id",
            "shared_vm",
            "direct_tdx",
            _boundary(console, member_id=corpus.uuid_from("start-v4/another member")),
            "body_invalid",
        ),
        (
            "another_trust_domain",
            "shared_vm",
            "direct_tdx",
            _boundary(console, trust_domain=other_domain),
            "domain_mismatch",
        ),
        (
            "an_agent_of_another_trial",
            "shared_vm",
            "trial_tdx",
            {**agent, "trial_id": v4.OTHER_TRIAL_ID},
            "domain_mismatch",
        ),
        (
            "a_console_in_a_trial_domain",
            "shared_vm",
            "trial_tdx",
            shared("tdx", "console", "small", 0, trial),
            "domain_mismatch",
        ),
        (
            "a_shared_start_before_the_claim",
            "shared_vm",
            None,
            console,
            "member_not_claimed",
        ),
    ]
    invalid_claims = [
        ("a_key_more", {**claim("tdx", "direct"), "slot": 0}),
        ("another_server", claim("tdx", "direct", server_id="gcp-0000000000000")),
        (
            "the_isolated_measurement",
            claim(
                "tdx",
                "direct",
                measurement_name=registration("tdx", "isolated")["measurement_name"],
            ),
        ),
        ("a_lifetime_past_a_day", claim("tdx", "direct", lifetime_max_seconds=86401)),
        (
            "a_trust_domain_of_no_kind",
            claim("tdx", "direct", trust_domain={"id": "0" * 64, "kind": "account"}),
        ),
        ("a_member_id_not_uuid4", claim("tdx", "direct", member_id="member-1")),
        ("a_nonce_not_hex", claim("tdx", "direct", service_nonce="N" * 64)),
    ]
    start_keys = sorted(isolated_console)
    runner_keys = sorted({**runner, "boundary": None})
    return {
        "schema": "chutes.sandbox-start-vectors.v4",
        "generator": v1.GENERATOR,
        "commands": {
            "start_sandbox": {
                "payload_keys": start_keys,
                "runner_payload_keys": runner_keys,
                "ok_detail_keys": ["session_sha256", "start_request_sha256"],
            },
            "claim_member": {
                "payload_keys": sorted(CLAIM_KEYS),
                "ok_detail_keys": ["claim_request_sha256", "member_session_sha256"],
            },
            "release_slot": {
                "payload_keys": ["sandbox_id"],
                "ok_detail_keys": ["sandbox_id", "slot", "slot_close", "status"],
            },
            "release_member": {
                "payload_keys": [],
                "ok_detail_keys": ["member_close", "member_id"],
            },
            # The claimed member's prepared slots, declared.
            "prepare_slots": {
                "payload_keys": [
                    "discard",
                    "images",
                    "member_id",
                    "prepare",
                    "trust_domain",
                ],
                "slot_keys": ["class", "index"],
                "prepare_max": PREPARED_SLOTS_MAX,
                "images_max": ss.PREPARED_IMAGES_MAX,
                "ok_detail_keys": ["discarded", "failed", "member_id", "prepared"],
                "prepared_keys": [
                    "class",
                    "cpuset",
                    "images",
                    "index",
                    "prepare",
                    "token",
                ],
                "discarded_keys": ["discard", "index", "status", "token"],
                "discarded_statuses": ["discarded", "teardown_failed", "not_ready"],
                "failed_keys": ["code", "held", "index", "reason"],
            },
        },
        # memberd's relay of a warm start_sandbox (``chutes_sandbox.slot_relay``): the start
        # payload's bytes in, the agent's ack bytes out; memberd's own errors otherwise, with the
        # statuses after which the same bytes are sent again.
        "relay": {
            "route": "/slots/start",
            "port": 8001,
            "max_body_bytes": 1 << 20,
            "error_keys": ["error_code", "message"],
            "errors": {
                "body_too_large": 413,
                "agent_unavailable": 503,
                "agent_timeout": 504,
                "agent_no_answer": 502,
            },
            "redeliver_statuses": [502, 503, 504],
        },
        "boundary": {
            "isolated": dict(ISOLATED_BOUNDARY),
            "shared_keys": ["member_id", "mode", "slot", "trust_domain"],
            "shared_slot_keys": ["class", "index"],
        },
        "failure_codes": list(ISOLATED_FAILURE_CODES) + SHARED_FAILURE_CODES,
        "failed_detail_keys": ["code", "message"],
        "slot_unavailable_detail_keys": ["code", "message", "reason"],
        "slot_unavailable_reasons": SLOT_UNAVAILABLE_REASONS,
        "runtime_policies": _copy(ss.RUNTIME_POLICIES_V3),
        "platform_shapes": {tee: platform_shapes(tee) for tee in TEES},
        "registrations": {
            tee: {
                shape_class: registration(tee, shape_class)
                for shape_class in ss.BOUNDARY_MODES
            }
            for tee in TEES
        },
        "claims": {
            "valid": [
                {
                    "name": f"{kind}_{tee}",
                    "tee": tee,
                    "claim": members[f"{kind}_{tee}"],
                    "claim_request_sha256": ss.canonical_sha256(
                        members[f"{kind}_{tee}"]
                    ),
                }
                for tee in TEES
                for kind in ("direct", "trial")
            ],
            "invalid": [
                {"name": name, "tee": "tdx", "claim": payload, "code": "body_invalid"}
                for name, payload in invalid_claims
            ],
        },
        "payloads": {
            "valid": valid,
            "invalid": [
                {
                    "name": name,
                    "tee": "tdx",
                    "shape_class": shape_class,
                    "member": member,
                    "payload": payload,
                    "code": code,
                }
                for name, shape_class, member, payload, code in invalid
            ],
        },
    }


def build() -> dict:
    return {"sandbox_start_v4.json": v1._dump(build_start_v4())}
