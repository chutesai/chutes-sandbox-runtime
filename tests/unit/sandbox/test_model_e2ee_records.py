"""The ``model_call`` attestation purposes and their per-purpose method, the optional ``e2ee`` fields of a
``model_call`` accept and outcome, ``run_limits.model_attestation``, and the readers J13 is built
from (the evidence nonce, the fixed URLs, J6's host per purpose, the model list's TEE decision, the
listing, the TDX quote, the measurement list, a GPU report's mode, NVIDIA's tokens and the
collateral body). A record without the new fields keeps its bytes and meaning. Function-based tests;
J6 and J13 over whole runs are in ``test_model_e2ee_j13.py``.
"""

from __future__ import annotations

import base64
import copy
import hashlib
import json
from datetime import datetime, timezone

import pytest
from chutes_sandbox_common import sandbox_session as ss

from . import e2ee_material as m

H = "ab" * 32


def record(kind: str, stage: str, data: dict) -> dict:
    return {
        "schema": ss.RECORD_SCHEMA_V4,
        "seq": 7,
        "observer": "runner",
        "op": kind,
        "stage": stage,
        "request_id": None,
        "caller_kind": None,
        "data": data,
    }


def accept(purpose: str = "chat", **over) -> dict:
    data = {
        "call_id": "m-0001",
        "purpose": purpose,
        "method": ss.MODEL_CALL_METHODS[purpose],
        "logical_call_id": "m-0001",
        "wire_attempt": 1,
        "trial_id": "trial-1" if purpose == "chat" else None,
        "attempt": 1 if purpose == "chat" else None,
        "provider": "chutes",
        "url": "https://api.chutes.ai/x",
        "request_sha256": H,
        "request_bytes": 10,
        "reserved": (
            {"requests": 1, "tokens": 100}
            if purpose == "chat"
            else {"requests": 0, "tokens": 0}
        ),
    }
    data.update(over)
    return record("model_call", "accept", data)


def e2ee(purpose: str, **over) -> dict:
    value = dict.fromkeys(ss.ACCEPT_E2EE_KEYS)
    value.update(
        {
            "chat": {
                "chute_id": m.CHUTE_ID,
                "instance_id": m.INSTANCE_IDS[0],
                "e2e_pubkey_sha256": H,
                "evidence_call_id": "m-0003",
                "nonce": "invocation-nonce-0001",
                "ciphertext_sha256": H,
                "ciphertext_bytes": 2048,
                "e2e_path": "/v1/chat/completions",
            },
            "e2e_instances": {"chute_id": m.CHUTE_ID},
            "evidence": {"chute_id": m.CHUTE_ID, "nonce": "cd" * 32},
            "gpu_verdict": {
                "chute_id": m.CHUTE_ID,
                "instance_id": m.INSTANCE_IDS[0],
                "evidence_call_id": "m-0003",
                "nonce": "ef" * 32,
            },
        }[purpose]
    )
    value.update(over)
    return value


def outcome(**over) -> dict:
    data = {
        "call_id": "m-0001",
        "status": "completed",
        "http_status": 200,
        "response_received": True,
        "response_sha256": H,
        "response_bytes": 900,
        "withheld": None,
        "delivered": None,
        "usage": {"prompt_tokens": 9, "completion_tokens": 1, "total_tokens": 10},
        "tls_peer_spki_sha256": None,
        "error_code": None,
    }
    data.update(over)
    return record("model_call", "outcome", data)


def chat_form(**over) -> dict:
    value = {
        "aead": "ok",
        "ciphertext_sha256": "12" * 32,
        "ciphertext_bytes": 1500,
        "response_model": m.MODEL,
    }
    value.update(over)
    return value


def instance_verdict(**over) -> dict:
    row = m.measurement_row("tee-row")
    value = m.verdict(
        m.Instance(m.INSTANCE_IDS[0], "records-instance"),
        listing="m-0004",
        evidence_quote=b"quote",
        collateral=["m-0005", "m-0006"],
        measurements="m-0002",
        gpu_call="m-0008",
        keys_call="m-0007",
        row=row,
    )
    value.update(over)
    return value


def limits(**over) -> dict:
    data = {
        "max_input_tokens": 262144,
        "max_output_tokens": 16384,
        "source_call_id": "m-0001",
    }
    data.update(over)
    return record("run_limits", "event", data)


def refused(value: dict, match: str | None = None) -> None:
    with pytest.raises(ss.SessionError, match=match):
        ss.validate_runner_record(value)


# --- the purposes ---------------------------------------------------------------------------------


def test_the_purposes_and_their_methods():
    assert ss.MODEL_CALL_PURPOSES == (
        "chat",
        "models",
        "measurements",
        "evidence",
        "e2e_instances",
        "collateral",
        "gpu_verdict",
        "gpu_keys",
        "judge",  # a QA run's judge
    )
    assert ss.ATTESTATION_PURPOSES == ss.MODEL_CALL_PURPOSES[2:8]
    assert set(ss.MODEL_CALL_METHODS) == set(ss.MODEL_CALL_PURPOSES)
    assert {p for p, method in ss.MODEL_CALL_METHODS.items() if method == "POST"} == {
        "chat",
        "gpu_verdict",
        "judge",
    }
    assert set(ss.MODEL_RESPONSE_KINDS) == set(ss.MODEL_CALL_PURPOSES)
    assert sorted(set(ss.MODEL_RESPONSE_KINDS.values())) == [
        "model_collateral",
        "model_evidence",
        "model_gpu_keys",
        "model_gpu_result",
        "model_listing",
        "model_measurements",
        "model_response",
    ]


@pytest.mark.parametrize("purpose", ss.ATTESTATION_PURPOSES)
def test_each_attestation_purpose_has_a_valid_run_level_and_trial_accept(purpose):
    extra = {"e2ee": e2ee(purpose)} if purpose in ss.ACCEPT_E2EE_REQUIRED else {}
    ss.validate_runner_record(accept(purpose, **extra))
    ss.validate_runner_record(accept(purpose, trial_id="trial-1", attempt=2, **extra))


@pytest.mark.parametrize("purpose", ss.ATTESTATION_PURPOSES)
def test_an_attestation_call_takes_its_method_and_no_reservation(purpose):
    extra = {"e2ee": e2ee(purpose)} if purpose in ss.ACCEPT_E2EE_REQUIRED else {}
    other = "GET" if ss.MODEL_CALL_METHODS[purpose] == "POST" else "POST"
    refused(accept(purpose, method=other, **extra), "method")
    refused(
        accept(purpose, reserved={"requests": 1, "tokens": 0}, **extra),
        "reserved is zero",
    )
    refused(
        accept(purpose, reserved={"requests": 0, "tokens": 5}, **extra),
        "reserved is zero",
    )
    refused(accept(purpose, provider="openrouter", **extra), "only for a Chutes model")
    refused(accept(purpose, trial_id=None, attempt=1, **extra), "attempt")
    refused(accept(purpose, trial_id="trial-1", attempt=None, **extra), "attempt")
    # A trial's attempts are 1 to 5 (in-run re-runs); J10 holds which may exist.
    refused(accept(purpose, trial_id="trial-1", attempt=6, **extra), "attempt")


def test_models_and_chat_keep_their_rules():
    refused(accept("models", method="POST"), "run-level GET")
    refused(accept("models", trial_id="trial-1", attempt=1), "run-level GET")
    refused(accept("chat", method="GET"), "method of a chat call")
    refused(accept("chat", trial_id=None, attempt=None), "trial_id")
    refused(accept("models", reserved={"requests": 1, "tokens": 0}), "models lookup")


# --- the accept's e2ee ------------------------------------------------------------------------------


def test_a_record_without_the_new_fields_keeps_its_meaning():
    """A plaintext call, a models lookup and a run_limits event keep their earlier key sets."""
    ss.validate_runner_record(
        accept("chat", url="https://llm.chutes.ai/v1/chat/completions")
    )
    ss.validate_runner_record(accept("models", url="https://llm.chutes.ai/v1/models"))
    ss.validate_runner_record(outcome())
    ss.validate_runner_record(limits())


@pytest.mark.parametrize(
    "kind,stage,data",
    [
        ("model_call", "accept", accept()["data"]),
        ("model_call", "outcome", outcome()["data"]),
        ("run_limits", "event", limits()["data"]),
    ],
)
def test_an_optional_field_is_absent_rather_than_null(kind, stage, data):
    name = ss.RUNNER_DATA_OPTIONAL_KEYS[(kind, stage)][0]
    refused(record(kind, stage, {**data, name: None}), "absent rather than null")


@pytest.mark.parametrize("purpose", sorted(ss.ACCEPT_E2EE_FIELDS))
def test_each_purpose_carrying_e2ee_validates(purpose):
    ss.validate_runner_record(accept(purpose, e2ee=e2ee(purpose)))


@pytest.mark.parametrize("purpose", ss.ACCEPT_E2EE_REQUIRED)
def test_an_attestation_call_that_needs_e2ee_is_refused_without_it(purpose):
    refused(accept(purpose), "e2ee is required")


@pytest.mark.parametrize(
    "purpose", ["models", "measurements", "collateral", "gpu_keys"]
)
def test_a_purpose_without_e2ee_refuses_it(purpose):
    refused(accept(purpose, e2ee=e2ee("e2e_instances")), "carries no e2ee")


def test_the_evidence_routes():
    ss.validate_runner_record(
        accept("evidence", e2ee=e2ee("evidence", instance_id=None))
    )
    ss.validate_runner_record(
        accept("evidence", e2ee=e2ee("evidence", instance_id=m.INSTANCE_IDS[1]))
    )


@pytest.mark.parametrize("purpose", sorted(ss.ACCEPT_E2EE_FIELDS))
def test_every_field_a_purpose_sets_is_set_and_every_other_null(purpose):
    named = ss.ACCEPT_E2EE_FIELDS[purpose]
    for name in named:
        refused(accept(purpose, e2ee=e2ee(purpose, **{name: None})), f"{name} is set")
    for name in ss.ACCEPT_E2EE_KEYS:
        if name in named or (purpose == "evidence" and name == "instance_id"):
            continue
        filler = {
            "ciphertext_bytes": 2048,
            "e2e_path": "/v1/chat/completions",
            "nonce": "cd" * 32,
        }
        value = filler.get(
            name,
            (
                "m-0003"
                if name == "evidence_call_id"
                else H if name.endswith("sha256") else m.CHUTE_ID
            ),
        )
        refused(accept(purpose, e2ee=e2ee(purpose, **{name: value})), f"{name} is null")


@pytest.mark.parametrize(
    "purpose,field,value,match",
    [
        ("chat", "nonce", "cd" * 4, "invocation nonce"),
        ("chat", "nonce", "a nonce with spaces in it", "invocation nonce"),
        ("evidence", "nonce", "CD" * 32, "64 lowercase hex"),
        ("gpu_verdict", "nonce", "invocation-nonce-0001", "64 lowercase hex"),
        ("chat", "chute_id", "-starts-with-a-dash", "chute or instance id"),
        ("chat", "instance_id", "x" * 65, "chute or instance id"),
        ("chat", "e2e_pubkey_sha256", "AB" * 32, "64 lowercase hex"),
        ("chat", "ciphertext_bytes", 1115, "ciphertext_bytes"),
        ("chat", "e2e_path", "/v1/completions", "e2e_path"),
        ("chat", "evidence_call_id", "", "evidence_call_id"),
        ("chat", "evidence_call_id", "c" * 65, "evidence_call_id"),
    ],
)
def test_the_e2ee_field_forms(purpose, field, value, match):
    refused(accept(purpose, e2ee=e2ee(purpose, **{field: value})), match)


def test_the_e2ee_key_set_is_closed():
    refused(accept("chat", e2ee={**e2ee("chat"), "via": "direct"}))
    value = e2ee("chat")
    value.pop("e2e_path")
    refused(accept("chat", e2ee=value))
    refused(accept("chat", e2ee="direct"), "is an object")


# --- the outcome's e2ee ----------------------------------------------------------------------------


def test_the_chat_form():
    ss.validate_runner_record(outcome(e2ee=chat_form()))
    # A non-200 answer (an API refusal, plaintext JSON) carries no blob.
    ss.validate_runner_record(
        outcome(
            status="failed",
            http_status=429,
            usage=None,
            error_code="upstream_429",
            e2ee=chat_form(
                aead=None,
                ciphertext_sha256=None,
                ciphertext_bytes=None,
                response_model=None,
            ),
        )
    )
    # A blob that does not decrypt is the response.
    ss.validate_runner_record(
        outcome(
            status="failed",
            usage=None,
            error_code="model_attestation_failed",
            response_sha256="12" * 32,
            response_bytes=1500,
            e2ee=chat_form(aead="failed", response_model=None),
        )
    )
    # Decrypted, then I8 refused the reply's model: a failed call naming the model it read.
    ss.validate_runner_record(
        outcome(
            status="failed",
            usage=None,
            error_code="model_attestation_failed",
            e2ee=chat_form(response_model="other"),
        )
    )


@pytest.mark.parametrize(
    "over,form,match",
    [
        ({}, {"aead": "maybe"}, "aead"),
        ({}, {"aead": None}, "ciphertext is named exactly"),
        ({}, {"ciphertext_sha256": None}, "ciphertext is named exactly"),
        ({}, {"ciphertext_bytes": None}, "ciphertext is named exactly"),
        ({}, {"response_model": None}, "completed E2EE call"),
        (
            {"status": "failed", "error_code": "x"},
            {"aead": "failed"},
            "read only from a decrypted reply",
        ),
        ({}, {"aead": "failed", "response_model": None}, "is a failed call"),
        (
            {"status": "failed", "error_code": "x"},
            {"aead": "failed", "response_model": None},
            "response is the blob",
        ),
        (
            {"http_status": 502, "status": "failed", "error_code": "x"},
            {},
            "only a received 200",
        ),
        ({}, {"response_model": "m" * 257}, "response_model"),
    ],
)
def test_the_chat_form_rules(over, form, match):
    refused(outcome(**over, e2ee=chat_form(**form)), match)


def test_the_evidence_form():
    ss.validate_runner_record(
        outcome(usage=None, e2ee={"instances": [instance_verdict()]})
    )
    ss.validate_runner_record(outcome(usage=None, e2ee={"instances": []}))
    refused(
        outcome(status="failed", usage=None, error_code="x", e2ee={"instances": []}),
        "completed call",
    )
    refused(
        outcome(
            usage=None, e2ee={"instances": [instance_verdict(), instance_verdict()]}
        ),
        "names an instance twice",
    )
    refused(
        outcome(usage=None, e2ee={"instances": [instance_verdict()] * 17}),
        "at most 16",
    )
    refused(outcome(usage=None, e2ee={"instances": [], "extra": 1}))


@pytest.mark.parametrize(
    "checks,verdict",
    [
        ({}, "pass"),
        ({"I3": "unproven"}, "unavailable"),
        ({"I7": "unproven", "I1": "fail"}, "fail"),
        ({"I5": "fail"}, "fail"),
    ],
)
def test_a_verdict_follows_its_checks(checks, verdict):
    value = instance_verdict(
        checks={**dict.fromkeys(ss.INSTANCE_CHECKS, "pass"), **checks}, verdict=verdict
    )
    ss.validate_runner_record(outcome(usage=None, e2ee={"instances": [value]}))
    for other in set(ss.INSTANCE_VERDICTS) - {verdict}:
        value = {**value, "verdict": other}
        refused(outcome(usage=None, e2ee={"instances": [value]}), "verdict is")


@pytest.mark.parametrize(
    "field",
    [
        "quote_sha256",
        "tcb_status",
        "collateral",
        "collateral_sha256",
        "measurements_call_id",
        "measurement",
        "gpu_count",
        "gpu",
        "gpu_call_id",
        "gpu_keys_call_id",
    ],
)
def test_a_passing_verdict_names_what_j13_rechecks(field):
    refused(
        outcome(usage=None, e2ee={"instances": [instance_verdict(**{field: None})]}),
        "passing verdict",
    )
    failing = instance_verdict(
        **{field: None},
        verdict="fail",
        checks={**dict.fromkeys(ss.INSTANCE_CHECKS, "pass"), "I3": "fail"},
    )
    ss.validate_runner_record(outcome(usage=None, e2ee={"instances": [failing]}))


def test_a_passing_verdict_names_collateral_calls_gpus_and_a_token_key():
    for over in (
        {"collateral_call_ids": []},
        {"gpu_count": 0},
        {"gpu": {**instance_verdict()["gpu"], "token_kid": None}},
    ):
        refused(
            outcome(usage=None, e2ee={"instances": [instance_verdict(**over)]}),
            "passing verdict",
        )


@pytest.mark.parametrize(
    "gpu,match",
    [
        ({"verifier": "sandbox-api"}, "verifier is nras"),
        ({"mode": "from-evidence"}, "gpu.mode"),
        ({"expected_gpu_count": None}, "expected_gpu_count is set"),
        (
            {"mode": "nvle", "expected_gpu_count": None},
            "expected_gpu_count is set in mode nvle",
        ),
        ({"expected_gpu_count": 0}, "expected_gpu_count"),
        ({"switch_evidence": "unknown"}, "switch_evidence"),
        ({"policy_sha256": "x"}, "policy_sha256"),
        ({"claims_version": 3}, "claims_version"),
    ],
)
def test_the_gpu_verdict_form(gpu, match):
    value = instance_verdict(gpu={**instance_verdict()["gpu"], **gpu})
    refused(outcome(usage=None, e2ee={"instances": [value]}), match)
    ss.validate_runner_record(
        outcome(
            usage=None,
            e2ee={
                "instances": [
                    instance_verdict(
                        gpu={
                            **instance_verdict()["gpu"],
                            "mode": "none",
                            "expected_gpu_count": None,
                        }
                    )
                ]
            },
        )
    )
    # The Blackwell rule's verdict carries the row's count like the Hopper one.
    ss.validate_runner_record(
        outcome(
            usage=None,
            e2ee={
                "instances": [
                    instance_verdict(gpu={**instance_verdict()["gpu"], "mode": "nvle"})
                ]
            },
        )
    )


@pytest.mark.parametrize(
    "over,match",
    [
        ({"instance_id": "not an id"}, "instance_id"),
        ({"e2e_pubkey_sha256": None}, "e2e_pubkey_sha256"),
        ({"listing_call_id": None}, "listing_call_id"),
        ({"collateral_call_ids": ["m-1", "m-1"]}, "distinct call ids"),
        ({"collateral_call_ids": ["m"] * 17}, "distinct call ids"),
        ({"collateral": {"tcb_info": {}}}, "collateral"),
        ({"measurement": {"name": "x", "version": "1"}}, "measurement"),
        ({"tcb_status": "x" * 65}, "tcb_status"),
        ({"detail": "d" * 2001}, "detail"),
        ({"checks": {"I1": "pass"}}, "checks"),
        (
            {"checks": {**dict.fromkeys(ss.INSTANCE_CHECKS, "pass"), "I8": "pass"}},
            "checks",
        ),
    ],
)
def test_the_verdict_fields(over, match):
    refused(outcome(usage=None, e2ee={"instances": [instance_verdict(**over)]}), match)


def test_an_outcome_e2ee_takes_one_of_two_forms():
    refused(outcome(e2ee={"aead": "ok"}))
    refused(outcome(e2ee=[]), "is an object")


# --- run_limits ------------------------------------------------------------------------------------


def test_model_attestation():
    named = {
        "required": True,
        "measurements_call_id": "m-0002",
        "measurements_sha256": H,
        "measurements_bytes": 70791,
    }
    ss.validate_runner_record(limits(model_attestation=named))
    ss.validate_runner_record(
        limits(
            model_attestation={
                "required": True,
                "measurements_call_id": None,
                "measurements_sha256": None,
                "measurements_bytes": None,
            }
        )
    )
    refused(limits(model_attestation={**named, "required": False}), "required is true")
    refused(
        limits(model_attestation={**named, "measurements_bytes": None}), "set together"
    )
    refused(
        limits(model_attestation={**named, "measurements_sha256": None}), "set together"
    )
    refused(limits(model_attestation={**named, "via": "direct"}))
    refused(
        limits(model_attestation={**named, "measurements_call_id": ""}),
        "measurements_call_id",
    )


# --- the readers -----------------------------------------------------------------------------------


def test_the_evidence_nonce_is_the_designed_derivation():
    session = hashlib.sha256(b"a runner session").hexdigest()
    expected = hashlib.sha256(
        b"chutes-sandbox-model-evidence-v1\x00"
        + bytes.fromhex(session)
        + b"\x00"
        + m.CHUTE_ID.encode()
    ).hexdigest()
    assert ss.model_evidence_nonce(session, m.CHUTE_ID) == expected
    assert ss.model_evidence_nonce(session, m.INSTANCE_IDS[0]) != expected
    with pytest.raises(ss.SessionError):
        ss.model_evidence_nonce(session.upper(), m.CHUTE_ID)
    with pytest.raises(ss.SessionError):
        ss.model_evidence_nonce(session, "../chutes")


def test_the_key_binding_hashes_the_text():
    key = m.mlkem_key("binding")
    assert (
        ss.model_key_binding("ab" * 32, key)
        == hashlib.sha256(("ab" * 32 + key).encode()).digest()
    )
    with pytest.raises(ss.SessionError):
        ss.model_key_binding("ab" * 32, "kéy")


def test_the_fixed_urls_and_hosts():
    assert ss.E2EE_INVOKE_URL == "https://api.chutes.ai/e2e/invoke"
    assert ss.MEASUREMENTS_URL == "https://api.chutes.ai/servers/tee/measurements"
    assert ss.NRAS_ATTEST_URL == "https://nras.attestation.nvidia.com/v4/attest/gpu"
    assert (
        ss.NRAS_JWKS_URL == "https://nras.attestation.nvidia.com/.well-known/jwks.json"
    )
    assert (
        ss.chute_evidence_url("c1", "ab")
        == "https://api.chutes.ai/chutes/c1/evidence?nonce=ab"
    )
    assert (
        ss.instance_evidence_url("i1", "ab")
        == "https://api.chutes.ai/instances/i1/evidence?nonce=ab"
    )
    assert ss.e2e_instances_url("c1") == "https://api.chutes.ai/e2e/instances/c1"
    # Every host a Chutes run's calls reach is in its runner plan (S1), and none is another's.
    hosts = {host for group in ss.ATTESTATION_HOSTS.values() for host in group}
    hosts |= {ss.CHUTES_E2EE_HOST, ss.PROVIDER_HOSTS["chutes"]}
    assert hosts == set(ss.RUNNER_PLAN_HOSTS["chutes"])


@pytest.mark.parametrize(
    "purpose,url,e2ee_,provider,ok",
    [
        ("models", "https://llm.chutes.ai/v1/models", False, "chutes", True),
        ("models", "https://api.chutes.ai/v1/models", False, "chutes", False),
        ("models", "https://openrouter.ai/api/v1/models", False, "openrouter", True),
        ("chat", "https://llm.chutes.ai/v1/chat/completions", False, "chutes", True),
        ("chat", "https://api.chutes.ai/e2e/invoke", False, "chutes", False),
        ("chat", "https://api.chutes.ai/e2e/invoke", True, "chutes", True),
        ("chat", "https://llm.chutes.ai/v1/chat/completions", True, "chutes", False),
        ("chat", "https://api.chutes.ai/e2e/invoke", True, "openrouter", False),
        (
            "measurements",
            "https://api.chutes.ai/servers/tee/measurements",
            False,
            "chutes",
            True,
        ),
        (
            "measurements",
            "https://llm.chutes.ai/servers/tee/measurements",
            False,
            "chutes",
            False,
        ),
        (
            "evidence",
            "https://api.chutes.ai/chutes/c/evidence?nonce=1",
            True,
            "chutes",
            True,
        ),
        (
            "e2e_instances",
            "https://api.chutes.ai/e2e/instances/c",
            True,
            "chutes",
            True,
        ),
        (
            "collateral",
            "https://api.trustedservices.intel.com/tdx/certification/v4/tcb",
            False,
            "chutes",
            True,
        ),
        (
            "collateral",
            "https://certificates.trustedservices.intel.com/IntelSGXRootCA.der",
            False,
            "chutes",
            True,
        ),
        ("collateral", "https://api.chutes.ai/collateral", False, "chutes", False),
        (
            "gpu_verdict",
            "https://nras.attestation.nvidia.com/v4/attest/gpu",
            True,
            "chutes",
            True,
        ),
        ("gpu_verdict", "https://api.chutes.ai/v4/attest/gpu", True, "chutes", False),
        (
            "gpu_keys",
            "https://nras.attestation.nvidia.com/.well-known/jwks.json",
            False,
            "chutes",
            True,
        ),
        (
            "gpu_keys",
            "https://nras.attestation.nvidia.com/.well-known/jwks.json",
            False,
            "openrouter",
            False,
        ),
        ("chat", "http://llm.chutes.ai/v1/chat/completions", False, "chutes", False),
        ("chat", "https://llm.chutes.ai/v1/chat/completions", False, None, False),
    ],
)
def test_j6_host_per_purpose(purpose, url, e2ee_, provider, ok):
    data = {"purpose": purpose, "url": url}
    if e2ee_:
        data["e2ee"] = {}
    assert ss.model_call_host_ok(data, provider) is ok


@pytest.mark.parametrize(
    "entry,model,required,chute",
    [
        ({}, m.MODEL, True, m.CHUTE_ID),
        ({"confidential_compute": False}, m.PLAIN_MODEL, False, m.CHUTE_ID),
        ({"confidential_compute": True}, m.PLAIN_MODEL, True, m.CHUTE_ID),
        ({"confidential_compute": None}, m.PLAIN_MODEL, False, m.CHUTE_ID),
        ({"confidential_compute": None}, m.MODEL, True, m.CHUTE_ID),
        ({"confidential_compute": False}, m.MODEL, None, None),
        ({"confidential_compute": "yes"}, m.MODEL, None, None),
        ({"chute_id": "not a chute id"}, m.MODEL, None, None),
        ({"chute_id": None}, m.MODEL, True, None),
    ],
)
def test_the_tee_decision(entry, model, required, chute):
    decision = ss.model_attestation_decision(m.model_list(model, **entry), model)
    assert (decision["required"], decision["chute_id"]) == (required, chute)


def test_the_tee_decision_without_an_entry():
    body = m.compact({"data": [{"id": "other", "confidential_compute": True}]})
    assert ss.model_attestation_decision(body, m.MODEL)["required"] is True
    assert ss.model_attestation_decision(body, m.PLAIN_MODEL)["required"] is None
    two = m.compact({"data": [{"id": m.MODEL}, {"id": m.MODEL}]})
    assert ss.model_attestation_decision(two, m.MODEL)["required"] is None
    for bad in (
        b"{",
        b'{"data": {}}',
        b'{"data": [], "data": []}',
        b"[1]",
        "{}".encode("utf-16"),
    ):
        assert ss.model_attestation_decision(bad, m.MODEL)["required"] is None


def test_the_listing_reader():
    key = m.mlkem_key("listing")
    body = m.compact(
        {"instances": [{"instance_id": "i-1", "e2e_pubkey": key, "nonces": []}]}
    )
    assert ss.parse_model_listing(body) == {"i-1": key}
    raw = base64.b64decode(key)
    for instances in (
        [
            {"instance_id": "i-1", "e2e_pubkey": key},
            {"instance_id": "i-1", "e2e_pubkey": key},
        ],
        [{"instance_id": "i 1", "e2e_pubkey": key}],
        [{"instance_id": "i-1", "e2e_pubkey": m.b64(raw[:-1])}],
        [{"instance_id": "i-1", "e2e_pubkey": key.rstrip("=") + "A"}],
        [{"instance_id": "i-1", "e2e_pubkey": key[:-4] + "!!!="}],
        [{"instance_id": "i-1", "e2e_pubkey": 7}],
        ["i-1"],
    ):
        with pytest.raises(ss.SessionError):
            ss.parse_model_listing(m.compact({"instances": instances}))
    with pytest.raises(ss.SessionError):
        ss.parse_model_listing(m.compact({"instance": []}))


@pytest.mark.parametrize("version", [4, 5])
def test_the_quote_reader(version):
    mrtd, rtmrs = m.registers("quote")
    quote = m.tdx_quote(b"\x07" * 64, mrtd, rtmrs, version=version)
    fields = ss.tdx_quote_fields(quote)
    assert fields == {
        "version": version,
        "mrtd": mrtd.hex().upper(),
        "rtmrs": tuple(value.hex().upper() for value in rtmrs),
        "report_data": b"\x07" * 64,
    }


def test_the_quote_reader_refuses_what_is_not_a_td_quote():
    mrtd, rtmrs = m.registers("quote")
    quote = bytearray(m.tdx_quote(b"\x07" * 64, mrtd, rtmrs))
    for edit, match in (
        (
            lambda q: q.__setitem__(slice(4, 8), (0).to_bytes(4, "little")),
            "not a TDX quote",
        ),
        (lambda q: q.__setitem__(slice(0, 2), (3).to_bytes(2, "little")), "version 3"),
        (
            lambda q: q.__setitem__(slice(2, 4), (7).to_bytes(2, "little")),
            "attestation key type",
        ),
        (lambda q: q.__delitem__(slice(600, None)), "truncated"),
        (
            lambda q: q.__setitem__(slice(632, 636), (0).to_bytes(4, "little")),
            "signature section",
        ),
        (
            lambda q: q.__setitem__(slice(632, 636), (65).to_bytes(4, "little")),
            "signature section",
        ),
    ):
        copy_ = bytearray(quote)
        edit(copy_)
        with pytest.raises(ss.SessionError, match=match):
            ss.tdx_quote_fields(bytes(copy_))
    v5 = bytearray(m.tdx_quote(b"\x07" * 64, mrtd, rtmrs, version=5))
    v5[48:50] = (1).to_bytes(2, "little")
    with pytest.raises(ss.SessionError, match="not a TD report"):
        ss.tdx_quote_fields(bytes(v5))
    with pytest.raises(ss.SessionError):
        ss.tdx_quote_fields(b"short")


def test_the_measurement_list_reader():
    tee, other = m.measurement_row("tee-row"), m.measurement_row(
        "other-row", name="other"
    )
    rows = ss.parse_measurement_rows(m.compact([other, tee]))
    assert [row["name"] for row in rows] == ["other", tee["name"]]
    mrtd, rtmrs = m.registers("tee-row")
    quote = {"mrtd": mrtd.hex().upper(), "rtmrs": tuple(r.hex().upper() for r in rtmrs)}
    assert ss.matching_measurement(rows, quote)["name"] == tee["name"]
    assert ss.matching_measurement(rows, {**quote, "mrtd": "00" * 48}) is None
    # Lower-case hex in the list is the same measurement.
    lower = {**tee, "mrtd": tee["mrtd"].lower()}
    assert (
        ss.matching_measurement(ss.parse_measurement_rows(m.compact([lower])), quote)
        is not None
    )
    for bad in (
        [],
        {"rows": [tee]},
        [{**tee, "mrtd": "00"}],
        [{**tee, "runtime_rtmrs": {"RTMR0": tee["mrtd"]}}],
        [{**tee, "runtime_rtmrs": {**tee["runtime_rtmrs"], "rtmr0": tee["mrtd"]}}],
        [{**tee, "gpu_count": True}],
        [{**tee, "expected_gpus": "h200"}],
        [{**tee, "fingerprint": 1}],
        [{**tee, "name": None}],
        [tee, "row"],
    ):
        with pytest.raises(ss.SessionError):
            ss.parse_measurement_rows(m.compact(bad))


def test_the_gpu_report_mode_reader():
    nonce = b"\x09" * 32
    assert ss.gpu_report_mode(m.gpu_report(nonce)) == {
        "feature_flag": 2,
        "opaque_data_version": 1,
        "protected_pcie_status": 0xAA,
    }
    assert (
        ss.gpu_report_mode(m.gpu_report(nonce, flag=0, status=b""))[
            "protected_pcie_status"
        ]
        == 0
    )
    # A Blackwell multi-GPU passthrough report (the GPU probe's B300s): MPT, no status TLV.
    assert ss.gpu_report_mode(m.gpu_report(nonce, flag=1, status=None)) == {
        "feature_flag": ss.FEATURE_FLAG_MPT,
        "opaque_data_version": 1,
        "protected_pcie_status": None,
    }
    report = m.gpu_report(nonce)
    # Bytes after the opaque block are the signature's (as nv-attest's parser reads them).
    assert ss.gpu_report_mode(report + m.tlv(36, b"\x01")) == ss.gpu_report_mode(report)
    for bad in (
        report[:37],
        report[:40],
        report[: 37 + 8 + 24 + 32 + 2 + 10],
    ):
        with pytest.raises(ss.SessionError):
            ss.gpu_report_mode(bad)
    twice = bytearray(report)
    # A second FEATURE_FLAG inside the opaque block is refused.
    head = 37 + 8 + 24 + 32
    length = int.from_bytes(twice[head : head + 2], "little")
    extra = m.tlv(36, b"\x01")
    twice[head : head + 2] = (length + len(extra)).to_bytes(2, "little")
    twice[head + 2 + length : head + 2 + length] = extra
    with pytest.raises(ss.SessionError, match="occurs twice"):
        ss.gpu_report_mode(bytes(twice))


def test_the_collateral_body_round_trip():
    raw = ss.collateral_response(
        url=m.INTEL_TCB_URL,
        http_status=200,
        issuer_chain_header="TCB-Info-Issuer-Chain",
        issuer_chain="-----BEGIN%20CERTIFICATE-----",
        body=b"\x00\x01binary",
    )
    document = ss.parse_collateral_response(raw)
    assert (
        document["body"] == b"\x00\x01binary"
        and document["schema"] == ss.COLLATERAL_RESPONSE_SCHEMA
    )
    assert raw == ss.canonical(json.loads(raw))
    root = ss.collateral_response(
        url=m.INTEL_ROOT_CRL_URL,
        http_status=200,
        issuer_chain_header=None,
        issuer_chain=None,
        body=b"crl",
    )
    assert ss.parse_collateral_response(root)["issuer_chain"] is None


@pytest.mark.parametrize(
    "over,match",
    [
        ({"url": "https://api.chutes.ai/collateral"}, "Intel PCS"),
        ({"issuer_chain": None}, "or neither"),
        ({"issuer_chain_header": "X-Other"}, "or neither"),
        ({"issuer_chain": "é"}, "ASCII"),
        ({"body": "!!"}, "base64"),
        ({"http_status": 99}, "http_status"),
        ({"schema": "other"}, "schema"),
    ],
)
def test_the_collateral_body_is_refused(over, match):
    document = json.loads(
        ss.collateral_response(
            url=m.INTEL_TCB_URL,
            http_status=200,
            issuer_chain_header="TCB-Info-Issuer-Chain",
            issuer_chain="c",
            body=b"x",
        )
    )
    document.update(over)
    with pytest.raises(ss.SessionError, match=match):
        ss.parse_collateral_response(ss.canonical(document))


def test_the_collateral_body_is_one_canonical_form():
    raw = ss.collateral_response(
        url=m.INTEL_ROOT_CRL_URL,
        http_status=200,
        issuer_chain_header=None,
        issuer_chain=None,
        body=b"x",
    )
    with pytest.raises(ss.SessionError, match="canonical"):
        ss.parse_collateral_response(json.dumps(json.loads(raw), indent=1).encode())
    big = m.b64(b"\x00" * (ss.MAX_COLLATERAL_BODY_BYTES + 1))
    document = {**json.loads(raw), "body": big}
    with pytest.raises(ss.SessionError, match="1 MiB"):
        ss.parse_collateral_response(ss.canonical(document))


# --- NVIDIA's tokens -------------------------------------------------------------------------------


NOW = m.ISSUED + 60


def token_claims(**over) -> dict:
    claims = {
        "iss": ss.NRAS_ISSUER,
        "iat": m.ISSUED,
        "exp": m.ISSUED + 3600,
        "eat_nonce": "ab" * 32,
    }
    claims.update(over)
    return claims


def test_a_token_verifies_up_to_the_pinned_anchor():
    nras = m.test_nras()
    token = nras.token(token_claims())
    found = ss.verify_nras_token(token, nras.jwks(), now=NOW, anchors=[nras.anchor])
    assert found["kid"] == m.NRAS_KID and found["claims"]["eat_nonce"] == "ab" * 32
    assert found["anchor_sha256"] == nras.anchor


def test_the_default_anchors_are_nvidias():
    nras = m.test_nras()
    with pytest.raises(ss.SessionError, match="no pinned anchor"):
        ss.verify_nras_token(nras.token(token_claims()), nras.jwks(), now=NOW)
    assert ss.NRAS_X5C_ANCHOR_SHA256S == (
        "2df8907cf4d6c277b855d407ec178a649930a8e73f7294e8fce66e6ee27c5175",
        "38e3daf3cdbd5243bb15dd7993edcdd83a7238cb6745b980f8f3bf0a31a0d343",
    )
    with pytest.raises(ss.SessionError, match="no NRAS anchor"):
        ss.verify_nras_token(
            nras.token(token_claims()), nras.jwks(), now=NOW, anchors=[]
        )


def _tampered(token: str, part: int, edit) -> str:
    parts = token.split(".")
    parts[part] = edit(parts[part])
    return ".".join(parts)


def test_a_token_is_refused():
    nras = m.test_nras()
    jwks, anchors = nras.jwks(), [nras.anchor]
    token = nras.token(token_claims())
    claims = m.b64url(m.compact(token_claims(eat_nonce="cd" * 32)))
    cases = [
        (_tampered(token, 1, lambda _: claims), "does not verify"),
        (
            _tampered(token, 2, lambda s: s[:-2] + ("AA" if s[-2:] != "AA" else "BA")),
            "does not verify",
        ),
        (_tampered(token, 2, lambda s: s[:-4]), "96 bytes"),
        (nras.token(token_claims(), kid="unknown"), "exactly once"),
        (nras.token(token_claims(), alg="ES256"), "signed ES384"),
        (nras.token(token_claims(), key=m.p384("another key")), "does not verify"),
        (nras.token(token_claims(exp=NOW)), "expired"),
        (nras.token(token_claims(iat="1")), "integers"),
        (
            nras.token(
                token_claims(iat=m.epoch(datetime(2025, 6, 1, tzinfo=timezone.utc)))
            ),
            "not valid at the token's iat",
        ),
        ("a.b", "compact JWS"),
        ("!!.b.c", "base64url"),
    ]
    for value, match in cases:
        with pytest.raises(ss.SessionError, match=match):
            ss.verify_nras_token(value, jwks, now=NOW, anchors=anchors)
    with pytest.raises(ss.SessionError, match="exactly once"):
        ss.verify_nras_token(
            token, {"keys": [nras.jwk(), nras.jwk()]}, now=NOW, anchors=anchors
        )
    with pytest.raises(ss.SessionError, match="JSON key set"):
        ss.verify_nras_token(token, {"keys": {}}, now=NOW, anchors=anchors)


def test_a_key_chain_is_refused():
    nras = m.test_nras()
    token = nras.token(token_claims())
    leaf, inter = m.der(nras.leaf), m.der(nras.intermediate)
    other = m.Nras("another pki")
    for chain, anchors, match in (
        ([m.b64(leaf)], [nras.anchor], "no pinned anchor"),
        (
            [m.b64(leaf), m.b64(m.der(other.intermediate))],
            [nras.anchor, other.anchor],
            "not issued by",
        ),
        ([m.b64(leaf), m.b64(inter)], [other.anchor], "no pinned anchor"),
        ([m.b64(leaf), "!!"], [nras.anchor], "not a DER certificate"),
        ([], [nras.anchor], "x5c of 1-8"),
        ([m.b64(leaf)] * 9, [nras.anchor], "x5c of 1-8"),
    ):
        with pytest.raises(ss.SessionError, match=match):
            ss.verify_nras_token(
                token, {"keys": [nras.jwk(chain=chain)]}, now=NOW, anchors=anchors
            )


@pytest.mark.parametrize(
    "options,match",
    [
        ({"usage": "ca"}, "may sign"),
    ],
)
def test_a_signing_certificate_that_may_not_sign_is_refused(options, match):
    nras = m.Nras("restricted leaf", leaf_options=options)
    with pytest.raises(ss.SessionError, match=match):
        ss.verify_nras_token(
            nras.token(token_claims()), nras.jwks(), now=NOW, anchors=[nras.anchor]
        )


def test_an_issuer_that_is_not_a_ca_is_refused():
    nras = m.test_nras()
    # A leaf "issued" by another leaf: the issuer is not a CA.
    fake = m.certificate(
        "fake leaf",
        nras.leaf_key,
        "Test Attestation Service GPU",
        nras.leaf_key,
        ca=False,
    )
    chain = [m.b64(m.der(fake)), m.b64(m.der(nras.leaf))]
    with pytest.raises(ss.SessionError):
        ss.verify_nras_token(
            nras.token(token_claims()),
            {"keys": [nras.jwk(chain=chain)]},
            now=NOW,
            anchors=[m.sha(m.der(nras.leaf))],
        )


def test_a_path_length_constraint_holds():
    nras = m.test_nras()
    # leaf <- intermediate (path length 0) <- root: the intermediate issues only the leaf.
    chain = [
        m.b64(m.der(nras.leaf)),
        m.b64(m.der(nras.intermediate)),
        m.b64(m.der(nras.root)),
    ]
    ss.verify_nras_token(
        nras.token(token_claims()),
        {"keys": [nras.jwk(chain=chain)]},
        now=NOW,
        anchors=[m.sha(m.der(nras.root))],
    )
    sub_key = m.p384("sub ca")
    sub = m.certificate(
        "Sub CA",
        sub_key,
        "Test Attestation GPU Intermediate",
        nras.inter_key,
        ca=True,
        usage="ca",
    )
    leaf = m.certificate(
        "Leaf under sub", nras.leaf_key, "Sub CA", sub_key, ca=False, usage="sign"
    )
    deep = [m.b64(m.der(leaf)), m.b64(m.der(sub)), m.b64(m.der(nras.intermediate))]
    with pytest.raises(ss.SessionError, match="path length"):
        ss.verify_nras_token(
            nras.token(token_claims()),
            {"keys": [nras.jwk(chain=deep)]},
            now=NOW,
            anchors=[nras.anchor],
        )


def test_a_p256_signing_key_is_refused():
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec

    nras = m.test_nras()
    key = ec.derive_private_key(12345, ec.SECP256R1())
    leaf = m.certificate(
        "P-256 leaf",
        key,
        "Test Attestation GPU Intermediate",
        nras.inter_key,
        ca=False,
        usage="sign",
    )
    chain = [m.b64(m.der(leaf)), m.b64(m.der(nras.intermediate))]
    head = m.b64url(m.compact({"kid": m.NRAS_KID, "alg": "ES384"}))
    body = m.b64url(m.compact(token_claims()))
    key.sign(f"{head}.{body}".encode(), ec.ECDSA(hashes.SHA384()))
    token = f"{head}.{body}.{m.b64url(bytes(96))}"
    with pytest.raises(ss.SessionError, match="P-384"):
        ss.verify_nras_token(
            token, {"keys": [nras.jwk(chain=chain)]}, now=NOW, anchors=[nras.anchor]
        )


def _malformed(subject, key, issuer_name, issuer_key, oid):
    """A certificate whose ``oid`` extension does not parse (``cryptography`` reads extensions
    only on access)."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    from cryptography.x509.oid import NameOID

    def name(text):
        return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, text)])

    return (
        x509.CertificateBuilder()
        .subject_name(name(subject))
        .issuer_name(name(issuer_name))
        .public_key(key.public_key())
        .serial_number(7)
        .not_valid_before(datetime(2026, 1, 1, tzinfo=timezone.utc))
        .not_valid_after(datetime(2030, 1, 1, tzinfo=timezone.utc))
        .add_extension(x509.UnrecognizedExtension(oid, b"\x05\x05\x05"), critical=False)
        .sign(issuer_key, hashes.SHA384())
    )


def test_a_certificate_with_malformed_extensions_is_refused():
    """An x5c certificate whose extensions do not parse is a SessionError (J13 then fails I7), never
    a bare ValueError out of the evaluator."""
    from cryptography.x509.oid import ExtensionOID

    nras = m.test_nras()
    token = nras.token(token_claims())
    inter = _malformed(
        "Test Attestation GPU Intermediate",
        nras.inter_key,
        "Test Attestation CA",
        nras.root_key,
        ExtensionOID.BASIC_CONSTRAINTS,
    )
    chain = [m.b64(m.der(nras.leaf)), m.b64(m.der(inter))]
    with pytest.raises(ss.SessionError, match="malformed extensions"):
        ss.verify_nras_token(
            token,
            {"keys": [nras.jwk(chain=chain)]},
            now=NOW,
            anchors=[m.sha(m.der(inter))],
        )
    leaf = _malformed(
        "Test Attestation Service GPU",
        nras.leaf_key,
        "Test Attestation GPU Intermediate",
        nras.inter_key,
        ExtensionOID.KEY_USAGE,
    )
    chain = [m.b64(m.der(leaf)), m.b64(m.der(nras.intermediate))]
    with pytest.raises(ss.SessionError, match="malformed extensions"):
        ss.verify_nras_token(
            token, {"keys": [nras.jwk(chain=chain)]}, now=NOW, anchors=[nras.anchor]
        )


@pytest.mark.parametrize("kind", ["duplicate", "x400"])
def test_a_certificate_naming_an_extension_twice_or_an_x400_name_is_refused(kind):
    """In the owner module: ``cryptography`` raises DuplicateExtension and
    UnsupportedGeneralNameType outside ValueError when a key's x5c certificate's extensions are
    read. The token reader refuses such a key set with a SessionError, for the issuer (the
    pinned intermediate) and for the signing certificate alike; every signature of the chain
    verifies, so the extensions are the only fault."""
    from cryptography import x509

    refusal = {
        "duplicate": x509.DuplicateExtension,
        "x400": x509.UnsupportedGeneralNameType,
    }[kind]
    assert not issubclass(refusal, ValueError)
    nras = m.test_nras()
    token = nras.token(token_claims())
    inter = m.unreadable_certificate(
        kind,
        "Test Attestation GPU Intermediate",
        nras.inter_key,
        "Test Attestation CA",
        nras.root_key,
    )
    certificate = x509.load_der_x509_certificate(inter)
    certificate.verify_directly_issued_by(nras.root)
    with pytest.raises(refusal):
        certificate.extensions
    chain = [m.b64(m.der(nras.leaf)), m.b64(inter)]
    with pytest.raises(ss.SessionError, match=r"x5c\[1\] .* has malformed extensions"):
        ss.verify_nras_token(
            token, {"keys": [nras.jwk(chain=chain)]}, now=NOW, anchors=[m.sha(inter)]
        )
    leaf = m.unreadable_certificate(
        kind,
        "Test Attestation Service GPU",
        nras.leaf_key,
        "Test Attestation GPU Intermediate",
        nras.inter_key,
    )
    certificate = x509.load_der_x509_certificate(leaf)
    certificate.verify_directly_issued_by(nras.intermediate)
    with pytest.raises(refusal):
        certificate.extensions
    chain = [m.b64(leaf), m.b64(m.der(nras.intermediate))]
    with pytest.raises(
        ss.SessionError, match="signing certificate .* has malformed extensions"
    ):
        ss.verify_nras_token(
            token, {"keys": [nras.jwk(chain=chain)]}, now=NOW, anchors=[nras.anchor]
        )


def test_sl02_codes_hold_model_attestation_unavailable():
    """The sandbox-api's ``model_attestation_unavailable`` (503: the create of a Chutes TEE model
    run while the stack signs run spec v2) is in the shared SL-02 table, so an envelope of it is
    grammatical at 503 only."""
    assert ss.SL02_CODES["model_attestation_unavailable"] == 503

    def body(code):
        return json.dumps(
            {
                "error_code": code,
                "message": code,
                "retryable": False,
                "request_id": "r-1",
            }
        ).encode()

    answer = ss.classify_answer("create", 503, body("model_attestation_unavailable"))
    assert answer["status"] == "outcome_unknown"
    assert answer["error"] == {
        "code": "model_attestation_unavailable",
        "disposition": None,
    }
    wrong = ss.classify_answer("create", 400, body("model_attestation_unavailable"))
    assert wrong["status"] == "outcome_unknown"
    assert wrong["error"] is None and wrong["raw"] is not None


def test_the_nras_answer_reader():
    nras = m.test_nras()
    body = m.nras_answer(nras, "ab" * 32, 2)
    overall, detached = ss.parse_nras_answer(body)
    assert sorted(detached) == ["GPU-0", "GPU-1"] and overall.count(".") == 2
    for bad in (
        [["JWT", overall]],
        [["JWS", overall], detached],
        [["JWT", 1], detached],
        [["JWT", overall], {}],
        [["JWT", overall], {"GPU-0": 1}],
        {"JWT": overall},
    ):
        with pytest.raises(ss.SessionError):
            ss.parse_nras_answer(m.compact(bad))


def test_nothing_secret_is_named_by_the_e2ee_fields():
    """The accept names the blob by digest and size; no field can carry the request as encrypted
    (it holds the response key), a secret or derived key, or the program key."""
    assert set(ss.ACCEPT_E2EE_KEYS) == {
        "chute_id",
        "instance_id",
        "e2e_pubkey_sha256",
        "evidence_call_id",
        "nonce",
        "ciphertext_sha256",
        "ciphertext_bytes",
        "e2e_path",
    }
    assert set(ss.CHAT_OUTCOME_E2EE_KEYS) == {
        "aead",
        "ciphertext_sha256",
        "ciphertext_bytes",
        "response_model",
    }
    data = copy.deepcopy(accept("chat", e2ee=e2ee("chat")))
    data["data"]["e2ee"]["e2e_response_pk"] = "x"
    refused(data)
