"""J6 per purpose and J13 over whole runs, with I7's rule by architecture: ``ppcie-per-gpu`` for
Hopper sets (unchanged), ``nvle`` for Blackwell sets (every GPU MPT, the row's count, distinct
certificates), and no rule for any other architecture or a mix.

Each test signs a run spec v3 Chutes model run (``e2ee_material``): the honest prepare (the models
lookup, Chutes' measurement list, the chute's evidence with one verdict per checked instance, the
listing, Intel's collateral, NVIDIA's key set and GPU verdict, run_limits with
``model_attestation``) and end-to-end encrypted chat calls, then edits one thing and reads J13's
row (and J6's). The test NVIDIA PKI's intermediate is pinned in place of NVIDIA's for every test
here (``pinned_test_anchor``). Function-based tests.
"""

from __future__ import annotations

import base64
import json
import os
from pathlib import Path

import pytest
from chutes_sandbox_common import sandbox_session as ss

from . import e2ee_material as m

TRIAL = m.v4.TRIAL_ID
OTHER = m.v4.OTHER_TRIAL_ID
# NVIDIA's pinned anchors, read before any test pins the test PKI's in their place.
NVIDIA_ANCHORS = ss.NRAS_X5C_ANCHOR_SHA256S


@pytest.fixture(autouse=True)
def _pinned(monkeypatch):
    m.pinned_test_anchor(monkeypatch)


def detail(view: dict) -> dict:
    found = ss.model_attestation_detail(view)
    assert found is not None
    return found


def recheck(view: dict, index: int = 0) -> dict:
    return {
        name: item["result"]
        for name, item in detail(view)["instances"][index]["recheck"].items()
    }


def reasons(view: dict) -> str:
    return " | ".join(item["reason"] for item in detail(view)["findings"])


def drop(run: m.Run, *names: str) -> None:
    run.steps = [s for s in run.steps if s.name.rsplit(".", 1)[0] not in names]


def rd0(run: m.E2eeRun, index: int = 0) -> str:
    document = run.documents[run.instances[index].instance_id]
    return ss.tdx_quote_fields(base64.b64decode(document["quote"]))["report_data"][
        :32
    ].hex()


# --- the honest run ---------------------------------------------------------------------------------


def test_an_honest_e2ee_run_passes_j13_and_j6():
    run = m.E2eeRun("honest", chats=2)
    view = run.view()
    assert m.j13(view) == [("pass", TRIAL)]
    assert m.rows(view, "J6") == [("pass", TRIAL)]
    found = detail(view)
    assert found["required"] is True and found["chute_id"] == m.CHUTE_ID
    assert found["findings"] == [] and found["run"] == "pass"
    (instance,) = found["instances"]
    assert instance["verdict"] == "pass" and instance["result"] == "pass"
    assert set(instance["recheck"]) == {
        "I1",
        "I2",
        "I4",
        "I5",
        "I6",
        "I7",
        "collateral",
    }
    assert all(item["result"] == "pass" for item in instance["recheck"].values())
    assert (
        ss.check_run_bundle(view)["crosscheck"]["rules"] == ss.crosscheck(view)["rules"]
    )


def test_two_trials_and_two_instances():
    run = m.E2eeRun("two", chats=0, instances=2, trials=(TRIAL, OTHER))
    run.chat(TRIAL, 0, instance=run.instances[0])
    run.chat(OTHER, 0, instance=run.instances[1])
    view = run.view()
    assert m.j13(view) == [("pass", TRIAL), ("pass", OTHER)]
    assert [item["result"] for item in detail(view)["instances"]] == ["pass", "pass"]


def test_a_run_without_trials_has_a_run_row():
    view = m.E2eeRun("prepare-only", trials=()).view()
    assert m.j13(view) == [("pass", None)]
    assert m.rows(view, "J6") == [("pass", None)]


def test_a_run_stopped_by_a_failed_attestation_has_a_passing_j13():
    """The runner refused the only instance (I7) and stopped before any trial: J13 has nothing
    inconsistent to report; the run's stop cause says why it ran nothing."""
    run = m.E2eeRun("refused", trials=())
    item = run.evidence_verdict()
    item.update(
        verdict="fail", checks={**item["checks"], "I7": "fail"}, detail="I7: refused"
    )
    assert m.j13(run.view()) == [("pass", None)]


def test_a_failed_chat_attempt_to_a_passed_instance_is_checked_for_its_key_only():
    run = m.E2eeRun("retried", chats=0)
    call = run.accept(
        "chat.retry",
        "chat",
        ss.E2EE_INVOKE_URL,
        b'{"model": "m"}',
        trial=TRIAL,
        reserved=(1, 100),
        e2ee={
            **dict.fromkeys(ss.ACCEPT_E2EE_KEYS),
            "chute_id": m.CHUTE_ID,
            "instance_id": run.instances[0].instance_id,
            "e2e_pubkey_sha256": run.instances[0].key_sha256,
            "evidence_call_id": run.ids["evidence"],
            "nonce": "invocation-nonce-retry",
            "ciphertext_sha256": m.sha(b"blob"),
            "ciphertext_bytes": 2000,
            "e2e_path": ss.E2EE_PATH,
        },
    )
    run.outcome(
        "chat.retry",
        call,
        "chat",
        b'{"detail": "busy"}',
        trial=TRIAL,
        status="failed",
        http_status=429,
        e2ee={
            "aead": None,
            "ciphertext_sha256": None,
            "ciphertext_bytes": None,
            "response_model": None,
        },
    )
    run.chat(TRIAL, 1)
    assert m.j13(run.view()) == [("pass", TRIAL)]


# --- where J13 applies ---------------------------------------------------------------------------------


def test_no_j13_row_for_a_run_spec_v2_an_oracle_run_or_no_spec():
    view = m.E2eeRun("rows").view()
    v8 = {**view, "spec": {**view["spec"], "schema": ss.RUN_SPEC_SCHEMA_V8}}
    v8["spec"].pop("boundary")
    assert m.j13(v8) == [] and ss.model_attestation_detail(v8) is None
    v1 = {**view, "spec": {"schema": ss.RUN_SPEC_SCHEMA}}  # v1 verifies as stored: its id alone
    assert m.j13(v1) == []
    oracle = {**view, "spec": {**view["spec"], "model": None}}
    assert m.j13(oracle) == []
    assert m.j13({**view, "spec": None}) == []
    other = {**view, "spec": {**view["spec"], "schema": "chutes.sandbox-run-spec.v10"}}
    assert [result for result, _ in m.j13(other)] == ["pass"]


def plain_run(
    name: str, *, provider: str, model: str, models_body: bytes, extra=None
) -> m.Run:
    run = m.Run(name, provider=provider, model=model)
    host = ss.PROVIDER_HOSTS[provider]
    base = (
        "https://openrouter.ai/api/v1"
        if provider == "openrouter"
        else f"https://{host}/v1"
    )
    source = run.call(
        "models", "models", f"{base}/models", m.get_request("/v1/models"), models_body
    )
    limits = {
        "max_input_tokens": 1000,
        "max_output_tokens": 16384,
        "source_call_id": source,
    }
    limits.update(extra or {})
    run.step("run_limits", "event", "run_limits", limits)
    call = run.accept(
        "chat",
        "chat",
        f"{base}/chat/completions",
        b'{"model": "x"}',
        trial=TRIAL,
        reserved=(1, 100),
    )
    run.outcome(
        "chat",
        call,
        "chat",
        m.chat_reply(model),
        trial=TRIAL,
        usage={"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2},
    )
    return run


def test_openrouter_is_not_applicable():
    body = m.compact({"data": [{"id": m.MODEL, "context_length": 1000}]})
    view = plain_run(
        "openrouter", provider="openrouter", model=m.MODEL, models_body=body
    ).view()
    assert m.j13(view) == [("not_applicable", TRIAL)]
    assert m.rows(view, "J6") == [("pass", TRIAL)]


def test_a_model_the_list_does_not_mark_tee_is_not_applicable():
    body = m.model_list(m.PLAIN_MODEL, confidential_compute=False, context_length=1000)
    view = plain_run(
        "plain", provider="chutes", model=m.PLAIN_MODEL, models_body=body
    ).view()
    assert m.j13(view) == [("not_applicable", TRIAL)]
    assert m.rows(view, "J6") == [("pass", TRIAL)]


@pytest.mark.parametrize("provider", ["chutes", "openrouter"])
def test_a_model_attestation_where_none_applies_fails(provider):
    body = m.model_list(m.PLAIN_MODEL, confidential_compute=False, context_length=1000)
    extra = {
        "model_attestation": {
            "required": True,
            "measurements_call_id": None,
            "measurements_sha256": None,
            "measurements_bytes": None,
        }
    }
    view = plain_run(
        f"stray-{provider}",
        provider=provider,
        model=m.PLAIN_MODEL,
        models_body=body,
        extra=extra,
    ).view()
    assert m.j13(view) == [("fail", TRIAL)]


def test_an_encrypted_call_for_a_model_the_list_does_not_mark_tee_fails():
    """A model the list does not mark TEE is called in plaintext: attestation calls, encrypted
    calls or a model attestation in such a run are records out of step with the run's decision.
    """
    run = m.E2eeRun("not-tee", model=m.PLAIN_MODEL)
    assert m.j13(run.view()) == [("pass", TRIAL)]
    run.replace_response(
        "models", "models", m.model_list(m.PLAIN_MODEL, confidential_compute=False)
    )
    view = run.view()
    assert m.j13(view) == [("fail", TRIAL)]
    assert detail(view)["required"] is False


# --- plaintext, and an undecided run ---------------------------------------------------------------------


def test_one_plaintext_chat_fails_every_trial():
    run = m.E2eeRun("plaintext", chats=1, trials=(TRIAL, OTHER))
    call = run.accept(
        "chat.plain",
        "chat",
        "https://llm.chutes.ai/v1/chat/completions",
        b'{"model": "x"}',
        trial=OTHER,
        reserved=(1, 100),
    )
    run.outcome(
        "chat.plain",
        call,
        "chat",
        m.chat_reply(),
        trial=OTHER,
        usage={"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2},
    )
    view = run.view()
    assert m.j13(view) == [("fail", TRIAL), ("fail", OTHER)]
    assert "plaintext route" in reasons(view)
    assert m.rows(view, "J6") == [("pass", TRIAL), ("pass", OTHER)]


def test_a_chutes_run_without_a_models_lookup_fails_once_it_has_a_trial():
    run = m.E2eeRun("no-lookup")
    drop(run, "models")
    run.named("run_limits").data["source_call_id"] = None
    view = run.view()
    assert m.j13(view) == [("fail", TRIAL)]
    assert "no completed models call" in reasons(view)


def test_an_undecided_run_before_any_trial():
    run = m.E2eeRun("undecided-open", trials=(), closed=False, prepare=False)
    assert m.j13(run.view()) == [("unproven", None)]
    closed = m.E2eeRun("undecided-closed", trials=(), prepare=False)
    assert m.j13(closed.view()) == [("pass", None)]


def test_an_inconsistent_model_list_fails_a_run_with_a_trial():
    run = m.E2eeRun("inconsistent")
    run.replace_response(
        "models", "models", m.model_list(m.MODEL, confidential_compute=False)
    )
    view = run.view()
    assert m.j13(view) == [("fail", TRIAL)]
    assert "confidential_compute false" in reasons(view)


def test_run_limits_names_the_models_call_of_the_tee_decision():
    """J13's TEE decision and J8's run_limits.source_call_id name the same models call."""
    run = m.E2eeRun("source-other")
    run.named("run_limits").data["source_call_id"] = run.ids["measurements"]
    view = run.view()
    assert m.j13(view) == [("fail", TRIAL)]
    assert "source_call_id is not the models call" in reasons(view)
    assert detail(view)["required"] is True
    unnamed = m.E2eeRun("source-null", trials=())
    unnamed.named("run_limits").data["source_call_id"] = None
    assert m.j13(unnamed.view()) == [("fail", None)]


def test_run_limits_names_the_first_completed_models_call():
    """A second completed lookup that run_limits names instead of the one the decision reads
    fails J13, even when both carry the same list."""
    run = m.E2eeRun("source-second", trials=())
    second = run.call(
        "models2",
        "models",
        "https://llm.chutes.ai/v1/models",
        m.get_request("/v1/models"),
        m.model_list(m.MODEL),
    )
    limits = run.named("run_limits")
    run.steps.remove(limits)
    run.steps.append(limits)
    limits.data["source_call_id"] = second
    view = run.view()
    assert m.j13(view) == [("fail", None)]
    assert "source_call_id is not the models call" in reasons(view)
    limits.data["source_call_id"] = run.ids["models"]
    assert m.j13(run.view()) == [("pass", None)]


def test_a_non_tee_run_whose_run_limits_name_another_call_fails():
    body = m.model_list(m.PLAIN_MODEL, confidential_compute=False, context_length=1000)
    run = plain_run(
        "plain-source", provider="chutes", model=m.PLAIN_MODEL, models_body=body
    )
    assert m.j13(run.view()) == [("not_applicable", TRIAL)]
    run.named("run_limits").data["source_call_id"] = "m-9999"
    view = run.view()
    assert m.j13(view) == [("fail", TRIAL)]
    assert detail(view)["required"] is False


def test_openrouter_run_limits_are_not_read_by_j13():
    body = m.compact({"data": [{"id": m.MODEL, "context_length": 1000}]})
    run = plain_run("or-source", provider="openrouter", model=m.MODEL, models_body=body)
    run.named("run_limits").data["source_call_id"] = None
    assert m.j13(run.view()) == [("not_applicable", TRIAL)]


def test_run_limits_must_name_the_attestation():
    run = m.E2eeRun("no-attestation")
    run.named("run_limits").data.pop("model_attestation")
    assert m.j13(run.view()) == [("fail", TRIAL)]
    missing = m.E2eeRun("no-limits")
    missing.steps = [s for s in missing.steps if s.name != "run_limits"]
    assert m.j13(missing.view()) == [("fail", TRIAL)]


# --- the measurement list -------------------------------------------------------------------------------


def test_the_list_digest_must_be_its_calls():
    run = m.E2eeRun("list-digest")
    run.named("run_limits").data["model_attestation"]["measurements_sha256"] = "00" * 32
    view = run.view()
    assert m.j13(view) == [("fail", TRIAL)] and "another list" in reasons(view)


def test_one_list_per_run():
    run = m.E2eeRun("two-lists")
    run.call(
        "measurements2",
        "measurements",
        ss.MEASUREMENTS_URL,
        m.get_request("/servers/tee/measurements"),
        run.measurements_body,
    )
    view = run.view()
    assert m.j13(view) == [("fail", TRIAL)] and "one list per run" in reasons(view)


def test_the_list_comes_before_the_verdicts():
    run = m.E2eeRun("late-list")
    names = ("measurements.accept", "measurements.conn", "measurements.outcome")
    moved = [s for s in run.steps if s.name in names]
    rest = [s for s in run.steps if s.name not in names]
    at = next(i for i, s in enumerate(rest) if s.name == "evidence.outcome") + 1
    run.steps = rest[:at] + moved + rest[at:]
    view = run.view()
    assert m.j13(view) == [
        ("fail", TRIAL)
    ] and "precedes the measurement list" in reasons(view)


def test_the_list_is_fetched_at_its_fixed_url():
    run = m.E2eeRun("list-url")
    run.named("measurements.accept").data[
        "url"
    ] = "https://llm.chutes.ai/servers/tee/measurements"
    view = run.view()
    assert m.rows(view, "J6") == [("fail", TRIAL)]
    assert m.j13(view) == [("fail", TRIAL)]


def test_a_verdict_names_the_runs_list():
    run = m.E2eeRun("verdict-list")
    run.evidence_verdict()["measurements_call_id"] = "m-9999"
    assert m.j13(run.view()) == [("fail", TRIAL)]


# --- I1-I6 recomputed -------------------------------------------------------------------------------------


def test_i1_the_listing():
    run = m.E2eeRun("i1-listing")
    run.evidence_verdict()["listing_call_id"] = run.ids["measurements"]
    assert recheck(run.view())["I1"] == "fail"
    run = m.E2eeRun("i1-unlisted")
    run.replace_response(
        "listing",
        "e2e_instances",
        m.compact({"instances": [], "nonce_expires_in": 60, "nonce_expires_at": 1}),
    )
    view = run.view()
    assert recheck(view)["I1"] == "fail" and m.j13(view) == [("fail", TRIAL)]


def test_i1_the_key():
    run = m.E2eeRun("i1-key")
    other = m.Instance(m.INSTANCE_IDS[0], "another key")
    run.evidence_verdict()["e2e_pubkey_sha256"] = other.key_sha256
    run.named(f"chat.{TRIAL}.0.accept").data["e2ee"][
        "e2e_pubkey_sha256"
    ] = other.key_sha256
    view = run.view()
    assert recheck(view)["I1"] == "fail" and m.j13(view) == [("fail", TRIAL)]


def test_i1_the_chute():
    run = m.E2eeRun("i1-chute")
    run.replace_response(
        "models",
        "models",
        m.model_list(m.MODEL, chute_id="0c0ffee0-0000-4000-8000-00000000beef"),
    )
    view = run.view()
    assert recheck(view)["I1"] == "fail" and m.j13(view) == [("fail", TRIAL)]


def test_i1_the_entry_of_the_chutes_evidence():
    run = m.E2eeRun("i1-entry")
    run.rewrite_evidence(
        lambda answer: answer["evidence"][0].update(
            instance_id="0c0ffee0-0000-4000-8000-0000000000ff"
        )
    )
    assert recheck(run.view())["I1"] == "fail"


def test_i2_the_derived_nonce():
    run = m.E2eeRun("i2")
    accept = run.named("evidence.accept").data
    accept["e2ee"]["nonce"] = "12" * 32
    accept["url"] = ss.chute_evidence_url(m.CHUTE_ID, "12" * 32)
    view = run.view()
    checks = recheck(view)
    assert checks["I2"] == "fail" and checks["I4"] == "fail"
    assert m.j13(view) == [("fail", TRIAL)]


def test_i2_the_fixed_url():
    run = m.E2eeRun("i2-url")
    run.named("evidence.accept").data["url"] += "&schema=2"
    assert recheck(run.view())["I2"] == "fail"


def test_i4_the_key_binding():
    run = m.E2eeRun("i4")
    other = m.Instance(m.INSTANCE_IDS[0], "i4/other")

    def rebind(answer):
        answer["evidence"][0]["quote"] = other.evidence(run.nonce)["quote"]

    run.rewrite_evidence(rebind)
    run.evidence_verdict()["quote_sha256"] = m.sha(
        base64.b64decode(other.evidence(run.nonce)["quote"])
    )
    checks = recheck(run.view())
    assert checks["I4"] == "fail" and checks["I5"] == "fail"


def test_i4_the_verdict_names_the_quote():
    run = m.E2eeRun("i4-quote")
    run.evidence_verdict()["quote_sha256"] = "00" * 32
    assert recheck(run.view())["I4"] == "fail"


def test_i5_the_certificate_key():
    run = m.E2eeRun("i5")
    other = m.Instance(m.INSTANCE_IDS[0], "i5/other")
    run.rewrite_evidence(
        lambda answer: answer["evidence"][0].update(
            certificate=m.b64(m.der(other.cert))
        )
    )
    checks = recheck(run.view())
    assert checks["I5"] == "fail" and checks["I4"] == "pass"
    run = m.E2eeRun("i5-der")
    run.rewrite_evidence(
        lambda answer: answer["evidence"][0].update(
            certificate=m.b64(b"not a certificate")
        )
    )
    assert recheck(run.view())["I5"] == "fail"


def test_i6_the_row():
    run = m.E2eeRun("i6")
    rows = [run.rows[0]]
    body = m.compact(rows)
    run.replace_response("measurements", "measurements", body)
    attestation = run.named("run_limits").data["model_attestation"]
    attestation["measurements_sha256"], attestation["measurements_bytes"] = m.sha(
        body
    ), len(body)
    checks = recheck(run.view())
    assert checks["I6"] == "fail" and checks["I7"] == "fail"


def test_i6_the_verdict_names_the_first_matching_row():
    run = m.E2eeRun("i6-named")
    run.evidence_verdict()["measurement"] = {
        "name": "8xh100 [other]",
        "version": m.ROW_VERSION,
        "fingerprint": None,
    }
    assert recheck(run.view())["I6"] == "fail"


def test_i6_a_refused_list():
    run = m.E2eeRun("i6-refused")
    body = m.compact([{**run.row, "mrtd": "zz"}])
    run.replace_response("measurements", "measurements", body)
    attestation = run.named("run_limits").data["model_attestation"]
    attestation["measurements_sha256"], attestation["measurements_bytes"] = m.sha(
        body
    ), len(body)
    view = run.view()
    assert recheck(view)["I6"] == "fail"
    assert "refused" in detail(view)["instances"][0]["recheck"]["I6"]["detail"]


# --- I7 under the rule for the GPUs' architecture ---------------------------------------------------------


def gpu_edit(run: m.E2eeRun, edit) -> None:
    run.rewrite_evidence(lambda answer: edit(answer["evidence"][0]["gpu_evidence"]))


@pytest.mark.parametrize(
    "name,edit,reason",
    [
        (
            "spt",
            lambda gpus: gpus[1].update(
                evidence=m.b64(m.gpu_report(b"\0" * 32, flag=0))
            ),
            "Protected-PCIe",
        ),
        (
            "off",
            lambda gpus: gpus[0].update(
                evidence=m.b64(m.gpu_report(b"\0" * 32, status=b"\x00"))
            ),
            "Protected-PCIe",
        ),
        (
            "v0",
            lambda gpus: gpus[0].update(
                evidence=m.b64(m.gpu_report(b"\0" * 32, version=0))
            ),
            "Protected-PCIe",
        ),
        ("arch", lambda gpus: gpus[0].update(arch="BLACKWELL"), "one architecture"),
        (
            "same-cert",
            lambda gpus: gpus[1].update(certificate=gpus[0]["certificate"]),
            "one certificate",
        ),
        ("garbled", lambda gpus: gpus[0].update(evidence="!!"), "refused"),
        ("one-less", lambda gpus: gpus.pop(), "counts"),
    ],
)
def test_i7_the_gpus_sign_the_rules_mode(name, edit, reason):
    run = m.E2eeRun(f"i7-{name}")
    gpu_edit(run, edit)
    view = run.view()
    found = detail(view)["instances"][0]["recheck"]["I7"]
    assert found["result"] == "fail" and reason in found["detail"], found
    assert m.j13(view) == [("fail", TRIAL)]


@pytest.mark.parametrize(
    "row,gpu,reason",
    [
        ({"gpu_count": 8}, {}, "exactly the row's"),
        ({"expected_gpus": ["b200"]}, {}, "no Hopper GPU"),
        ({}, {"expected_gpu_count": 8}, "exactly the row's"),
        ({}, {"switch_evidence": "present"}, "switch evidence"),
        ({}, {"claims_version": "4.0"}, "claims version"),
    ],
)
def test_i7_the_count_and_the_verdict_fields(row, gpu, reason):
    run = m.E2eeRun("i7-count")
    if row:
        run.rows[1] = {**run.row, **row}
        body = m.compact(run.rows)
        run.replace_response("measurements", "measurements", body)
        attestation = run.named("run_limits").data["model_attestation"]
        attestation["measurements_sha256"], attestation["measurements_bytes"] = m.sha(
            body
        ), len(body)
    run.evidence_verdict()["gpu"].update(gpu)
    found = detail(run.view())["instances"][0]["recheck"]["I7"]
    assert found["result"] == "fail" and reason in found["detail"], found


def nras_edit(
    run: m.E2eeRun,
    *,
    nonce: str | None = None,
    gpus: int = m.GPUS,
    nras: m.Nras | None = None,
    **kw,
) -> None:
    run.replace_response(
        run.gpu_name(),
        "gpu_verdict",
        m.nras_answer(nras or run.nras, nonce or rd0(run), gpus, **kw),
    )


@pytest.mark.parametrize(
    "name,kw,reason",
    [
        (
            "false",
            {"overall": {"x-nvidia-overall-att-result": False}},
            "overall verdict is not true",
        ),
        ("v2", {"overall": {"x-nvidia-ver": "2.0"}}, "claims version"),
        ("iss", {"overall": {"iss": "https://example.com"}}, "issuer"),
        ("nonce", {"overall": {"eat_nonce": "00" * 32}}, "another nonce"),
        (
            "device-match",
            {"device": {"x-nvidia-gpu-attestation-report-nonce-match": False}},
            "did not match",
        ),
        (
            "device-nonce",
            {"device": {"eat_nonce": "00" * 32}},
            "another issuer or nonce",
        ),
        ("one-gpu", {"gpus": 1}, "exactly the 2 GPUs"),
        ("expired", {"issued": m.ISSUED - 7200}, "expired"),
        ("unpinned", {"nras": m.Nras("unpinned pki")}, "no pinned anchor"),
    ],
)
def test_i7_nvidias_tokens(name, kw, reason):
    run = m.E2eeRun(f"i7-nras-{name}")
    other = kw.pop("nras", None)
    if other is not None:
        run.replace_response("gpu_keys", "gpu_keys", m.compact(other.jwks()))
    nras_edit(run, nras=other, **kw)
    found = detail(run.view())["instances"][0]["recheck"]["I7"]
    assert found["result"] == "fail" and reason in found["detail"], found


def test_i7_a_key_set_that_does_not_parse_fails_rather_than_raising():
    """A recorded key set whose certificate extensions do not parse fails I7 (and J13); the
    evaluator never raises on a body."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    from cryptography.x509.oid import ExtensionOID, NameOID

    run = m.E2eeRun("i7-garbled-jwks")
    nras = run.nras

    def name(text):
        return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, text)])

    inter = (
        x509.CertificateBuilder()
        .subject_name(name("Test Attestation GPU Intermediate"))
        .issuer_name(name("Test Attestation CA"))
        .public_key(nras.inter_key.public_key())
        .serial_number(7)
        .not_valid_before(nras.intermediate.not_valid_before_utc)
        .not_valid_after(nras.intermediate.not_valid_after_utc)
        .add_extension(
            x509.UnrecognizedExtension(ExtensionOID.BASIC_CONSTRAINTS, b"\x05\x05\x05"),
            critical=False,
        )
        .sign(nras.root_key, hashes.SHA384())
    )
    chain = [m.b64(m.der(nras.leaf)), m.b64(m.der(inter))]
    run.replace_response(
        "gpu_keys", "gpu_keys", m.compact({"keys": [nras.jwk(chain=chain)]})
    )
    view = run.view()
    found = detail(view)["instances"][0]["recheck"]["I7"]
    assert (
        found["result"] == "fail" and "malformed extensions" in found["detail"]
    ), found
    assert m.j13(view) == [("fail", TRIAL)]


@pytest.mark.parametrize("kind", ["duplicate", "x400"])
def test_i7_a_key_set_naming_an_extension_twice_fails_rather_than_raising(kind):
    """In the owner module: ``cryptography`` raises DuplicateExtension (a
    certificate naming one extension twice) and UnsupportedGeneralNameType (an x400Address)
    outside ValueError when a recorded key's certificate extensions are read. Either fails I7
    and J13 with the reason; the evaluator never raises on a body."""
    run = m.E2eeRun(f"i7-unreadable-jwks-{kind}")
    nras = run.nras
    inter = m.unreadable_certificate(
        kind,
        "Test Attestation GPU Intermediate",
        nras.inter_key,
        "Test Attestation CA",
        nras.root_key,
    )
    chain = [m.b64(m.der(nras.leaf)), m.b64(inter)]
    run.replace_response(
        "gpu_keys", "gpu_keys", m.compact({"keys": [nras.jwk(chain=chain)]})
    )
    view = run.view()
    found = detail(view)["instances"][0]["recheck"]["I7"]
    assert (
        found["result"] == "fail" and "malformed extensions" in found["detail"]
    ), found
    assert m.j13(view) == [("fail", TRIAL)]


def test_i7_the_submod_digests():
    run = m.E2eeRun("i7-digest")
    overall, detached = ss.parse_nras_answer(m.nras_answer(run.nras, rd0(run), m.GPUS))
    swapped = {"GPU-0": detached["GPU-1"], "GPU-1": detached["GPU-0"]}
    run.replace_response(
        run.gpu_name(), "gpu_verdict", m.compact([["JWT", overall], swapped])
    )
    found = detail(run.view())["instances"][0]["recheck"]["I7"]
    assert found["result"] == "fail" and "digest of GPU-0" in found["detail"]


def test_i7_the_token_key_the_verdict_names():
    run = m.E2eeRun("i7-kid")
    run.evidence_verdict()["gpu"]["token_kid"] = "nv-eat-kid-test-other"
    assert recheck(run.view())["I7"] == "fail"


@pytest.mark.parametrize(
    "edit,reason",
    [
        (
            lambda request: request.update(claims_version="4.0"),
            "not this instance's GPU evidence",
        ),
        (
            lambda request: request.update(nonce="00" * 32),
            "not this instance's GPU evidence",
        ),
        (
            lambda request: request["evidence_list"].reverse(),
            "not this instance's GPU evidence",
        ),
        (
            lambda request: request.update(switch_evidence=[]),
            "not this instance's GPU evidence",
        ),
    ],
)
def test_i7_the_request_nvidia_answered(edit, reason):
    run = m.E2eeRun("i7-request")
    accept = run.named(f"{run.gpu_name()}.accept").data
    request = json.loads(run.bodies[accept["request_sha256"]])
    edit(request)
    run.replace_request(run.gpu_name(), m.compact(request))
    found = detail(run.view())["instances"][0]["recheck"]["I7"]
    assert found["result"] == "fail" and reason in found["detail"], found


@pytest.mark.parametrize(
    "edit",
    [
        lambda run: run.named(f"{run.gpu_name()}.accept").data.update(
            url="https://nras.attestation.nvidia.com/v3/attest/gpu"
        ),
        lambda run: run.named(f"{run.gpu_name()}.accept")
        .data["e2ee"]
        .update(evidence_call_id=run.ids["listing"]),
        lambda run: run.named(f"{run.gpu_name()}.accept")
        .data["e2ee"]
        .update(nonce="00" * 32),
        lambda run: run.evidence_verdict().update(
            gpu_keys_call_id=run.ids["measurements"]
        ),
        lambda run: run.evidence_verdict().update(gpu_call_id="m-9999"),
    ],
)
def test_i7_the_nvidia_calls(edit):
    run = m.E2eeRun("i7-calls")
    edit(run)
    assert recheck(run.view())["I7"] == "fail"


@pytest.mark.parametrize(
    "gpu",
    [
        {"mode": "none", "expected_gpu_count": None},
        {"mode": "protected-pcie", "expected_gpu_count": None},
        {"mode": "nvle"},
    ],
)
def test_i7_another_mode_than_the_rule_for_hopper_fails(gpu):
    """Hopper GPUs take ``ppcie-per-gpu`` only: a verdict naming another mode is a runner that did
    not apply the rule (fail closed; formerly it was left unproven)."""
    run = m.E2eeRun("i7-mode")
    run.evidence_verdict()["gpu"].update(gpu)
    view = run.view()
    found = detail(view)["instances"][0]["recheck"]["I7"]
    assert found["result"] == "fail", found
    assert found["detail"] == (
        f"the runner applied mode {gpu['mode']}; the rule for HOPPER GPUs is ppcie-per-gpu"
    )
    assert m.j13(view) == [("fail", TRIAL)]


# --- I7 for Blackwell GPUs: nvle --------------------------------------------------------


def test_the_rule_by_architecture():
    assert ss.GPU_MODE_BY_ARCHITECTURE == {
        "HOPPER": "ppcie-per-gpu",
        "BLACKWELL": "nvle",
    }
    assert ss.COUNTED_GPU_MODES == ("ppcie-per-gpu", "nvle")
    assert set(ss.ARCHITECTURE_GPUS) == set(ss.GPU_MODE_BY_ARCHITECTURE)
    assert "b300" in ss.ARCHITECTURE_GPUS["BLACKWELL"]
    assert "h200" in ss.ARCHITECTURE_GPUS["HOPPER"]


def test_an_honest_blackwell_run_passes_j13_under_nvle():
    run = m.E2eeRun("bw-honest", chats=2, arch="BLACKWELL")
    view = run.view()
    assert run.evidence_verdict()["gpu"]["mode"] == "nvle"
    assert m.j13(view) == [("pass", TRIAL)]
    assert m.rows(view, "J6") == [("pass", TRIAL)]
    (instance,) = detail(view)["instances"]
    assert instance["result"] == "pass"
    assert all(item["result"] == "pass" for item in instance["recheck"].values())
    assert instance["recheck"]["I7"]["detail"] == (
        "NVIDIA's verdict on each of 2 Blackwell GPUs signing MPT verifies under the "
        "recorded key set (mode nvle, switch evidence absent)"
    )
    mode = ss.gpu_report_mode(
        base64.b64decode(
            run.documents[run.instances[0].instance_id]["gpu_evidence"][0]["evidence"]
        )
    )
    assert mode == {
        "feature_flag": 1,
        "opaque_data_version": 1,
        "protected_pcie_status": None,
    }


def test_two_blackwell_instances_and_two_trials():
    run = m.E2eeRun(
        "bw-two", chats=0, instances=2, trials=(TRIAL, OTHER), arch="BLACKWELL"
    )
    run.chat(TRIAL, 0, instance=run.instances[0])
    run.chat(OTHER, 0, instance=run.instances[1])
    view = run.view()
    assert m.j13(view) == [("pass", TRIAL), ("pass", OTHER)]


@pytest.mark.parametrize(
    "name,edit,reason",
    [
        (
            "spt",
            lambda gpus: gpus[1].update(
                evidence=m.b64(m.gpu_report(b"\0" * 32, flag=0, status=None))
            ),
            "GPU 1 does not sign multi-GPU passthrough mode (MPT, not 0xaa)",
        ),
        (
            "ppcie",
            lambda gpus: gpus[0].update(
                evidence=m.b64(m.gpu_report(b"\0" * 32, flag=2, status=None))
            ),
            "GPU 0 does not sign multi-GPU passthrough mode",
        ),
        (
            "status-aa",
            lambda gpus: gpus[0].update(
                evidence=m.b64(m.gpu_report(b"\0" * 32, flag=1, status=b"\xaa"))
            ),
            "GPU 0 does not sign multi-GPU passthrough mode",
        ),
        (
            "v0",
            lambda gpus: gpus[1].update(
                evidence=m.b64(m.gpu_report(b"\0" * 32, flag=1, version=0, status=None))
            ),
            "GPU 1 does not sign multi-GPU passthrough mode",
        ),
        (
            "mixed-arch",
            lambda gpus: gpus[1].update(arch="HOPPER"),
            "one architecture (a mix or a missing one has no rule)",
        ),
        (
            "no-arch",
            lambda gpus: gpus[0].pop("arch"),
            "one architecture (a mix or a missing one has no rule)",
        ),
        (
            "same-cert",
            lambda gpus: gpus[1].update(certificate=gpus[0]["certificate"]),
            "one certificate",
        ),
        ("garbled", lambda gpus: gpus[0].update(evidence="!!"), "refused"),
        ("one-less", lambda gpus: gpus.pop(), "counts"),
    ],
)
def test_i7_blackwell_gpus_sign_mpt_in_one_architecture(name, edit, reason):
    run = m.E2eeRun(f"bw-{name}", arch="BLACKWELL")
    gpu_edit(run, edit)
    view = run.view()
    found = detail(view)["instances"][0]["recheck"]["I7"]
    assert found["result"] == "fail" and reason in found["detail"], found
    assert m.j13(view) == [("fail", TRIAL)]


def test_i7_an_architecture_without_a_rule_fails():
    run = m.E2eeRun("bw-ampere", arch="BLACKWELL")
    gpu_edit(run, lambda gpus: [gpu.update(arch="AMPERE") for gpu in gpus])
    view = run.view()
    found = detail(view)["instances"][0]["recheck"]["I7"]
    assert found["result"] == "fail", found
    assert found["detail"] == (
        "no GPU rule takes architecture 'AMPERE' (HOPPER: ppcie-per-gpu, BLACKWELL: nvle)"
    )


@pytest.mark.parametrize(
    "gpu",
    [
        {"mode": "ppcie-per-gpu"},
        {"mode": "none", "expected_gpu_count": None},
        {"mode": "protected-pcie", "expected_gpu_count": None},
    ],
)
def test_i7_another_mode_than_nvle_for_blackwell_fails(gpu):
    run = m.E2eeRun("bw-mode", arch="BLACKWELL")
    run.evidence_verdict()["gpu"].update(gpu)
    found = detail(run.view())["instances"][0]["recheck"]["I7"]
    assert found["result"] == "fail", found
    assert found["detail"] == (
        f"the runner applied mode {gpu['mode']}; the rule for BLACKWELL GPUs is nvle"
    )


@pytest.mark.parametrize(
    "row,gpu,reason",
    [
        ({"gpu_count": 8}, {}, "exactly the row's"),
        ({"expected_gpus": ["h200"]}, {}, "no Blackwell GPU"),
        ({}, {"expected_gpu_count": 8}, "exactly the row's"),
        ({}, {"switch_evidence": "present"}, "switch evidence"),
        ({}, {"claims_version": "4.0"}, "claims version"),
    ],
)
def test_i7_blackwell_count_and_verdict_fields(row, gpu, reason):
    run = m.E2eeRun("bw-count", arch="BLACKWELL")
    if row:
        run.rows[1] = {**run.row, **row}
        body = m.compact(run.rows)
        run.replace_response("measurements", "measurements", body)
        attestation = run.named("run_limits").data["model_attestation"]
        attestation["measurements_sha256"], attestation["measurements_bytes"] = m.sha(
            body
        ), len(body)
    run.evidence_verdict()["gpu"].update(gpu)
    found = detail(run.view())["instances"][0]["recheck"]["I7"]
    assert found["result"] == "fail" and reason in found["detail"], found


def test_i7_the_blackwell_request_names_its_architecture():
    """NVIDIA answered a request naming the GPUs' own architecture: the same GPUs asked as HOPPER
    are another request."""
    run = m.E2eeRun("bw-request", arch="BLACKWELL")
    accept = run.named(f"{run.gpu_name()}.accept").data
    request = json.loads(run.bodies[accept["request_sha256"]])
    assert request["arch"] == "BLACKWELL"
    request["arch"] = "HOPPER"
    run.replace_request(run.gpu_name(), m.compact(request))
    found = detail(run.view())["instances"][0]["recheck"]["I7"]
    assert found["result"] == "fail"
    assert "not this instance's GPU evidence" in found["detail"], found


def test_i7_nvidias_tokens_are_read_the_same_for_blackwell():
    run = m.E2eeRun("bw-nras-false", arch="BLACKWELL")
    nras_edit(run, overall={"x-nvidia-overall-att-result": False})
    found = detail(run.view())["instances"][0]["recheck"]["I7"]
    assert (
        found["result"] == "fail" and "overall verdict is not true" in found["detail"]
    )


def test_the_collateral_record():
    run = m.E2eeRun("collateral")
    run.evidence_verdict()["collateral_call_ids"] = [run.ids["listing"]]
    assert recheck(run.view())["collateral"] == "fail"
    run = m.E2eeRun("collateral-body")
    run.replace_response("collateral.tcb", "collateral", b'{"tcbInfo": {}}')
    assert recheck(run.view())["collateral"] == "fail"
    run = m.E2eeRun("collateral-other")
    tcb = run.named("collateral.tcb.outcome").data
    root = run.named("collateral.root.outcome").data
    tcb["response_sha256"], root["response_sha256"] = (
        root["response_sha256"],
        tcb["response_sha256"],
    )
    tcb["response_bytes"], root["response_bytes"] = (
        root["response_bytes"],
        tcb["response_bytes"],
    )
    assert recheck(run.view())["collateral"] == "fail"


# --- the chat calls --------------------------------------------------------------------------------------


def chat_accept(run: m.E2eeRun, n: int = 0) -> dict:
    return run.named(f"chat.{TRIAL}.{n}.accept").data


def chat_outcome(run: m.E2eeRun, n: int = 0) -> dict:
    return run.named(f"chat.{TRIAL}.{n}.outcome").data


@pytest.mark.parametrize(
    "edit,reason",
    [
        (
            lambda run: chat_accept(run)["e2ee"].update(evidence_call_id="m-9999"),
            "no verdict recorded before it",
        ),
        (
            lambda run: chat_accept(run)["e2ee"].update(instance_id=m.INSTANCE_IDS[1]),
            "no verdict recorded before it",
        ),
        (
            lambda run: chat_accept(run)["e2ee"].update(e2e_pubkey_sha256="00" * 32),
            "another key",
        ),
        (
            lambda run: chat_accept(run)["e2ee"].update(
                chute_id="0c0ffee0-0000-4000-8000-00000000beef"
            ),
            "another chute",
        ),
        (
            lambda run: chat_accept(run).update(
                url="https://api.chutes.ai/e2e/invoke2"
            ),
            "invoke URL",
        ),
        (
            lambda run: chat_outcome(run)["e2ee"].update(
                response_model="another/model"
            ),
            "another model",
        ),
    ],
)
def test_a_chat_call_is_encrypted_to_a_passed_instance(edit, reason):
    run = m.E2eeRun("chat")
    edit(run)
    view = run.view()
    assert m.j13(view) == [("fail", TRIAL)]
    assert m.rows(view, "J6") == [("pass", TRIAL)]


def test_a_chat_call_to_an_instance_the_runner_refused():
    run = m.E2eeRun("chat-refused")
    item = run.evidence_verdict()
    item.update(verdict="fail", checks={**item["checks"], "I3": "fail"})
    assert m.j13(run.view()) == [("fail", TRIAL)]


def test_a_chat_call_before_its_verdict():
    """The evidence outcome (with the verdict) recorded after the chat call: the call was
    encrypted to an instance before it was verified."""
    run = m.E2eeRun("chat-early")
    late = run.named("evidence.outcome")
    run.steps.remove(late)
    late.trial = TRIAL
    run.steps.append(late)
    view = run.view()
    assert m.j13(view) == [("fail", TRIAL)]
    assert m.rows(view, "J6") == [("pass", TRIAL)]


@pytest.mark.parametrize(
    "reply",
    [
        m.chat_reply("another/model"),
        m.compact({"object": "text_completion", "model": m.MODEL}),
        b"not json",
    ],
)
def test_i8_is_recomputed_from_the_stored_reply(reply):
    run = m.E2eeRun("i8")
    run.replace_response(f"chat.{TRIAL}.0", "chat", reply)
    view = run.view()
    assert m.j13(view) == [("fail", TRIAL)]


# --- J6 per purpose ---------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "name,url",
    [
        ("gpu_keys", "https://api.chutes.ai/.well-known/jwks.json"),
        ("listing", "https://llm.chutes.ai/e2e/instances/x"),
        ("collateral.tcb", "https://api.chutes.ai/tdx/certification/v4/tcb"),
    ],
)
def test_j6_each_purpose_has_its_host(name, url):
    run = m.E2eeRun(f"j6-{name}")
    run.named(f"{name}.accept").data["url"] = url
    assert m.rows(run.view(), "J6") == [("fail", TRIAL)]


def test_j6_an_encrypted_chat_goes_to_chutes_api():
    run = m.E2eeRun("j6-chat")
    chat_accept(run)["url"] = "https://llm.chutes.ai/e2e/invoke"
    assert m.rows(run.view(), "J6") == [("fail", TRIAL)]


def test_j6_the_outcome_form_follows_the_accept():
    run = m.E2eeRun("j6-form")
    chat_outcome(run).pop("e2ee")
    assert m.rows(run.view(), "J6") == [("fail", TRIAL)]
    run = m.E2eeRun("j6-evidence-form")
    run.named("evidence.outcome").data.pop("e2ee")
    assert m.rows(run.view(), "J6") == [("fail", TRIAL)]
    run = m.E2eeRun("j6-plain-form")
    call = run.accept(
        "chat.plain",
        "chat",
        "https://llm.chutes.ai/v1/chat/completions",
        b"{}",
        trial=TRIAL,
        reserved=(1, 100),
    )
    run.outcome(
        "chat.plain",
        call,
        "chat",
        m.chat_reply(),
        trial=TRIAL,
        usage={"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2},
        e2ee={
            "aead": "ok",
            "ciphertext_sha256": "00" * 32,
            "ciphertext_bytes": 2000,
            "response_model": m.MODEL,
        },
    )
    assert m.rows(run.view(), "J6") == [("fail", TRIAL)]


def test_j6_each_response_is_stored_as_its_purposes_kind():
    run = m.E2eeRun("j6-kind")
    digest = run.named("measurements.outcome").data["response_sha256"]
    size = run.refs.pop(("model_measurements", digest))
    run.refs[("model_response", digest)] = size
    assert m.rows(run.view(), "J6") == [("fail", TRIAL)]


def test_j6_every_attestation_call_witnesses_its_connection():
    run = m.E2eeRun("j6-witness")
    assert m.rows(run.view(), "J6") == [("pass", TRIAL)]
    run.steps.insert(
        0, m.Step("stray.conn", "conn", "egress", {"name": "api.chutes.ai"})
    )
    assert m.rows(run.view(), "J6") == [("fail", TRIAL)]


# --- the bodies J13 re-reads ------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "name",
    [
        "evidence",
        "listing",
        "measurements",
        f"chat.{TRIAL}.0",
        "gpu_keys",
        "gpu_verdict",
        "models",
    ],
)
def test_a_body_missing_from_the_view_leaves_j13_unproven(name):
    run = m.E2eeRun("unproven")
    step = run.gpu_name() if name == "gpu_verdict" else name
    run.drop_bodies.add(run.named(f"{step}.outcome").data["response_sha256"])
    view = run.view()
    assert m.j13(view) == [("unproven", TRIAL)]


def test_check_run_bundle_reads_every_body():
    run = m.E2eeRun("bundle")
    view = run.view()
    view["blobs"] = {}
    assert [
        r for r in ss.check_run_bundle(view)["crosscheck"]["rules"] if r["id"] == "J13"
    ][0]["result"] == "pass"


def test_the_detail_is_none_where_j13_has_no_row():
    view = m.E2eeRun("none").view()
    assert (
        ss.model_attestation_detail({**view, "spec": {**view["spec"], "model": None}})
        is None
    )


# --- cross-repository equalities ------------------------------------------------------------------------


def _root(name: str, env: str) -> Path | None:
    value = os.environ.get(env)
    if value:
        return Path(value)
    workspace = os.environ.get("CHUTES_CROSS_REPO_ROOT")
    return Path(workspace) / name if workspace else None


def test_the_nonce_equals_chutes_sandboxes_derivation():
    """chutes-sandboxes ``e2ee.nonce`` (the runner's and the client's) derives the same nonces."""
    root = _root("chutes-sandboxes", "CHUTES_SANDBOXES_ROOT")
    path = root / "src/chutes_sandboxes/e2ee/nonce.py" if root else None
    if path is None or not path.is_file():
        pytest.skip(
            "CHUTES_SANDBOXES_ROOT (or CHUTES_CROSS_REPO_ROOT) names no chutes-sandboxes with e2ee.nonce"
        )
    source = path.read_text("utf-8").replace(
        "from chutes_sandboxes.e2ee import E2EEError", "E2EEError = ValueError"
    )
    module = type(ss)("e2ee_nonce_copy")
    exec(
        compile(source, str(path), "exec"), module.__dict__
    )  # noqa: S102 - the sibling's own source
    session = "5a" * 32
    assert module.chute_evidence_nonce(session, m.CHUTE_ID) == ss.model_evidence_nonce(
        session, m.CHUTE_ID
    )
    assert module.evidence_nonce(session, m.INSTANCE_IDS[0]) == ss.model_evidence_nonce(
        session, m.INSTANCE_IDS[0]
    )


def test_the_nras_anchors_equal_nv_attests():
    """chutes-api nv-attest's policy pins the same NRAS anchors (an earlier chutes-api's policy has
no ``x5c_anchor_sha256s``)."""
    root = _root("chutes-api", "CHUTES_API_ROOT")
    path = (
        root / "nv-attest/chutes_nvattest/policy/gpu_claims_v3.json" if root else None
    )
    if path is None or not path.is_file():
        pytest.skip(
            "CHUTES_API_ROOT (or CHUTES_CROSS_REPO_ROOT) names no chutes-api with nv-attest"
        )
    signer = json.loads(path.read_text("utf-8"))["signer"]
    if "x5c_anchor_sha256s" not in signer:
        pytest.skip(
            "this chutes-api's nv-attest predates the pinned anchors"
        )
    assert tuple(signer["x5c_anchor_sha256s"]) == NVIDIA_ANCHORS
