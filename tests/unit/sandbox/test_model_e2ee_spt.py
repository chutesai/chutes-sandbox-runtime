"""J13's I7 for Blackwell GPUs takes, beside exactly the row's ``gpu_count`` GPUs each signing MPT
(unchanged), exactly one GPU signing FEATURE_FLAG SPT with OPAQUE_DATA_VERSION >= 1 and no
PROTECTED_PCIE_STATUS 0xaa, switch evidence absent and NVIDIA's verdict passing: a chute instance
that runs as a pod on 1 of its TDX VM's GPUs. The verdict keeps mode ``nvle``, the row's count as
``expected_gpu_count`` and ``gpu_count`` 1; any other count or mode is refused, and Hopper's rule is
unchanged.

- Synthetic runs (``e2ee_material``, the test NVIDIA PKI pinned): the one-GPU form passes J13 and
  every other count, mode, version, status, switch, verdict or NVIDIA answer is refused with its
  reason.
- The vectors (``tests/fixtures/sandbox_gpu_spt_v1.json``, one per model; synthetic, written by
  ``tests/fixtures/generate_sandbox_gpu_spt_vectors.py`` from this material, whose text says what
  each holds): every model's GPU reads as one Blackwell GPU signing SPT; J13's I7 recomputation over
  the recorded calls passes NVIDIA's answer on it under the pinned test anchor and refuses it under
  NVIDIA's own anchors (``nras`` vectors), and a run carrying the vector's GPU entry passes J13
  (every vector).

Function-based tests.
"""

from __future__ import annotations

import base64
import copy
import hashlib
import importlib.util
import json
from types import SimpleNamespace

import pytest
from chutes_sandbox_common import sandbox_session as ss
from cryptography import x509

from . import e2ee_material as m

TRIAL = m.v4.TRIAL_ID
# NVIDIA's pinned anchors: the module's default, under which the test PKI's answers are refused.
NVIDIA_ANCHORS = (
    "2df8907cf4d6c277b855d407ec178a649930a8e73f7294e8fce66e6ee27c5175",
    "38e3daf3cdbd5243bb15dd7993edcdd83a7238cb6745b980f8f3bf0a31a0d343",
)
# The test NRAS's intermediate (``m.test_nras().anchor``, the same in every run: its certificates
# are signed deterministically), which ``m.pinned_test_anchor`` pins.
TEST_ANCHOR = "c3effaee6614c5e1f433b2a3bd0e43e6bb416862adc2bf706bda1f4dcc59cc8b"
GENERATOR = m.FIXTURES / "generate_sandbox_gpu_spt_vectors.py"
VECTORS = json.loads(
    (m.FIXTURES / "sandbox_gpu_spt_v1.json").read_text(encoding="utf-8")
)
BY_KIND = {
    kind: [v for v in VECTORS["vectors"] if v["kind"] == kind]
    for kind in ("nras", "gpu_report")
}
ROW_8 = {"name": "8xpro_6000 [test]", "gpus": 8, "expected": ("pro_6000",)}
HOPPER_8 = {"name": "8xh200 [test]", "gpus": 8, "expected": ("h200",)}
SPT = {"flag": 0, "status": None}
SPT_PASS = (
    "NVIDIA's verdict on the one Blackwell GPU, signing single-GPU passthrough mode (SPT), "
    "verifies under the recorded key set (mode nvle, shared VM: 1 of 8 GPUs attested, switch "
    "evidence absent)"
)


@pytest.fixture
def pinned(monkeypatch):
    m.pinned_test_anchor(monkeypatch)


def detail(view: dict) -> dict:
    found = ss.model_attestation_detail(view)
    assert found is not None
    return found


def i7(view: dict, index: int = 0) -> dict:
    return detail(view)["instances"][index]["recheck"]["I7"]


def spt_run(name: str, **kw) -> m.E2eeRun:
    options = {"arch": "BLACKWELL", "gpus": 1, "report": SPT, "row": ROW_8, **kw}
    return m.E2eeRun(f"spt-{name}", **options)


# --- the one-GPU form passes ---------------------------------------------------------------------


def test_the_mode_names_are_unchanged():
    assert ss.GPU_MODES == ("none", "nvle", "protected-pcie", "ppcie-per-gpu")
    assert ss.GPU_MODE_BY_ARCHITECTURE == {
        "HOPPER": "ppcie-per-gpu",
        "BLACKWELL": "nvle",
    }
    assert (ss.FEATURE_FLAG_SPT, ss.FEATURE_FLAG_MPT, ss.FEATURE_FLAG_PPCIE) == (
        0,
        1,
        2,
    )
    assert ss.FEATURE_FLAG_NAMES == {0: "SPT", 1: "MPT", 2: "PPCIE"}


def test_one_blackwell_gpu_signing_spt_on_an_8_gpu_row_passes_j13(pinned):
    run = spt_run("honest", chats=2)
    view = run.view()
    item = run.evidence_verdict()
    assert item["gpu_count"] == 1
    assert item["gpu"]["mode"] == "nvle" and item["gpu"]["expected_gpu_count"] == 8
    assert m.j13(view) == [("pass", TRIAL)]
    assert m.rows(view, "J6") == [("pass", TRIAL)]
    (instance,) = detail(view)["instances"]
    assert instance["result"] == "pass"
    assert all(entry["result"] == "pass" for entry in instance["recheck"].values())
    assert instance["recheck"]["I7"]["detail"] == SPT_PASS
    document = run.documents[run.instances[0].instance_id]
    (gpu,) = document["gpu_evidence"]
    assert ss.gpu_report_mode(base64.b64decode(gpu["evidence"])) == {
        "feature_flag": 0,
        "opaque_data_version": 1,
        "protected_pcie_status": None,
    }
    assert (
        ss.check_run_bundle(view)["crosscheck"]["rules"] == ss.crosscheck(view)["rules"]
    )


def test_two_spt_instances_and_two_trials(pinned):
    run = spt_run("two", chats=0, instances=2, trials=(TRIAL, m.v4.OTHER_TRIAL_ID))
    run.chat(TRIAL, 0, instance=run.instances[0])
    run.chat(m.v4.OTHER_TRIAL_ID, 0, instance=run.instances[1])
    view = run.view()
    assert m.j13(view) == [("pass", TRIAL), ("pass", m.v4.OTHER_TRIAL_ID)]
    assert [i7(view, n)["detail"] for n in (0, 1)] == [SPT_PASS, SPT_PASS]


@pytest.mark.parametrize(
    "report,expected",
    [
        (
            None,
            "NVIDIA's verdict on each of 1 Blackwell GPUs signing MPT verifies under the "
            "recorded key set (mode nvle, switch evidence absent)",
        ),
        (
            SPT,
            "NVIDIA's verdict on the one Blackwell GPU, signing single-GPU passthrough mode "
            "(SPT), verifies under the recorded key set (mode nvle, 1 GPU, the row's count, "
            "switch evidence absent)",
        ),
    ],
    ids=["mpt", "spt"],
)
def test_a_one_gpu_row_takes_mpt_as_before_and_spt(pinned, report, expected):
    """A row whose own count is 1: one GPU signing MPT is the row's count (unchanged), one GPU
    signing SPT the one-GPU form."""
    run = spt_run("row-1", report=report, row={**ROW_8, "gpus": 1})
    view = run.view()
    assert i7(view) == {"result": "pass", "detail": expected}
    assert m.j13(view) == [("pass", TRIAL)]


def test_the_shared_vm_count_is_the_rows(pinned):
    """The pass detail's "1 of N" is the matched row's count, not a fixed 8."""
    run = spt_run("row-4", row={**ROW_8, "gpus": 4})
    view = run.view()
    assert run.evidence_verdict()["gpu"]["expected_gpu_count"] == 4
    assert i7(view) == {
        "result": "pass",
        "detail": SPT_PASS.replace("1 of 8 GPUs", "1 of 4 GPUs"),
    }
    assert m.j13(view) == [("pass", TRIAL)]


def test_the_8_gpu_mpt_rule_is_unchanged(pinned):
    run = m.E2eeRun("spt-8-mpt", arch="BLACKWELL", gpus=8, row=ROW_8)
    view = run.view()
    assert i7(view) == {
        "result": "pass",
        "detail": "NVIDIA's verdict on each of 8 Blackwell GPUs signing MPT verifies under the "
        "recorded key set (mode nvle, switch evidence absent)",
    }


# --- every other count, mode or field is refused ---------------------------------------------------


@pytest.mark.parametrize(
    "name,kw,reason",
    [
        (
            "two-spt",
            {"gpus": 2},
            "2 GPUs where the rule takes exactly the row's 8 signing MPT, or exactly 1 signing "
            "SPT",
        ),
        (
            "two-spt-row-2",
            {"gpus": 2, "row": {**ROW_8, "gpus": 2}},
            "GPU 0 does not sign multi-GPU passthrough mode (MPT, not 0xaa)",
        ),
        (
            "one-mpt",
            {"report": None},
            "GPU 0 signs FEATURE_FLAG MPT, not SPT: one Blackwell GPU where the row has 8 takes "
            "single-GPU passthrough mode",
        ),
        (
            "one-ppcie",
            {"report": {"flag": 2, "status": None}},
            "FEATURE_FLAG PPCIE, not SPT",
        ),
        (
            "no-flag",
            {"report": {"flag": None, "status": None}},
            "FEATURE_FLAG none, not SPT",
        ),
        (
            "no-version",
            {"report": {**SPT, "version": None}},
            "GPU 0 signs no OPAQUE_DATA_VERSION >= 1, so no single-GPU passthrough mode (SPT) "
            "is read from it",
        ),
        (
            "version-0",
            {"report": {**SPT, "version": 0}},
            "GPU 0 signs no OPAQUE_DATA_VERSION >= 1",
        ),
        (
            "spt-0xaa",
            {"report": {"flag": 0, "status": b"\xaa"}},
            "GPU 0 signs SPT with PROTECTED_PCIE_STATUS 0xaa",
        ),
        ("hopper-row", {"row": {**ROW_8, "expected": ("h200",)}}, "no Blackwell GPU"),
        (
            "hopper-one",
            {"arch": "HOPPER", "report": None, "row": HOPPER_8},
            "1 GPUs where the rule takes exactly the row's 8",
        ),
        (
            "hopper-spt",
            {"arch": "HOPPER", "row": HOPPER_8},
            "1 GPUs where the rule takes exactly the row's 8",
        ),
    ],
)
def test_i7_refuses_every_other_form(pinned, name, kw, reason):
    run = spt_run(name, **kw)
    view = run.view()
    found = i7(view)
    assert found["result"] == "fail" and reason in found["detail"], found
    assert m.j13(view) == [("fail", TRIAL)]


def test_hopper_takes_no_one_gpu_form(pinned):
    """One Hopper GPU, Protected-PCIe or SPT, on a Hopper row of 8: the count rule's text names no
    SPT form."""
    run = spt_run("hopper-text", arch="HOPPER", row=HOPPER_8)
    assert i7(run.view())["detail"] == "1 GPUs where the rule takes exactly the row's 8"


@pytest.mark.parametrize(
    "gpu,reason",
    [
        ({"switch_evidence": "present"}, "switch evidence or claims version"),
        ({"claims_version": "4.0"}, "switch evidence or claims version"),
        (
            {"expected_gpu_count": 1},
            "the verdict's expected GPU count 1 is not the row's 8",
        ),
        (
            {"expected_gpu_count": 2},
            "the verdict's expected GPU count 2 is not the row's 8",
        ),
        (
            {"mode": "ppcie-per-gpu"},
            "the runner applied mode ppcie-per-gpu; the rule for BLACKWELL GPUs is nvle",
        ),
        (
            {"mode": "none", "expected_gpu_count": None},
            "the runner applied mode none; the rule for BLACKWELL GPUs is nvle",
        ),
    ],
)
def test_i7_reads_the_verdicts_gpu_fields_in_the_one_gpu_form(pinned, gpu, reason):
    run = spt_run("verdict")
    run.evidence_verdict()["gpu"].update(gpu)
    found = i7(run.view())
    assert found["result"] == "fail" and reason in found["detail"], found


def test_the_verdict_counts_the_evidences_gpus(pinned):
    run = spt_run("verdict-count")
    run.evidence_verdict()["gpu_count"] = 8
    found = i7(run.view())
    assert found == {
        "result": "fail",
        "detail": "the verdict counts 8 GPUs; the evidence has 1",
    }


@pytest.mark.parametrize(
    "kw,reason",
    [
        (
            {"device": {"x-nvidia-gpu-attestation-report-nonce-match": False}},
            "NVIDIA did not match GPU-0's report to the nonce",
        ),
        (
            {"device": {"eat_nonce": "00" * 32}},
            "GPU-0's token names another issuer or nonce",
        ),
        (
            {"overall": {"x-nvidia-overall-att-result": False}},
            "NVIDIA's overall verdict is not true",
        ),
        ({"gpus": 2}, "NVIDIA's answer does not cover exactly the 1 GPUs sent"),
        ({"issued": m.ISSUED - 7200}, "expired"),
    ],
    ids=["device-nonce-match", "device-nonce", "overall", "two-tokens", "expired"],
)
def test_i7_refuses_nvidias_failing_verdict_on_the_one_gpu(pinned, kw, reason):
    run = spt_run("nras")
    document = run.documents[run.instances[0].instance_id]
    rd0 = ss.tdx_quote_fields(base64.b64decode(document["quote"]))["report_data"][
        :32
    ].hex()
    gpus = kw.pop("gpus", 1)
    run.replace_response(
        run.gpu_name(), "gpu_verdict", m.nras_answer(run.nras, rd0, gpus, **kw)
    )
    found = i7(run.view())
    assert found["result"] == "fail" and reason in found["detail"], found


def test_a_request_carrying_switch_evidence_is_not_this_instances(pinned):
    run = spt_run("switch-request")
    accept = run.named(f"{run.gpu_name()}.accept").data
    request = json.loads(run.bodies[accept["request_sha256"]])
    request["switch_evidence"] = [{"evidence": "AA==", "certificate": "AA=="}]
    run.replace_request(run.gpu_name(), m.compact(request))
    found = i7(run.view())
    assert found["result"] == "fail"
    assert "not this instance's GPU evidence" in found["detail"]


# --- the vectors: one per model --------------------------------------------------------------------

MODELS = [
    "example/one-gpu-model-a-TEE",
    "example/one-gpu-model-b-TEE",
    "example/one-gpu-model-c-TEE",
    "example/one-gpu-model-d-TEE",
    "example/one-gpu-model-e-TEE",
    "example/one-gpu-model-f-TEE",
    "example/one-gpu-model-g-TEE",
]
MEASUREMENTS_SHA256 = "42ccb6b4cb841c03a07007e1dec18067ae7874cd439986cb861ef2022442d2e4"
KEYS_SHA256 = "708852eb702a134963341baebf5b49a0d4a835ba23ddbd91ea45b2b3032f282f"


def test_the_vectors_are_one_per_model():
    assert VECTORS["schema"] == "chutes.sandbox-gpu-spt-vectors.v1"
    assert [v["model"] for v in VECTORS["vectors"]] == MODELS
    assert [len(BY_KIND["nras"]), len(BY_KIND["gpu_report"])] == [3, 4]
    assert VECTORS["measurements_sha256"] == MEASUREMENTS_SHA256
    assert {v["source"]["measurements_sha256"] for v in VECTORS["vectors"]} == {
        VECTORS["measurements_sha256"]
    }
    assert VECTORS["nras_keys"]["source_sha256"] == KEYS_SHA256
    text = json.dumps(VECTORS)
    for word in ("Authorization", "Bearer", "PRIVATE KEY", "cpk_"):
        assert word not in text


def test_the_vectors_are_what_the_generator_writes():
    spec = importlib.util.spec_from_file_location("_spt_vector_generator", GENERATOR)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    assert module.build() == (m.FIXTURES / "sandbox_gpu_spt_v1.json").read_bytes()


def test_every_certificate_in_the_vectors_is_test_material():
    """NVIDIA's key set reaches only the test intermediate, which ``pinned_test_anchor`` pins,
    and every GPU's chain ends at the test device CA."""
    assert m.test_nras().anchor == TEST_ANCHOR
    for key in VECTORS["nras_keys"]["keys"]:
        top = base64.b64decode(key["x5c"][-1])
        assert hashlib.sha256(top).hexdigest() == TEST_ANCHOR
        assert TEST_ANCHOR not in NVIDIA_ANCHORS
    for vector in VECTORS["vectors"]:
        (gpu,) = vector["gpu_evidence"]
        chain = x509.load_pem_x509_certificates(base64.b64decode(gpu["certificate"]))
        assert [c.subject.rfc4514_string() for c in chain][-1] == (
            "CN=Test GPU Device Identity CA"
        )
        assert chain[-1].issuer == chain[-1].subject


@pytest.mark.parametrize("vector", VECTORS["vectors"], ids=lambda v: v["model"])
def test_each_models_gpu_reads_as_one_blackwell_gpu_signing_spt(vector):
    """The report of every model: one Blackwell GPU signing SPT with opaque-data version 1 and no
    Protected-PCIe status, on an 8-GPU RTX PRO 6000 row the quote matches.
    """
    (gpu,) = vector["gpu_evidence"]
    assert gpu["arch"] == "BLACKWELL" and set(gpu) == {
        "arch",
        "certificate",
        "evidence",
    }
    assert ss.gpu_report_mode(base64.b64decode(gpu["evidence"])) == {
        "feature_flag": ss.FEATURE_FLAG_SPT,
        "opaque_data_version": 1,
        "protected_pcie_status": None,
    }
    quote = ss.tdx_quote_fields(base64.b64decode(vector["quote"]))
    rows = ss.parse_measurement_rows(json.dumps([vector["row"]]).encode())
    row = ss.matching_measurement(rows, quote)
    assert row is not None and row["gpu_count"] == 8
    assert row["expected_gpus"] == ["pro_6000"]
    assert row["name"].startswith("8xpro_6000 ")


# A GB202 report's opaque-data types in the order the GPU signs them (type 11 holds 0xaa).
GB202_OPAQUE = [6, 14, 15, 16, 17, 18, 19, 3, 4, 12, 13, 11, 20, 33, 35, 34, 36]


def _opaque_tlvs(report: bytes) -> list:
    response = report[ss.SPDM_REQUEST_BYTES :]
    at = ss.SPDM_REQUEST_BYTES + 8 + int.from_bytes(response[5:8], "little") + 32
    length = int.from_bytes(report[at : at + 2], "little")
    block, out, position = report[at + 2 : at + 2 + length], [], 0
    while position < len(block):
        kind = int.from_bytes(block[position : position + 2], "little")
        size = int.from_bytes(block[position + 2 : position + 4], "little")
        out.append((kind, block[position + 4 : position + 4 + size]))
        position += 4 + size
    return out


@pytest.mark.parametrize("vector", VECTORS["vectors"], ids=lambda v: v["model"])
def test_each_models_report_has_a_gb202_reports_layout(vector):
    """64 measurement blocks and the 17 opaque-data fields in a GB202 report's order: the mode
    fields come last, after fields the reader skips, and type 11's 0xaa is not read as the
    Protected-PCIe status (type 21, absent)."""
    (gpu,) = vector["gpu_evidence"]
    report = base64.b64decode(gpu["evidence"])
    response = report[ss.SPDM_REQUEST_BYTES :]
    assert response[4] == 64 and int.from_bytes(response[5:8], "little") == 64 * 55
    tlvs = _opaque_tlvs(report)
    assert [kind for kind, _ in tlvs] == GB202_OPAQUE
    assert dict(tlvs)[11] == b"\xaa" and dict(tlvs)[35] == b"GB202\x00"
    assert ss.gpu_report_mode(report)["protected_pcie_status"] is None


def _request(vector: dict) -> bytes:
    """The NRAS request the gateway sent (chutes-sandboxes ``nras.gpu_request``: ``json.dumps``
    of nv-attest's payload) for the vector's GPU under its REPORTDATA[0:32]."""
    quote = ss.tdx_quote_fields(base64.b64decode(vector["quote"]))
    payload = {
        "nonce": quote["report_data"][:32].hex(),
        "evidence_list": [
            {"evidence": g["evidence"], "certificate": g["certificate"]}
            for g in vector["gpu_evidence"]
        ],
        "arch": vector["gpu_evidence"][0]["arch"],
        "claims_version": ss.NRAS_CLAIMS_VERSION,
    }
    return json.dumps(payload).encode("utf-8")


def _keys() -> bytes:
    return json.dumps({"keys": VECTORS["nras_keys"]["keys"]}).encode()


def _recorded_i7(
    vector: dict, *, gpus=None, verdict=None, answer: bytes | None = None
) -> tuple:
    """J13's I7 recomputation (``_ModelAttestation._gpu``, the method J13 runs for each instance
    the runner passed) over the vector's recorded calls: the gateway's ``gpu_verdict`` and
    ``gpu_keys`` call data (the runner's record form) with their recorded times, the request the
    gateway sent, NVIDIA's answer, and the key set of the keys it names. The anchors are the
    module's at call time (the test PKI's under ``pinned``, NVIDIA's otherwise).
    """
    reading = object.__new__(ss._ModelAttestation)
    gpu_call, keys_call = copy.deepcopy(vector["gpu_verdict"]), copy.deepcopy(
        vector["gpu_keys"]
    )
    request = _request(vector)
    reply = base64.b64decode(vector["gpu_answer"]) if answer is None else answer
    keys = _keys()
    gpu_call["outcome"]["data"]["response_sha256"] = ss.sha256_hex(reply)
    keys_call["outcome"]["data"]["response_sha256"] = ss.sha256_hex(keys)

    def record(item: dict, stage: str) -> dict:
        return {"observer": "runner", "op": "model_call", "stage": stage, **item}

    reading.accepts = {
        c["accept"]["data"]["call_id"]: record(c["accept"], "accept")
        for c in (gpu_call, keys_call)
    }
    reading.outcomes = {
        c["outcome"]["data"]["call_id"]: record(c["outcome"], "outcome")
        for c in (gpu_call, keys_call)
    }
    reading.chute_id = vector["chute_id"]
    reading._blobs = {}
    reading.check = SimpleNamespace(
        view={
            "bodies": {
                ss.sha256_hex(data): base64.b64encode(data).decode()
                for data in (request, reply, keys)
            }
        }
    )
    quote = ss.tdx_quote_fields(base64.b64decode(vector["quote"]))
    rows = ss.parse_measurement_rows(json.dumps([vector["row"]]).encode())
    return reading._gpu(
        verdict if verdict is not None else vector["verdict"],
        {"gpu_evidence": gpus if gpus is not None else vector["gpu_evidence"]},
        quote,
        ss.matching_measurement(rows, quote),
        vector["evidence_seq"],
        {"call_id": vector["evidence_call_id"]},
    )


@pytest.mark.parametrize("vector", BY_KIND["nras"], ids=lambda v: v["model"])
def test_the_nras_vectors_are_the_gateways_calls(vector):
    """The request rebuilt from the vector's GPU is the one the gateway recorded (sha256 and
    size), under the quote's REPORTDATA[0:32]; the answer is the recorded one; the keys named are
    the recorded key set's (4 keys)."""
    accept = vector["gpu_verdict"]["accept"]["data"]
    outcome = vector["gpu_verdict"]["outcome"]["data"]
    request = _request(vector)
    assert hashlib.sha256(request).hexdigest() == accept["request_sha256"]
    assert len(request) == accept["request_bytes"]
    assert accept["url"] == ss.NRAS_ATTEST_URL
    assert vector["gpu_keys"]["accept"]["data"]["url"] == ss.NRAS_JWKS_URL
    quote = ss.tdx_quote_fields(base64.b64decode(vector["quote"]))
    assert accept["e2ee"]["nonce"] == quote["report_data"][:32].hex()
    assert accept["e2ee"]["instance_id"] == vector["instance_id"]
    reply = base64.b64decode(vector["gpu_answer"])
    assert hashlib.sha256(reply).hexdigest() == outcome["response_sha256"]
    assert (outcome["status"], outcome["http_status"]) == ("completed", 200)
    assert VECTORS["nras_keys"]["source_keys"] == 4
    assert set(vector["token_kids"]) <= {k["kid"] for k in VECTORS["nras_keys"]["keys"]}
    # The runner records the verdict of the one-GPU form: mode nvle, the row's count.
    gpu = vector["verdict"]["gpu"]
    assert (gpu["mode"], gpu["expected_gpu_count"], vector["verdict"]["gpu_count"]) == (
        "nvle",
        8,
        1,
    )
    assert gpu["token_kid"] in vector["token_kids"]


def test_the_vectors_name_two_signing_keys():
    """The key set's two signing keys each sign some answer (the copied keys are exactly the ones
    the answers name)."""
    named = sorted({kid for v in BY_KIND["nras"] for kid in v["token_kids"]})
    assert named == [k["kid"] for k in VECTORS["nras_keys"]["keys"]]
    assert len(named) == 2


@pytest.mark.parametrize("vector", BY_KIND["nras"], ids=lambda v: v["model"])
def test_j13_i7_passes_the_recorded_answer_on_the_one_spt_gpu(pinned, vector):
    assert ss.NRAS_X5C_ANCHOR_SHA256S == (TEST_ANCHOR,)
    assert _recorded_i7(vector) == ("pass", SPT_PASS)


@pytest.mark.parametrize("vector", BY_KIND["nras"], ids=lambda v: v["model"])
def test_nvidias_own_anchors_refuse_the_test_pkis_answer(vector):
    """Unpinned, the module trusts NVIDIA's anchors only: the test PKI's answer reaches none."""
    assert ss.NRAS_X5C_ANCHOR_SHA256S == NVIDIA_ANCHORS
    result, text = _recorded_i7(vector)
    assert result == "fail" and "reaches no pinned anchor" in text, text


def _with_tlv(gpu: dict, kind: int, value: bytes | None) -> dict:
    """``gpu`` with opaque-data TLV ``kind`` replaced (or removed: None) in its report."""
    report = base64.b64decode(gpu["evidence"])
    response = report[ss.SPDM_REQUEST_BYTES :]
    at = ss.SPDM_REQUEST_BYTES + 8 + int.from_bytes(response[5:8], "little") + 32
    length = int.from_bytes(report[at : at + 2], "little")
    block, out, position = report[at + 2 : at + 2 + length], b"", 0
    while position < len(block):
        k = int.from_bytes(block[position : position + 2], "little")
        size = int.from_bytes(block[position + 2 : position + 4], "little")
        item = block[position + 4 : position + 4 + size]
        if k == kind:
            item = value
        if item is not None:
            out += k.to_bytes(2, "little") + len(item).to_bytes(2, "little") + item
        position += 4 + size
    if kind not in _kinds(block) and value is not None:
        out += kind.to_bytes(2, "little") + len(value).to_bytes(2, "little") + value
    changed = (
        report[:at] + len(out).to_bytes(2, "little") + out + report[at + 2 + length :]
    )
    return {**gpu, "evidence": base64.b64encode(changed).decode()}


def _kinds(block: bytes) -> set:
    found, position = set(), 0
    while position < len(block):
        found.add(int.from_bytes(block[position : position + 2], "little"))
        position += 4 + int.from_bytes(block[position + 2 : position + 4], "little")
    return found


@pytest.mark.parametrize(
    "kind,value,reason",
    [
        (36, b"\x01\x00", "GPU 0 signs FEATURE_FLAG MPT, not SPT"),
        (36, None, "GPU 0 signs FEATURE_FLAG none, not SPT"),
        (34, None, "GPU 0 signs no OPAQUE_DATA_VERSION >= 1"),
        (34, b"\x00\x00", "GPU 0 signs no OPAQUE_DATA_VERSION >= 1"),
        (21, b"\xaa", "GPU 0 signs SPT with PROTECTED_PCIE_STATUS 0xaa"),
    ],
    ids=["mpt", "no-flag", "no-version", "version-0", "status-aa"],
)
def test_j13_i7_refuses_the_recorded_report_rewritten(pinned, kind, value, reason):
    vector = BY_KIND["nras"][0]
    gpu = _with_tlv(vector["gpu_evidence"][0], kind, value)
    result, text = _recorded_i7(vector, gpus=[gpu])
    assert result == "fail" and reason in text, text


def test_j13_i7_refuses_the_recorded_answer_on_two_gpus_or_another_count(pinned):
    vector = BY_KIND["nras"][0]
    (gpu,) = vector["gpu_evidence"]
    two = [
        gpu,
        {**gpu, "certificate": BY_KIND["nras"][1]["gpu_evidence"][0]["certificate"]},
    ]
    verdict = {**vector["verdict"], "gpu_count": 2}
    assert _recorded_i7(vector, gpus=two, verdict=verdict) == (
        "fail",
        "2 GPUs where the rule takes exactly the row's 8 signing MPT, or exactly 1 signing SPT",
    )
    gpu_form = {**vector["verdict"]["gpu"], "switch_evidence": "present"}
    assert (
        _recorded_i7(vector, verdict={**vector["verdict"], "gpu": gpu_form})[0]
        == "fail"
    )


def test_j13_i7_refuses_another_instances_answer(pinned):
    """NVIDIA's answer on another model's GPU (still valid at this answer's time) names another
    nonce."""
    vector, other = BY_KIND["nras"][1], BY_KIND["nras"][0]
    result, text = _recorded_i7(vector, answer=base64.b64decode(other["gpu_answer"]))
    assert result == "fail" and "another nonce" in text, text


def test_j13_i7_refuses_an_answer_whose_key_the_verdict_does_not_name(pinned):
    """The answer verifies under the key set, but the verdict names the other signing key."""
    vector = BY_KIND["nras"][0]
    (other,) = [
        k["kid"]
        for k in VECTORS["nras_keys"]["keys"]
        if k["kid"] not in vector["token_kids"]
    ]
    gpu = {**vector["verdict"]["gpu"], "token_kid": other}
    verdict = {**vector["verdict"], "gpu": gpu}
    result, text = _recorded_i7(vector, verdict=verdict)
    assert result == "fail" and "names another token key" in text, text


@pytest.mark.parametrize("vector", VECTORS["vectors"], ids=lambda v: v["model"])
def test_a_run_carrying_the_vectors_gpu_passes_j13(pinned, vector):
    """GPU-report level: a run whose instance carries the model's GPU entry, on an 8-GPU RTX PRO
    6000 row, NVIDIA's answer the test PKI's: I7 takes the one-GPU form.
    """
    run = spt_run(
        f"vector-{vector['model'].rsplit('-', 2)[-2]}",
        report=None,
        gpu_entries=vector["gpu_evidence"],
    )
    view = run.view()
    assert i7(view) == {"result": "pass", "detail": SPT_PASS}
    assert m.j13(view) == [("pass", TRIAL)]
