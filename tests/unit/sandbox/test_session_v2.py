"""Session v2 (role ``runner`` only) beside the byte-unchanged v1 schema.

v2 is validated by a separate closed ``validate_session_v2`` dispatched on the
signed ``schema`` string; no v1 session carries ``run_spec_sha256``, ``keys.key_release_x25519``
or ``egress.api_endpoint``, not even as null. Function-based tests only.
"""

from __future__ import annotations

import ast
import copy
import hashlib
import json
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[3]
for _root in (REPO / "src" / "chutes-sandbox-common",):
    if str(_root) not in sys.path:
        sys.path.insert(0, str(_root))

from chutes_sandbox_common import sandbox_session as ss  # noqa: E402

FIXTURES = REPO / "tests" / "fixtures"
MODULE = (
    REPO
    / "src"
    / "chutes-sandbox-common"
    / "chutes_sandbox_common"
    / "sandbox_session.py"
)
H_COPY = FIXTURES / "h_compat" / "sandbox_session_h.py"
H_SHA256 = "0b3f858c709a8ce3ca7006d4bcc82e51fe8abb5747cb1691d80b5445adc04435"
V2 = json.loads((FIXTURES / "sandbox_session_v2_runner.json").read_text("ascii"))
V1 = json.loads((FIXTURES / "sandbox_session_v1.json").read_text("ascii"))
SESSIONS = {item["name"]: item for item in V2["sessions"]}


def _top_level(source: str) -> dict:
    """Every top-level function, class and assignment of a module, by name, as source text."""
    tree = ast.parse(source)
    found = {}
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.ClassDef)):
            names = [node.name]
        elif isinstance(node, ast.Assign):
            names = [t.id for t in node.targets if isinstance(t, ast.Name)]
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            names = [node.target.id]
        else:
            continue
        for name in names:
            found[name] = ast.get_source_segment(source, node)
    return found


def test_the_v1_reference_copy_is_the_pinned_module():
    assert hashlib.sha256(H_COPY.read_bytes()).hexdigest() == H_SHA256


def test_every_v1_function_and_constant_is_byte_unchanged():
    """A diff of every v1 function and constant is empty."""
    before = _top_level(H_COPY.read_text("utf-8"))
    after = _top_level(MODULE.read_text("utf-8"))
    assert before, "the v1 copy defines nothing?"
    changed = sorted(name for name, text in before.items() if after.get(name) != text)
    assert changed == []
    for name in (
        "validate_session",
        "validate_record",
        "check_bundle",
        "SESSION_KEYS",
        "TASK_IMAGE_KEYS",
        "SESSION_EGRESS_KEYS",
        "SESSION_KEY_KEYS",
        "ROLES",
        "RECORD_ENVELOPE_KEYS",
        "OPERATIONS",
        "CLOSE_REASONS",
    ):
        assert name in before and after[name] == before[name], name


def test_v1_constants_keep_their_values():
    assert ss.ROLES == ("console", "agent", "grader")
    assert ss.SESSION_SCHEMA == "chutes.sandbox-session.v1"
    assert ss.RECORD_SCHEMA == "chutes.sandbox-record.v1"
    assert "run_spec_sha256" not in ss.SESSION_KEYS
    assert "api_endpoint" not in ss.SESSION_EGRESS_KEYS
    assert "key_release_x25519" not in ss.SESSION_KEY_KEYS
    assert "runner_exited" not in ss.CLOSE_REASONS


def test_v2_key_sets_extend_v1_by_exactly_the_three_fields():
    assert set(ss.SESSION_KEYS_V2) - set(ss.SESSION_KEYS) == {"run_spec_sha256"}
    assert set(ss.SESSION_EGRESS_KEYS_V2) - set(ss.SESSION_EGRESS_KEYS) == {
        "api_endpoint"
    }
    assert set(ss.SESSION_KEY_KEYS_V2) - set(ss.SESSION_KEY_KEYS) == {
        "key_release_x25519"
    }
    assert V2["constants"]["session_keys_v2"] == list(ss.SESSION_KEYS_V2)


@pytest.mark.parametrize("name", sorted(SESSIONS))
def test_a_v2_runner_vector_validates_and_its_signature_verifies(name):
    vector = SESSIONS[name]
    session = vector["session"]
    assert ss.validate_session_v2(session) is session
    assert ss.validate_any_session(session) is session
    assert ss.session_sha256(session) == vector["session_sha256"]
    assert ss.verify_session_signature(
        session, vector["signature"], session["keys"]["issuer_cert_pem"]
    )
    assert ss.quote_nonce(session, vector["signature"]) == vector["n_hex"]
    assert session["role"] == "runner" and session["caller_kind"] == "runner"
    assert session["trial_id"] is None
    assert session["process"]["requested"] == ss.process_summary(None, None, {})
    assert session["process"]["effective"] == ss.process_summary(
        "runner", "/work", ss.RUNNER_PROCESS_ENV
    )
    assert session["process"]["argv"] == ["/usr/local/bin/chutes-runner-td"]
    assert session["egress"]["api_endpoint"] == {
        "address": "198.51.100.10",
        "port": 9443,
    }
    assert session["start_request_sha256"] == ss.canonical_sha256(
        vector["start_payload"]
    )
    assert session["run_spec_sha256"] == vector["start_payload"]["run_spec_sha256"]


@pytest.mark.parametrize("name", sorted(SESSIONS))
def test_the_v1_validator_refuses_a_v2_session(name):
    with pytest.raises(ss.SessionError):
        ss.validate_session(SESSIONS[name]["session"])


def test_the_runner_process_environment_is_the_designed_one():
    assert ss.RUNNER_PROCESS_ENV == {
        "LITELLM_LOCAL_MODEL_COST_MAP": "True",
        "HF_HUB_OFFLINE": "1",
        "HF_DATASETS_OFFLINE": "1",
        "HOME": "/work",
    }


@pytest.mark.parametrize(
    "vector", V2["invalid_v2_sessions"], ids=lambda vector: vector["name"]
)
def test_invalid_v2_sessions_are_refused(vector):
    with pytest.raises(ss.SessionError):
        ss.validate_session_v2(vector["session"])
    with pytest.raises(ss.SessionError):
        ss.validate_any_session(vector["session"])


def test_v2_without_key_release_or_api_endpoint_is_refused():
    session = copy.deepcopy(SESSIONS["runner_model_run"]["session"])
    del session["keys"]["key_release_x25519"]
    with pytest.raises(ss.SessionError, match="session.keys"):
        ss.validate_session_v2(session)
    session = copy.deepcopy(SESSIONS["runner_model_run"]["session"])
    del session["egress"]["api_endpoint"]
    with pytest.raises(ss.SessionError, match="session.egress"):
        ss.validate_session_v2(session)


@pytest.mark.parametrize(
    "vector",
    V2["v1_sessions_carrying_a_v2_field"],
    ids=lambda vector: vector["name"],
)
def test_a_v1_session_carrying_any_v2_key_even_as_null_is_refused(vector):
    """Absent, never null."""
    with pytest.raises(ss.SessionError):
        ss.validate_session(vector["session"])
    with pytest.raises(ss.SessionError):
        ss.validate_any_session(vector["session"])


def test_the_absent_field_vectors_cover_each_new_key_set_and_null():
    names = {vector["name"] for vector in V2["v1_sessions_carrying_a_v2_field"]}
    for field in ("run_spec_sha256", "key_release_x25519", "api_endpoint"):
        assert f"v1_with_{field}_set" in names
        assert f"v1_with_{field}_null" in names


@pytest.mark.parametrize("vector", V1["sessions"], ids=lambda vector: vector["name"])
def test_v1_sessions_still_validate_and_dispatch_to_v1(vector):
    session = vector["session"]
    assert ss.validate_session(session) is session
    assert ss.validate_any_session(session) is session
    assert not ss.session_is_v2(session)
    with pytest.raises(ss.SessionError):
        ss.validate_session_v2(session)


def test_dispatch_refuses_an_unknown_schema():
    # v3 is a known schema since run spec v3, v4 since shared-VM mode and v5 since the OpenShell
    # variant; v6 is not.
    session = copy.deepcopy(SESSIONS["runner_model_run"]["session"])
    session["schema"] = "chutes.sandbox-session.v6"
    with pytest.raises(ss.SessionError, match="not v1, v2, v3 or v4"):
        ss.validate_any_session(session)
    with pytest.raises(ss.SessionError):
        ss.validate_any_session(["not", "a", "session"])


def test_v2_session_unknown_keys_are_refused_everywhere():
    base = SESSIONS["runner_model_run"]["session"]
    for path in ("", "task_image", "process", "runtime", "posture", "egress", "keys"):
        session = copy.deepcopy(base)
        target = session if not path else session[path]
        target["extra"] = None
        with pytest.raises(ss.SessionError):
            ss.validate_session_v2(session)
    session = copy.deepcopy(base)
    session["egress"]["api_endpoint"]["extra"] = 1
    with pytest.raises(ss.SessionError):
        ss.validate_session_v2(session)


@pytest.mark.parametrize(
    "plan",
    [
        {
            "schema": "chutes.sandbox-egress-plan.v1",
            "setup": None,
            "agent": {"allow": []},
            "grading": None,
        },
        {
            "schema": "chutes.sandbox-egress-plan.v1",
            "setup": None,
            "agent": {"allow": [{"host": "openrouter.ai", "ports": [443]}]},
            "grading": None,
        },
    ],
)
def test_runner_plans_for_oracle_and_openrouter_validate(plan):
    session = copy.deepcopy(SESSIONS["runner_model_run"]["session"])
    session["egress"]["plan"] = plan
    session["egress"]["plan_sha256"] = ss.canonical_sha256(plan)
    ss.validate_session_v2(session)


def test_runner_plan_helper_matches_sl12():
    """SL-12 as the E2EE design amends it: a chutes runner plan names five hosts on 443
    (``test_runner_plan_hosts.py`` holds the rest)."""
    assert ss.runner_plan(None)["agent"] == {"allow": []}
    assert ss.runner_plan("chutes")["agent"] == {
        "allow": [
            {"host": "api.chutes.ai", "ports": [443]},
            {"host": "api.trustedservices.intel.com", "ports": [443]},
            {"host": "certificates.trustedservices.intel.com", "ports": [443]},
            {"host": "llm.chutes.ai", "ports": [443]},
            {"host": "nras.attestation.nvidia.com", "ports": [443]},
        ]
    }
    assert ss.runner_plan("chutes")["setup"] is None
    assert ss.runner_plan("chutes")["grading"] is None


def test_the_one_host_chutes_runner_plan_is_refused():
    """No compatibility for the pre-E2EE form."""
    plan = {
        "schema": "chutes.sandbox-egress-plan.v1",
        "setup": None,
        "agent": {"allow": [{"host": "llm.chutes.ai", "ports": [443]}]},
        "grading": None,
    }
    session = copy.deepcopy(SESSIONS["runner_model_run"]["session"])
    session["egress"]["plan"] = plan
    session["egress"]["plan_sha256"] = ss.canonical_sha256(plan)
    with pytest.raises(ss.SessionError, match="session.egress.plan"):
        ss.validate_session_v2(session)


@pytest.mark.parametrize(
    "endpoint",
    [
        {"address": "198.51.100.10", "port": 0},
        {"address": "198.51.100.10", "port": 65536},
        {"address": "198.51.100.10", "port": "9443"},
        {"address": "::1", "port": 9443},
        {"address": "198.51.100.10"},
    ],
)
def test_api_endpoint_shape(endpoint):
    with pytest.raises(ss.SessionError):
        ss.api_endpoint_ok(endpoint)


def test_api_endpoint_dest_form():
    assert (
        ss.api_endpoint_dest({"address": "198.51.100.10", "port": 9443})
        == "198.51.100.10:9443"
    )
