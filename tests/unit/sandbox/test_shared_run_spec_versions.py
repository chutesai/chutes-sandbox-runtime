"""Run spec versions: v6-v9 carry the shapes of v5, v4, v2 and v3 with the phase budget's session
start under ``session_start``; each id takes exactly its shape's rules, producers emit only v6-v9,
and v1-v5 verify as stored."""

from __future__ import annotations

import copy

import pytest
from chutes_sandbox_common import sandbox_session as ss

from .test_shared_run_spec_v5 import harbor_spec, qa_spec

SHAPES = {
    "chutes.sandbox-run-spec.v1": "chutes.sandbox-run-spec.v1",
    "chutes.sandbox-run-spec.v2": "chutes.sandbox-run-spec.v2",
    "chutes.sandbox-run-spec.v3": "chutes.sandbox-run-spec.v3",
    "chutes.sandbox-run-spec.v4": "chutes.sandbox-run-spec.v4",
    "chutes.sandbox-run-spec.v5": "chutes.sandbox-run-spec.v5",
    "chutes.sandbox-run-spec.v6": "chutes.sandbox-run-spec.v5",
    "chutes.sandbox-run-spec.v7": "chutes.sandbox-run-spec.v4",
    "chutes.sandbox-run-spec.v8": "chutes.sandbox-run-spec.v2",
    "chutes.sandbox-run-spec.v9": "chutes.sandbox-run-spec.v3",
}


def _as(spec: dict, schema: str) -> dict:
    spec = copy.deepcopy(spec)
    spec["schema"] = schema
    return spec


def test_every_version_names_its_shape_and_only_the_new_ids_are_emitted():
    assert {schema: shape for schema, (shape, _) in ss.RUN_SPEC_VERSIONS.items()} == SHAPES
    assert ss.RUN_SPEC_SCHEMAS_EMITTED == (
        ss.RUN_SPEC_SCHEMA_V6,
        ss.RUN_SPEC_SCHEMA_V7,
        ss.RUN_SPEC_SCHEMA_V8,
        ss.RUN_SPEC_SCHEMA_V9,
    ) == tuple(f"chutes.sandbox-run-spec.v{n}" for n in (6, 7, 8, 9))
    for schema, shape in SHAPES.items():
        assert ss.run_spec_shape({"schema": schema}) == shape


@pytest.mark.parametrize("value", [None, "chutes.sandbox-run-spec.v10", {"schema": "x"}, [], 6])
def test_a_value_that_is_no_run_spec_has_no_shape(value):
    spec = value if not isinstance(value, str) else {"schema": value}
    assert ss.run_spec_shape(spec) is None


def test_a_new_id_maps_to_its_shapes_session_version():
    sessions = ss.RUN_SESSION_SCHEMAS
    assert "chutes.sandbox-run-spec.v1" not in sessions
    for schema, shape in SHAPES.items():
        if shape != ss.RUN_SPEC_SCHEMA:
            assert sessions[schema] == sessions[shape], schema
    assert sessions[ss.RUN_SPEC_SCHEMA_V6] == ss.SESSION_SCHEMA_V4
    assert sessions[ss.RUN_SPEC_SCHEMA_V7] == "chutes.sandbox-session.v5"
    assert sessions[ss.RUN_SPEC_SCHEMA_V8] == "chutes.sandbox-session.v3"
    assert sessions[ss.RUN_SPEC_SCHEMA_V9] == ss.SESSION_SCHEMA_V4


def test_a_v6_spec_takes_v5s_rules_and_other_shapes_do_not():
    for spec in (harbor_spec(), qa_spec(), qa_spec("mcq_letter"), qa_spec(agent="oracle")):
        assert ss.run_spec_v5_refusal(spec) is None
        assert ss.run_spec_v5_refusal(_as(spec, ss.RUN_SPEC_SCHEMA_V6)) is None
    v6 = _as(harbor_spec(), ss.RUN_SPEC_SCHEMA_V6)
    v6["parallel_trials"] = 21
    assert ss.run_spec_v5_refusal(v6) == "parallel_trials_out_of_range"
    for schema in (ss.RUN_SPEC_SCHEMA_V7, ss.RUN_SPEC_SCHEMA_V8, ss.RUN_SPEC_SCHEMA_V9):
        assert ss.run_spec_v5_refusal(_as(harbor_spec(), schema)) == "harness_mode_mismatch"


def test_a_v6_spec_signs_its_trial_rerun_rule():
    rule = ss.TRIAL_RERUN_RULE
    assert ss.trial_rerun_rule(harbor_spec(trial_rerun_rule=rule)) == rule
    signed = harbor_spec(trial_rerun_rule=rule)
    assert ss.trial_rerun_rule(_as(signed, ss.RUN_SPEC_SCHEMA_V6)) == rule
    assert ss.trial_rerun_rule(_as(signed, ss.RUN_SPEC_SCHEMA_V9)) is None


def test_the_phase_budgets_session_start_key_is_not_a_field_rule():
    """The module checks no phase key: a v6 spec coheres with ``session_start`` and with no phase
    budget at all."""
    spec = _as(harbor_spec(), ss.RUN_SPEC_SCHEMA_V6)
    spec["phase_budgets"] = {"session_start": 1650, "setup": 360}
    assert ss.run_spec_v5_refusal(spec) is None
    spec["phase_budgets"] = {}
    assert ss.run_spec_v5_refusal(spec) is None


def test_the_harness_and_agent_tables_hold_the_served_values_only():
    assert set(ss.HARNESSES) == {"harbor", ss.QA_HARNESS}
    assert set(ss.HARNESSES_V3) == {"harbor"}
    assert set(ss.RUN_AGENTS) == {
        "terminus-2",
        ss.ORACLE_AGENT,
        ss.DIRECT_AGENT,
        ss.AUTOMATIONBENCH_AGENT,
    }
    assert set(ss.RUN_AGENTS_V3) == {"terminus-2", ss.ORACLE_AGENT}
