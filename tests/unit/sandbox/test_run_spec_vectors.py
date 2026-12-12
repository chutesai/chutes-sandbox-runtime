"""Generator-made vectors of run specs v6 and v7, the ids producers emit for run spec v5's and v4's
shapes.

``sandbox_run_spec_vectors_v1.json`` (``sandbox_v4_vectors.build_run_spec_vectors``) holds v6's
accepted view (J14 ``pass``) and refused v6 and v7 specs over it (J14 ``fail``); the one evaluator
gives every stored row. v7's accepted view is the generator's variant run view
(``sandbox_v5_vectors.variant_run_view``), built here: its runner session names a relay root,
which no stored fixture carries. Function-based tests only.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[3]
FIXTURES = REPO / "tests" / "fixtures"
for _root in (REPO / "src" / "chutes-sandbox-common", FIXTURES):
    if str(_root) not in sys.path:
        sys.path.insert(0, str(_root))

import sandbox_v4_vectors as v4  # noqa: E402
import sandbox_v5_vectors as v5  # noqa: E402
from chutes_sandbox_common import sandbox_session as ss  # noqa: E402

DOC = json.loads((FIXTURES / "sandbox_run_spec_vectors_v1.json").read_text("ascii"))
BASES = {item["name"]: item["view"] for item in DOC["views"]}


def cases() -> list:
    """``(name, view, stored J14 row)`` for every view and every derived view (its base with its
    spec)."""
    out = [(item["name"], item["view"], item["expected"]["j14"]) for item in DOC["views"]]
    out += [
        (item["name"], {**BASES[item["base"]], "spec": item["spec"]}, item["expected"]["j14"])
        for item in DOC["derived"]
    ]
    return out


CASES = cases()


def j14(view: dict) -> list:
    return [rule for rule in ss.crosscheck(view)["rules"] if rule["id"] == "J14"]


@pytest.mark.parametrize("name,view,row", CASES, ids=[case[0] for case in CASES])
def test_each_stored_view_gives_its_stored_j14_row(name, view, row):
    assert j14(view) == [row], name


def test_the_stored_vectors_name_their_ids_and_shapes():
    results: dict = {}
    for item in DOC["views"] + DOC["derived"]:
        spec = item["view"]["spec"] if "view" in item else item["spec"]
        assert item["schema"] == spec["schema"]
        assert item["shape"] == ss.run_spec_shape(spec)
        results.setdefault(spec["schema"], set()).add(item["expected"]["j14"]["result"])
    assert results == {
        ss.RUN_SPEC_SCHEMA_V6: {"pass", "fail"},
        ss.RUN_SPEC_SCHEMA_V7: {"fail"},
    }
    assert DOC["constants"]["run_spec_schemas_emitted"] == list(ss.RUN_SPEC_SCHEMAS_EMITTED)
    assert DOC["constants"]["shapes"] == {
        ss.RUN_SPEC_SCHEMA_V6: ss.RUN_SPEC_SCHEMA_V5,
        ss.RUN_SPEC_SCHEMA_V7: ss.RUN_SPEC_SCHEMA_V4,
    }


def test_the_v6_vectors_are_v5s_rules():
    (accepted,) = [item for item in DOC["views"] if item["schema"] == ss.RUN_SPEC_SCHEMA_V6]
    assert ss.run_spec_v5_refusal(accepted["view"]["spec"]) is None
    (refused,) = [item for item in DOC["derived"] if item["schema"] == ss.RUN_SPEC_SCHEMA_V6]
    assert ss.run_spec_v5_refusal(refused["spec"]) == "parallel_trials_out_of_range"
    assert refused["spec"] == v4.run_spec_v6(parallel_trials=21)


def test_the_stored_v7_spec_is_the_generators_variant_spec():
    (refused,) = [item for item in DOC["derived"] if item["schema"] == ss.RUN_SPEC_SCHEMA_V7]
    assert refused["spec"] == v5.variant_run_spec()
    assert refused["base"] == "pass_run_spec_v6_isolated"


def test_the_generators_v7_variant_view_is_accepted_and_refused_when_shared():
    """v7's accepted view: the variant run view with its v5 runner and hosted agent TDs passes
    J14; the same view under a v7 spec with an admissible shared boundary fails it."""
    view = v5.variant_run_view(v5.variant_run_spec())
    assert ss.RUN_SESSION_SCHEMAS[ss.RUN_SPEC_SCHEMA_V7] == ss.SESSION_SCHEMA_V5
    assert view["runner"]["session"]["schema"] == ss.SESSION_SCHEMA_V5
    assert [entry["session"]["schema"] for entry in view["sandboxes"].values()] == [
        ss.SESSION_SCHEMA_V5
    ]
    assert [rule["result"] for rule in j14(view)] == ["pass"]
    shared = v5.variant_run_spec(boundary=v4.shared_boundary(opt_in=True))
    assert [rule["result"] for rule in j14({**view, "spec": shared})] == ["fail"]
