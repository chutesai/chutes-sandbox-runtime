"""A stored export keeps verifying once this module is synced into chutes-api and
chutes-sandboxes.

Both consumers take the more conservative of the shared evaluation over the export's bytes and
the export's stored ``run/crosscheck.json``, and both treat a rule the evaluation has but the
report does not state as failed or incomplete:

* chutes-sandboxes' ``evidence.conservative`` (``_rules``): an unstated rule is ``fail``;
* chutes-api's ``bundle._narrowed``: an unstated rule keeps the state at least ``incomplete``.

Covered here, over the v3 corpus (run spec v8, v2's shape): a stored report that states J1-J12
merges unchanged, as the evaluation has no J14 row, and a stored report without its J12 row fails
J12 in the chutes-sandboxes merge and is at least ``incomplete`` in chutes-api's. Run specs v1-v5
verify as stored, through their digest in the signed chain. Function-based tests only.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[3]
FIXTURES = REPO / "tests" / "fixtures"
for _root in (REPO / "src" / "chutes-sandbox-common",):
    if str(_root) not in sys.path:
        sys.path.insert(0, str(_root))

from chutes_sandbox_common import sandbox_session as ss  # noqa: E402

CORPUS_V3 = FIXTURES / "sandbox_runner_v3"

# The consumers' orders (chutes-sandboxes evidence.STATES and _WITHHOLDS; chutes-api
# bundle.STATES and _rank): least to most conservative.
STATES = ("pass", "incomplete", "pending", "fail")
WITHHOLDS = {"pass": 0, "not_applicable": 0, "unproven": 1, "fail": 2}


def golden(corpus: Path, gid: str) -> dict:
    return json.loads((corpus / "golden" / f"{gid}.json").read_text("ascii"))


def _stated_result(item: dict) -> str:
    result = item.get("result")
    return result if isinstance(result, str) and result in WITHHOLDS else "fail"


def sandboxes_merge(evaluated: dict, stated: dict) -> dict:
    """chutes-sandboxes' merge of the evaluation with the stored report (``evidence._rules`` and
    the state in ``conservative``): each evaluated rule at the worse of its result and the stored
    one for the same rule and trial, a rule the report does not state counting as ``fail``; then
    the stored failures the evaluation does not have; the state is the worst of both states, and
    ``fail`` when a rule fails."""
    said: dict = {}
    for item in stated["rules"]:
        said.setdefault((item["id"], item["trial_id"]), item)
    rules = []
    for item in evaluated["rules"]:
        other = said.pop((item["id"], item["trial_id"]), {})
        result = _stated_result(other)
        if WITHHOLDS[result] > WITHHOLDS[item["result"]]:
            item = dict(item, result=result, first_mismatch=other.get("first_mismatch"))
        rules.append(item)
    for (rule, trial_id), other in said.items():
        result = _stated_result(other)
        if WITHHOLDS[result] > 0:
            rules.append(
                {
                    "id": rule,
                    "result": result,
                    "trial_id": trial_id,
                    "first_mismatch": other.get("first_mismatch"),
                }
            )
    failing = "fail" if any(rule["result"] == "fail" for rule in rules) else "pass"
    states = (evaluated["state"], stated["state"], failing)
    return {"state": max(states, key=STATES.index), "rules": rules}


def api_claimed_state(evaluated: dict, stated: dict) -> str:
    """chutes-api's floor from the stored report (``bundle._narrowed``): the stored state, at
    least ``incomplete`` when the evaluation has a rule the report does not state."""
    said = {(item["id"], item["trial_id"]) for item in stated["rules"]}
    claimed = stated["state"]
    if any((item["id"], item["trial_id"]) not in said for item in evaluated["rules"]):
        claimed = max(claimed, "incomplete", key=STATES.index)
    return claimed


def without_j12(report: dict) -> dict:
    return dict(report, rules=[rule for rule in report["rules"] if rule["id"] != "J12"])


def test_the_merge_counts_an_unstated_rule_as_failed():
    """The merge rules above are the consumers' (not vacuous): a run spec v8 export whose stored
    report lacks its J12 row fails J12 in chutes-sandboxes' merge and is at least incomplete in
    chutes-api's."""
    document = golden(CORPUS_V3, "GR-01")
    stored = document["expected"]["report"]
    assert stored["state"] == "pass"
    evaluated = ss.check_run_bundle(document["view"])["crosscheck"]
    assert [rule["result"] for rule in evaluated["rules"] if rule["id"] == "J12"] == [
        "pass"
    ]
    merged = sandboxes_merge(evaluated, without_j12(stored))
    assert merged["state"] == "fail"
    assert [rule["id"] for rule in merged["rules"] if rule["result"] == "fail"] == [
        "J12"
    ]
    assert api_claimed_state(evaluated, without_j12(stored)) == "incomplete"
    assert sandboxes_merge(evaluated, stored)["state"] == "pass"


# --- shared-VM mode: a stored run spec v8 report gains no J14 row ----------------------------

GOLDEN_IDS_V3 = sorted(path.stem for path in (CORPUS_V3 / "golden").glob("*.json"))


@pytest.mark.parametrize("gid", GOLDEN_IDS_V3)
def test_a_stored_run_spec_v2_report_merges_unchanged(gid):
    """J14 is a rule of run spec v3's shape and later: a run spec v8 (v2's shape) export's stored
    report states J1-J12, and the evaluation of the export has no J14 row, so both consumers'
    merges leave it as it was."""
    document = golden(CORPUS_V3, gid)
    view, stored = document["view"], document["expected"]["report"]
    assert view["spec"]["schema"] == ss.RUN_SPEC_SCHEMA_V8
    assert ss.run_spec_shape(view["spec"]) == ss.RUN_SPEC_SCHEMA_V2
    assert {rule["id"] for rule in stored["rules"]} <= set(ss.RULES) - {"J14"}
    evaluated = ss.check_run_bundle(view)["crosscheck"]
    assert [rule for rule in evaluated["rules"] if rule["id"] == "J14"] == []
    merged = sandboxes_merge(evaluated, stored)
    assert merged["rules"] == evaluated["rules"] == stored["rules"]
    assert merged["state"] == evaluated["state"] == stored["state"]
    assert api_claimed_state(evaluated, stored) == stored["state"]

