"""The runner corpus in the v3 formats.

``sandbox_runner_v3/`` is the runner corpus written with v3 sessions and records for every TD and
run spec v8 (v2's shape), plus J12's goldens (GR-08, GR-09) and mutations (M-52 to M-54). Every
golden passes J12; J12's mutations change J12 alone. Function-based tests only.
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

import sandbox_runner_goldens as corpus  # noqa: E402
from chutes_sandbox_common import sandbox_session as ss  # noqa: E402

CORPUS = FIXTURES / "sandbox_runner_v3"
GOLDEN_IDS = list(corpus.GOLDENS_V3)
MUTATION_IDS = [item[0] for item in corpus.MUTATIONS_V3]
_CACHE: dict = {}


def load(corpus_dir: Path, kind: str, name: str) -> dict:
    key = (corpus_dir, kind, name)
    if key not in _CACHE:
        _CACHE[key] = json.loads(
            (corpus_dir / kind / f"{name}.json").read_text("ascii")
        )
    return _CACHE[key]


def test_the_v3_corpus_holds_exactly_the_registered_files():
    assert sorted(p.stem for p in (CORPUS / "golden").glob("*.json")) == sorted(
        GOLDEN_IDS
    )
    assert sorted(p.stem for p in (CORPUS / "mutations").glob("*.json")) == sorted(
        MUTATION_IDS
    )
    assert set(GOLDEN_IDS) == set(corpus.GOLDENS) | {"GR-08", "GR-09"}
    assert set(MUTATION_IDS) == {item[0] for item in corpus.MUTATIONS} | {
        "M-52",
        "M-53",
        "M-54",
    }


@pytest.mark.parametrize("gid", GOLDEN_IDS)
def test_golden_v3(gid):
    document = load(CORPUS, "golden", gid)
    assert document["schema"] == corpus.GOLDEN_SCHEMA and document["id"] == gid
    view = document["view"]
    assert view["spec"]["schema"] == ss.RUN_SPEC_SCHEMA_V8
    assert view["runner"]["session"]["schema"] == ss.SESSION_SCHEMA_V3
    for entry in view["sandboxes"].values():
        if entry["session"] is not None:
            assert entry["session"]["schema"] == ss.SESSION_SCHEMA_V3
            assert entry["session"]["tee_type"] == view["spec"]["tee_type"]
            for item in entry["records"]:
                assert item["record"]["schema"] == ss.RECORD_SCHEMA_V3
    report, flags = corpus.evaluate(view)
    assert report == document["expected"]["report"]
    assert flags == document["expected"]["flags"]
    assert [rule for rule in report["rules"] if rule["result"] == "fail"] == []
    assert [rule["result"] for rule in report["rules"] if rule["id"] == "J12"] == [
        "pass"
    ]
    assert corpus.check_asserts(view, report, flags, document["asserts"]) == []
    assert document["asserts"] == corpus.GOLDENS_V3[gid][2]


@pytest.mark.parametrize("mid", MUTATION_IDS)
def test_mutation_v3(mid):
    document = load(CORPUS, "mutations", mid)
    assert document["schema"] == corpus.MUTATION_SCHEMA and document["id"] == mid
    base = load(CORPUS, "golden", document["base"])
    view = corpus.apply_patch(base["view"], document["patch"])
    assert view != base["view"]
    report = ss.crosscheck(view)
    expected = document["expected"]
    named = [
        rule
        for rule in report["rules"]
        if rule["id"] == expected["rule"] and rule["result"] == expected["result"]
    ]
    assert named, report["rules"]
    assert named[0]["trial_id"] == expected["trial_id"]
    assert named[0]["first_mismatch"] == expected["first_mismatch"]
    assert corpus._changed(base["expected"]["report"], report) == expected["changed"]
    assert report["state"] == expected["state"]
    registered = next(item for item in corpus.MUTATIONS_V3 if item[0] == mid)
    assert (document["base"], expected["rule"]) == (
        registered[1],
        registered[4]["rule"],
    )


@pytest.mark.parametrize("mid", ["M-52", "M-53", "M-54"])
def test_the_j12_mutations_change_only_j12(mid):
    expected = load(CORPUS, "mutations", mid)["expected"]
    assert expected["rule"] == "J12" and expected["trial_id"] is None
    assert expected["changed"] == [{"id": "J12", "result": "fail", "trial_id": None}]


@pytest.mark.parametrize("gid", ["GR-02", "GT-08", "GR-08"])
def test_v3_sandbox_chains_check_complete_with_their_clock(gid):
    view = load(CORPUS, "golden", gid)["view"]
    checked = 0
    for entry in view["sandboxes"].values():
        if entry["session"] is None:
            continue
        result = ss.check_any_bundle(
            entry["session"], entry["session_signature"], entry["records"]
        )
        assert result == ss.check_bundle_v3(
            entry["session"], entry["session_signature"], entry["records"]
        )
        assert result["state"] in ("complete", "incomplete"), result
        if entry["records"]:
            assert result["clock"]["last_mono_ns"] == (
                entry["records"][-1]["record"]["mono_end_ns"]
            )
        checked += 1
    assert checked
