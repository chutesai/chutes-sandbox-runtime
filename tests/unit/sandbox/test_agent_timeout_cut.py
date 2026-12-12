"""Harbor's agent-timeout cut, in the shared module so the offline verifier re-derives an API
``agent_timeout`` upgrade from the verified runner records.

The vectors are chutes-api's (``tests/unit/test_sandbox_agent_timeout.py``): the
records have the shape of the recorded run ``8cdc8cc8`` (sympy__sympy-23413, runner seqs 5186-5193): the
chat call's accept, then the runner's ``egress_advance`` from ``agent`` to ``grading`` on the
trial's agent sandbox, then the call's ``outcome_unknown`` outcome. Only that order explains the
gate's latch as the cut; any other latch gives None. Function-based tests only.

An instance failure (any 5xx but 502, 503, 504 and 529) that the encrypted path resent as
the next wire attempt of its call counts as a resent refusal does. The old answers are kept for
every record set without such a resend (the last tests).
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[3]
for _root in (REPO / "src" / "chutes-sandbox-common",):
    if str(_root) not in sys.path:
        sys.path.insert(0, str(_root))

from chutes_sandbox_common import sandbox_session as ss  # noqa: E402

TRIAL = "4fd816d7-1110-43ed-9c82-1dc8836fc345"
AGENT = "f66b8235-ddc0-4eb6-9bbf-e7d021740384"
RUNNER = "c1e00f37-fbd2-40b0-a090-c2623abb13e8"


def _record(seq, op, stage, data, observer="runner"):
    return {"seq": seq, "op": op, "stage": stage, "observer": observer, "data": data}


def _chat(seq, call_id, logical, *, wire=1, trial=TRIAL):
    data = {
        "call_id": call_id,
        "logical_call_id": logical,
        "wire_attempt": wire,
        "purpose": "chat",
        "trial_id": trial,
    }
    return _record(seq, "model_call", "accept", data)


def _settled(seq, call_id, status, http_status=None, observer="runner"):
    data = {
        "call_id": call_id,
        "status": status,
        "http_status": http_status,
        "error_code": None if status == "completed" else "model_provider_error",
        "response_received": http_status is not None,
    }
    return _record(seq, "model_call", "outcome", data, observer)


def _advance(seq, *, sandbox=AGENT, trial=TRIAL, frm="agent", to="grading"):
    data = {
        "call_id": f"c{seq}",
        "op": "egress_advance",
        "params": {"from": frm, "if_revision": 2, "to": to},
        "sandbox_id": sandbox,
        "trial_id": trial,
    }
    return _record(seq, "sandbox_call", "accept", data)


def _b1_cut() -> list[dict]:
    """Run 8cdc8cc8's cut: a completed call, then chat c2153 in flight when Harbor's agent
    timeout advanced the agent sandbox into grading (seq 5190), settled outcome_unknown after.
    """
    return [
        _chat(5100, "c2100", "l-0000000000aa"),
        _settled(5101, "c2100", "completed", 200),
        _chat(5188, "c2153", "l-4972c403bf71"),
        _record(5189, "egress_accept", "accept", {"conn_id": 415}, "egress"),
        _advance(5190),
        _record(5191, "egress_end", "outcome", {"conn_id": 415}, "egress"),
        _settled(5192, "c2153", "outcome_unknown"),
        _record(
            5193, "sandbox_call", "outcome", {"call_id": "c5190", "status": "completed"}
        ),
    ]


def test_b1s_cut_is_the_agent_timeout_detail():
    assert ss.agent_timeout_cut(_b1_cut(), TRIAL, AGENT, RUNNER) == {
        "source": "api",
        "code": "agent_timeout",
        "sandbox_id": RUNNER,
        "seq": 5190,
        "message": "Harbor's agent timeout ended the agent phase (egress_advance agent -> "
        "grading, runner seq 5190) with model call l-4972c403bf71 in flight; the verifier's "
        "reward decides the trial",
    }


def test_a_resent_refusal_before_the_cut_still_counts_as_the_cut():
    """A 502 answered and resent (wire attempt 2), the resend cut in flight: the cut explains
    the latch. A sandboxd-settled outcome at close after the cut is the same cut.
    """
    records = [
        _chat(10, "c1", "l-1"),
        _settled(11, "c1", "failed", 502),
        _chat(12, "c2", "l-1", wire=2),
        _advance(13),
        _settled(14, "c2", "outcome_unknown", observer="sandboxd"),
    ]
    assert ss.agent_timeout_cut(records, TRIAL, AGENT, RUNNER)["seq"] == 13


@pytest.mark.parametrize("status", ss.AGENT_TIMEOUT_RESENT_STATUSES)
def test_every_resent_status_is_tolerated(status):
    records = [
        _chat(10, "c1", "l-1"),
        _settled(11, "c1", "failed", status),
        _chat(12, "c2", "l-1", wire=2),
        _advance(13),
        _settled(14, "c2", "outcome_unknown"),
    ]
    assert ss.agent_timeout_cut(records, TRIAL, AGENT, RUNNER) is not None
    assert ss.AGENT_TIMEOUT_RESENT_STATUSES == (429, 502, 503, 504, 529)


def test_a_resent_529_before_the_cut_still_counts_as_the_cut():
    """Chutes' 529 "overloaded" is resent by the runner gate like 429 and 503: two 529s answered and
    resent, the third attempt cut in flight, is the cut."""
    records = [
        _chat(10, "c1", "l-1"),
        _settled(11, "c1", "failed", 529),
        _chat(12, "c2", "l-1", wire=2),
        _settled(13, "c2", "failed", 529),
        _chat(14, "c3", "l-1", wire=3),
        _advance(15),
        _settled(16, "c3", "outcome_unknown"),
    ]
    assert ss.agent_timeout_cut(records, TRIAL, AGENT, RUNNER)["seq"] == 15


@pytest.mark.parametrize(
    "status", [None, 200, 400, 401, 403, 404, 409, 410, 499, 600, "500", 500.0, True]
)
def test_a_status_rule_3a_does_not_count_is_not_tolerated(status):
    """Only the resent refusals and the resent instance failures are: any other failed answer
    (a 4xx the encrypted path resends to a fresh nonce or another instance included, and a
    status that is not an int) gives None, even when a later attempt of the same logical call
    is recorded."""
    records = [
        _chat(10, "c1", "l-1"),
        _settled(11, "c1", "failed", status),
        _chat(12, "c2", "l-1", wire=2),
        _advance(13),
        _settled(14, "c2", "outcome_unknown"),
    ]
    assert ss.agent_timeout_cut(records, TRIAL, AGENT, RUNNER) is None


# The encrypted path resends an instance failure (every 5xx but 502, 503, 504 and 529) at once to another
# attested instance, so rule 3a counts it as it counts a resent 529.
INSTANCE_FAILURES = sorted(frozenset(range(500, 600)) - {502, 503, 504, 529})


def test_the_instance_failure_statuses_are_the_runner_gates():
    """The runner gate's ``INSTANCE_FAILURE_STATUSES`` (chutes-sandboxes' ``gate.py``:
    ``frozenset(range(500, 600)) - RETRY_STATUSES``, RETRY_STATUSES the five resent refusals).
    The resent-refusal tuple keeps its name and bytes."""
    assert ss.AGENT_TIMEOUT_INSTANCE_FAILURE_STATUSES == frozenset(INSTANCE_FAILURES)
    assert isinstance(ss.AGENT_TIMEOUT_INSTANCE_FAILURE_STATUSES, frozenset)
    assert len(ss.AGENT_TIMEOUT_INSTANCE_FAILURE_STATUSES) == 96
    assert ss.AGENT_TIMEOUT_RESENT_STATUSES == (429, 502, 503, 504, 529)
    assert not set(ss.AGENT_TIMEOUT_RESENT_STATUSES) & set(
        ss.AGENT_TIMEOUT_INSTANCE_FAILURE_STATUSES
    )


@pytest.mark.parametrize("status", INSTANCE_FAILURES)
def test_every_resent_instance_failure_is_tolerated(status):
    records = [
        _chat(10, "c1", "l-1"),
        _settled(11, "c1", "failed", status),
        _chat(12, "c2", "l-1", wire=2),
        _advance(13),
        _settled(14, "c2", "outcome_unknown"),
    ]
    assert ss.agent_timeout_cut(records, TRIAL, AGENT, RUNNER) == {
        "source": "api",
        "code": "agent_timeout",
        "sandbox_id": RUNNER,
        "seq": 13,
        "message": ss.AGENT_TIMEOUT_MESSAGE.format(seq=13, calls="l-1"),
    }


def test_an_instance_failure_resent_and_answered_before_a_later_cut_counts():
    """A call answered 500 by one instance and resent to another, which answered;
    a later call cut in flight by Harbor's agent timeout. The verifier's reward decides it, as
    it would after a resent 529."""
    records = [
        _chat(10, "c1", "l-1"),
        _settled(11, "c1", "failed", 500),
        _chat(12, "c2", "l-1", wire=2),
        _settled(13, "c2", "completed", 200),
        _chat(14, "c3", "l-2"),
        _advance(15),
        _settled(16, "c3", "outcome_unknown"),
    ]
    detail = ss.agent_timeout_cut(records, TRIAL, AGENT, RUNNER)
    assert detail["seq"] == 15
    assert "with model call l-2 in flight" in detail["message"]


def test_resent_refusals_and_instance_failures_mix_in_one_call():
    records = [
        _chat(10, "c1", "l-1"),
        _settled(11, "c1", "failed", 529),
        _chat(12, "c2", "l-1", wire=2),
        _settled(13, "c2", "failed", 520),
        _chat(14, "c3", "l-1", wire=3),
        _settled(15, "c3", "failed", 502),
        _chat(16, "c4", "l-1", wire=4),
        _advance(17),
        _settled(18, "c4", "outcome_unknown"),
    ]
    assert ss.agent_timeout_cut(records, TRIAL, AGENT, RUNNER)["seq"] == 17


INSTANCE_FAILURE_NOT_A_CUT = {
    # A 5xx with no next wire attempt: the plaintext path latches on it at once, and on the
    # encrypted path it is the last attempt the call made.
    "not_resent_501": _b1_cut()[:2]
    + [_chat(5150, "c2150", "l-2"), _settled(5151, "c2150", "failed", 501)]
    + _b1_cut()[2:],
    # The next attempt recorded is another logical call's.
    "next_attempt_of_another_call": [
        _chat(10, "c1", "l-1"),
        _settled(11, "c1", "failed", 500),
        _chat(12, "c2", "l-2", wire=2),
        _advance(13),
        _settled(14, "c2", "outcome_unknown"),
    ],
    # A gap in the wire attempts: attempt 3 is not attempt 1's next.
    "next_attempt_skipped": [
        _chat(10, "c1", "l-1"),
        _settled(11, "c1", "failed", 500),
        _chat(12, "c3", "l-1", wire=3),
        _advance(13),
        _settled(14, "c3", "outcome_unknown"),
    ],
    # The resend's own refusal is one rule 3a never counts (a 403 nonce refusal).
    "resend_then_403": [
        _chat(10, "c1", "l-1"),
        _settled(11, "c1", "failed", 500),
        _chat(12, "c2", "l-1", wire=2),
        _settled(13, "c2", "failed", 403),
        _chat(14, "c3", "l-1", wire=3),
        _advance(15),
        _settled(16, "c3", "outcome_unknown"),
    ],
    # The resend went but the trial latched (the budget, a withheld response, a store failure).
    "resent_then_trial_latch": [
        _chat(10, "c1", "l-1"),
        _settled(11, "c1", "failed", 500),
        _chat(12, "c2", "l-1", wire=2),
        _advance(13),
        _settled(14, "c2", "outcome_unknown"),
        _record(15, "trial_latch", "event", {"trial_id": TRIAL, "reason": "budget"}),
    ],
    # No reply by the call's deadline: outcome_unknown before the agent phase ended.
    "no_reply_before_the_advance": [
        _chat(10, "c1", "l-1"),
        _settled(11, "c1", "failed", 500),
        _chat(12, "c2", "l-1", wire=2),
        _settled(13, "c2", "outcome_unknown"),
        _advance(14),
    ],
}


@pytest.mark.parametrize("case", sorted(INSTANCE_FAILURE_NOT_A_CUT))
def test_an_instance_failure_not_resent_as_the_next_attempt_is_not_the_cut(case):
    assert (
        ss.agent_timeout_cut(INSTANCE_FAILURE_NOT_A_CUT[case], TRIAL, AGENT, RUNNER)
        is None
    )


def test_two_calls_cut_in_flight_are_both_named():
    records = [
        _chat(10, "c1", "l-1"),
        _chat(11, "c2", "l-2"),
        _advance(12),
        _settled(13, "c2", "outcome_unknown"),
        _settled(14, "c1", "outcome_unknown"),
    ]
    detail = ss.agent_timeout_cut(records, TRIAL, AGENT, RUNNER)
    assert "with model call l-1, l-2 in flight" in detail["message"]


def _replace(records, seq, record):
    return [record if item["seq"] == seq else item for item in records]


NOT_A_CUT = {
    # The 540 s call deadline (or a lost connection): outcome_unknown before the agent phase
    # ended.
    "deadline_before_the_advance": [
        _chat(5188, "c2153", "l-4972c403bf71"),
        _settled(5189, "c2153", "outcome_unknown"),
        _advance(5190),
    ],
    # A provider error latches at once.
    "provider_error": _b1_cut()[:2]
    + [_chat(5150, "c2150", "l-2"), _settled(5151, "c2150", "failed", 500)]
    + _b1_cut()[2:],
    # A refusal whose resend never came (the deadline passed in the retry wait).
    "refusal_not_resent": _b1_cut()[:2]
    + [_chat(5150, "c2150", "l-2"), _settled(5151, "c2150", "failed", 502)]
    + _b1_cut()[2:],
    # A 529 whose resend never came: the persistent 529 latched at the call deadline.
    "529_not_resent": _b1_cut()[:2]
    + [_chat(5150, "c2150", "l-2"), _settled(5151, "c2150", "failed", 529)]
    + _b1_cut()[2:],
    # A withheld response, the budget or a store failure records a trial_latch.
    "trial_latch": _b1_cut()
    + [_record(5194, "trial_latch", "event", {"trial_id": TRIAL, "reason": "budget"})],
    # A call still without an outcome.
    "unsettled": _b1_cut()[:6],
    # No agent-phase end on the trial's agent sandbox.
    "no_advance": [r for r in _b1_cut() if r["seq"] != 5190],
    "another_sandbox": _replace(_b1_cut(), 5190, _advance(5190, sandbox="sbx-grader")),
    "another_trial": _replace(_b1_cut(), 5190, _advance(5190, trial="trial-other")),
    "setup_to_agent": _replace(
        _b1_cut(), 5190, _advance(5190, frm="setup", to="agent")
    ),
    # Every call completed: nothing was cut.
    "no_call_in_flight": _b1_cut()[:2] + [_advance(5190)],
}


@pytest.mark.parametrize("case", sorted(NOT_A_CUT))
def test_any_other_latch_is_not_the_cut(case):
    assert ss.agent_timeout_cut(NOT_A_CUT[case], TRIAL, AGENT, RUNNER) is None


def test_the_cut_needs_the_agent_and_the_runner_td():
    assert ss.agent_timeout_cut(_b1_cut(), TRIAL, None, RUNNER) is None
    assert ss.agent_timeout_cut(_b1_cut(), TRIAL, AGENT, None) is None


def test_only_the_first_agent_to_grading_advance_is_the_cut():
    records = _b1_cut() + [_advance(5194)]
    assert ss.agent_timeout_cut(records, TRIAL, AGENT, RUNNER)["seq"] == 5190


def test_a_long_message_is_cut_at_1024_characters():
    records = []
    for index in range(80):
        records.append(_chat(2 * index, f"c{index}", f"l-{index:0>24}"))
    records.append(_advance(1000))
    for index in range(80):
        records.append(_settled(1001 + index, f"c{index}", "outcome_unknown"))
    detail = ss.agent_timeout_cut(records, TRIAL, AGENT, RUNNER)
    assert len(detail["message"]) == 1024


# ------------------------------------- old exports keep their verdict
#
# The widening only turns a ``return None`` into ``continue`` for a failed instance-failure
# attempt followed by the next wire attempt of its call. The cut list is built from
# ``outcome_unknown`` calls alone, so a cut the old rule found holds with the same seq and message,
# and a trial without such a resend gets exactly the old answer. The old rule is this function with
# no instance-failure status counted (the base's code: only ``AGENT_TIMEOUT_RESENT_STATUSES``).


def _old_rule(monkeypatch, records, trial, agent, runner):
    with monkeypatch.context() as patched:
        patched.setattr(ss, "AGENT_TIMEOUT_INSTANCE_FAILURE_STATUSES", frozenset())
        return ss.agent_timeout_cut(records, trial, agent, runner)


def _resends_an_instance_failure(records) -> bool:
    attempts = {
        (r["data"].get("logical_call_id"), r["data"].get("wire_attempt"))
        for r in records
        if r.get("op") == "model_call" and r.get("stage") == "accept"
    }
    accepts = {
        r["data"].get("call_id"): r["data"]
        for r in records
        if r.get("op") == "model_call" and r.get("stage") == "accept"
    }
    for record in records:
        data = record.get("data") or {}
        if not (
            record.get("op") == "model_call"
            and record.get("stage") == "outcome"
            and data.get("status") == "failed"
            and type(data.get("http_status")) is int
            and data["http_status"] in ss.AGENT_TIMEOUT_INSTANCE_FAILURE_STATUSES
            and data.get("call_id") in accepts
        ):
            continue
        accept = accepts[data["call_id"]]
        if (accept["logical_call_id"], accept["wire_attempt"] + 1) in attempts:
            return True
    return False


def _this_files_vectors() -> list:
    vectors = [_b1_cut(), *NOT_A_CUT.values(), *INSTANCE_FAILURE_NOT_A_CUT.values()]
    for status in (
        *ss.AGENT_TIMEOUT_RESENT_STATUSES,
        400,
        403,
        404,
        500,
        501,
        520,
        530,
    ):
        vectors.append(
            [
                _chat(10, "c1", "l-1"),
                _settled(11, "c1", "failed", status),
                _chat(12, "c2", "l-1", wire=2),
                _advance(13),
                _settled(14, "c2", "outcome_unknown"),
            ]
        )
    return vectors


def test_every_vector_without_an_instance_failure_resend_keeps_the_old_answer(
    monkeypatch,
):
    """This file's vectors (chutes-api's and the recorded runs' shapes): equal under both rules,
    except the resent instance failures the new rule counts, which the old rule refused.
    """
    changed = 0
    for records in _this_files_vectors():
        old = _old_rule(monkeypatch, records, TRIAL, AGENT, RUNNER)
        new = ss.agent_timeout_cut(records, TRIAL, AGENT, RUNNER)
        if _resends_an_instance_failure(records):
            assert old is None or new == old
            changed += new != old
        else:
            assert new == old
    # 500, 501, 520 and 530 above: the old rule's "not tolerated" cases, now cuts.
    assert changed == 4


def test_the_runner_corpora_keep_their_answers(monkeypatch):
    """Every golden and mutation of ``sandbox_runner_v3`` (the corpus chutes-api and
    chutes-sandboxes copy), for every trial its runner records name and
    every TD as the agent sandbox: rule 3a's answer is the old one. None of them holds a resent
    instance failure."""
    import json

    fixtures = REPO / "tests" / "fixtures"
    if str(fixtures) not in sys.path:
        sys.path.insert(0, str(fixtures))
    import sandbox_runner_goldens as corpus

    views = []
    for corpus_dir in ("sandbox_runner_v3",):
        goldens = {}
        for path in sorted((fixtures / corpus_dir / "golden").glob("*.json")):
            goldens[path.stem] = json.loads(path.read_text("ascii"))["view"]
            views.append(goldens[path.stem])
        for path in sorted((fixtures / corpus_dir / "mutations").glob("*.json")):
            document = json.loads(path.read_text("ascii"))
            views.append(
                corpus.apply_patch(goldens[document["base"]], document["patch"])
            )
    assert len(views) == len(corpus.GOLDENS_V3) + len(corpus.MUTATIONS_V3)
    checked = 0
    for view in views:
        records = [item["record"] for item in view["runner"]["records"]]
        assert not _resends_an_instance_failure(records)
        runner = view["runner"]["sandbox_id"]
        trials = {(r.get("data") or {}).get("trial_id") for r in records} - {None}
        for trial in sorted(trials):
            for agent in sorted(view["sandboxes"]) or [AGENT]:
                old = _old_rule(monkeypatch, records, trial, agent, runner)
                assert ss.agent_timeout_cut(records, trial, agent, runner) == old
                checked += 1
    assert checked > 150


_STEPS = (
    ("completed", 200),
    ("failed", 429),
    ("failed", 502),
    ("failed", 529),
    ("failed", 500),
    ("failed", 501),
    ("failed", 520),
    ("failed", 599),
    ("failed", 400),
    ("failed", 403),
    ("failed", 404),
    ("failed", 200),
    ("failed", None),
    ("outcome_unknown", None),
    (None, None),
)


def _chain(first: tuple, second: str, advance_early: bool) -> list:
    """Call l-1's wire attempts ``first`` (each a status and http status, None: no outcome),
    then call l-2, cut in flight or completed, and the advance (after l-1's outcomes, or
    between l-1's last accept and its outcome)."""
    records, seq = [], 10
    for wire, (status, http) in enumerate(first, 1):
        records.append(_chat(seq, f"a{wire}", "l-1", wire=wire))
        seq += 1
        last = wire == len(first)
        if last and advance_early:
            records.append(_advance(seq))
            seq += 1
        if status is not None:
            records.append(_settled(seq, f"a{wire}", status, http))
            seq += 1
    records.append(_chat(seq, "b1", "l-2"))
    seq += 1
    if not advance_early:
        records.append(_advance(seq))
        seq += 1
    if second == "cut":
        records.append(_settled(seq, "b1", "outcome_unknown"))
    else:
        records.append(_settled(seq, "b1", "completed", 200))
    return records


def test_the_widening_is_monotonic_over_every_short_chain(monkeypatch):
    """All 4,800 chains of up to three wire attempts on one call beside a second call: a cut the
    old rule found is found again, identical; an answer changes only for a chain that resends an
    instance failure, and only from None to a cut."""
    chains = changed = 0
    firsts = [(a,) for a in _STEPS]
    firsts += [(a, b) for a in _STEPS for b in _STEPS]
    firsts += [(a, b, c) for a in _STEPS[:8] for b in _STEPS[:8] for c in _STEPS]
    for first in firsts:
        for second in ("cut", "completed"):
            for advance_early in (False, True):
                records = _chain(first, second, advance_early)
                old = _old_rule(monkeypatch, records, TRIAL, AGENT, RUNNER)
                new = ss.agent_timeout_cut(records, TRIAL, AGENT, RUNNER)
                chains += 1
                if new != old:
                    assert old is None and new is not None
                    assert _resends_an_instance_failure(records)
                    changed += 1
                elif old is not None:
                    assert new == old
    assert chains == 4 * len(firsts) == 4800
    assert changed > 0
