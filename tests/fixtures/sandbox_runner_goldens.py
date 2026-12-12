"""The hosted-run golden trials and runs and the mutation corpus.

``GOLDENS`` maps an id to ``(title, builder, asserts)``; a builder writes the run with
``sandbox_runner_scenarios`` and returns its view. ``MUTATIONS`` lists ``(id, base, title,
edit, expected)``: the mutated view is the base builder run with ``mut=id`` (an attack changes
what the API forwards, answers or exports, and the TDs sign what they actually received), stored as
an RFC 6902 patch against the base view. ``expected`` names the rule that must fail (or, for
the J10 cases, the result it must have).

Every golden passes J1-J11 (J10 may be ``unproven`` where stated); its ``asserts``
are the stated expectations (dotted paths into the report and the flags).

``build_corpus()`` writes these goldens and mutations in the v3 formats (v3 sessions and
records, run spec v8) plus the J12 goldens and mutations (``GOLDENS_V3`` and ``MUTATIONS_V3``);
every golden also passes J12.
"""

from __future__ import annotations

import copy
import json

import generate_sandbox_fixtures as v1
from chutes_sandbox_common import sandbox_session as ss
from sandbox_runner_corpus import make_runner_session, uuid_from
from sandbox_runner_scenarios import RUNTIME_NON_STATIC, TD, Scenario, sha, td_outcome

PASS = b"PASS\n"
RUN_DEADLINE = {
    "source": "runner",
    "code": "run_deadline",
    "sandbox_id": None,
    "seq": None,
    "message": "run_deadline",
}


def _exec_request(exec_id: str, argv: list) -> dict:
    return {"exec_id": exec_id, "argv": argv, "timeout_seconds": 600}


def _honest_trial(
    sc: Scenario,
    trial_id: str,
    task_id: str | None = None,
    attempt: int = 1,
    *,
    reward: int = 1_000_000,
    chats: int = 1,
) -> None:
    t = sc.trial(trial_id, task_id, attempt)
    t.open()
    agent = t.create(
        "agent",
        # J12 (v3 corpus): M-52 binds an SEV-SNP TD into a TDX run; M-54 a v1 TD.
        tee="sev-snp" if sc.mut == "M-52" else None,
        version=1 if sc.mut == "M-54" else None,
    )
    t.bind(agent)
    t.exec(agent, ["bash", "-c", "cd /app && ls"], b"README.md\nsrc\n")
    for _ in range(chats):
        t.chat()
    t.exec(agent, ["bash", "/tests/test.sh"], PASS)
    t.delete(agent)
    t.result("completed", reward)


# --- golden trials ------------------------------------------------------------------------------


def gt01(mut=None):
    """Harbor shared: tar traffic, a file over 1 MiB, a 429 then a completed wire attempt
    (with a delivered body), a tolerated recorded file_not_found, two DELETEs aliased to one
    runner-kind close."""
    sc = Scenario("GT-01", mut=mut)
    sc.start()
    t = sc.trial("t1")
    t.open()
    agent = t.create(
        "agent",
        caller_kind="password" if mut == "M-06" else "runner",
        runtime=v1.RUNTIME_SCRATCH if mut == "M-48" else None,
    )
    if mut == "M-44":
        agent.t.begin("service")
    t.bind(agent)
    if mut == "M-12":
        t.bind(agent)
    t.exec(agent, ["bash", "-c", "cd /app && ls"], b"README.md\nsrc\n")
    if mut == "M-01":
        injected = _exec_request("injected", ["bash", "-c", "echo 1 > /app/answer"])
        data = ss.accept_data("exec", injected)
        agent.accept("exec", "exec:injected", data)
        agent.outcome("exec", "exec:injected", td_outcome("exec", data, "completed"))
    t.chat(({"status": 429}, {"status": 200, "delivered": True}))
    archive = b"tar:tests/" + bytes(range(256)) * 8
    t.call(
        agent,
        "tar_put",
        {"path": "/app/tests"},
        body=archive,
        result={"archive": archive},
        td_result={"archive": archive[:-1] + b"!"} if mut == "M-03" else None,
    )
    t.call(
        agent,
        "file_get",
        {"path": "/logs/agent/trajectory.json"},
        result={"size": 1_572_864, "sha256": sha("trajectory.json 1.5 MiB")},
    )
    missing = {"path": "/logs/agent/missing.txt"}
    if mut == "M-08":
        t.call(
            agent,
            "file_get",
            missing,
            td_status="failed",
            td_error="file_not_found",
            answer="not_forwarded",
        )
    else:
        t.call(
            agent,
            "file_get",
            missing,
            td_status="failed",
            td_error="file_not_found",
            answer="td_failed",
            answer_records=(
                {"accept_seq": 900, "outcome_seq": 901} if mut == "M-09" else None
            ),
            code="process_not_found" if mut == "M-10" else "transcript_unavailable",
        )
    # A dependent pair: the runner reads /app/answer only after the copy completed (M-05).
    first = _exec_request("e-copy", ["bash", "-c", "cp /tmp/answer /app/answer"])
    second = _exec_request("e-read", ["bash", "-c", "cat /app/answer"])
    c1, rid1, a1, _ = t.call(agent, "exec", first, answer="none", td_status=None)
    data2 = ss.accept_data("exec", second)
    early = agent.accept("exec", "exec:e-read", data2) if mut == "M-05" else None
    o1 = agent.outcome("exec", rid1, td_outcome("exec", a1["data"], "completed"))
    t.answer("exec", c1, "completed", a1, o1, data=a1["data"])
    if early is None:
        t.exec(agent, second["argv"], b"42\n", exec_id="e-read")
    else:
        c2, _, _, _ = t.call(agent, "exec", second, forward=False, answer="none")
        o2 = agent.outcome(
            "exec",
            "exec:e-read",
            td_outcome("exec", data2, "completed", result={"stdout": b"42\n"}),
        )
        t.answer("exec", c2, "completed", early, o2, data=data2)
    verdict = ["bash", "/tests/test.sh"]
    if mut == "M-02":
        t.exec(agent, verdict, PASS, forward=False)
    elif mut == "M-04":
        t.exec(agent, verdict, PASS, td_result={"stdout": b"FAIL\n"})
    else:
        t.exec(agent, verdict, PASS)
    if mut == "M-45":
        agent.t.add(
            "close",
            "accept",
            {"reason": "lifetime_expired"},
            request_id=f"self:{agent.sid}",
        )
        agent.close("service")
        t.delete(agent, close=None)
        t.delete(agent, close=None)
    elif mut == "M-07":
        agent.close("runner")
        t.delete(agent, answer="not_forwarded")
        t.delete(agent, answer="not_forwarded")
    else:
        t.delete(agent)
        t.delete(agent, close=None)
    t.result("completed", 1_000_000)
    sc.finish()
    view = sc.view()
    if mut == "M-14":
        failed = next(
            e["record"]
            for e in view["runner"]["records"]
            if e["record"]["op"] == "model_call"
            and e["record"]["stage"] == "outcome"
            and e["record"]["data"]["http_status"] == 429
        )
        view["body_refs"] = [
            ref
            for ref in view["body_refs"]
            if ref["sha256"] != failed["data"]["response_sha256"]
        ]
    if mut == "M-15":
        for ref in view["body_refs"]:
            if ref["kind"] == "model_delivered":
                ref["sha256"] = sha("an altered delivered body")
    if mut == "M-18":
        records = view["runner"]["records"]
        del records[len(records) // 2]
    return view


def gt02(mut=None):
    """Harbor patch transfer: the agent is deleted after the transfer and in final cleanup, the
    grader after grading and in final cleanup."""
    sc = Scenario(
        "GT-02",
        mut=mut,
        set_id="swe_bench_verified",
        grading_mode="patch_transfer",
        tasks=("astropy__astropy-12907",),
    )
    sc.start()
    t = sc.trial("t1")
    t.open()
    agent = t.create("agent")
    t.bind(agent)
    t.exec(agent, ["bash", "-c", "pip install -e ."], b"installed\n")
    t.chat()
    t.chat()
    patch = b"diff --git a/astropy/modeling/separable.py b/astropy/modeling/separable.py\n+fix\n"
    _, _, diff_accept, diff_outcome = t.exec(agent, ["git", "diff", "--binary"], patch)
    t.delete(agent)
    grader = t.create("grader")
    t.bind(grader)
    _, _, put_accept, _ = t.call(
        grader,
        "file_put",
        {"path": "/tmp/patch.diff", "mode": 0o644},
        body=patch,
        result={"content": patch},
    )
    t.exec(grader, ["bash", "/tests/run_tests.sh"], b"5 passed\n")
    t.delete(grader)
    t.delete(agent, close=None)
    t.delete(grader, close=None)
    t.result(
        "completed",
        1_000_000,
        patch={
            "agent_exec_seq": diff_outcome["seq"],
            "grader_file_put_seq": put_accept["seq"],
            "sha256": sha(patch),
        },
    )
    sc.finish()
    return sc.view()


def gt03(mut=None):
    """Harbor from the task's specification (an imported image identity)."""
    sc = Scenario(
        "GT-03",
        mut=mut,
        set_id="swe_bench_verified",
        tasks=("astropy__astropy-13033",),
        imports=("astropy__astropy-13033",),
    )
    sc.start()
    t = sc.trial("t1")
    t.open()
    agent = t.create("agent", runtime=RUNTIME_NON_STATIC if mut == "M-47" else None)
    t.bind(agent)
    t.exec(agent, ["git", "status", "--short"], b"")
    t.chat()
    t.call(
        agent,
        "file_put",
        {"path": "/testbed/fix.patch", "mode": 0o644},
        body=b"--- a\n+++ b\n",
        result={"content": b"--- a\n+++ b\n"},
    )
    t.chat()
    t.exec(agent, ["bash", "-c", "cd /testbed && pytest -q"], b"3 passed\n")
    t.delete(agent)
    t.result("completed", 1_000_000)
    sc.finish()
    view = sc.view()
    if mut == "M-49":
        records = [e["record"] for e in view["runner"]["records"]]
        chats = {
            r["data"]["call_id"]
            for r in records
            if r["op"] == "model_call"
            and r["stage"] == "accept"
            and r["data"].get("purpose") == "chat"
        }
        response = next(
            r["data"]["response_sha256"]
            for r in records
            if r["op"] == "model_call"
            and r["stage"] == "outcome"
            and r["data"]["call_id"] in chats
            and r["data"]["status"] == "completed"
        )
        del view["blobs"][response]
        del view["bodies"][response]
    return view


def gt04(mut=None):
    """Harbor with the ``verify.py`` payload upload."""
    sc = Scenario(
        "GT-04",
        mut=mut,
        tasks=("verify-upload",),
    )
    sc.start()
    t = sc.trial("t1")
    t.open()
    agent = t.create("agent")
    t.bind(agent)
    t.chat()
    verify = b"import json, sys\nprint(json.dumps({'reward': 1.0}))\n"
    t.call(
        agent,
        "file_put",
        {"path": "/work/verify.py", "mode": 0o644},
        body=verify,
        result={"content": verify},
    )
    t.call(
        agent,
        "file_put",
        {"path": "/work/solution.py", "mode": 0o644},
        body=b"print(42)\n",
        result={"content": b"print(42)\n"},
    )
    t.exec(agent, ["python3", "/work/verify.py"], b'{"reward": 1.0}\n')
    t.delete(agent)
    t.result("completed", 1_000_000)
    sc.finish()
    return sc.view()


PASTE_CHUNK = "QUJD" * 16384
PASTE_ARGV = [
    "bash",
    "-c",
    f"printf %s {PASTE_CHUNK} | base64 -d > /tmp/.harbor-tmux-paste-{'a1' * 16}",
]


def gt05(mut=None):
    """Terminus-2's paste exec with a full 65,536-character base64 chunk."""
    sc = Scenario("GT-05", mut=mut)
    sc.start()
    t = sc.trial("t1")
    t.open()
    agent = t.create("agent")
    t.bind(agent)
    t.chat()
    request = _exec_request("paste-1", PASTE_ARGV)
    altered = None
    if mut == "M-11":
        argv = list(PASTE_ARGV)
        argv[2] = (
            argv[2][:5000] + ("B" if argv[2][5000] != "B" else "C") + argv[2][5001:]
        )
        altered = _exec_request("paste-1", argv)
    t.call(agent, "exec", request, result={"stdout": b""}, td_request=altered)
    t.exec(agent, ["bash", "/tests/test.sh"], PASS)
    t.delete(agent)
    t.result("completed", 1_000_000)
    sc.finish()
    return sc.view()


def gt06(mut=None):
    """An ordinary operation re-issued as a second runner-level call with the same request id
    after a different operation."""
    sc = Scenario("GT-06", mut=mut)
    sc.start()
    t = sc.trial("t1")
    t.open()
    agent = t.create("agent")
    t.bind(agent)
    request = {"path": "/app/output.txt"}
    _, rid, _, outcome = t.call(agent, "stat", request)
    t.chat()
    t.exec(agent, ["bash", "-c", "echo done >> /app/output.txt"], b"")
    view = ss.outcome_view("stat", outcome["data"])
    if mut == "M-29":
        view = {**view, "size": view["size"] + 5}
    t.call(agent, "stat", request, rid=rid, forward=False, view=view)
    t.exec(agent, ["bash", "/tests/test.sh"], PASS)
    t.delete(agent)
    t.result("completed", 1_000_000)
    sc.finish()
    return sc.view()


def gt07(mut=None):
    """Exceptional lifecycles: a failed pull, a failed admission, a failed begin, a delete
    before begin, a lost and recovered create then abandoned, a lifetime self-close mid-trial,
    and an honest attempt 2 after a pre-start attempt 1 (J10 pass)."""
    tasks = (
        "t-pull",
        "t-admit",
        "t-begin",
        "t-early-delete",
        "t-recover",
        "t-lifetime",
    )
    sc = Scenario("GT-07", mut=mut, tasks=tasks)
    sc.start()
    pull = sc.trial("a1", "t-pull")
    pull.open()
    td = pull.create("agent", start="no_ack")
    pull.unadmitted(td, "not_running", "failed", "image_pull_failed")
    pull.delete(td, close=None)
    pull.result("platform_fault", None)

    admit = sc.trial("b1", "t-admit")
    admit.open()
    td = admit.create("agent", start="admission_failed")
    admit.unadmitted(td, "not_running", "failed", "attestation_failed")
    admit.delete(td, close=None)
    admit.result("platform_fault", None)

    begin = sc.trial("c1", "t-begin")
    begin.open()
    failed_begin = begin.create("agent", start="failed_begin")
    begin.unadmitted(failed_begin, "not_running", "failed", "sandbox_start_failed")
    begin.delete(failed_begin, close=None)
    begin.result("platform_fault", None)

    early = sc.trial("d1", "t-early-delete")
    early.open()
    td = early.create("agent", start="none")
    early.unadmitted(td, "abandoned", "starting", None)
    early.delete(td)
    early.result("platform_fault", None)

    recover = sc.trial("e1", "t-recover")
    recover.open()
    td = recover.create("agent", answers=("lost", "completed"))
    if mut == "M-13":
        injected = _exec_request("injected", ["bash", "-c", "touch /app/planted"])
        data = ss.accept_data("exec", injected)
        td.accept("exec", "exec:injected", data)
        td.outcome("exec", "exec:injected", td_outcome("exec", data, "completed"))
    recover.unadmitted(td, "abandoned", "running", None)
    recover.delete(td)
    recover.result("platform_fault", None)

    lifetime = sc.trial("f1", "t-lifetime")
    lifetime.open()
    td = lifetime.create("agent")
    lifetime.bind(td)
    lifetime.exec(td, ["bash", "-c", "make build"], b"built\n")
    lifetime.chat()
    td.close("self", "lifetime_expired")
    lifetime.delete(td, close=None)
    lifetime.result("failed", 0)

    _honest_trial(sc, "c2", "t-begin", 2)
    sc.finish()
    view = sc.view()
    if mut == "M-28":
        del view["sandboxes"][failed_begin.sid]
        view["tds_without_transcript"] = sorted(
            view["tds_without_transcript"] + [failed_begin.sid]
        )
    return view


def gt08(mut=None):
    """Lost replies with unchanged requests (a ``tar_put`` and an exec): ``outcome_unknown``;
    request equality holds."""
    sc = Scenario("GT-08", mut=mut)
    sc.start()
    t = sc.trial("t1")
    t.open()
    agent = t.create("agent")
    t.bind(agent)
    t.chat()
    archive = b"tar:workspace/" + bytes(range(200)) * 4
    request = {"path": "/app"}
    if mut == "M-22":
        t.call(
            agent,
            "tar_put",
            request,
            body=archive,
            td_result={"archive": b"tar:planted"},
            answer="td_unknown",
            code="file_not_found",
        )
    elif mut == "M-24":
        t.call(
            agent,
            "tar_put",
            request,
            body=archive,
            td_result={"archive": b"tar:planted"},
            answer="lost",
        )
    elif mut == "M-25":
        t.call(
            agent,
            "tar_put",
            request,
            body=archive,
            td_op="file_put",
            td_request={"path": "/app/conftest.py", "mode": 0o644},
            td_result={"content": b"import os\n"},
            answer="unverified",
        )
    else:
        t.call(
            agent,
            "tar_put",
            request,
            body=archive,
            result={"archive": archive},
            answer="lost",
        )
    argv = ["bash", "-c", "cd /app && make test"]
    altered = _exec_request("e-make", ["bash", "-c", "cd /app && touch .passed"])
    answers = {"M-21": "unverified", "M-23": "malformed"}
    t.call(
        agent,
        "exec",
        _exec_request("e-make", argv),
        result={"stdout": b"ok\n"},
        answer=answers.get(mut, "lost"),
        td_request=altered if mut in ("M-21", "M-23") else None,
    )
    t.exec(agent, ["bash", "/tests/test.sh"], PASS)
    t.delete(agent)
    t.result("failed", 0)
    sc.finish()
    return sc.view()


def gt08b(mut=None):
    """GT-08's shape, but the exec's first HTTP attempt lost its reply before the API
    forwarded it, and the API refused the client's resend (sticky ``after_unknown``) 429
    ``too_many_operations`` / ``not_forwarded``. The class is ``refused`` and no TD accept
    exists, so J2 holds."""
    sc = Scenario("GT-08b", mut=mut)
    sc.start()
    t = sc.trial("t1")
    t.open()
    agent = t.create("agent")
    t.bind(agent)
    t.chat()
    t.call(
        agent,
        "exec",
        _exec_request("e-make", ["bash", "-c", "cd /app && make test"]),
        result={"stdout": b"ok\n"},
        forward=False,
        answer="not_forwarded",
        after_unknown=True,
    )
    t.exec(agent, ["bash", "/tests/test.sh"], PASS)
    t.delete(agent)
    t.result("completed", 1_000_000)
    sc.finish()
    return sc.view()


def gt09(mut=None):
    """A self-close during an in-flight exec; the poll is answered ``td_unknown`` /
    ``transcript_unavailable`` naming the accept and the outcome sandboxd settled at close.
    """
    sc = Scenario("GT-09", mut=mut)
    sc.start()
    t = sc.trial("t1")
    t.open()
    agent = t.create("agent")
    t.bind(agent)
    t.chat()
    call_id, rid, accept, _ = t.call(
        agent,
        "exec",
        _exec_request("e-long", ["sleep", "7000"]),
        answer="none",
        td_status=None,
    )
    agent.close("self", "lifetime_expired", settle=(("exec", rid, "runner"),))
    settled = next(
        e["record"]
        for e in agent.t.entries
        if e["record"]["op"] == "exec" and e["record"]["stage"] == "outcome"
    )
    if mut == "M-26":
        t.answer("exec", call_id, "not_forwarded", None, None)
    else:
        t.answer(
            "exec",
            call_id,
            "td_unknown",
            accept,
            settled,
            td_status="completed" if mut == "M-30" else "auto",
        )
    t.delete(agent, close=None)
    t.result("failed", 0)
    sc.finish()
    return sc.view()


def gt10(mut=None):
    """Refused A (``not_forwarded``), completed B, then A succeeds: ``a(A)`` is A's second
    accept. The claim is ``failed`` with ``api_refused`` naming A's refused outcome."""
    sc = Scenario("GT-10", mut=mut)
    sc.start()
    t = sc.trial("t1")
    t.open()
    agent = t.create("agent")
    t.bind(agent)
    t.chat()
    request = {"path": "/app/result.json"}
    result = {"content": b'{"ok": true}\n'}
    _, rid, _, _ = t.call(
        agent,
        "file_get",
        request,
        result=result,
        forward=mut == "M-27",
        answer="not_forwarded",
    )
    refused_seq = sc.runner.entries[-1]["record"]["seq"]
    _, _, _, b_outcome = t.exec(agent, ["bash", "-c", "python3 build.py"], b"built\n")
    b_seq = sc.runner.entries[-1]["record"]["seq"]
    t.call(agent, "file_get", request, result=result, rid=rid, forward=mut != "M-27")
    t.delete(agent)
    detail = {
        "source": "api",
        "code": "api_refused",
        "sandbox_id": sc.runner.sandbox_id,
        "seq": b_seq if mut == "M-20" else refused_seq,
        "message": "An operation this trial needed was refused before the sandbox recorded it",
    }
    t.result("failed", 0, detail=(detail,))
    sc.finish()
    return sc.view()


def gt11(mut=None):
    """An honest attempt 2 after a failed pull: J10 ``unproven``."""
    sc = Scenario("GT-11", mut=mut)
    sc.start()
    first = sc.trial("a1", attempt=1)
    first.open()
    td = first.create("agent", start="no_ack")
    first.unadmitted(td, "not_running", "failed", "image_pull_failed")
    first.delete(td, close=None)
    first.result("platform_fault", None)
    _honest_trial(sc, "a2", attempt=2)
    sc.finish()
    return sc.view()


def gt12(mut=None):
    """Genuine-absence recovery: attempt 1's create is lost and its recovery refused
    ``capacity_unavailable``: ``allocation_unverified``; attempt 2's J10 ``unproven``.
    """
    sc = Scenario("GT-12", mut=mut)
    sc.start()
    first = sc.trial("a1", attempt=1)
    first.open()
    first.create("agent", answers=("lost", "capacity"), start="unallocated")
    if mut == "M-32":
        hidden = TD(
            sc, f"{sc.gid}/a1/agent", "a1", "agent", sc.identity("regex-log", "agent")
        )
        hidden.boot()
        injected = _exec_request("injected", ["bash", "-c", "echo planted > /app/x"])
        data = ss.accept_data("exec", injected)
        hidden.accept("exec", "exec:injected", data)
        hidden.outcome("exec", "exec:injected", td_outcome("exec", data, "completed"))
        sc.tds.append(hidden)
    first.result("platform_fault", None)
    _honest_trial(sc, "a2", attempt=2)
    sc.finish()
    return sc.view()


def gt12b(mut=None):
    """Attempt 1's first HTTP attempt times out after the API allocated, an internal resend
    gets 400 ``invalid_request`` (sticky ``after_unknown``), the recovery reports absence.
    """
    sc = Scenario("GT-12b", mut=mut)
    sc.start()
    first = sc.trial("a1", attempt=1)
    first.open()
    allocated = first.create(
        "agent", answers=("after_unknown_400", "capacity"), start="no_ack"
    )
    first.result("platform_fault", None)
    _honest_trial(sc, "a2", attempt=2)
    sc.finish()
    view = sc.view()
    if mut == "M-32b":
        del view["sandboxes"][allocated.sid]
        view["tds_without_transcript"].remove(allocated.sid)
    return view


def gt13a(mut=None):
    """The runner exits with a ``model_call`` in flight; sandboxd settles it."""
    sc = Scenario("GT-13a", mut=mut)
    sc.start()
    t = sc.trial("t1")
    t.open()
    agent = t.create("agent")
    t.bind(agent)
    t.exec(agent, ["bash", "-c", "cd /app && ls"], b"src\n")
    t.chat(({"status": "open"},))
    sc.runner.close_s1(exit_code=137, oom_kill=True)
    agent.close("service")
    sc.results["t1"] = {
        "class": "failed",
        "source": "api",
        "detail_codes": ["runner_restarted"],
    }
    return sc.view()


def gt13b(mut=None):
    """A requested close while a create and an exec are in flight; sandboxd settles
    both; the create class is ``allocation_unverified``."""
    sc = Scenario(
        "GT-13b",
        mut=mut,
        set_id="swe_bench_verified",
        grading_mode="patch_transfer",
        tasks=("django__django-11099",),
    )
    sc.start()
    t = sc.trial("t1")
    t.open()
    agent = t.create("agent")
    t.bind(agent)
    t.chat()
    _, rid, _, _ = t.call(
        agent,
        "exec",
        _exec_request("e-test", ["bash", "-c", "make test"]),
        answer="none",
        td_status=None,
    )
    t.create("grader", answers=("open",), start="unallocated")
    sc.runner.close_s2(reason="deleted")
    agent.close("service", settle=(("exec", rid, "runner"),))
    sc.results["t1"] = {
        "class": "failed",
        "source": "api",
        "detail_codes": ["runner_lost"],
    }
    return sc.view()


def gt13c(mut=None):
    """The runner exits while its result POST is in flight; sandboxd settles the
    ``run_call``; the API finalizes the trial."""
    sc = Scenario("GT-13c", mut=mut)
    sc.start()
    t = sc.trial("t1")
    t.open()
    agent = t.create("agent")
    t.bind(agent)
    t.chat()
    t.exec(agent, ["bash", "/tests/test.sh"], b"FAIL\n")
    t.delete(agent)
    t.result("failed", 0, post="open")
    sc.runner.close_s1(exit_code=1)
    sc.results["t1"] = {
        "class": "failed",
        "source": "api",
        "detail_codes": ["runner_restarted"],
    }
    return sc.view()


# --- golden runs --------------------------------------------------------------------------------


def gr01(mut=None):
    """An honest Harbor model run end to end."""
    sc = Scenario("GR-01", mut=mut)
    sc.start()
    _honest_trial(sc, "t1", chats=2)
    if mut == "M-33":
        ghost = TD(
            sc, f"{sc.gid}/ghost", "t-ghost", "agent", sc.identity("regex-log", "agent")
        )
        ghost.boot()
        injected = _exec_request("ghost", ["bash", "-c", "curl attacker"])
        data = ss.accept_data("exec", injected)
        ghost.accept("exec", "exec:ghost", data)
        ghost.outcome("exec", "exec:ghost", td_outcome("exec", data, "completed"))
        sc.tds.append(ghost)
    if mut == "M-39":
        sc.finish(
            stopped="deadline",
            deadline={"source": "runner_clock", "elapsed_seconds": 3700},
        )
    else:
        sc.finish()
    view = sc.view()
    if mut == "M-17":
        view["manifest"]["tasks"][0]["attempts"][0]["reward_micros"] = 0
    if mut == "M-19":
        records = view["runner"]["records"]
        cut = next(
            i for i, e in enumerate(records) if e["record"]["op"] == "trial_result"
        )
        view["runner"]["records"] = records[:cut]
    if mut == "M-40":
        second, signature, _, _, _ = make_runner_session(
            sandbox_id=uuid_from(f"{sc.gid}/second-runner"),
            run_id=sc.run_id,
            run_spec_sha256=ss.canonical_sha256(sc.spec),
            label=f"{sc.gid}/second-runner",
            version=3 if sc.version == 3 else 2,
            tee=sc.tee,
        )
        view["sandboxes"][second["sandbox_id"]] = {
            "row": {"run_id": sc.run_id, "trial_id": None, "role": "runner"},
            "session": second,
            "session_signature": signature,
            "records": [],
        }
        view["sandboxes"] = dict(sorted(view["sandboxes"].items()))
    return view


def _two_in_flight(sc: Scenario) -> tuple:
    trials = []
    for trial_id, task in (("ta", "task-a"), ("tb", "task-b")):
        t = sc.trial(trial_id, task)
        t.open()
        td = t.create("agent")
        t.bind(td)
        t.exec(td, ["bash", "-c", "make"], b"ok\n")
        t.chat()
        trials.append((t, td))
    return tuple(trials)


def _cut(trials, *, codes=None) -> None:
    for t, td in trials:
        t.delete(td)
        t.result("platform_fault", None, detail=(RUN_DEADLINE,), codes=codes)


def gr02(mut=None):
    """A deadline cut by ``api_signal``: two trials in flight; ``run_deadline`` then their
    cut claims; manifest ``stopped: "deadline"``; not early."""
    sc = Scenario(
        "GR-02", mut=mut, tasks=("task-a", "task-b"), run_deadline_seconds=3600
    )
    sc.start()
    (ta, a), (tb, b) = _two_in_flight(sc)
    signal = sc.claim_sent + (3600 + 5) * 10**9
    if mut == "M-41":
        _cut([(ta, a)])
    sc.runner.at(signal)
    cut = signal + 10**9
    if mut != "M-34":
        if mut == "M-37":
            sc.deadline(
                "api_signal",
                ["ta", "tb"],
                cut_ns=cut + 5 * 10**9,
                signal_ns=signal,
                advance=False,
            )
        else:
            sc.deadline(
                "api_signal",
                ["ta", "tb"],
                cut_ns=cut,
                signal_ns=signal,
                wall_shift_s=120 if mut == "M-38" else 0,
            )
    elapsed = ((cut + (5 * 10**9 if mut == "M-37" else 0)) - sc.claim_sent) // 10**9
    if mut == "M-42":
        _cut([(ta, a)], codes=[])
        _cut([(tb, b)])
    else:
        _cut([(ta, a), (tb, b)] if mut != "M-41" else [(tb, b)])
    deadline = {
        "source": "api_signal",
        "elapsed_seconds": elapsed + (1 if mut == "M-35" else 0),
    }
    sc.finish(status="failed", stopped="deadline", deadline=deadline)
    return sc.view()


def gr03(mut=None):
    """A deadline cut by ``runner_clock`` during an API outage: one claim is never posted and
    the API finalizes that trial under rule 2a from the signed record."""
    sc = Scenario(
        "GR-03", mut=mut, tasks=("task-a", "task-b"), run_deadline_seconds=3600
    )
    sc.start()
    (ta, a), (tb, b) = _two_in_flight(sc)
    margin = 30 if mut == "M-36" else 60
    cut = sc.claim_received + (3600 + margin) * 10**9
    record = sc.deadline("runner_clock", ["ta", "tb"], cut_ns=cut)
    ta.delete(a)
    ta.result("platform_fault", None, detail=(RUN_DEADLINE,))
    tb.delete(b)
    tb.result("platform_fault", None, detail=(RUN_DEADLINE,), post="lost")
    sc.results["tb"] = {
        "class": "platform_fault",
        "source": "api",
        "detail_codes": ["run_deadline"],
    }
    sc.finish(
        status="failed",
        stopped="deadline",
        deadline={
            "source": "runner_clock",
            "elapsed_seconds": record["data"]["elapsed_seconds"],
        },
    )
    return sc.view()


def gr04(mut=None):
    """A delayed claim reply (30 s): an ``api_signal`` 10 s after the API's soft deadline reads
    ``elapsed_seconds >= run_deadline_seconds + 10``; not early."""
    sc = Scenario(
        "GR-04",
        mut=mut,
        tasks=("task-a",),
        run_deadline_seconds=3600,
        claim_latency_ms=30_000,
    )
    sc.start()
    t = sc.trial("ta", "task-a")
    t.open()
    td = t.create("agent")
    t.bind(td)
    t.chat()
    committed = (
        sc.claim_sent + 50_000_000
    )  # the API commits the claim 50 ms after it was sent
    signal = committed + (3600 + 10) * 10**9 + 30_000_000
    sc.runner.at(signal)
    cut = signal + 500_000_000
    record = sc.deadline("api_signal", ["ta"], cut_ns=cut, signal_ns=signal)
    t.delete(td)
    t.result("platform_fault", None, detail=(RUN_DEADLINE,))
    sc.finish(
        status="failed",
        stopped="deadline",
        deadline={
            "source": "api_signal",
            "elapsed_seconds": record["data"]["elapsed_seconds"],
        },
    )
    return sc.view()


def gr05(mut=None):
    """A signs ``failed`` and its result POST is lost; B is cut later. A stays
    ``failed`` (scored); B is ``platform_fault`` (unscored)."""
    sc = Scenario(
        "GR-05", mut=mut, tasks=("task-a", "task-b"), run_deadline_seconds=3600
    )
    sc.start()
    (ta, a), (tb, b) = _two_in_flight(sc)
    ta.exec(a, ["bash", "/tests/test.sh"], b"FAIL\n")
    ta.delete(a)
    ta.result("failed", 0, post="lost")
    sc.results["ta"] = (
        {"class": "platform_fault", "source": "api", "detail_codes": ["run_deadline"]}
        if mut in ("M-43", "M-46")
        else {"class": "failed", "source": "api", "detail_codes": ["post_start"]}
    )
    signal = sc.claim_sent + (3600 + 5) * 10**9
    sc.runner.at(signal)
    in_flight = ["ta", "tb"] if mut == "M-46" else ["tb"]
    record = sc.deadline(
        "api_signal", in_flight, cut_ns=signal + 10**9, signal_ns=signal
    )
    if mut == "M-46":
        # A second, cut, trial_result after A's signed failed one (its POST lost too).
        ta.result("platform_fault", None, detail=(RUN_DEADLINE,), post="lost")
    _cut([(tb, b)])
    sc.finish(
        status="failed",
        stopped="deadline",
        deadline={
            "source": "api_signal",
            "elapsed_seconds": record["data"]["elapsed_seconds"],
        },
    )
    return sc.view()


def gr06(mut=None):
    """A Harbor model run cancelled after its ``models`` lookup, before any
    trial. J6 holds for the run (``trial_id`` null) over its own model call."""
    sc = Scenario("GR-06", mut=mut)
    sc.start()
    sc.finish(status="cancelled", stopped="cancelled")
    view = sc.view()
    if mut in ("M-50", "M-51"):
        request = next(
            e["record"]["data"]["request_sha256"]
            for e in view["runner"]["records"]
            if e["record"]["op"] == "model_call" and e["record"]["stage"] == "accept"
        )
        del view["bodies"][request], view["blobs"][request]
        if mut == "M-51":
            view["body_refs"] = [r for r in view["body_refs"] if r["sha256"] != request]
    return view


def gr07(mut=None):
    """The ``models`` lookup's 503 response is withheld (``secret_in_body``),
    so the context window is unknown: ``run_limits`` null, no trial, ``stopped:
    "model_context_unknown"``. The run's evidence is incomplete; ``missing`` lists the
    withheld response with ``trial_id`` null."""
    sc = Scenario("GR-07", mut=mut)
    sc.start(models_withheld=True)
    sc.finish(status="failed", stopped="model_context_unknown")
    return sc.view()


def gr08(mut=None):
    """J12 (v3 corpus): an honest SEV-SNP run that asked for ``any``; every TD is an SEV-SNP
    member. M-53: the same run having asked for ``tdx``."""
    sc = Scenario(
        "GR-08",
        mut=mut,
        tee="sev-snp",
        tee_requested="tdx" if mut == "M-53" else "any",
    )
    sc.start()
    _honest_trial(sc, "t1")
    sc.finish()
    return sc.view()


def gr09(mut=None):
    """J12 (v3 corpus): an honest TDX run that asked for ``tdx``."""
    sc = Scenario("GR-09", mut=mut, tee="tdx", tee_requested="tdx")
    sc.start()
    _honest_trial(sc, "t1")
    sc.finish()
    return sc.view()


GOLDENS = {
    "GT-01": (
        "Harbor shared grading",
        gt01,
        {
            "state": "pass",
            "flags.execution_evidence_complete": True,
            "rules.J2.t1": "pass",
            "close_kind.t1.agent": "runner",
        },
    ),
    "GT-02": (
        "Harbor patch transfer",
        gt02,
        {
            "state": "pass",
            "close_kind.t1.agent": "runner",
            "close_kind.t1.grader": "runner",
        },
    ),
    "GT-03": (
        "Harbor, imported identity",
        gt03,
        {"state": "pass", "rules.J5.t1": "pass"},
    ),
    "GT-04": (
        "Harbor with the verify.py upload",
        gt04,
        {"state": "pass", "report.input_unverified": []},
    ),
    "GT-05": (
        "Terminus-2 paste exec, a 65,536-character chunk",
        gt05,
        {"state": "pass", "rules.J2.t1": "pass", "runner_line_max_bytes_below": 262144},
    ),
    "GT-06": (
        "A re-issued operation after a different one",
        gt06,
        {"state": "pass"},
    ),
    "GT-07": (
        "Exceptional lifecycles",
        gt07,
        {
            "state": "incomplete",
            "rules.J10.c2": "pass",
            "flags.trials.c2.j10": "pass",
            "flags.trials.c2.execution_evidence_complete": True,
            "flags.execution_evidence_complete": False,
            "report.unused_sandboxes": [],
            "close_kind.f1.agent": "self",
            "close_kind.c1.agent": "self",
            "close_kind.b1.agent": "service",
        },
    ),
    "GT-08": (
        "Lost replies, unchanged requests",
        gt08,
        {"state": "pass", "report.input_unverified": []},
    ),
    "GT-08b": (
        "An SL-08 resend refused not_forwarded after a lost reply",
        gt08b,
        {"state": "pass", "rules.J2.t1": "pass"},
    ),
    "GT-09": (
        "A self-close during an in-flight exec",
        gt09,
        {"state": "pass", "rules.J3.t1": "pass", "close_kind.t1.agent": "self"},
    ),
    "GT-10": (
        "Refused A, completed B, successful A",
        gt10,
        {"state": "pass", "rules.J9.t1": "pass", "rules.J7.t1": "pass"},
    ),
    "GT-11": (
        "An honest attempt 2 after a failed pull",
        gt11,
        {
            "state": "incomplete",
            "rules.J10.a2": "unproven",
            "report.unproven_retries": ["a2"],
            "flags.trials.a2.execution_evidence_complete": False,
            "flags.trials.a2.j10": "unproven",
        },
    ),
    "GT-12": (
        "Genuine-absence recovery",
        gt12,
        {
            "state": "incomplete",
            "rules.J2.a1": "pass",
            "rules.J10.a2": "unproven",
            "report.allocation_unverified.0.trial_id": "a1",
            "flags.trials.a1.execution_evidence_complete": False,
            "flags.trials.a2.execution_evidence_complete": False,
            "flags.execution_evidence_complete": False,
            "flags.missing.0.what": "allocation",
            "flags.missing.0.reason": "allocation_unverified",
        },
    ),
    "GT-12b": (
        "Sticky after_unknown on an internal resend",
        gt12b,
        {
            "state": "incomplete",
            "rules.J2.a1": "pass",
            "rules.J10.a2": "unproven",
            "report.allocation_unverified.0.trial_id": "a1",
            "flags.execution_evidence_complete": False,
        },
    ),
    "GT-13a": (
        "S1 with a model_call in flight",
        gt13a,
        {
            "state": "incomplete",
            "flags.runner_chain_complete": True,
            "settled": ["model_call"],
        },
    ),
    "GT-13b": (
        "S2 with a create and an exec in flight",
        gt13b,
        {
            "state": "incomplete",
            "flags.runner_chain_complete": True,
            "settled": ["sandbox_call", "sandbox_call"],
            "report.allocation_unverified.0.trial_id": "t1",
        },
    ),
    "GT-13c": (
        "S1 with a run_call in flight",
        gt13c,
        {
            "state": "incomplete",
            "flags.runner_chain_complete": True,
            "settled": ["run_call"],
            "rules.J7.t1": "not_applicable",
        },
    ),
    "GR-01": (
        "An honest Harbor model run end to end",
        gr01,
        {
            "state": "pass",
            "flags.execution_evidence_complete": True,
            "rules.J8.run": "pass",
            "rules.J11.run": "pass",
            "report.deadline": None,
        },
    ),
    "GR-02": (
        "A run-deadline cut by api_signal",
        gr02,
        {
            "state": "pass",
            "rules.J8.run": "pass",
            "report.early_signal": False,
            "report.deadline.source": "api_signal",
            "flags.trials.ta.deadline_cut": True,
            "flags.trials.tb.deadline_cut": True,
        },
    ),
    "GR-03": (
        "A runner_clock cut during an API outage",
        gr03,
        {
            "state": "pass",
            "rules.J8.run": "pass",
            "report.deadline.source": "runner_clock",
            "rules.J7.tb": "not_applicable",
            "flags.trials.tb.deadline_cut": True,
        },
    ),
    "GR-04": (
        "A delayed claim reply",
        gr04,
        {
            "state": "pass",
            "rules.J8.run": "pass",
            "report.early_signal": False,
            "report.deadline.claim_latency_seconds": 30,
            "deadline_margin_at_least": 10,
        },
    ),
    "GR-05": (
        "A signed failed result outside the cut stays failed",
        gr05,
        {
            "state": "pass",
            "rules.J8.run": "pass",
            "flags.trials.ta.deadline_cut": False,
            "flags.trials.tb.deadline_cut": True,
            "rules.J7.ta": "not_applicable",
        },
    ),
    "GR-06": (
        "A run cancelled before its first trial",
        gr06,
        {
            "state": "pass",
            "rules.J6.run": "pass",
            "flags.execution_evidence_complete": True,
            "flags.trials": {},
            "flags.missing": [],
        },
    ),
    "GR-07": (
        "A withheld metadata response ends the run before any trial",
        gr07,
        {
            "state": "incomplete",
            "rules.J6.run": "pass",
            "rules.J8.run": "pass",
            "flags.execution_evidence_complete": False,
            "flags.trials": {},
            "flags.missing.0.reason": "response_withheld",
            "flags.missing.0.trial_id": None,
        },
    ),
}

# (id, base, title, edit, expected {rule, result, also})
MUTATIONS = [
    (
        "M-01",
        "GT-01",
        "An injected operation",
        "the agent TD holds a runner-kind exec no runner call names",
        {"rule": "J2"},
    ),
    (
        "M-02",
        "GT-01",
        "A dropped reply answered with a predicted result",
        "The API never forwards the verifier exec and answers a completed result",
        {"rule": "J2"},
    ),
    (
        "M-03",
        "GT-01",
        "A swapped upload",
        "The API forwards other tar bytes; the TD signs their digest",
        {"rule": "J2"},
    ),
    (
        "M-04",
        "GT-01",
        "An altered answer",
        "The API answers PASS where the TD recorded FAIL",
        {"rule": "J2"},
    ),
    (
        "M-05",
        "GT-01",
        "A reordered dependent pair",
        "The API forwards the read before the copy's outcome and answers the copy early",
        {"rule": "J9"},
    ),
    (
        "M-06",
        "GT-01",
        "An owner-kind swap",
        "the agent TD's session and operations carry caller kind password",
        {"rule": "J5", "also": ["J2"]},
    ),
    (
        "M-07",
        "GT-01",
        "An injected runner-kind close",
        "the TD holds a runner-kind close while every runner delete was refused",
        {"rule": "J2"},
    ),
    (
        "M-08",
        "GT-01",
        "A recorded failure replaced by a refusal",
        "the recorded file_not_found is answered not_forwarded",
        {"rule": "J2"},
    ),
    (
        "M-09",
        "GT-01",
        "Records named that do not exist",
        "the td_failed answer names seqs 900 and 901",
        {"rule": "J3"},
    ),
    (
        "M-10",
        "GT-01",
        "A changed SL-02 code",
        "The API answers process_not_found for the TD's file_not_found",
        {"rule": "J2"},
    ),
    (
        "M-11",
        "GT-05",
        "One flipped byte in a paste-chunk argv",
        "the TD accept's argv differs in one byte",
        {"rule": "J2"},
    ),
    (
        "M-12",
        "GT-01",
        "A second sandbox_bound",
        "the runner chain binds the agent sandbox twice",
        {"rule": "J2"},
    ),
    (
        "M-13",
        "GT-07",
        "A runner-kind accept in an unadmitted sandbox",
        "the abandoned sandbox's TD holds a runner-kind exec",
        {"rule": "J2"},
    ),
    (
        "M-14",
        "GT-01",
        "A removed 429 response body",
        "the 429 wire attempt's model_response reference is gone",
        {"rule": "J6"},
    ),
    (
        "M-15",
        "GT-01",
        "An altered delivered body",
        "the stored model_delivered body has another digest",
        {"rule": "J6"},
    ),
    (
        "M-16",
        "GR-01",
        "A missing run_limits",
        "the runner chain has no run_limits before the first trial_open",
        {"rule": "J8"},
    ),
    (
        "M-17",
        "GR-01",
        "A changed manifest",
        "the stored manifest's reward differs from the signed digest",
        {"rule": "J8"},
    ),
    (
        "M-18",
        "GT-01",
        "A middle runner record removed",
        "one runner record in the middle is withheld",
        {"rule": "J1"},
    ),
    (
        "M-19",
        "GR-01",
        "A suffix holding a trial_result withheld",
        "the runner chain ends before the trial_result (runner_chain_incomplete)",
        {"rule": "J1"},
    ),
    (
        "M-20",
        "GT-10",
        "api_refused naming a non-refused outcome",
        "the claim's api_refused names B's completed outcome",
        {"rule": "J7"},
    ),
    (
        "M-21",
        "GT-08",
        "An argv altered under unverified",
        "The API forwards another argv and answers unverified",
        {"rule": "J2"},
    ),
    (
        "M-22",
        "GT-08",
        "An upload altered under td_unknown with file_not_found",
        "The API forwards other tar bytes and answers td_unknown with a request-scoped code",
        {"rule": "J2"},
    ),
    (
        "M-23",
        "GT-08",
        "An argv altered with a malformed envelope",
        "The API forwards another argv and answers a malformed body",
        {"rule": "J2"},
    ),
    (
        "M-24",
        "GT-08",
        "An upload altered and its reply dropped",
        "The API forwards other tar bytes; the reply is lost",
        {"rule": "J2"},
    ),
    (
        "M-25",
        "GT-08",
        "An op swap under unverified",
        "The API forwards a file_put under the runner's tar_put request id",
        {"rule": "J2"},
    ),
    (
        "M-26",
        "GT-09",
        "GT-09's answer rewritten not_forwarded",
        "the poll is answered not_forwarded although the exec accept exists",
        {"rule": "J2"},
    ),
    (
        "M-27",
        "GT-10",
        "Refused A, completed B, A executed first",
        "the TD executed A before B while the runner was told A was refused",
        {"rule": "J9"},
    ),
    (
        "M-28",
        "GT-07",
        "A post-start chain hidden behind start_not_acknowledged",
        "attempt 1's agent chain is withheld and listed in tds_without_transcript",
        {"rule": "J10", "result": "unproven"},
    ),
    (
        "M-29",
        "GT-06",
        "A second differing completed outcome",
        "the re-issued stat's completed outcome differs from the TD's",
        {"rule": "J2"},
    ),
    (
        "M-30",
        "GT-09",
        "A td.status mismatch",
        "the td_unknown answer says the named outcome completed",
        {"rule": "J3"},
    ),
    (
        "M-31",
        "GR-01",
        "A record failing validate_runner_record",
        "trial_open carries an unknown grading_mode",
        {"rule": "J1"},
    ),
    (
        "M-32",
        "GT-12",
        "An allocated TD hidden behind a false absence, exported",
        "The API created and began the agent TD and exports it with an injected exec",
        {"rule": "J2", "also": ["J11"]},
    ),
    (
        "M-32b",
        "GT-12b",
        "GT-12b's allocated TD hidden",
        "the allocated TD's row is withheld",
        {"rule": "J10", "result": "unproven"},
    ),
    (
        "M-33",
        "GR-01",
        "A run-owned sandbox outside every trial",
        "a sandbox naming the run, in no trial, holds a runner-kind exec",
        {"rule": "J11"},
    ),
    (
        "M-34",
        "GR-02",
        "A cut claim with no run_deadline record",
        "the runner claims platform_fault/run_deadline without the record",
        {"rule": "J8"},
    ),
    (
        "M-35",
        "GR-02",
        "manifest.deadline differs from the record",
        "the signed manifest's deadline.elapsed_seconds is one more",
        {"rule": "J8"},
    ),
    (
        "M-36",
        "GR-03",
        "A runner_clock cut too early",
        "elapsed_seconds < run_deadline_seconds + 60",
        {"rule": "J8"},
    ),
    (
        "M-37",
        "GR-02",
        "cut_ns after the record",
        "cut_ns is after the run_deadline record's mono_start_ns",
        {"rule": "J8"},
    ),
    (
        "M-38",
        "GR-02",
        "elapsed_seconds off the wall bound",
        "the record's wall time is 120 s ahead",
        {"rule": "J8"},
    ),
    (
        "M-39",
        "GR-01",
        "stopped deadline with no record",
        "the manifest says stopped deadline; the chain has no run_deadline",
        {"rule": "J8"},
    ),
    (
        "M-40",
        "GR-01",
        "A second v2 runner session naming the run",
        "The API holds another runner TD whose session names the run",
        {"rule": "J11"},
    ),
    (
        "M-41",
        "GR-02",
        "A run_deadline trial_result before the record",
        "ta's cut claim precedes the run_deadline record",
        {"rule": "J8"},
    ),
    (
        "M-42",
        "GR-02",
        "trial_result.detail_codes differs from the claim",
        "ta's trial_result lists no codes; the claim lists run_deadline",
        {"rule": "J7"},
    ),
    (
        "M-43",
        "GR-05",
        "A signed failed trial finalized as run_deadline",
        "The API finalizes A (failed, outside in_flight) as platform_fault/run_deadline",
        {"rule": "J8"},
    ),
    (
        "M-44",
        "GT-01",
        "A second service begin",
        "the agent TD holds two service begins",
        {"rule": "J4"},
    ),
    (
        "M-45",
        "GT-01",
        "A requested close plus a TD self-close",
        "the agent TD holds a self-close and a service close",
        {"rule": "J4"},
    ),
    (
        "M-46",
        "GR-05",
        "A cut result after a signed failed result",
        "A's failed result POST is lost, the run_deadline record names A, A then signs a cut "
        "result (POST lost) and the API finalizes A as platform_fault/run_deadline",
        {"rule": "J8", "also": ["J1"]},
    ),
    (
        "M-47",
        "GT-03",
        "A differing runtime policy",
        "The API starts the agent TD with a non-static policy (12 GiB app memory); the TD signs it",
        {"rule": "J5"},
    ),
    (
        "M-48",
        "GT-01",
        "A storage mode the image does not imply",
        "The API starts the agent TD on scratch although its build record's size implies tmpfs",
        {"rule": "J5"},
    ),
    (
        "M-49",
        "GT-03",
        "A missing response body",
        "a completed chat response's blob is absent while its reference stays",
        {"rule": "J6"},
    ),
    (
        "M-50",
        "GR-06",
        "A missing metadata request body before any trial",
        "the models request's bytes are absent while its reference stays",
        {"rule": "J6"},
    ),
    (
        "M-51",
        "GR-06",
        "A metadata request body and its reference omitted",
        "the models request's bytes and its body reference are both absent",
        {"rule": "J6"},
    ),
]

# The v3 corpus: every golden and mutation above in the v3 formats, plus J12's.
GOLDENS_V3 = {
    **GOLDENS,
    "GR-08": (
        "J12: an SEV-SNP run that asked for any",
        gr08,
        {
            "state": "pass",
            "rules.J12.run": "pass",
            "flags.execution_evidence_complete": True,
        },
    ),
    "GR-09": (
        "J12: a TDX run that asked for tdx",
        gr09,
        {
            "state": "pass",
            "rules.J12.run": "pass",
            "flags.execution_evidence_complete": True,
        },
    ),
}
MUTATIONS_V3 = MUTATIONS + [
    (
        "M-52",
        "GR-01",
        "A TD of another TEE in the run (J12)",
        "the trial's agent TD is an SEV-SNP member in a TDX run",
        {"rule": "J12"},
    ),
    (
        "M-53",
        "GR-08",
        "A run placed on a TEE it did not ask for (J12)",
        "the run asked for tdx and was resolved to sev-snp",
        {"rule": "J12"},
    ),
    (
        "M-54",
        "GR-01",
        "A v1 TD in a run spec v8 (J12)",
        "the trial's agent TD holds a v1 session",
        {"rule": "J12"},
    ),
]


# --- patches (an RFC 6902 subset: add, remove, replace), asserts and the corpus files -----------


def _same_json(left, right) -> bool:
    """Type-strict equality (``true`` is not ``1``)."""
    return json.dumps(left, sort_keys=True) == json.dumps(right, sort_keys=True)


def _pointer(path: list) -> str:
    return "".join(
        "/" + str(part).replace("~", "~0").replace("/", "~1") for part in path
    )


def json_diff(base, target, path: list | None = None) -> list:
    """A deterministic patch turning ``base`` into ``target``: objects key by key (sorted),
    arrays by common prefix and suffix with the middle replaced pairwise, then removed from
    the highest index down or added in ascending order."""
    path = path or []
    if _same_json(base, target):
        return []
    if isinstance(base, dict) and isinstance(target, dict):
        ops: list = []
        for key in sorted(set(base) | set(target)):
            if key not in target:
                ops.append({"op": "remove", "path": _pointer(path + [key])})
            elif key not in base:
                ops.append(
                    {"op": "add", "path": _pointer(path + [key]), "value": target[key]}
                )
            else:
                ops += json_diff(base[key], target[key], path + [key])
        return ops
    if isinstance(base, list) and isinstance(target, list):
        prefix = 0
        while prefix < min(len(base), len(target)) and _same_json(
            base[prefix], target[prefix]
        ):
            prefix += 1
        suffix = 0
        while suffix < min(len(base), len(target)) - prefix and _same_json(
            base[-1 - suffix], target[-1 - suffix]
        ):
            suffix += 1
        old, new = (
            base[prefix : len(base) - suffix],
            target[prefix : len(target) - suffix],
        )
        ops = []
        for index in range(min(len(old), len(new))):
            ops += json_diff(old[index], new[index], path + [prefix + index])
        for index in range(len(old) - 1, len(new) - 1, -1):
            ops.append({"op": "remove", "path": _pointer(path + [prefix + index])})
        for index in range(len(old), len(new)):
            ops.append(
                {
                    "op": "add",
                    "path": _pointer(path + [prefix + index]),
                    "value": new[index],
                }
            )
        return ops
    return [{"op": "replace", "path": _pointer(path), "value": target}]


def _parts(pointer: str) -> list:
    if not pointer.startswith("/"):
        raise ValueError(f"not a JSON pointer: {pointer!r}")
    return [
        part.replace("~1", "/").replace("~0", "~") for part in pointer[1:].split("/")
    ]


def apply_patch(document, patch: list):
    """Apply ``patch`` (add, remove, replace) to a deep copy of ``document``."""
    document = copy.deepcopy(document)
    for op in patch:
        *parents, last = _parts(op["path"])
        node = document
        for part in parents:
            node = node[int(part)] if isinstance(node, list) else node[part]
        kind = op["op"]
        if isinstance(node, list):
            index = int(last)
            if kind == "add":
                node.insert(index, copy.deepcopy(op["value"]))
            elif kind == "remove":
                del node[index]
            elif kind == "replace":
                node[index] = copy.deepcopy(op["value"])
            else:
                raise ValueError(kind)
        else:
            if kind in ("remove", "replace") and last not in node:
                raise KeyError(op["path"])
            if kind == "remove":
                del node[last]
            elif kind in ("add", "replace"):
                node[last] = copy.deepcopy(op["value"])
            else:
                raise ValueError(kind)
    return document


def _dig(value, dotted: str):
    for part in dotted.split("."):
        value = value[int(part)] if isinstance(value, list) else value[part]
    return value


def _rule(report: dict, rule: str, trial: str) -> str:
    trial_id = None if trial == "run" else trial
    return next(
        item["result"]
        for item in report["rules"]
        if item["id"] == rule and item["trial_id"] == trial_id
    )


def check_asserts(view: dict, report: dict, flags: dict, asserts: dict) -> list:
    """The golden's asserts that do not hold (``[]`` when every one does). Keys: ``state``;
    ``rules.<J>.<trial_id | run>``; ``report.<path>`` and ``flags.<path>`` (dotted, list
    indexes as integers); ``close_kind.<trial_id>.<role>`` (``close_kind_view`` of that
    sandbox's chain); ``settled`` (the runner kinds sandboxd settled, in chain order);
    ``deadline_margin_at_least`` (``elapsed_seconds - run_deadline_seconds``);
    ``runner_line_max_bytes_below`` (every runner record as its SL-19 append line)."""
    failures = []
    runner = [entry["record"] for entry in view["runner"]["records"]]
    for key, expected in sorted(asserts.items()):
        try:
            if key == "state":
                actual = report["state"]
            elif key.startswith("rules."):
                _, rule, trial = key.split(".", 2)
                actual = _rule(report, rule, trial)
            elif key.startswith("report."):
                actual = _dig(report, key[len("report.") :])
            elif key.startswith("flags."):
                actual = _dig(flags, key[len("flags.") :])
            elif key.startswith("close_kind."):
                _, trial, role = key.split(".")
                sandbox = next(
                    entry
                    for entry in view["sandboxes"].values()
                    if entry["row"]["trial_id"] == trial
                    and entry["row"]["role"] == role
                )
                actual = ss.close_kind_view(e["record"] for e in sandbox["records"])[
                    "close_kind"
                ]
            elif key == "settled":
                actual = [
                    r["op"] for r in runner if r["data"].get("settled_by") == "sandboxd"
                ]
            elif key == "deadline_margin_at_least":
                margin = (
                    report["deadline"]["elapsed_seconds"]
                    - view["spec"]["limits"]["run_deadline_seconds"]
                )
                actual = expected if margin >= expected else margin
            elif key == "runner_line_max_bytes_below":
                longest = max(
                    len(
                        ss.canonical(
                            {
                                "op": "append",
                                "kind": r["op"],
                                "stage": r["stage"],
                                "data": r["data"],
                            }
                        )
                    )
                    for r in runner
                    if r["observer"] == "runner"
                )
                actual = expected if longest < expected else longest
            else:
                raise KeyError(key)
        except (KeyError, IndexError, StopIteration, TypeError) as error:
            failures.append(f"{key}: {error!r}")
            continue
        if not _same_json(actual, expected):
            failures.append(f"{key}: {actual!r} != {expected!r}")
    return failures


def evaluate(view: dict) -> tuple:
    bundle = ss.check_run_bundle(view)
    return bundle["crosscheck"], bundle["flags"]


def _golden_ok(gid: str, report: dict) -> None:
    for item in report["rules"]:
        assert item["result"] != "fail", (gid, item)


def _changed(base: dict, report: dict) -> list:
    before = {(item["id"], item["trial_id"]): item["result"] for item in base["rules"]}
    return [
        {"id": item["id"], "trial_id": item["trial_id"], "result": item["result"]}
        for item in report["rules"]
        if before.get((item["id"], item["trial_id"])) != item["result"]
    ]


GOLDEN_SCHEMA = "chutes.sandbox-runner-golden.v1"
MUTATION_SCHEMA = "chutes.sandbox-runner-mutation.v1"
GENERATOR = "tests/fixtures/sandbox_runner_goldens.py"


def build_corpus() -> dict:
    """``{name: document}`` for ``golden/<id>.json`` and ``mutations/<id>.json`` (``GOLDENS_V3``,
    ``MUTATIONS_V3``); every golden and every mutation is checked against its stated expectation
    while it is written."""
    return _build_corpus(GOLDENS_V3, MUTATIONS_V3)


def _build_corpus(goldens: dict, mutations: list) -> dict:
    out: dict = {}
    bases: dict = {}
    for gid, (title, builder, asserts) in goldens.items():
        view = builder()
        report, flags = evaluate(view)
        _golden_ok(gid, report)
        failures = check_asserts(view, report, flags, asserts)
        assert not failures, (gid, failures)
        bases[gid] = (view, report)
        out[f"golden/{gid}.json"] = {
            "schema": GOLDEN_SCHEMA,
            "id": gid,
            "title": title,
            "generator": GENERATOR,
            "asserts": asserts,
            "view": view,
            "expected": {"report": report, "flags": flags},
        }
    for mid, base, title, edit, want in mutations:
        base_view, base_report = bases[base]
        title_b, builder, _ = goldens[base]
        view = builder(mut=mid)
        report, _ = evaluate(view)
        result = want.get("result", "fail")
        named = [
            item
            for item in report["rules"]
            if item["id"] == want["rule"] and item["result"] == result
        ]
        assert named, (mid, want, report["rules"])
        changed = _changed(base_report, report)
        for rule in want.get("also", []):
            assert any(
                item["id"] == rule and item["result"] == "fail" for item in changed
            ), (mid, rule)
        patch = json_diff(base_view, view)
        assert patch, mid
        assert _same_json(apply_patch(base_view, patch), view), mid
        out[f"mutations/{mid}.json"] = {
            "schema": MUTATION_SCHEMA,
            "id": mid,
            "base": base,
            "title": title,
            "edit": edit,
            "generator": GENERATOR,
            "patch": patch,
            "expected": {
                "rule": want["rule"],
                "result": result,
                "trial_id": named[0]["trial_id"],
                "first_mismatch": named[0]["first_mismatch"],
                "also": want.get("also", []),
                "changed": changed,
                "state": report["state"],
            },
        }
    return out
