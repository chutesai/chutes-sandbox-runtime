"""Scenario writers for the hosted-run runner-TD corpus: a hosted run's runner chain
and its sandbox TD chains, written together as the API forwards each runner call.

A ``Scenario`` holds one run: the spec, the runner TD (session v3, ``RunnerChain``), the sandbox
TDs (session v3, ``generate_sandbox_fixtures.Transcript``), the claims the API stored, the API's
decided results, the body references and the build and import rows. ``view()`` is the
``chutes.sandbox-crosscheck-view.v1`` document ``crosscheck`` evaluates. Everything is derived from
fixed labels, so a re-run writes identical bytes; nothing here is a real credential.

Mutations are written by the same code with a ``mut`` id: each golden builder consults
``sc.mut`` at the points where the attack changes what the API forwards, answers or exports.

The writers use the v3 formats: v3 sessions and records for every TD (runtime policy v2; a TD
written with ``version=1`` holds a v1 session, as J12's mutation M-54 needs), and run spec v8
(v2's shape) with the run's ``tee_requested`` and ``tee_type`` (J12).
"""

from __future__ import annotations

import base64
import hashlib
import json
from typing import Any

import generate_sandbox_fixtures as v1
from chutes_sandbox_common import sandbox_session as ss
from sandbox_runner_corpus import (
    RunnerChain,
    make_runner_session,
    uuid_from,
    x25519_key,
)

MODEL = "moonshotai/Kimi-K2.6-TEE"
CONTEXT_LENGTH = 262144
MAX_OUTPUT_TOKENS = 16384
CANARY_CREDENTIAL = "canary-runner-credential-0d1e2f3a4b5c"
CANARY_PROVIDER_KEY = "canary-provider-key-6d7e8f9a0b1c"
TLS_SPKI = hashlib.sha256(b"fixture provider tls spki").hexdigest()
CREATED_AT = "2026-10-08T11:59:00.000000Z"
# Image sizes (SL-07's storage rule: tmpfs when the uncompressed size is at most 4 GiB; an
# import counts 4 x its compressed bytes): SWE-bench Verified's images run on scratch.
GIB = 1024**3
BUILD_UNCOMPRESSED_BYTES = {"swe_bench_verified": 6 * GIB}
BUILD_UNCOMPRESSED_DEFAULT = 2 * GIB
IMPORT_COMPRESSED_BYTES = 600 * 1024**2
# A policy the agent would refuse (the start fixture's non-static runtime vector), for M-47.
RUNTIME_NON_STATIC = {
    **v1.RUNTIME_TMPFS,
    "app": {**v1.RUNTIME_TMPFS["app"], "memory_bytes": 12884901888},
}
PHASE_BUDGETS = {
    "pre_trial": 60,
    "capacity_wait": 600,
    "create_request": 30,
    "grader_start": 1200,
    "setup": 360,
    "finalize_allowance": 600,
    "session_start": 1650,
    "model_call_deadline": 540,
    "teardown": 300,
    "result_post": 150,
    "run_overhead_seconds": 2580,
}


# The session version the writers emit: 3 (v3 TDs).
VERSION = 3


def runtime_policy(mode: str, version: int | None = None) -> dict:
    """The static runtime policy of ``mode`` for sessions of ``version`` (default: the
    writers' version): v1's for v1 sessions, v2's for v3 sessions."""
    if (VERSION if version is None else version) == 3:
        return ss.RUNTIME_POLICIES_V2[mode]
    return ss.RUNTIME_POLICIES[mode]


def sha(value: bytes | str) -> str:
    if isinstance(value, str):
        value = value.encode()
    return hashlib.sha256(value).hexdigest()


def stream(data: bytes) -> dict:
    return {
        "sha256": sha(data),
        "bytes": len(data),
        "total_bytes": len(data),
        "truncated": False,
    }


def envelope(
    code: str,
    disposition: str | None = None,
    *,
    records=None,
    td_status=None,
    td_error=None,
    operation: bool = True,
) -> bytes:
    """An SL-02 error envelope as the API sends it, with its ``details.operation``."""
    body: dict = {
        "error_code": code,
        "message": code.replace("_", " "),
        "retryable": code in ("too_many_operations", "capacity_unavailable"),
        "request_id": "req-" + sha(f"{code}/{disposition}/{records}")[:16],
    }
    if operation:
        body["details"] = {
            "operation": {
                "disposition": disposition,
                "records": records,
                "td_status": td_status,
                "td_error_code": td_error,
            }
        }
    return json.dumps(body, sort_keys=True).encode()


def make_td_session(
    label: str,
    *,
    sandbox_id: str,
    run_id: str,
    trial_id: str,
    role: str,
    identity: dict,
    plan: dict,
    caller_kind: str = "runner",
    lifetime: int = 7200,
    process: dict | None = None,
    runtime: dict | None = None,
    version: int = 1,
    tee: str = "tdx",
):
    """A signed v1 session for a run-owned sandbox TD: ``(session, signature, transcript_key)``;
    keys are derived from ``label``; ``runtime`` is the start payload's policy (tmpfs).
    ``version`` 3: the v3 session of a ``tee`` member (a v1-form ``runtime`` is taken as its v2
    form)."""
    process = process or {"user": None, "workdir": None, "env": {}}
    runtime = runtime or v1.RUNTIME_TMPFS
    overrides = {}
    if version == 3:
        if runtime["schema"] == ss.RUNTIME_SCHEMA:
            runtime = v1.runtime_v2(runtime)
        overrides = v1.payload_v3(tee)
    boot_key = v1.ec_key(f"{label}/boot")
    boot_cert = v1.boot_certificate(boot_key, f"{label}/boot")
    transcript_key = v1.ed25519_key(f"{label}/transcript")
    serving_key = v1.ec_key(f"{label}/serving")
    build = identity["kind"] == "build"
    image = {
        "mirror": v1.MIRROR_ENDPOINT,
        "repository": identity["repository"],
        "manifest_digest": identity["manifest_digest"],
        "platform": "linux/amd64",
        "build_record_sha256": identity["build_record_sha256"] if build else None,
        "upstream_reference": None if build else identity["source_reference"],
    }
    payload = v1.start_payload(
        sandbox_id=sandbox_id,
        run_id=run_id,
        trial_id=trial_id,
        role=role,
        caller_kind=caller_kind,
        image=image,
        process=process,
        runtime=runtime,
        egress_plan=plan,
        lifetime_max_seconds=lifetime,
        **overrides,
    )
    session = {
        "schema": ss.SESSION_SCHEMA,
        "sandbox_id": sandbox_id,
        "run_id": run_id,
        "trial_id": trial_id,
        "role": role,
        "caller_kind": caller_kind,
        "start_request_sha256": ss.canonical_sha256(payload),
        "service_nonce": v1.SERVICE_NONCE,
        "server_id": v1.SERVER_ID,
        "measurement_name": v1.MEASUREMENT_NAME,
        "enrollment_generation": v1.ENROLLMENT_GENERATION,
        "release_id": v1.RELEASE_ID,
        "provider": "gcp",
        "tee_type": "tdx",
        "image_sha256": None,
        "task_image": {**image, "mirror_ca_sha256": v1.MIRROR_CA_SHA256},
        "process": {
            "requested": ss.requested_process(process),
            "effective": ss.effective_summary(v1.IMAGE_CONFIG, process),
        },
        "runtime": {
            "runtime_policy_sha256": ss.canonical_sha256(runtime),
            "storage_mode": runtime["storage"]["mode"],
            "tmpfs_bytes": runtime["storage"]["tmpfs_bytes"],
        },
        "posture": {
            "version": ss.POSTURE_VERSION,
            "uid_map": "0:200000:65536",
            "gid_map": "0:200000:65536",
            "capabilities": [
                "CAP_CHOWN",
                "CAP_DAC_OVERRIDE",
                "CAP_FOWNER",
                "CAP_SETGID",
                "CAP_SETUID",
            ],
            "no_new_privileges": True,
            "seccomp_sha256": v1.SECCOMP_SHA256,
            "healthcheck": "disabled",
            "maintenance_access": False,
        },
        "egress": {
            "plan": plan,
            "plan_sha256": ss.canonical_sha256(plan),
            "mechanism": ss.EGRESS_MECHANISM,
            "dns_upstreams": v1.DNS_UPSTREAMS,
            "platform_endpoints_sha256": ss.canonical_sha256(v1.platform_endpoints()),
            "ca_bundle_sha256": v1.CA_BUNDLE_SHA256,
        },
        "keys": {
            "transcript_ed25519": ss.transcript_public_hex(transcript_key),
            "serving_leaf_spki_sha256": ss.spki_sha256(serving_key.public_key()),
            "client_spki_sha256": payload["client_spki_sha256"],
            "issuer_spki_sha256": ss.spki_sha256(boot_cert),
            "issuer_cert_pem": v1.pem(boot_cert),
        },
        "agent_version": "sandbox-agent-v2",
        "sandboxd_version": "sandboxd-v2",
        "egress_service_sha256": v1.EGRESS_SERVICE_SHA256,
        "issued_at": ss.wall_time(v1.ISSUED_AT),
        "monotonic_anchor_ns": 1_000_000_000,
        "lifetime_max_seconds": lifetime,
        "bootstrap_deadline_seconds": 600,
    }
    if version == 3:
        session = v1.session_v3(session, runtime=runtime, tee=tee)
    signature = ss.sign_session(session, boot_key, deterministic=True)
    return session, signature, transcript_key


def plan_for(role: str) -> dict:
    allow = [{"host": "pypi.org", "ports": [443]}] if role == "agent" else []
    return {
        "schema": "chutes.sandbox-egress-plan.v1",
        "setup": None,
        "agent": {"allow": allow},
        "grading": None,
    }


class TD:
    """A run-owned sandbox TD: its session and its chain (sandboxd and egress records)."""

    def __init__(
        self,
        sc: "Scenario",
        label: str,
        trial_id: str,
        role: str,
        identity: dict,
        *,
        caller_kind: str = "runner",
        transcript: bool = True,
        runtime: dict | None = None,
        tee: str | None = None,
        version: int | None = None,
    ):
        """``tee`` and ``version``: the TD's own (default: the run's TEE and the writers'
        version)."""
        self.sc, self.label, self.role = sc, label, role
        self.sid = uuid_from(label)
        self.row = {"run_id": sc.run_id, "trial_id": trial_id, "role": role}
        version = sc.version if version is None else version
        self.session, self.signature, self.key = make_td_session(
            label,
            sandbox_id=self.sid,
            run_id=sc.run_id,
            trial_id=trial_id,
            role=role,
            identity=identity,
            plan=plan_for(role),
            caller_kind=caller_kind,
            runtime=runtime or sc.runtime(identity, version=version),
            version=version,
            tee=sc.tee if tee is None else tee,
        )
        self.caller = caller_kind
        self.t = v1.Transcript(self.session, self.key)
        self.transcript = transcript
        self.closed = False
        self.exported = True

    # lifecycle ---------------------------------------------------------------------------------

    def boot(self, *, begin: str = "completed") -> None:
        self.t.open()
        self.t.health()
        if begin is not None:
            self.t.begin("service", status=begin)

    def accept(self, op: str, rid: str, data: dict, caller: str | None = None) -> dict:
        return self.t.add(
            op, "accept", data, request_id=rid, caller_kind=caller or self.caller
        )

    def outcome(self, op: str, rid: str, data: dict, caller: str | None = None) -> dict:
        if data["status"] == "outcome_unknown":
            self.t.unknown += 1
        return self.t.add(
            op, "outcome", data, request_id=rid, caller_kind=caller or self.caller
        )

    def close(self, kind: str, reason: str = "deleted", *, settle: tuple = ()) -> dict:
        """The close: ``kind`` runner or service (``close:<id>``) or self (``self:<id>``); the
        ``settle`` operations (``(op, rid, caller)``) get sandboxd's unknown outcome at close.
        """
        rid = f"self:{self.sid}" if kind == "self" else f"close:{self.sid}"
        caller = (
            None
            if kind == "self"
            else ("service" if kind == "service" else self.caller)
        )
        accept = self.t.add(
            "close", "accept", {"reason": reason}, request_id=rid, caller_kind=caller
        )
        for op, op_rid, op_caller in settle:
            self.outcome(op, op_rid, {"status": "outcome_unknown"}, op_caller)
        bootstrap = self.t.phase == "bootstrap"
        self.t.summary("bootstrap" if bootstrap else None)
        self.t.health()
        self.t.close_outcome(rid, caller, reason)
        self.closed = True
        return accept

    def export(self) -> dict:
        return {
            "row": dict(self.row),
            "session": self.session if self.transcript else None,
            "session_signature": self.signature if self.transcript else None,
            "records": list(self.t.entries) if self.transcript else [],
            "collateral": collateral(self.label) if self.transcript else None,
        }


def collateral(label: str) -> dict:
    """SL-10's collateral view of a TD, as the API captured it at admission (synthetic)."""
    return {
        "fetched_at": CREATED_AT,
        "source": "fixture",
        "documents_sha256": sha(f"collateral/{label}"),
    }


def td_outcome(
    op: str,
    data: dict,
    status: str,
    *,
    error: str | None = None,
    result: dict | None = None,
) -> dict:
    """The TD's outcome data for ``op`` whose accept recorded ``data``."""
    if status == "outcome_unknown":
        return {"status": "outcome_unknown"}
    if status == "failed" and op != "exec":
        return {"status": "failed", "error_code": error}
    result = result or {}
    if op == "exec":
        out, err = result.get("stdout", b""), result.get("stderr", b"")
        return {
            "status": status,
            "exit_code": result.get("exit_code", 0),
            "signal": None,
            "timed_out": False,
            "output_limit_exceeded": False,
            "stdout": stream(out),
            "stderr": stream(err),
            "work_events": {"oom_kill": 0, "pids_max": 0, "enospc": 0},
            "duration_ms": result.get("duration_ms", 40),
        }
    if op == "file_put":
        content = result["content"]
        return {
            "status": "completed",
            "path": data["path"],
            "mode": data["mode"],
            "size": len(content),
            "sha256": sha(content),
        }
    if op == "file_get":
        size = result.get("size")
        digest = result.get("sha256")
        if "content" in result:
            size, digest = len(result["content"]), sha(result["content"])
        return {
            "status": "completed",
            "path": data["path"],
            "size": size,
            "sha256": digest,
        }
    if op == "stat":
        return {
            "status": "completed",
            "path": data["path"],
            "exists": True,
            "is_file": True,
            "is_dir": False,
            "size": result.get("size", 12),
            "mode": 0o644,
        }
    if op in ("tar_put", "tar_get"):
        archive = result["archive"]
        out = {
            "status": "completed",
            "path": data["path"],
            "archive": {"sha256": sha(archive), "bytes": len(archive)},
            "member_manifest_sha256": sha(b"members/" + archive),
            "members": result.get("members", 3),
        }
        if op == "tar_get":
            out["exclude"] = data["exclude"]
        return out
    if op == "process_start":
        return {"status": "completed", "process_id": result.get("process_id", "p-1")}
    raise ValueError(op)


class Trial:
    """One trial's runner calls; each call writes the runner record and, as the API forwards it,
    the TD records, in the order they happen."""

    def __init__(self, sc: "Scenario", trial_id: str, task_id: str, attempt: int):
        self.sc, self.trial_id, self.task_id, self.attempt = (
            sc,
            trial_id,
            task_id,
            attempt,
        )
        self.sandboxes: list = []
        self.started = False

    @property
    def ch(self) -> RunnerChain:
        return self.sc.runner

    def open(self) -> None:
        self.ch.event(
            "trial_open",
            {
                "trial_id": self.trial_id,
                "task_id": self.task_id,
                "attempt": self.attempt,
                "set_id": self.sc.set_id,
                # M-31: a record whose content fails validate_runner_record (J1).
                "grading_mode": (
                    "shared_v2" if self.sc.mut == "M-31" else self.sc.grading_mode
                ),
            },
        )
        self.sc.run_call("trial_upsert", self.trial_id, {"trial_id": self.trial_id})

    # sandboxes ---------------------------------------------------------------------------------

    def create(
        self,
        role: str = "agent",
        *,
        label: str | None = None,
        answers: tuple = ("completed",),
        start: str = "begin",
        caller_kind: str = "runner",
        runtime: dict | None = None,
        tee: str | None = None,
        version: int | None = None,
    ) -> TD | None:
        """A create class: one invocation per answer (``completed``, ``lost``,
        ``after_unknown_400``, ``capacity``, ``open`` (no answer yet)); ``start`` is what the API
        allocated: ``begin`` (booted), ``failed_begin`` (self-close ``start_failed``),
        ``admission_failed`` (a service close in bootstrap), ``none`` (never begun),
        ``no_ack`` (a row with no transcript) or ``unallocated``."""
        label = label or f"{self.sc.gid}/{self.trial_id}/{role}"
        identity = self.sc.identity(self.task_id, role)
        td = None
        if start != "unallocated":
            td = TD(
                self.sc,
                label,
                self.trial_id,
                role,
                identity,
                caller_kind=caller_kind,
                transcript=start != "no_ack",
                runtime=runtime,
                tee=tee,
                version=version,
            )
            self.sc.tds.append(td)
            if start == "no_ack":
                self.sc.without.append(td.sid)
        body = {
            "build_ref": (
                identity["build_record_sha256"] if identity["kind"] == "build" else None
            ),
            "image": (
                None
                if identity["kind"] == "build"
                else f"{identity['repository']}@{identity['manifest_digest']}"
            ),
            "run": {"run_id": self.sc.run_id, "trial_id": self.trial_id, "role": role},
            "egress": plan_for(role),
            "lifetime_seconds": 7200,
        }
        body = {k: v for k, v in body.items() if v is not None}
        rid = "create:" + sha(f"create/{label}")[:32]
        for answer in answers:
            call_id = self.sc.call_id()
            self.ch.accept(
                "sandbox_call",
                {
                    "call_id": call_id,
                    "trial_id": self.trial_id,
                    "sandbox_id": None,
                    "op": "create",
                    "request_id": rid,
                    "params": ss.create_view(body),
                    "body": None,
                },
            )
            if answer == "completed":
                fields = ss.classify_answer("create", 201, b"{}")
                fields.update(
                    sandbox_id=td.sid,
                    result_sha256=ss.outcome_digest("create", {"sandbox_id": td.sid}),
                )
            elif answer == "lost":
                fields = ss.classify_answer("create", None, None)
            elif answer == "after_unknown_400":
                fields = ss.classify_answer(
                    "create",
                    400,
                    envelope("invalid_request", operation=False),
                    after_unknown=True,
                )
            elif answer == "capacity":
                fields = ss.classify_answer(
                    "create", 503, envelope("capacity_unavailable", operation=False)
                )
            elif answer == "open":
                continue
            else:
                raise ValueError(answer)
            self.ch.outcome("sandbox_call", self._outcome(call_id, fields))
        if td is not None and start in (
            "begin",
            "failed_begin",
            "admission_failed",
            "none",
        ):
            if start == "begin":
                td.boot()
            elif start == "failed_begin":
                td.boot(begin="failed")
                td.close("self", "start_failed")
            elif start == "admission_failed":
                td.boot(begin=None)
                td.close("service", "deleted")
            else:
                td.boot(begin=None)
        if td is not None and "completed" in answers:
            self.sandboxes.append(td)
        return td

    def bind(self, td: TD) -> None:
        self.ch.event(
            "sandbox_bound",
            {
                "trial_id": self.trial_id,
                "sandbox_id": td.sid,
                "role": td.role,
                "caller_kind": td.session["caller_kind"],
                "session_sha256": ss.session_sha256(td.session),
                "image": self.sc.identity(self.task_id, td.role),
                "plan_sha256": td.session["egress"]["plan_sha256"],
            },
        )

    def unadmitted(
        self, td: TD, reason: str, observed: str | None = None, error: str | None = None
    ) -> None:
        self.ch.event(
            "sandbox_unadmitted",
            {
                "trial_id": self.trial_id,
                "sandbox_id": td.sid,
                "reason": reason,
                "observed_state": observed,
                "error_code": error,
            },
        )

    # sandbox calls ------------------------------------------------------------------------------

    def _outcome(self, call_id: str, fields: dict) -> dict:
        return {
            "call_id": call_id,
            "status": fields["status"],
            "http_status": fields["http_status"],
            "error": fields["error"],
            "td": fields["td"],
            "sandbox_id": fields.get("sandbox_id"),
            "records": fields["records"],
            "result_sha256": fields.get("result_sha256"),
            "raw": fields["raw"],
        }

    def call(
        self,
        td: TD,
        op: str,
        request: dict,
        *,
        result: dict | None = None,
        answer: str = "completed",
        forward: bool = True,
        td_request: dict | None = None,
        td_op: str | None = None,
        td_status: str | None = "completed",
        td_error: str | None = None,
        td_result: dict | None = None,
        body: bytes | None = None,
        rid: str | None = None,
        view: dict | None = None,
        code: str = "transcript_unavailable",
        record_accept_only: bool = False,
        answer_records: dict | None = None,
        answer_td_status: str | None = "auto",
        after_unknown: bool = False,
    ):
        """One runner-level SL-08 call on ``td``. ``td_request``/``td_op`` change what the API
        forwards; ``td_status`` None leaves the TD outcome for later; ``answer`` is the API's final
        answer: ``completed``, ``td_failed``, ``td_unknown``, ``unverified``, ``lost``,
        ``malformed``, ``not_forwarded`` or ``none`` (no outcome yet); ``after_unknown`` is
        the client's sticky flag (an earlier HTTP attempt of the call lost its reply).
        """
        sc = self.sc
        data = ss.accept_data(op, request)
        rid = rid or (
            f"exec:{request['exec_id']}"
            if op == "exec"
            else "key:"
            + sha(
                f"{sc.gid}/{self.trial_id}/{op}/{json.dumps(request, sort_keys=True, default=str)}"
            )
        )
        call_id = sc.call_id()
        self.ch.accept(
            "sandbox_call",
            {
                "call_id": call_id,
                "trial_id": self.trial_id,
                "sandbox_id": td.sid,
                "op": op,
                "request_id": rid,
                "params": ss.params_view(op, data),
                "body": (
                    {"sha256": sha(body), "bytes": len(body)}
                    if body is not None
                    else None
                ),
            },
        )
        accept_td = outcome_td = None
        if forward:
            forwarded_op = td_op or op
            forwarded = (
                ss.accept_data(forwarded_op, td_request)
                if td_request is not None
                else data
            )
            accept_td = td.accept(forwarded_op, rid, forwarded)
            if td_status is not None:
                outcome_td = td.outcome(
                    forwarded_op,
                    rid,
                    td_outcome(
                        forwarded_op,
                        forwarded,
                        td_status,
                        error=td_error,
                        result=td_result if td_result is not None else result,
                    ),
                )
        if record_accept_only or answer == "none":
            return call_id, rid, accept_td, outcome_td
        self.answer(
            op,
            call_id,
            answer,
            accept_td,
            outcome_td,
            result=result,
            view=view,
            code=code,
            records=answer_records,
            td_status=answer_td_status,
            data=data,
            after_unknown=after_unknown,
        )
        return call_id, rid, accept_td, outcome_td

    def answer(
        self,
        op: str,
        call_id: str,
        answer: str,
        accept_td,
        outcome_td,
        *,
        result=None,
        view=None,
        code="transcript_unavailable",
        records=None,
        td_status="auto",
        data=None,
        after_unknown=False,
    ) -> None:
        """The API's final answer to an open call, as the runner records it (``classify_answer``
        with the client's sticky ``after_unknown``)."""
        flag = {"after_unknown": after_unknown}
        named = records
        if named is None and accept_td is not None:
            named = {
                "accept_seq": accept_td["seq"],
                "outcome_seq": outcome_td["seq"] if outcome_td is not None else None,
            }
        if answer == "completed":
            fields = ss.classify_answer(
                op, 200, json.dumps({"records": named}).encode(), **flag
            )
            if view is None:
                consumed = (
                    td_outcome(op, data, "completed", result=result)
                    if outcome_td is None or result is not None
                    else outcome_td["data"]
                )
                view = ss.outcome_view(op, consumed)
            fields["result_sha256"] = ss.canonical_sha256(view)
        elif answer == "td_failed":
            error = outcome_td["data"]["error_code"]
            sl02 = ss.SL02_FROM_TD[error] if code == "transcript_unavailable" else code
            fields = ss.classify_answer(
                op,
                ss.SL02_CODES[sl02],
                envelope(
                    sl02, "td_failed", records=named, td_status="failed", td_error=error
                ),
                **flag,
            )
        elif answer == "td_unknown":
            status = outcome_td["data"]["status"] if outcome_td is not None else None
            if td_status != "auto":
                status = td_status
            fields = ss.classify_answer(
                op,
                ss.SL02_CODES[code],
                envelope(code, "td_unknown", records=named, td_status=status),
                **flag,
            )
        elif answer == "unverified":
            fields = ss.classify_answer(
                op, 502, envelope("transcript_unavailable", "unverified"), **flag
            )
        elif answer == "lost":
            fields = ss.classify_answer(op, None, None, **flag)
        elif answer == "malformed":
            fields = ss.classify_answer(
                op, 502, b"<html>502 Bad Gateway</html>", **flag
            )
        elif answer == "not_forwarded":
            fields = ss.classify_answer(
                op, 429, envelope("too_many_operations", "not_forwarded"), **flag
            )
        else:
            raise ValueError(answer)
        self.ch.outcome("sandbox_call", self._outcome(call_id, fields))

    def exec(
        self,
        td: TD,
        argv: list,
        stdout: bytes = b"ok\n",
        *,
        exec_id: str | None = None,
        **kwargs,
    ):
        exec_id = (
            exec_id
            or "e" + sha(f"{td.sid}/{json.dumps(argv)}/{len(td.t.entries)}")[:15]
        )
        request = {"exec_id": exec_id, "argv": argv, "timeout_seconds": 600}
        return self.call(td, "exec", request, result={"stdout": stdout}, **kwargs)

    def delete(
        self,
        td: TD,
        *,
        close: str | None = "runner",
        answer: str = "completed",
        settle: tuple = (),
    ) -> str:
        """A runner delete: ``close:<id>``; ``close`` runner makes the TD's runner-kind close
        happen now (once); None when the TD is already closed or never acknowledged."""
        call_id = self.sc.call_id()
        rid = f"close:{td.sid}"
        self.ch.accept(
            "sandbox_call",
            {
                "call_id": call_id,
                "trial_id": self.trial_id,
                "sandbox_id": td.sid,
                "op": "delete",
                "request_id": rid,
                "params": {"reason": "deleted"},
                "body": None,
            },
        )
        if (
            close is not None
            and not td.closed
            and td.transcript
            and answer != "not_forwarded"
        ):
            td.close(close, "deleted", settle=settle)
        if answer == "completed":
            fields = ss.classify_answer("delete", 200, b"{}")
            fields["result_sha256"] = ss.outcome_digest("delete", {})
        elif answer == "not_forwarded":
            fields = ss.classify_answer(
                "delete", 409, envelope("sandbox_not_running", operation=False)
            )
        else:
            raise ValueError(answer)
        self.ch.outcome("sandbox_call", self._outcome(call_id, fields))
        return call_id

    # model calls -----------------------------------------------------------------------------

    def chat(
        self, attempts: tuple = ({"status": 200},), *, logical: str | None = None
    ) -> list:
        """One logical chat call; each attempt is a wire attempt (``status`` 200, 429 or 503,
        ``lost`` for no reply, ``open`` for one still in flight)."""
        sc = self.sc
        logical = (
            logical
            or "l-" + sha(f"{sc.gid}/{self.trial_id}/{len(self.ch.entries)}")[:12]
        )
        call_ids = []
        for wire, attempt in enumerate(attempts, start=1):
            request = json.dumps(
                {
                    "model": sc.model,
                    "messages": [
                        {"role": "user", "content": f"{self.trial_id} {logical} {wire}"}
                    ],
                }
            ).encode()
            call_id = sc.call_id()
            call_ids.append(call_id)
            sc.ref("model_request", request)
            self.ch.accept(
                "model_call",
                {
                    "call_id": call_id,
                    "purpose": "chat",
                    "method": "POST",
                    "logical_call_id": logical,
                    "wire_attempt": wire,
                    "trial_id": self.trial_id,
                    "attempt": self.attempt,
                    "provider": sc.provider,
                    "url": f"https://{ss.PROVIDER_HOSTS[sc.provider]}/v1/chat/completions",
                    "request_sha256": sha(request),
                    "request_bytes": len(request),
                    "reserved": {"requests": 1, "tokens": 20000},
                },
            )
            self.started = True
            status = attempt["status"]
            if status == "open":
                self.ch.provider_conn()
                continue
            self.ch.provider_conn()
            if status == "lost":
                self.ch.outcome(
                    "model_call",
                    {
                        "call_id": call_id,
                        "status": "outcome_unknown",
                        "http_status": None,
                        "response_received": False,
                        "response_sha256": None,
                        "response_bytes": None,
                        "withheld": None,
                        "delivered": None,
                        "usage": None,
                        "tls_peer_spki_sha256": TLS_SPKI,
                        "error_code": "timeout",
                    },
                )
                continue
            response = json.dumps(
                {
                    "id": call_id,
                    "status": status,
                    "choices": [{"message": {"content": f"reply {wire}"}}],
                }
            ).encode()
            sc.ref("model_response", response)
            delivered = None
            if attempt.get("delivered"):
                shown = response.replace(b"reply", b"shown")
                sc.ref("model_delivered", shown)
                delivered = {"sha256": sha(shown), "bytes": len(shown)}
            completed = status == 200
            usage = None
            if completed:
                prompt, completion = attempt.get("usage", (1200, 300))
                usage = {
                    "prompt_tokens": prompt,
                    "completion_tokens": completion,
                    "total_tokens": prompt + completion,
                }
            self.ch.outcome(
                "model_call",
                {
                    "call_id": call_id,
                    "status": "completed" if completed else "failed",
                    "http_status": status,
                    "response_received": True,
                    "response_sha256": sha(response),
                    "response_bytes": len(response),
                    "withheld": None,
                    "delivered": delivered,
                    "usage": usage,
                    "tls_peer_spki_sha256": TLS_SPKI,
                    "error_code": None if completed else f"upstream_{status}",
                },
            )
        return call_ids

    # result ----------------------------------------------------------------------------------

    def claim(
        self, cls: str, reward: int | None, *, detail: tuple = (), patch=None
    ) -> dict:
        sc = self.sc
        return {
            "schema": "chutes.sandbox-trial-result.v1",
            "run_id": sc.run_id,
            "trial_id": self.trial_id,
            "task_id": self.task_id,
            "set_id": sc.set_id,
            "attempt": self.attempt,
            "harness": {
                "name": sc.harness,
                "version": "0.24.0" if sc.harness == "harbor" else "1.3.0",
            },
            "grading": {"mode": sc.grading_mode, "label": sc.grading_mode},
            "sandboxes": [
                {"sandbox_id": td.sid, "role": td.role} for td in self.sandboxes
            ],
            "class": cls,
            "reward_micros": reward,
            "rewards_micros": {} if reward is None else {"reward": reward},
            "verdict": None,
            "patch": patch,
            "detail": [dict(item) for item in detail],
            "model_calls": ss.model_calls_aggregate(
                [entry["record"] for entry in self.ch.entries], self.trial_id
            ),
            "started_at": "2026-10-08T12:00:05.000000Z",
            "ended_at": "2026-10-08T12:30:00.000000Z",
        }

    def result(
        self,
        cls: str,
        reward: int | None,
        *,
        detail: tuple = (),
        patch=None,
        post: str = "stored",
        codes: list | None = None,
    ) -> dict:
        """``trial_result`` then the result POST (``post``: ``stored``, ``lost`` (the reply is
        lost and the API never stored it), ``open`` (in flight))."""
        claim = self.claim(cls, reward, detail=detail, patch=patch)
        detail_codes = (
            [item["code"] for item in claim["detail"]] if codes is None else codes
        )
        self.ch.event(
            "trial_result",
            {
                "trial_id": self.trial_id,
                "attempt": self.attempt,
                "result_sha256": ss.canonical_sha256(claim),
                "class": cls,
                "reward_micros": reward,
                "detail_codes": detail_codes,
            },
        )
        self.sc.run_call("result", self.trial_id, claim, answer=post)
        if post == "stored":
            self.sc.claims[self.trial_id] = claim
            self.sc.results[self.trial_id] = {
                "class": cls,
                "source": "runner",
                "detail_codes": [d["code"] for d in claim["detail"]],
            }
        self.sc.finished[self.trial_id] = (self, cls, reward, claim)
        return claim


class Scenario:
    """One hosted run, written record by record (see the module docstring)."""

    def __init__(
        self,
        gid: str,
        *,
        mut: str | None = None,
        harness: str = "harbor",
        agent: str = "terminus-2",
        provider: str | None = "chutes",
        set_id: str = "terminal_bench_2",
        grading_mode: str = "shared",
        tasks: tuple = ("regex-log",),
        imports: tuple = (),
        run_deadline_seconds: int = 3600,
        claim_latency_ms: int = 80,
        tee: str = "tdx",
        tee_requested: str = "any",
    ):
        """``tee`` and ``tee_requested``: the run's resolved and requested TEE (run spec
        v8)."""
        self.gid, self.mut = gid, mut
        self.version = VERSION
        self.tee, self.tee_requested = tee, tee_requested
        self.run_id = "run-" + gid.lower()
        self.harness, self.agent, self.provider = harness, agent, provider
        self.model = MODEL if provider else None
        self.set_id, self.grading_mode = set_id, grading_mode
        self.run_deadline_seconds = run_deadline_seconds
        self.builds: dict = {}
        self.import_rows: dict = {}
        self.identities: dict = {}
        for task in tasks:
            self._identities(task, imported=task in imports)
        self.spec = self._spec(tasks)
        session, signature, _, transcript_key, _ = make_runner_session(
            sandbox_id=uuid_from(f"{gid}/runner"),
            run_id=self.run_id,
            run_spec_sha256=ss.canonical_sha256(self.spec),
            provider=provider,
            repository=f"sandbox/runner/{harness}",
            label=f"{gid}/runner",
            version=3 if self.version == 3 else 2,
            tee=tee,
        )
        self.runner_session, self.runner_signature = session, signature
        self.runner = RunnerChain(session, transcript_key)
        self.claim_latency_ms = claim_latency_ms
        self.tds: list = []
        self.without: list = []
        self.claims: dict = {}
        self.results: dict = {}
        self.refs: dict = {}
        self.bodies: dict = {}
        self.finished: dict = {}
        self.calls = 0
        self.context_unknown = False
        self.manifest = None
        self.extra_sandboxes: dict = {}

    # spec ------------------------------------------------------------------------------------

    def _identities(self, task: str, *, imported: bool) -> None:
        roles = (
            ("agent", "grader") if self.grading_mode == "patch_transfer" else ("agent",)
        )
        for role in roles:
            label = f"{self.set_id}/{task}/{role}"
            digest = "sha256:" + sha(f"image/{label}")
            if imported:
                import_id = uuid_from(f"import/{label}")
                identity = {
                    "kind": "import",
                    "repository": f"sandbox/imports/{self.set_id}/{task}",
                    "manifest_digest": digest,
                    "source_reference": f"registry.example/{self.set_id}/{task}@{digest}",
                    "import_id": import_id,
                }
                self.import_rows[import_id] = {  # an SL-18 import record
                    "source_reference": identity["source_reference"],
                    "repository": identity["repository"],
                    "manifest_digest": digest,
                    "platform": "linux/amd64",
                    "compressed_bytes": IMPORT_COMPRESSED_BYTES,
                    "imported_at": CREATED_AT,
                }
            else:
                repository = f"sandbox/tasks/{self.set_id}/{task}"
                record = {  # an SL-14 build record; its sha256 is the identity's
                    "schema": "chutes.sandbox-build-record.v1",
                    "set_id": self.set_id,
                    "task_id": task,
                    "variant": f"{role}_ready",
                    "source": {
                        "repository": f"example/{self.set_id}",
                        "commit": sha(f"commit/{label}")[:40],
                        "path": f"tasks/{task}",
                        "tree_sha256": sha(f"tree/{self.set_id}/{task}"),
                    },
                    "recipe_sha256": sha(f"recipe/{label}"),
                    "image": {
                        "mirror": v1.MIRROR_ENDPOINT,
                        "repository": repository,
                        "manifest_digest": digest,
                        "config_digest": "sha256:" + sha(f"config/{label}"),
                        "platform": "linux/amd64",
                        "uncompressed_bytes": BUILD_UNCOMPRESSED_BYTES.get(
                            self.set_id, BUILD_UNCOMPRESSED_DEFAULT
                        ),
                    },
                    "tests_included": False,
                    "builder": {
                        "vm": "builder-1",
                        "started_at": CREATED_AT,
                        "ended_at": CREATED_AT,
                        "chutes_sandboxes_commit": "d" * 40,
                    },
                }
                brs = ss.canonical_sha256(record)
                identity = {
                    "kind": "build",
                    "repository": repository,
                    "manifest_digest": digest,
                    "build_record_sha256": brs,
                }
                self.builds[brs] = record
            self.identities[(task, role)] = identity

    def identity(self, task: str, role: str) -> dict:
        return dict(self.identities[(task, role)])

    def runtime(self, identity: dict, *, version: int | None = None) -> dict:
        """The static policy the API starts this image with (SL-07's storage rule), for a session
        of ``version`` (default: the run's)."""
        if identity["kind"] == "build":
            size = self.builds[identity["build_record_sha256"]]["image"][
                "uncompressed_bytes"
            ]
        else:
            size = 4 * self.import_rows[identity["import_id"]]["compressed_bytes"]
        return runtime_policy(
            "tmpfs" if size <= 4 * GIB else "scratch",
            self.version if version is None else version,
        )

    def task(self, task_id: str) -> dict | None:
        for task in self.spec["tasks"]:
            if task["task_id"] == task_id:
                return task
        return None

    def _spec(self, tasks: tuple) -> dict:
        patch = self.grading_mode == "patch_transfer"
        entries = []
        for order, task in enumerate(tasks):
            build = self.identities[(task, "agent")]["kind"] == "build"
            entries.append(
                {
                    "task_id": task,
                    "order": order,
                    "attempts_allowed": 2,
                    "timeouts": {"build": 600, "setup": 360, "agent": 900, "verifier": 900},
                    "budget": {"attempt_seconds": 4470, "failed_attempt_seconds": 2070},
                    "tree_sha256": sha(f"tree/{self.set_id}/{task}") if build else None,
                    "images": {
                        "agent": self.identities[(task, "agent")],
                        "grader": self.identities[(task, "grader")] if patch else None,
                    },
                }
            )
        model = None
        if self.provider is not None:
            model = {
                "provider": self.provider,
                "model": MODEL,
                "max_turns": None,
                "max_output_tokens": MAX_OUTPUT_TOKENS,
                "max_input_tokens": None,
            }
        spec = {
            "schema": ss.RUN_SPEC_SCHEMA_V8,
            "run_id": self.run_id,
            "created_at": CREATED_AT,
            "client_nonce": None,
            "set": {
                "set_id": self.set_id,
                "harness": self.harness,
                "grading_mode": self.grading_mode,
                "catalog_sha256": None,
                "candidate_catalog_sha256": None,
            },
            "agent": self.agent,
            "tasks": entries,
            "egress": {
                "allow": [{"host": "pypi.org", "ports": [443]}],
                "plans": {
                    "agent": plan_for("agent"),
                    "grader": plan_for("grader") if patch else None,
                },
            },
            "model": model,
            "budget": (
                None
                if model is None
                else {
                    "trial": {"requests": 500, "tokens": 20_000_000},
                    "run": {"requests": 20_000, "tokens": 400_000_000},
                }
            ),
            "parallel_trials": 3,
            "limits": {
                "max_sandbox_members": 6 if model else 4,
                "lifetime_seconds": 86400,
                "worst_case_seconds": self.run_deadline_seconds + 2280,
                "run_deadline_seconds": self.run_deadline_seconds,
            },
            "phase_budgets": PHASE_BUDGETS,
            "runner_image": {
                "repository": f"sandbox/runner/{self.harness}",
                "manifest_digest": "sha256:" + sha(f"runner image {self.harness}"),
                "build_record_sha256": sha(f"runner record {self.harness}"),
            },
        }
        # Run spec v8 (v2's shape): the requested and the resolved TEE, and the catalog
        # statement's digest (none: the corpus runs carry no catalog).
        spec["tee_requested"] = self.tee_requested
        spec["tee_type"] = self.tee
        spec["set"]["catalog_statement_sha256"] = None
        return spec

    # runner-level helpers --------------------------------------------------------------------

    def call_id(self) -> str:
        self.calls += 1
        return f"c{self.calls:04d}"

    def ref(self, kind: str, data: bytes) -> None:
        self.refs[(kind, sha(data))] = len(data)
        self.bodies[sha(data)] = base64.b64encode(data).decode("ascii")

    def run_call(
        self, route: str, trial_id: str | None, body: Any, *, answer: str = "stored"
    ) -> str:
        self.runner.relay()
        call_id = self.call_id()
        self.runner.accept(
            "run_call",
            {
                "call_id": call_id,
                "route": route,
                "trial_id": trial_id,
                "body_sha256": ss.canonical_sha256(body),
            },
        )
        if answer == "stored":
            self.runner.outcome(
                "run_call",
                {"call_id": call_id, "status": "completed", "http_status": 200},
            )
        elif answer == "lost":
            self.runner.outcome(
                "run_call",
                {"call_id": call_id, "status": "outcome_unknown", "http_status": None},
            )
        return call_id

    def start(self, *, sent_offset_ns: int = 0, models_withheld: bool = False) -> None:
        """The runner TD's start: open, ``begin`` with the sealed release, the claim (a relayed
        call) and ``run_open``; for a Harbor model run the ``models`` lookup and ``run_limits``
        (``models_withheld``: see ``models_lookup``).
        """
        ch = self.runner
        release = ss.seal_release(
            self.runner_session,
            credential=CANARY_CREDENTIAL,
            provider=self.provider,
            provider_key=CANARY_PROVIDER_KEY if self.provider else None,
            key_generation=1 if self.provider else None,
            ephemeral=x25519_key(f"{self.gid}/ephemeral"),
        )
        ch.start(release, provider=self.provider)
        ch.relay()
        self.claim_sent = ch.now + sent_offset_ns
        ch.wait(ns=self.claim_latency_ms * 1_000_000)
        self.claim_received = ch.now
        ch.event(
            "run_open",
            {
                "run_id": self.run_id,
                "run_spec_sha256": ss.canonical_sha256(self.spec),
                "runner_version": {"version": "0.5.0", "commit": "c" * 40},
                "harness": self.harness,
                "agent": self.agent,
                "provider": self.provider,
                "model": self.model,
                "claim": {
                    "sent_ns": self.claim_sent,
                    "received_ns": self.claim_received,
                },
            },
        )
        if self.harness == "harbor" and self.provider is not None:
            self.models_lookup(withheld=models_withheld)

    def models_lookup(self, *, withheld: bool = False) -> None:
        """The run-level ``GET /v1/models`` exchange and ``run_limits``. ``withheld``: the
        provider answers 503 with a body that fails the secret scan, so the response is withheld
        (never stored) and the context window is unknown (``max_input_tokens`` null)."""
        ch = self.runner
        request = ss.canonical({"method": "GET", "path": "/v1/models"})
        self.ref("model_request", request)
        call_id = self.call_id()
        ch.accept(
            "model_call",
            {
                "call_id": call_id,
                "purpose": "models",
                "method": "GET",
                "logical_call_id": "models",
                "wire_attempt": 1,
                "trial_id": None,
                "attempt": None,
                "provider": self.provider,
                "url": f"https://{ss.PROVIDER_HOSTS[self.provider]}/v1/models",
                "request_sha256": sha(request),
                "request_bytes": len(request),
                "reserved": {"requests": 0, "tokens": 0},
            },
        )
        ch.provider_conn()
        response = json.dumps(
            {
                "data": [
                    {"id": "deepseek-ai/DeepSeek-V3.2-TEE", "context_length": 163840},
                    {"id": MODEL, "context_length": CONTEXT_LENGTH},
                ]
            },
            sort_keys=True,
        ).encode()
        if withheld:
            self.context_unknown = True
            ch.outcome(
                "model_call",
                {
                    "call_id": call_id,
                    "status": "failed",
                    "http_status": 503,
                    "response_received": True,
                    "response_sha256": None,
                    "response_bytes": len(response),
                    "withheld": "secret_in_body",
                    "delivered": None,
                    "usage": None,
                    "tls_peer_spki_sha256": TLS_SPKI,
                    "error_code": "upstream_503",
                },
            )
        else:
            self.ref("model_response", response)
            ch.outcome(
                "model_call",
                {
                    "call_id": call_id,
                    "status": "completed",
                    "http_status": 200,
                    "response_received": True,
                    "response_sha256": sha(response),
                    "response_bytes": len(response),
                    "withheld": None,
                    "delivered": None,
                    "usage": None,
                    "tls_peer_spki_sha256": TLS_SPKI,
                    "error_code": None,
                },
            )
        if self.mut != "M-16":
            ch.event(
                "run_limits",
                {
                    "max_input_tokens": None if withheld else CONTEXT_LENGTH,
                    "max_output_tokens": MAX_OUTPUT_TOKENS,
                    "source_call_id": call_id,
                },
            )

    def trial(
        self, trial_id: str, task_id: str | None = None, attempt: int = 1
    ) -> Trial:
        return Trial(
            self, trial_id, task_id or self.spec["tasks"][0]["task_id"], attempt
        )

    def deadline(
        self,
        source: str,
        in_flight: list,
        *,
        cut_ns: int,
        signal_ns: int | None = None,
        advance: bool = True,
        wall_shift_s: int = 0,
    ) -> dict:
        """The ``run_deadline`` record at ``cut_ns`` (``advance`` False writes it before the
        cut time; ``wall_shift_s`` moves the TD's wall clock for that record)."""
        ch = self.runner
        if advance and ch.now < cut_ns:
            ch.at(cut_ns)
        over = {}
        if wall_shift_s:
            over["wall_time"] = ch.wall(ch.now + wall_shift_s * 10**9)
        return ch.add(
            "run_deadline",
            "event",
            {
                "source": source,
                "elapsed_seconds": (cut_ns - self.claim_sent) // 10**9,
                "cut_ns": cut_ns,
                "signal_received_ns": signal_ns,
                "in_flight": list(in_flight),
            },
            observer="runner",
            **over,
        )

    def finish(
        self,
        *,
        status: str = "completed",
        stopped: str | None = None,
        deadline: dict | None = None,
        run_finish: bool = True,
    ) -> dict:
        """The manifest, ``run_finish``, the finish pair and the S1 close."""
        ch = self.runner
        tasks: dict = {}
        for trial_id, (trial, cls, reward, claim) in self.finished.items():
            tasks.setdefault(trial.task_id, []).append(
                {
                    "trial_id": trial_id,
                    "attempt": trial.attempt,
                    "state": "finished",
                    "result_sha256": ss.canonical_sha256(claim),
                    "class": cls,
                    "reward_micros": reward,
                    "sandboxes": [
                        {
                            "sandbox_id": td.sid,
                            "role": td.role,
                            "session_sha256": ss.session_sha256(td.session),
                        }
                        for td in trial.sandboxes
                        if td.transcript
                    ],
                }
            )
        totals = {
            "logical": 0,
            "wire_attempts": 0,
            "completed": 0,
            "failed": 0,
            "unknown": 0,
            "withheld": 0,
            "prompt_tokens": 0,
            "completion_tokens": 0,
            "metadata_calls": 0,
        }
        records = [entry["record"] for entry in ch.entries]
        for record in records:
            if record["op"] == "model_call" and record["stage"] == "accept":
                if record["data"]["purpose"] == "models":
                    totals["metadata_calls"] += 1
                else:
                    totals["wire_attempts"] += 1
            elif record["op"] == "model_call" and record["data"].get("withheld"):
                totals["withheld"] += 1
        for trial_id in self.finished:
            aggregate = ss.model_calls_aggregate(records, trial_id)
            totals["logical"] += aggregate["calls"]
            totals["failed"] += aggregate["failed_calls"]
            totals["completed"] += aggregate["calls"] - aggregate["failed_calls"]
            totals["prompt_tokens"] += aggregate["prompt_tokens"]
            totals["completion_tokens"] += aggregate["completion_tokens"]
        manifest = {
            "schema": "chutes.sandbox-run-manifest.v1",
            "run_id": self.run_id,
            "run_spec_sha256": ss.canonical_sha256(self.spec),
            "client_nonce": None,
            "runner": {
                "sandbox_id": self.runner_session["sandbox_id"],
                "session_sha256": ss.session_sha256(self.runner_session),
                "image_digest": self.runner_session["task_image"]["manifest_digest"],
                "build_record_sha256": self.runner_session["task_image"][
                    "build_record_sha256"
                ],
            },
            "limits": {
                "max_input_tokens": (
                    CONTEXT_LENGTH
                    if self.provider and not self.context_unknown
                    else None
                ),
                "max_output_tokens": MAX_OUTPUT_TOKENS if self.provider else None,
                "max_sandbox_members": self.spec["limits"]["max_sandbox_members"],
            },
            "tasks": [
                {"task_id": task["task_id"], "attempts": tasks.get(task["task_id"], [])}
                for task in self.spec["tasks"]
            ],
            "model_calls": totals,
            "bodies": {"count": len(self.refs), "bytes": sum(self.refs.values())},
            "chain_head": {"seq": len(ch.entries) - 1, "chain_sha256": ch.prev},
            "stopped": stopped,
            "stopped_detail": None,
            "deadline": deadline,
            "status": status,
            "finished_at": ch.wall(ch.now),
        }
        self.manifest = manifest
        if run_finish:
            ch.event(
                "run_finish",
                {
                    "run_id": self.run_id,
                    "status": status,
                    "manifest_sha256": ss.canonical_sha256(manifest),
                },
            )
            self.run_call("finish", None, {"state": status})
            ch.close_s1()
        return manifest

    # the view --------------------------------------------------------------------------------

    def view(self) -> dict:
        sandboxes = {td.sid: td.export() for td in self.tds if td.exported}
        sandboxes.update(self.extra_sandboxes)
        return {
            "schema": ss.VIEW_SCHEMA,
            "run_id": self.run_id,
            "spec": self.spec,
            "manifest": self.manifest,
            "claims": dict(self.claims),
            "results": dict(self.results),
            "runner": {
                "sandbox_id": self.runner_session["sandbox_id"],
                "admitted": True,
                "session": self.runner_session,
                "session_signature": self.runner_signature,
                "records": list(self.runner.entries),
                "collateral": collateral(f"{self.gid}/runner"),
            },
            "sandboxes": dict(sorted(sandboxes.items())),
            "tds_without_transcript": sorted(self.without),
            "body_refs": [
                {"kind": kind, "sha256": digest, "bytes": size}
                for (kind, digest), size in sorted(self.refs.items())
            ],
            "blobs": {
                digest: len(base64.b64decode(text))
                for digest, text in sorted(self.bodies.items())
            },
            "bodies": dict(sorted(self.bodies.items())),
            "builds": dict(sorted(self.builds.items())),
            "imports": dict(sorted(self.import_rows.items())),
        }
