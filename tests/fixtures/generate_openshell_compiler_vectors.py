"""The shared OpenShell compiler vectors ``sandbox_openshell_compiler_v1.json`` (shared wave 2:
a test pins every compiler copy to the same vectors).

The JSON holds the inputs (policy bytes as text, providers, an explicit egress plan, a hosted
sandbox's relay and grading rules, revisions, hosted runs, decision lookups) and, beside each,
the result the owner module ``chutes_sandbox_common.openshell_policy`` gives. This script
recomputes every result from the inputs:

    python tests/fixtures/generate_openshell_compiler_vectors.py --check   # fails on any change
    python tests/fixtures/generate_openshell_compiler_vectors.py --write   # rewrite the results

chutes-api (``tests/vectors/sandbox/sandbox_openshell_compiler_v1.json``) and chutes-sandboxes
(``tests/fixtures/shared/sandbox_openshell_compiler_v1.json``) hold byte copies and run them
against their copies of the module. The case inputs were first taken from both repositories'
earlier vector files (chutes-api ``tests/vectors/sandbox_openshell/compiler-v1.json``,
chutes-sandboxes ``tests/fixtures/openshell/compiler_vectors.json``), whose own results differ
from these only in refusal paths and in the API's policy-only ``endpoints`` (here
``policy_entries``). Test material only: dummy profiles, no credential value.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
COMMON = REPO / "src" / "chutes-sandbox-common"
if str(COMMON) not in sys.path:
    sys.path.insert(0, str(COMMON))

from chutes_sandbox_common import openshell_policy as op  # noqa: E402
from chutes_sandbox_common import sandbox_session as ss  # noqa: E402

PATH = HERE / "sandbox_openshell_compiler_v1.json"
SCHEMA = "chutes.sandbox-openshell-compiler-vectors.v1"


def _refusal(exc: Exception) -> dict:
    if isinstance(exc, op.OutsideFence):
        return {"code": "openshell_outside_fence", **exc.details()}
    assert isinstance(exc, op.PolicyInvalid), exc
    return {"code": "openshell_policy_invalid", **exc.details()}


def compile_case(case: dict, platform: dict) -> dict:
    hosted = case.get("relay") is not None
    try:
        compiled = op.compile_policy(
            case["policy"].encode("utf-8"), case["providers"], hosted=hosted
        )
        plan = op.derive_fence(
            compiled,
            platform,
            explicit=case.get("egress"),
            relay=case.get("relay"),
            grading=case.get("grading"),
        )
    except (op.PolicyInvalid, op.OutsideFence) as exc:
        return {"refused": _refusal(exc)}
    return {
        "received_sha256": compiled.received_sha256,
        "compiled": compiled.compiled,
        "compiled_sha256": compiled.compiled_sha256,
        "providers": compiled.providers_document,
        "endpoints": compiled.endpoints,
        "policy_entries": compiled.policy_entries,
        "audit_endpoints": compiled.audit_endpoints,
        "plan": plan,
        "plan_sha256": op.fence_sha256(plan),
    }


def revision_case(case: dict, platform: dict) -> dict:
    base = op.compile_policy(case["base"].encode("utf-8"), case["providers"])
    plan = op.derive_fence(base, platform)
    try:
        revision = op.check_revision(
            base, case["revision"].encode("utf-8"), plan, platform
        )
    except (op.PolicyInvalid, op.OutsideFence) as exc:
        return {"refused": _refusal(exc)}
    return {
        "compiled_sha256": revision.compiled.compiled_sha256,
        "added": revision.added,
        "removed": revision.removed,
        "audit_endpoints": revision.audit_endpoints,
    }


def hosted_case(case: dict, platform: dict) -> dict:
    text = op.hosted_policy(case["agent"], case["allow"])
    try:
        compiled, plan = op.hosted_fence(
            case["agent"], case["allow"], case["grading"], case["relay"], platform
        )
    except (op.PolicyInvalid, op.OutsideFence) as exc:
        return {"policy": text, "refused": _refusal(exc)}
    spec_plan = {
        "schema": "chutes.sandbox-egress-plan.v1",
        "setup": None,
        "agent": {"allow": case["allow"]},
        "grading": {"allow": case["grading"]},
    }
    assert ss.variant_agent_plan(spec_plan, case["relay"]) == plan, case["name"]
    return {
        "policy": text,
        "base_policy_sha256": compiled.received_sha256,
        "compiled_sha256": compiled.compiled_sha256,
        "providers": compiled.providers_document,
        "plan": plan,
        "plan_sha256": op.fence_sha256(plan),
    }


def build(document: dict) -> dict:
    platform = document["platform_endpoints"]
    out = dict(document)
    out["cases"] = [
        {**case, "expected": compile_case(case, platform)} for case in document["cases"]
    ]
    out["revisions"] = [
        {**case, "expected": revision_case(case, platform)}
        for case in document["revisions"]
    ]
    out["hosted"] = {
        **document["hosted"],
        "relay_name": op.RELAY_NAME,
        "templates": {
            agent: op.policy_template_sha256(agent) for agent in op.INSTALLED_AGENTS
        },
        "profiles": {
            agent: {
                str(port): op.run_relay_profile_sha256(agent, port)
                for port in document["hosted"]["ports"]
            }
            for agent in op.INSTALLED_AGENTS
        },
        "runs": [
            {**case, "expected": hosted_case(case, platform)}
            for case in document["hosted"]["runs"]
        ],
    }
    out["decisions"] = [
        {
            **case,
            "expected": op.decision_enforcement(
                case["entries"], case["rule"], case["host"], case["port"]
            ),
        }
        for case in document["decisions"]
    ]
    return out


def render(document: dict) -> bytes:
    return (json.dumps(document, indent=1, sort_keys=True) + "\n").encode("utf-8")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--check", action="store_true")
    mode.add_argument("--write", action="store_true")
    args = parser.parse_args(argv)
    current = PATH.read_bytes()
    document = json.loads(current)
    assert document["schema"] == SCHEMA
    rendered = render(build(document))
    if args.write:
        PATH.write_bytes(rendered)
        return 0
    if rendered != current:
        print(f"{PATH.name} differs from what the module computes", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
