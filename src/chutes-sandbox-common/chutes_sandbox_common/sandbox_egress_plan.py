"""SL-12: the sandbox egress plan, its validator, matcher and transitions.

This module is the owner copy. chutes-api (``api/sandbox/egress_plan.py``) and chutes-sandboxes
hold byte copies, each checked by an equality test that fails, never skips, when its root is set.
It runs on CPython 3.12 and 3.13 with the standard library only, and the measured egress service
in the sandbox TD imports it directly.

Plan::

    {"schema": "chutes.sandbox-egress-plan.v1",
     "setup":   null | {"allow": [Rule]},
     "agent":   {"allow": [Rule]},
     "grading": null | {"allow": [Rule]}}
    Rule = {"host": "<name>" | "*.<suffix>" | "*", "ports": [int]}   # ports default [443]

Rules (SL-12):

* A name is lower-case A-labels, at most 253 characters, at least 2 labels, each
  ``[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?``; its last label is not all digits (an IPv4 literal is
  ``not_hostname``). ``*.suffix`` matches strict subdomains only, and its suffix has at least
  2 labels. The bare ``*`` matches any name of the grammar that is not a platform endpoint.
* ``ports``: 1 to 16 distinct integers in 1..65535; omitted means ``[443]`` (in matching and
  containment only: ``plan_sha256`` covers the plan exactly as received). At most 64 rules per
  phase, each host listed once per phase (a repeated host is ``too_many_rules`` [I]).
* ``grading`` is ``null`` or ``{"allow": [...]}``: every grading rule must be contained in the
  agent phase (``grading_not_contained``). ``set_hosts`` is refused as ``unknown_field``.
* A rule naming a platform endpoint, a name under one, or a wildcard whose suffix is one, is
  ``platform_endpoint``. A wildcard that merely covers a platform name is allowed: the matcher
  excludes platform names at match time, under every rule including ``*``.
* Refusal reasons: ``not_hostname``, ``port``, ``too_many_rules``, ``unknown_field`` (also a
  missing key or a value of the wrong type), ``platform_endpoint``, ``grading_not_contained``.

Matching in the TD (the egress service): the DNS decision checks, in this order,
``platform_endpoint`` (any plan, ``*`` included), then ``not_allowed`` (no rule of the current
phase matches the name, any port), and the caller adds ``limit`` when its name table is full.
The broker admits a connection only for a rule of the current phase that matches the name and
lists the port. ``bootstrap`` and ``closed`` allow nothing.

Plan v2 (the OpenShell variant's hosted agent sandbox) is ``chutes.sandbox-egress-plan.v2``: v1
with every rule and refusal unchanged plus the hosted agent sandbox's model relay as ``agent.relay
= {name, address, port}`` (required in v2, never in another phase). ``validate_plan`` accepts v2
only when its caller says so (``allow_v2``: a v5 session with role ``agent``), so no v1 document's
meaning, and no caller that validates user plans, changes. The relay:

* ``name`` is an SL-12 name (``not_hostname``) that no rule of any phase matches (a repeated
  host, ``too_many_rules``): the relay name is reached only through the relay. It may be, and in
  the measured inventories is, under a platform name (``model-relay.sandbox.chutes.internal``
  under ``internal``);
* ``address`` is the runner TD's IPv4 VPC address in RFC 1918 space, canonical
  (``unknown_field``); ``port`` an integer in 1..65535 (``port``).

In the agent phase of a v2 plan the DNS decision allows exactly the relay name, before the
platform check; ``relay_route`` gives the broker the one destination for it (``address:port``,
no DoT, no public-address check; SNI is the relay name). ``match`` never admits the relay name:
it is not a rule, and a broker that does not ask ``relay_route`` first refuses it.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
from typing import Any, Iterable, Mapping, Sequence

PLAN_SCHEMA = "chutes.sandbox-egress-plan.v1"
PLAN_SCHEMA_V2 = "chutes.sandbox-egress-plan.v2"
RELAY_KEYS = ("address", "name", "port")
# The runner TD's VPC address a relay names: RFC 1918 space only (never the synthetic
# 198.18.0.0/15, a documentation, shared or public range).
RELAY_NETWORKS = tuple(
    ipaddress.IPv4Network(network)
    for network in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
)
PLATFORM_ENDPOINTS_SCHEMA = "chutes.sandbox-platform-endpoints.v1"
PHASES = ("setup", "agent", "grading")
# Every phase value the records and views use, in lifecycle order.
ALL_PHASES = ("bootstrap", "setup", "agent", "grading", "closed")
DEFAULT_PORTS = (443,)
MAX_RULES_PER_PHASE = 64
MAX_PORTS_PER_RULE = 16
MAX_NAME_LENGTH = 253
REFUSAL_REASONS = (
    "not_hostname",
    "port",
    "too_many_rules",
    "unknown_field",
    "platform_endpoint",
    "grading_not_contained",
)
# Denial reasons the TD's egress service records (SL-12 matching).
DENIAL_REASONS = (
    "not_allowed",
    "platform_endpoint",
    "authority_mismatch",
    "authority_required",
    "non_public_address",
    "ip_destination",
    "limit",
)
SHORTHAND_NONE = "none"

_LABEL = re.compile(r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?")
_LOOSE_LABEL = re.compile(r"[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?")
_PHASE_KEYS = {"allow"}
_PLAN_KEYS = {"schema", "setup", "agent", "grading"}
_RULE_KEYS = {"host", "ports"}


class EgressPlanError(ValueError):
    """A refused plan: ``reason`` is one of REFUSAL_REASONS, ``path`` locates the value."""

    def __init__(self, reason: str, path: str, message: str = ""):
        if reason not in REFUSAL_REASONS:
            raise AssertionError(f"unknown refusal reason {reason!r}")
        self.reason = reason
        self.path = path
        super().__init__(f"{reason} at {path}" + (f": {message}" if message else ""))


def canonical(value: Any) -> bytes:
    """Canonical JSON: sorted keys, compact separators, ASCII, no NaN, integers only."""
    _reject_floats(value)
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False
    ).encode("ascii")


def _reject_floats(value: Any) -> None:
    if isinstance(value, float):
        raise ValueError("canonical JSON carries integers only")
    if isinstance(value, Mapping):
        for key, item in value.items():
            if not isinstance(key, str):
                raise ValueError("canonical JSON keys are strings")
            _reject_floats(item)
    elif isinstance(value, (list, tuple)):
        for item in value:
            _reject_floats(item)


def plan_sha256(plan: Mapping[str, Any]) -> str:
    """``hex(sha256(canonical(plan)))`` over the plan exactly as received."""
    return hashlib.sha256(canonical(plan)).hexdigest()


def expand_shorthand(value: Any) -> Any:
    """``"none"`` is the console default ``{setup: null, agent: {allow: []}, grading: null}``."""
    if value == SHORTHAND_NONE:
        return {
            "schema": PLAN_SCHEMA,
            "setup": None,
            "agent": {"allow": []},
            "grading": None,
        }
    return value


# --- names ---------------------------------------------------------------------------------


def is_hostname(name: Any) -> bool:
    """The SL-12 name grammar (lower-case A-labels, 2+ labels, no IPv4 literal)."""
    if not isinstance(name, str) or not name or len(name) > MAX_NAME_LENGTH:
        return False
    labels = name.split(".")
    if len(labels) < 2 or not all(_LABEL.fullmatch(label) for label in labels):
        return False
    return not labels[-1].isdigit()


def _platform_name_ok(name: Any) -> bool:
    if not isinstance(name, str) or not name or len(name) > MAX_NAME_LENGTH:
        return False
    return all(_LABEL.fullmatch(label) for label in name.split("."))


def normalise_query_name(name: str) -> str | None:
    """A DNS query name as the resolver compares it: lower-cased, one trailing dot removed.

    Returns None when the name cannot be a hostname at all (empty, too long, a label outside
    ``[a-z0-9_-]``); such names are refused without a platform check.
    """
    if not isinstance(name, str):
        return None
    lowered = name.lower()
    if lowered.endswith("."):
        lowered = lowered[:-1]
    if not lowered or len(lowered) > MAX_NAME_LENGTH:
        return None
    if not all(_LOOSE_LABEL.fullmatch(label) for label in lowered.split(".")):
        return None
    return lowered


def _under(name: str, suffix: str) -> bool:
    """``name`` equals ``suffix`` or is a subdomain of it."""
    return name == suffix or name.endswith("." + suffix)


def _strictly_under(name: str, suffix: str) -> bool:
    return name.endswith("." + suffix)


# --- platform endpoints ----------------------------------------------------------------------


def validate_platform_endpoints(document: Any) -> dict:
    """``chutes.sandbox-platform-endpoints.v1 {schema, names, cidrs}``, sorted, strict CIDRs."""
    if not isinstance(document, Mapping) or set(document) != {
        "schema",
        "names",
        "cidrs",
    }:
        raise ValueError("platform endpoints document has the wrong keys")
    if document["schema"] != PLATFORM_ENDPOINTS_SCHEMA:
        raise ValueError("platform endpoints schema mismatch")
    names, cidrs = document["names"], document["cidrs"]
    if (
        not isinstance(names, list)
        or not isinstance(cidrs, list)
        or not names
        or not cidrs
    ):
        raise ValueError("platform endpoints need non-empty name and CIDR lists")
    if names != sorted(set(names)) or cidrs != sorted(set(cidrs)):
        raise ValueError("platform endpoint names and CIDRs are sorted and unique")
    for name in names:
        if not _platform_name_ok(name):
            raise ValueError(f"platform endpoint name {name!r} is malformed")
    for cidr in cidrs:
        try:
            network = ipaddress.ip_network(cidr, strict=True)
        except ValueError as exc:
            raise ValueError(f"platform CIDR {cidr!r} is not strict") from exc
        if network.version != 4 or str(network) != cidr:
            raise ValueError(f"platform CIDR {cidr!r} is not a canonical IPv4 network")
    return {
        "schema": PLATFORM_ENDPOINTS_SCHEMA,
        "names": list(names),
        "cidrs": list(cidrs),
    }


def platform_endpoints_document(names: Iterable[str], cidrs: Iterable[str]) -> dict:
    """Render a validated, sorted platform-endpoints document."""
    return validate_platform_endpoints(
        {
            "schema": PLATFORM_ENDPOINTS_SCHEMA,
            "names": sorted(set(names)),
            "cidrs": sorted(set(cidrs)),
        }
    )


def is_platform_name(name: str, platform: Mapping[str, Any]) -> bool:
    """A name equal to, or under, any platform endpoint name."""
    return any(_under(name, suffix) for suffix in platform["names"])


def address_is_platform(address: str, platform: Mapping[str, Any]) -> bool:
    ip = ipaddress.ip_address(address)
    return any(ip in ipaddress.ip_network(cidr) for cidr in platform["cidrs"])


def address_is_public(address: str, platform: Mapping[str, Any]) -> bool:
    """A global unicast address outside every platform CIDR (``non_public_address`` otherwise)."""
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return False
    if ip.version != 4:
        return False
    if not ip.is_global or ip.is_multicast:
        return False
    return not address_is_platform(address, platform)


# --- validation ------------------------------------------------------------------------------


def _ports(rule: Mapping[str, Any]) -> tuple[int, ...]:
    return tuple(rule["ports"]) if "ports" in rule else DEFAULT_PORTS


def _validate_rule(rule: Any, path: str, platform: Mapping[str, Any]) -> None:
    if not isinstance(rule, Mapping):
        raise EgressPlanError("unknown_field", path, "a rule is an object")
    extra = set(rule) - _RULE_KEYS
    if extra:
        raise EgressPlanError("unknown_field", f"{path}.{sorted(extra)[0]}")
    if "host" not in rule:
        raise EgressPlanError("unknown_field", f"{path}.host", "host is required")
    host = rule["host"]
    host_path = f"{path}.host"
    if not isinstance(host, str):
        raise EgressPlanError("not_hostname", host_path)
    if host != "*":
        if host.startswith("*."):
            suffix = host[2:]
            if not is_hostname(suffix):
                raise EgressPlanError("not_hostname", host_path)
            if is_platform_name(suffix, platform):
                raise EgressPlanError("platform_endpoint", host_path)
        else:
            if not is_hostname(host):
                raise EgressPlanError("not_hostname", host_path)
            if is_platform_name(host, platform):
                raise EgressPlanError("platform_endpoint", host_path)
    if "ports" in rule:
        ports = rule["ports"]
        ports_path = f"{path}.ports"
        if not isinstance(ports, list) or not 1 <= len(ports) <= MAX_PORTS_PER_RULE:
            raise EgressPlanError("port", ports_path)
        for index, port in enumerate(ports):
            if type(port) is not int or not 1 <= port <= 65535:
                raise EgressPlanError("port", f"{ports_path}[{index}]")
        if len(set(ports)) != len(ports):
            raise EgressPlanError("port", ports_path, "duplicate port")


def _validate_phase(
    value: Any,
    name: str,
    platform: Mapping[str, Any],
    *,
    nullable: bool,
    relay: bool = False,
):
    if value is None:
        if nullable:
            return
        raise EgressPlanError("unknown_field", name, "the agent phase is required")
    if not isinstance(value, Mapping):
        raise EgressPlanError("unknown_field", name, "a phase is an object")
    extra = set(value) - (_PHASE_KEYS | {"relay"} if relay else _PHASE_KEYS)
    if extra:
        raise EgressPlanError("unknown_field", f"{name}.{sorted(extra)[0]}")
    if relay and "relay" not in value:
        raise EgressPlanError(
            "unknown_field", f"{name}.relay", "a plan v2 names its relay"
        )
    if "allow" not in value or not isinstance(value["allow"], list):
        raise EgressPlanError("unknown_field", f"{name}.allow", "allow is a list")
    rules = value["allow"]
    if len(rules) > MAX_RULES_PER_PHASE:
        raise EgressPlanError("too_many_rules", f"{name}.allow")
    seen: set[str] = set()
    for index, rule in enumerate(rules):
        path = f"{name}.allow[{index}]"
        _validate_rule(rule, path, platform)
        if rule["host"] in seen:
            raise EgressPlanError("too_many_rules", f"{path}.host", "host listed twice")
        seen.add(rule["host"])


def _validate_relay(plan: Mapping[str, Any]) -> None:
    """A plan v2's ``agent.relay`` (module docstring, "Plan v2")."""
    relay = plan["agent"]["relay"]
    if not isinstance(relay, Mapping):
        raise EgressPlanError("unknown_field", "agent.relay", "the relay is an object")
    extra = set(relay) - set(RELAY_KEYS)
    if extra:
        raise EgressPlanError("unknown_field", f"agent.relay.{sorted(extra)[0]}")
    for key in RELAY_KEYS:
        if key not in relay:
            raise EgressPlanError(
                "unknown_field", f"agent.relay.{key}", f"{key} is required"
            )
    name = relay["name"]
    if not is_hostname(name):
        raise EgressPlanError("not_hostname", "agent.relay.name")
    address = relay["address"]
    try:
        parsed = ipaddress.IPv4Address(address) if isinstance(address, str) else None
    except ValueError:
        parsed = None
    if (
        parsed is None
        or str(parsed) != address
        or not any(parsed in network for network in RELAY_NETWORKS)
    ):
        raise EgressPlanError(
            "unknown_field",
            "agent.relay.address",
            "the runner TD's IPv4 VPC address (RFC 1918)",
        )
    port = relay["port"]
    if type(port) is not int or not 1 <= port <= 65535:
        raise EgressPlanError("port", "agent.relay.port")
    for phase in PHASES:
        for index, rule in enumerate(phase_rules(plan, phase)):
            if _rule_matches_name(rule, name):
                raise EgressPlanError(
                    "too_many_rules",
                    f"{phase}.allow[{index}].host",
                    "a rule matches the relay name",
                )


def validate_plan(
    plan: Any, platform: Mapping[str, Any], *, allow_v2: bool = False
) -> dict:
    """Validate an SL-12 plan against the measured platform endpoints; return it unchanged.

    Raises EgressPlanError(reason, path). ``"none"`` must be expanded by the caller first
    (``expand_shorthand``) so the digest is always over a plan object. ``allow_v2``: a plan v2
    (a hosted agent sandbox's, module docstring) is accepted too; without it a v2 plan is
    ``unknown_field`` at ``schema``, as before v2 existed.
    """
    if not isinstance(plan, Mapping):
        raise EgressPlanError("unknown_field", "", "a plan is an object")
    extra = set(plan) - _PLAN_KEYS
    if extra:
        raise EgressPlanError("unknown_field", sorted(extra)[0])
    for key in ("schema", "agent"):
        if key not in plan:
            raise EgressPlanError("unknown_field", key, f"{key} is required")
    v2 = allow_v2 and plan["schema"] == PLAN_SCHEMA_V2
    if plan["schema"] != PLAN_SCHEMA and not v2:
        raise EgressPlanError("unknown_field", "schema", "schema mismatch")
    _validate_phase(plan.get("setup"), "setup", platform, nullable=True)
    _validate_phase(plan["agent"], "agent", platform, nullable=False, relay=v2)
    grading = plan.get("grading")
    if isinstance(grading, Mapping) and "set_hosts" in grading:
        raise EgressPlanError("unknown_field", "grading.set_hosts")
    _validate_phase(grading, "grading", platform, nullable=True)
    if v2:
        _validate_relay(plan)
    canonical(plan)  # integers only, string keys
    if grading is not None:
        index = first_uncontained(grading["allow"], plan["agent"]["allow"])
        if index is not None:
            raise EgressPlanError("grading_not_contained", f"grading.allow[{index}]")
    return dict(plan)


def relay_of(plan: Mapping[str, Any]) -> dict | None:
    """A plan v2's ``agent.relay`` ``{address, name, port}``; None for any other plan."""
    if plan.get("schema") != PLAN_SCHEMA_V2:
        return None
    agent = plan.get("agent")
    relay = agent.get("relay") if isinstance(agent, Mapping) else None
    return dict(relay) if isinstance(relay, Mapping) else None


# --- containment -----------------------------------------------------------------------------


def rule_contains(outer: Mapping[str, Any], inner: Mapping[str, Any]) -> bool:
    """``outer`` covers every (name, port) ``inner`` admits (SL-12 Containment)."""
    if not set(_ports(inner)) <= set(_ports(outer)):
        return False
    outer_host, inner_host = outer["host"], inner["host"]
    if outer_host == "*":
        return True
    if inner_host == "*":
        return False
    if outer_host.startswith("*."):
        suffix = outer_host[2:]
        if inner_host.startswith("*."):
            return _under(inner_host[2:], suffix)
        return _strictly_under(inner_host, suffix)
    return outer_host == inner_host


def first_uncontained(
    inner: Sequence[Mapping[str, Any]], outer: Sequence[Mapping[str, Any]]
) -> int | None:
    """Index of the first inner rule no outer rule contains, or None."""
    for index, rule in enumerate(inner):
        if not any(rule_contains(candidate, rule) for candidate in outer):
            return index
    return None


def rules_within(
    inner: Sequence[Mapping[str, Any]], outer: Sequence[Mapping[str, Any]]
) -> bool:
    """Every inner rule lies within the outer rules (the API's run-allowlist check)."""
    return first_uncontained(inner, outer) is None


# --- phases and transitions ------------------------------------------------------------------


def first_phase(plan: Mapping[str, Any]) -> str:
    """``begin`` enters ``setup`` when present, else ``agent``."""
    return "setup" if plan.get("setup") is not None else "agent"


def allowed_advance(plan: Mapping[str, Any], current: str, target: str) -> bool:
    """``setup -> agent``, ``agent -> grading`` (when present), and any running phase -> closed."""
    if current in ("bootstrap", "closed"):
        return False
    if target == "closed":
        return current in PHASES
    if current == "setup" and target == "agent":
        return True
    if current == "agent" and target == "grading":
        return plan.get("grading") is not None
    return False


def phase_rules(plan: Mapping[str, Any], phase: str) -> list:
    if phase not in PHASES:
        return []
    value = plan.get(phase)
    return list(value["allow"]) if value is not None else []


def phase_is_public(plan: Mapping[str, Any], phase: str) -> bool:
    """The ``public_egress`` label for one phase: it holds a ``*`` rule."""
    return any(rule["host"] == "*" for rule in phase_rules(plan, phase))


def plan_is_public(plan: Mapping[str, Any]) -> bool:
    return any(phase_is_public(plan, phase) for phase in PHASES)


# --- matching --------------------------------------------------------------------------------


def _rule_matches_name(rule: Mapping[str, Any], name: str) -> bool:
    host = rule["host"]
    if host == "*":
        return is_hostname(name)
    if host.startswith("*."):
        return _strictly_under(name, host[2:])
    return name == host


def dns_decision(
    plan: Mapping[str, Any], phase: str, name: str, platform: Mapping[str, Any]
) -> str | None:
    """The TD resolver's decision for a query name: None (allowed) or a denial reason.

    Order: ``platform_endpoint`` first under every plan, then ``not_allowed``. The caller adds
    ``limit`` when its name table is full.
    """
    normalised = normalise_query_name(name)
    if normalised is None:
        return "not_allowed"
    relay = relay_of(plan) if phase == "agent" else None
    if relay is not None and normalised == relay["name"]:
        return None  # plan v2: the relay name, in the agent phase only
    if is_platform_name(normalised, platform):
        return "platform_endpoint"
    if not is_hostname(normalised):
        return "not_allowed"
    if any(_rule_matches_name(rule, normalised) for rule in phase_rules(plan, phase)):
        return None
    return "not_allowed"


def relay_route(
    plan: Mapping[str, Any], phase: str, name: str, port: int
) -> dict | None:
    """The broker's one destination for a plan v2's relay: ``{"address", "port"}`` when
    ``phase`` is ``agent``, ``name`` is the relay name and ``port`` its port; None otherwise
    (``match`` then decides, and never admits the relay name)."""
    relay = relay_of(plan) if phase == "agent" else None
    if relay is None or type(port) is not int:
        return None
    if normalise_query_name(name) != relay["name"] or port != relay["port"]:
        return None
    return {"address": relay["address"], "port": relay["port"]}


def match(
    plan: Mapping[str, Any],
    phase: str,
    name: str,
    port: int,
    platform: Mapping[str, Any],
) -> tuple[int | None, str | None]:
    """The broker's admission for ``(name, port)`` in ``phase``: ``(rule_index, None)`` when a
    rule of the phase matches the name and lists the port, else ``(None, reason)``."""
    reason = dns_decision(plan, phase, name, platform)
    if reason is not None:
        return None, reason
    normalised = normalise_query_name(name)
    for index, rule in enumerate(phase_rules(plan, phase)):
        if _rule_matches_name(rule, normalised) and port in _ports(rule):
            return index, None
    return None, "not_allowed"
