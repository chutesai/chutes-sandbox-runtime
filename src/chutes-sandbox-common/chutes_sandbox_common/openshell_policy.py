"""OpenShell variant: the policy compiler and the outer fence ``openshell-endpoints-v1``.

This module is the owner copy (shared wave 2): sandboxd runs it authoritatively in the TD (a start
whose policy it refuses fails ``sandbox_start_failed``, reason ``openshell_policy``), chutes-api
(``api/sandbox/openshell_policy.py``) and chutes-sandboxes
(``src/chutes_sandboxes/shared_openshell_policy.py``) hold byte copies, each checked by an equality
test, so the TD, the API, the client, the runner and the verifier compute the same compiled policy
digest, the same fence (``plan_sha256``), the same hosted policy and ``run-relay`` profile and the
same decision labels from the same bytes. The copies' results are pinned by the shared vectors
``tests/fixtures/sandbox_openshell_compiler_v1.json``. It needs the standard library, PyYAML (a
YAML 1.2 core-schema loader is built on its SafeLoader below) and the SL-12 egress plan module,
which the owner package names ``sandbox_egress_plan`` and the copies ``egress_plan``.

Its revisions are numbered as ``sandbox_session``'s are: "shared wave N" names the revision of the
shared sandbox modules that added what it introduces (this module came with shared wave 2).

**Parsing.** The policy is UTF-8 YAML of 1 B to 4 MiB without U+0000: one document, no anchors,
aliases or tags, no duplicate key, string keys only, scalars resolved by the YAML 1.2 core schema
(``true``/``false``, ``null``/``~``/empty, decimal integers). Forms whose meaning differs between
YAML 1.1 and 1.2 (an integer with a leading zero, a sign, ``0o``/``0x``, ``1_000``) are refused
(``yaml``), so OpenShell's parser and this one never read one document two ways. A float anywhere
is ``schema`` at its path (the compiled policy is canonical JSON, integers only). A profile is a
JSON object (its canonical form at most 64 KiB).

**Schema.** The v0.1.9 sections and the fields the fence depends on are checked here, unknown
fields refused at every level the compiler reads (the policy, ``filesystem_policy``,
``landlock``, ``process``, a rule, an endpoint, a binary, a middleware, a profile and its
credentials); the matcher bodies under ``rules``/``deny_rules`` and the protocol options are
checked by OpenShell itself at create, which refuses unknown fields too. A profile credential's
``env_vars`` name the environment the TD gives the OpenShell CLI that installs its values, so each
must be a name ``credential_env_name_allowed`` admits, else ``credential_env_name_not_allowed``
at that credential's ``env_vars``. Refusals are
``PolicyInvalid(reason, path)`` (``openshell_policy_invalid``, the compiler's reasons, ``path`` a
JSON pointer) or ``OutsideFence(reason, path, host, ports)`` (``openshell_outside_fence``).

**The compiled policy** is the parsed policy with every inspected endpoint's ``enforcement`` written
explicitly (``audit`` when omitted, OpenShell's default) and ``allowed_ips: ["198.18.0.0/16"]``
added to every wildcard endpoint and to every endpoint whose host can match a name a wildcard
endpoint matches on a shared port (OpenShell requires such endpoints to agree on
``allowed_ips``), serialized as canonical JSON. An endpoint without request inspection (no
``protocol``, or ``protocol: tcp``, which takes no request field) carries no ``enforcement`` and is
labelled ``l4``. Profiles are given to the gateway as received (their digest is the session's
``profile_sha256``): a profile endpoint that needs the address list must state exactly that list.

**Endpoint labels** (``Endpoint = {rule, host, ports, enforcement}``, sorted by ``(rule, host)``,
each pair once): endpoints of one rule on one host are merged and their ports joined; two labels
for one ``(rule, host)`` are ``enforcement_conflict`` (fail closed: every entry has one label).
Provider rules are listed as ``_provider_<name>`` (the gateway's composition names them so).
``Compiled.endpoints`` lists the policy's and the attached profiles' entries (a decision's label
is read from them, ``decision_enforcement``); ``policy_entries``, ``audit_endpoints`` and a
revision's ``added``, ``removed`` and ``audit_endpoints`` are the policy's own rules only
(the base policy's audit endpoints; the view shows provider rules apart).

**The fence** (``derive_fence``): one SL-12 rule per derived host (an exact host as itself, ``*.s``
and ``**.s`` both as ``*.s``), its ports the sorted union, always explicit, the rules sorted by
host; at most 64 rules and 16 ports a rule. A platform endpoint (SL-12's validator) and an NVIDIA
telemetry name (``telemetry.data.nvidia.com`` or under it, as host or as a wildcard's suffix) are
refused. Against an explicit ``egress`` plan every derived rule must be contained in its agent
phase (a containment check, never an intersection). A direct sandbox's plan is v1 with ``setup``
and ``grading`` null. A hosted agent sandbox's (``relay`` given) is the egress plan module's v2:
the derived ``agent.allow`` without the ``run-relay`` profile's endpoint, which must name exactly
the relay's name and port, ``agent.relay = {name, address, port}``, and ``grading.allow`` the
run's grading rules (``[]`` at least, so the advance that triggers the grade handoff exists).

**Revisions** (``check_revision``): the static sections (``filesystem_policy``, ``landlock``,
``process``) must equal the base's, and every derived rule of the revision's own endpoints must be
contained in the session's agent phase; providers are fixed at create. A hosted agent sandbox's
policy is its run's and takes no revision.

**Hosted runs**: ``hosted_policy`` is ``hosted-policy-v1`` (the agent CLI's template plus one rule
``task`` with the task's hosts, as canonical JSON text); ``relay_profile`` is each CLI's
``run-relay`` provider profile; their digests are run spec v4's
``openshell.policy_template_sha256`` and ``run_relay_profile_sha256``. sandbox-api builds the
policy for a run-owned create and the runner TD rebuilds it to check the agent session.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
from dataclasses import dataclass, field
from typing import Any, Iterable, Mapping, Sequence

import yaml  # type: ignore[import-untyped]

try:
    from . import sandbox_egress_plan as plans
except ImportError:  # the copies' package names the SL-12 module ``egress_plan``
    from . import egress_plan as plans  # type: ignore[no-redef,attr-defined]

DERIVATION = "openshell-endpoints-v1"
POLICY_MAX_BYTES = 4 * 1024**2
PROFILE_MAX_BYTES = 64 * 1024
MAX_PROVIDERS = 8
MAX_PORTS_PER_HOST = 16
MAX_FENCE_RULES = 64
FIXED_ALLOWED_IPS = ["198.18.0.0/16"]
TELEMETRY_NAME = "telemetry.data.nvidia.com"
RELAY_PROVIDER = "run-relay"
PROVIDER_RULE_PREFIX = "_provider_"
L7_PROTOCOLS = ("rest", "websocket", "graphql", "mcp", "json-rpc")
PROTOCOLS = L7_PROTOCOLS + ("tcp",)
ENFORCEMENTS = ("enforce", "audit")
# The weakest claim first: a merged label is the first of these that any member has.
LABEL_ORDER = ("audit", "l4", "enforce")
STATIC_SECTIONS = ("filesystem_policy", "landlock", "process")
POLICY_REASONS = (
    "yaml",
    "schema",
    "version",
    "identity_required",
    "identity_root",
    "tls_skip_with_credentials",
    "host_pattern_unsupported",
    "ip_literal",
    "hostless",
    "allowed_ips_fixed",
    "port",
    "too_many_hosts",
    "middleware_not_offered",
    "provider_refresh_not_offered",
    "provider_reserved_rule",
    "static_section_changed",
    "enforcement_conflict",
    "credential_env_name_not_allowed",
)
FENCE_REASONS = ("outside", "platform_endpoint", "telemetry_endpoint")
# The names a provider credential's ``env_vars`` may use (``credential_env_name_allowed``):
# never one a process's loader, libc, TLS stack, interpreter or proxy settings read, nor one of
# the OpenShell CLI's own (its fixed environment in the TD and every ``OPENSHELL_`` setting);
# otherwise one of the platform's known provider names (``CREDENTIAL_ENV_CATALOGUE``) or a
# credential's name, ``<WORD>(_<WORD>)*_<SUFFIX>`` with each WORD an uppercase letter followed by
# uppercase letters or digits.
CREDENTIAL_ENV_DENIED_PREFIXES = (
    "LD_",
    "GCONV",
    "GLIBC_",
    "MALLOC_",
    "OPENSHELL_",
    "SSL_",
    "XDG_",
    "PYTHON",
    "NODE_",
    "RUST",
)
CREDENTIAL_ENV_DENIED_NAMES = frozenset(
    {
        "PATH",
        "HOME",
        "LANG",
        "NO_COLOR",
        "XDG_CONFIG_HOME",
        "OPENSHELL_TELEMETRY_ENABLED",
    }
)
CREDENTIAL_ENV_SUFFIXES = (
    "API_KEY",
    "KEY",
    "TOKEN",
    "SECRET",
    "PASSWORD",
    "ACCESS_KEY",
    "SECRET_KEY",
    "ACCESS_TOKEN",
    "AUTH_TOKEN",
    "KEY_ID",
    "ACCESS_KEY_ID",
    "PAT",
)
CREDENTIAL_ENV_CATALOGUE = frozenset(
    {
        "ANTHROPIC_API_KEY",
        "ANTHROPIC_AUTH_TOKEN",
        "CLAUDE_CODE_OAUTH_TOKEN",
        "OPENAI_API_KEY",
        "RUN_RELAY_TOKEN",
        "OPENROUTER_API_KEY",
        "CHUTES_API_KEY",
        "GEMINI_API_KEY",
        "GOOGLE_API_KEY",
        "NVIDIA_API_KEY",
        "GITHUB_TOKEN",
        "GH_TOKEN",
        "GITLAB_TOKEN",
        "HF_TOKEN",
        "HUGGING_FACE_HUB_TOKEN",
        "AWS_ACCESS_KEY_ID",
        "AWS_SECRET_ACCESS_KEY",
        "AWS_SESSION_TOKEN",
    }
)

TOP_KEYS = frozenset(
    {
        "version",
        "filesystem_policy",
        "landlock",
        "process",
        "network_policies",
        "network_middlewares",
    }
)
FILESYSTEM_KEYS = frozenset({"include_workdir", "read_only", "read_write"})
LANDLOCK_KEYS = frozenset({"compatibility"})
LANDLOCK_MODES = ("best_effort", "hard_requirement")
PROCESS_KEYS = frozenset({"run_as_user", "run_as_group"})
RULE_KEYS = frozenset({"name", "endpoints", "binaries"})
ENDPOINT_KEYS = frozenset(
    {
        "host",
        "port",
        "ports",
        "path",
        "allowed_ips",
        "protocol",
        "tls",
        "enforcement",
        "access",
        "rules",
        "deny_rules",
        "allow_encoded_slash",
        "credential_binding",
        "request_body_credential_rewrite",
        "websocket_credential_rewrite",
        "allow_uninspected_credentials",
        "credential_signing",
        "signing_service",
        "signing_region",
        "persisted_queries",
        "graphql_persisted_queries",
        "graphql_max_body_bytes",
        "mcp",
        "json_rpc",
    }
)
BINARY_KEYS = frozenset({"path"})
MIDDLEWARE_KEYS = frozenset(
    {"middleware", "endpoints", "order", "config", "on_error", "name"}
)
BUILTIN_MIDDLEWARE_PREFIX = "openshell/"
PROFILE_KEYS = frozenset(
    {
        "id",
        "resource_version",
        "annotations",
        "display_name",
        "description",
        "category",
        "inference_capable",
        "credentials",
        "discovery",
        "endpoints",
        "binaries",
    }
)
CREDENTIAL_KEYS = frozenset(
    {
        "name",
        "description",
        "env_vars",
        "required",
        "stable_placeholder",
        "auth_style",
        "header_name",
        "query_param",
        "path_template",
        "refresh",
        "token_grant",
    }
)
_RULE_KEY = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}")
_PROVIDER_NAME = re.compile(r"[a-z0-9]([a-z0-9-]{0,62})")
_PROFILE_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}")
_NUMERIC_ID = re.compile(r"(0|[1-9][0-9]{0,9})")
_ENV_KEY = re.compile(r"[A-Z_][A-Z0-9_]{0,63}")
_CREDENTIAL_ENV_NAME = re.compile(
    r"[A-Z][A-Z0-9]*(?:_[A-Z][A-Z0-9]*)*_(?:" + "|".join(CREDENTIAL_ENV_SUFFIXES) + r")"
)
_INT = re.compile(r"-?(0|[1-9][0-9]*)")
_INT_LIKE = re.compile(
    r"[-+]?(0[0-9_]+|[0-9][0-9_]*_[0-9_]*|0[oOxXbB][0-9a-fA-F_]+|\+[0-9]+)"
)
_FLOAT = re.compile(
    r"[-+]?(\.[0-9]+|[0-9]+(\.[0-9]*)?)([eE][-+]?[0-9]+)?|[-+]?\.(inf|Inf|INF)|\.(nan|NaN|NAN)"
)


class PolicyInvalid(ValueError):
    """``openshell_policy_invalid``: ``reason`` and ``path`` (a JSON pointer)."""

    def __init__(self, reason: str, path: str, message: str = ""):
        if reason not in POLICY_REASONS:
            raise AssertionError(f"unknown policy refusal {reason!r}")
        self.reason = reason
        self.path = path
        super().__init__(
            f"{reason} at {path or '/'}" + (f": {message}" if message else "")
        )

    def details(self) -> dict:
        return {"reason": self.reason, "path": self.path}


class OutsideFence(ValueError):
    """``openshell_outside_fence``: ``reason`` (outside, platform_endpoint, telemetry_endpoint),
    ``path`` and the derived rule's ``host`` and ``ports``."""

    def __init__(self, reason: str, path: str, host: str, ports: Sequence[int]):
        if reason not in FENCE_REASONS:
            raise AssertionError(f"unknown fence refusal {reason!r}")
        self.reason = reason
        self.path = path
        self.host = host
        self.ports = list(ports)
        super().__init__(f"{reason}: {host} {self.ports} at {path or '/'}")

    def details(self) -> dict:
        return {
            "reason": self.reason,
            "path": self.path,
            "host": self.host,
            "ports": self.ports,
        }


# --- YAML 1.2, strictly ----------------------------------------------------------------------


class _StrictLoader(yaml.SafeLoader):
    """SafeLoader with the YAML 1.2 core schema's plain-scalar resolution, and no anchor,
    alias, tag or duplicate key."""


_StrictLoader.yaml_implicit_resolvers = {}
_StrictLoader.add_implicit_resolver(
    "tag:yaml.org,2002:bool",
    re.compile(r"^(?:true|True|TRUE|false|False|FALSE)$"),
    list("tTfF"),
)
_StrictLoader.add_implicit_resolver(
    "tag:yaml.org,2002:null",
    re.compile(r"^(?:~|null|Null|NULL|)$"),
    ["~", "n", "N", ""],
)
_StrictLoader.add_implicit_resolver(
    "tag:yaml.org,2002:int",
    re.compile(r"^-?(?:0|[1-9][0-9]*)$"),
    list("-0123456789"),
)
# Floats resolve as floats (so the schema check refuses one at its path); an integer form the
# int resolver does not take (a sign, a leading zero) is ``yaml`` in ``_strict_float``.
_StrictLoader.add_implicit_resolver(
    "tag:yaml.org,2002:float",
    re.compile(
        r"^(?:[-+]?(?:\.[0-9]+|[0-9]+(?:\.[0-9]*)?)(?:[eE][-+]?[0-9]+)?"
        r"|[-+]?\.(?:inf|Inf|INF)|\.(?:nan|NaN|NAN))$"
    ),
    list("-+.0123456789"),
)


def _refuse_node_extras(loader: _StrictLoader) -> None:
    event = loader.peek_event()
    if isinstance(event, yaml.AliasEvent):
        raise PolicyInvalid("yaml", "", "aliases are refused")
    if getattr(event, "anchor", None) is not None:
        raise PolicyInvalid("yaml", "", "anchors are refused")
    if getattr(event, "tag", None) is not None and isinstance(
        event, (yaml.ScalarEvent, yaml.SequenceStartEvent, yaml.MappingStartEvent)
    ):
        raise PolicyInvalid("yaml", "", "tags are refused")


_compose_node = yaml.composer.Composer.compose_node


def _strict_compose_node(self, parent, index):
    if not self.check_event(yaml.StreamEndEvent):
        _refuse_node_extras(self)
    return _compose_node(self, parent, index)


_StrictLoader.compose_node = _strict_compose_node  # type: ignore[method-assign]


def _strict_mapping(loader: _StrictLoader, node: yaml.MappingNode) -> dict:
    out: dict = {}
    for key_node, value_node in node.value:
        key = loader.construct_object(key_node, deep=True)
        if not isinstance(key, str):
            raise PolicyInvalid("schema", "", "mapping keys are strings")
        if key in out:
            raise PolicyInvalid("yaml", "", f"duplicate key {key!r}")
        out[key] = loader.construct_object(value_node, deep=True)
    return out


def _strict_str(loader: _StrictLoader, node: yaml.ScalarNode) -> str:
    value = loader.construct_scalar(node)
    if node.style is None and (_INT_LIKE.fullmatch(value) or _FLOAT.fullmatch(value)):
        raise PolicyInvalid(
            "yaml", "", f"the plain scalar {value!r} reads differently in YAML 1.1"
        )
    return value


def _strict_int(loader: _StrictLoader, node: yaml.ScalarNode) -> int:
    value = loader.construct_scalar(node)
    if not _INT.fullmatch(value):
        raise PolicyInvalid("yaml", "", f"the integer {value!r} is not decimal")
    return int(value)


def _strict_float(loader: _StrictLoader, node: yaml.ScalarNode) -> float:
    value = loader.construct_scalar(node)
    if _INT_LIKE.fullmatch(value):
        raise PolicyInvalid(
            "yaml", "", f"the plain scalar {value!r} reads differently in YAML 1.1"
        )
    return float(
        yaml.constructor.SafeConstructor.construct_yaml_float(loader, node)  # type: ignore[arg-type]
    )


_StrictLoader.add_constructor("tag:yaml.org,2002:map", _strict_mapping)
_StrictLoader.add_constructor("tag:yaml.org,2002:str", _strict_str)
_StrictLoader.add_constructor("tag:yaml.org,2002:int", _strict_int)
_StrictLoader.add_constructor("tag:yaml.org,2002:float", _strict_float)


def parse_policy(data: bytes | str) -> dict:
    """The policy bytes (UTF-8, 1 B to 4 MiB, no U+0000) as one YAML 1.2 mapping."""
    raw = data.encode("utf-8") if isinstance(data, str) else bytes(data)
    if not 1 <= len(raw) <= POLICY_MAX_BYTES:
        raise PolicyInvalid("yaml", "", "a policy is 1 B to 4 MiB of UTF-8")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise PolicyInvalid("yaml", "", f"not UTF-8: {exc}") from None
    if "\0" in text:
        raise PolicyInvalid("yaml", "", "U+0000 is refused")
    try:
        loader = _StrictLoader(text)
        try:
            document = loader.get_single_data()
        finally:
            loader.dispose()
    except PolicyInvalid:
        raise
    except yaml.YAMLError as exc:
        raise PolicyInvalid("yaml", "", str(exc).splitlines()[0][:300]) from None
    if not isinstance(document, dict):
        raise PolicyInvalid("schema", "", "a policy is a mapping")
    return document


# --- helpers ---------------------------------------------------------------------------------


def _pointer(*parts: Any) -> str:
    return "".join(
        "/" + str(part).replace("~", "~0").replace("/", "~1") for part in parts
    )


def _keys(value: Any, allowed: frozenset, path: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise PolicyInvalid("schema", path, "an object")
    extra = sorted(set(value) - allowed)
    if extra:
        raise PolicyInvalid("schema", f"{path}/{extra[0]}", "unknown field")
    return value


def _string(value: Any, path: str, *, max_len: int = 4096) -> str:
    if not isinstance(value, str) or len(value) > max_len:
        raise PolicyInvalid("schema", path, "a string")
    return value


def _bool(value: Any, path: str) -> bool:
    if not isinstance(value, bool):
        raise PolicyInvalid("schema", path, "a boolean")
    return value


def _no_floats(value: Any, path: str) -> None:
    if isinstance(value, float):
        raise PolicyInvalid("schema", path, "integers only")
    if isinstance(value, Mapping):
        for key, item in value.items():
            if not isinstance(key, str):
                raise PolicyInvalid("schema", path, "string keys only")
            _no_floats(item, path + _pointer(key))
    elif isinstance(value, list):
        for index, item in enumerate(value):
            _no_floats(item, f"{path}/{index}")


def canonical(value: Any) -> bytes:
    """The shared encoding: sorted keys, compact, ASCII, integers only."""
    return plans.canonical(value)


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def profile_sha256(profile: Mapping[str, Any]) -> str:
    """``sha256(canonical(profile))`` (the session's ``providers[].profile_sha256``)."""
    return sha256_hex(canonical(profile))


def _is_ip_literal(host: str) -> bool:
    candidate = host[1:-1] if host.startswith("[") and host.endswith("]") else host
    try:
        ipaddress.ip_address(candidate)
    except ValueError:
        return False
    return True


@dataclass(frozen=True)
class HostPattern:
    """A policy host: an exact SL-12 name, or a wildcard ``*.suffix``/``**.suffix``."""

    text: str
    exact: bool
    suffix: str  # the exact name, or the wildcard's suffix

    @property
    def rule_host(self) -> str:
        return self.text if self.exact else f"*.{self.suffix}"

    def matches_name(self, name: str) -> bool:
        if self.exact:
            return name == self.text
        return name.endswith("." + self.suffix)

    def overlaps(self, other: "HostPattern") -> bool:
        """Whether some name matches both (wildcards taken as any strict subdomain)."""
        if self.exact and other.exact:
            return self.text == other.text
        if self.exact:
            return other.matches_name(self.text)
        if other.exact:
            return self.matches_name(other.text)
        return (
            self.suffix == other.suffix
            or self.suffix.endswith("." + other.suffix)
            or other.suffix.endswith("." + self.suffix)
        )


def parse_host(value: Any, path: str) -> HostPattern:
    if not isinstance(value, str) or value == "":
        raise PolicyInvalid("hostless", path, "an endpoint names a host")
    host = value.lower().rstrip(".") if value.endswith(".") is False else value.lower()
    if _is_ip_literal(host):
        raise PolicyInvalid("ip_literal", path, "IP destinations are refused")
    if host.startswith("**.") or host.startswith("*."):
        suffix = host.split(".", 1)[1]
        labels = suffix.split(".")
        if (
            "*" in suffix
            or len(labels) < 2
            or not plans.is_hostname(suffix)
            or len(host) > plans.MAX_NAME_LENGTH
        ):
            raise PolicyInvalid(
                "host_pattern_unsupported", path, "the fence cannot carry this pattern"
            )
        return HostPattern(host, False, suffix)
    if "*" in host:
        raise PolicyInvalid(
            "host_pattern_unsupported", path, "a wildcard is the whole first label"
        )
    if not plans.is_hostname(host):
        raise PolicyInvalid(
            "host_pattern_unsupported", path, "an exact host is an SL-12 name"
        )
    return HostPattern(host, True, host)


def _ports_of(endpoint: Mapping[str, Any], path: str) -> list:
    port = endpoint.get("port")
    ports = endpoint.get("ports")
    if ports == []:
        ports = None
    # Every port refusal names the endpoint (as the API's and the client's compilers did).
    if port is not None and ports is not None:
        raise PolicyInvalid("port", path, "port or ports, not both")
    if port is None and ports is None:
        raise PolicyInvalid("port", path, "an endpoint names a port")
    values = [port] if port is not None else ports
    if not isinstance(values, list) or len(values) > MAX_PORTS_PER_HOST:
        raise PolicyInvalid("port", path, f"1 to {MAX_PORTS_PER_HOST} ports")
    for item in values:
        if type(item) is not int or not 1 <= item <= 65535:
            raise PolicyInvalid("port", path, "a port in 1..65535")
    if len(set(values)) != len(values):
        raise PolicyInvalid("port", path, "a port listed twice")
    return sorted(values)


# --- endpoints ---------------------------------------------------------------------------------


@dataclass
class Endpoint:
    """One endpoint as the compiler reads it (policy or profile)."""

    path: str
    rule: str
    host: HostPattern
    ports: list
    protocol: str | None
    enforcement: (
        str | None
    )  # the explicit or default enforcement of an inspected endpoint
    tls_skip: bool
    allowed_ips: list | None
    source: str  # "policy" or "profile"
    credentialed: bool = False

    @property
    def label(self) -> str:
        return "l4" if self.protocol in (None, "tcp") else (self.enforcement or "audit")

    @property
    def inspected(self) -> bool:
        return self.protocol in L7_PROTOCOLS


def _endpoint(
    value: Any, path: str, rule: str, source: str, *, credentialed: bool = False
) -> Endpoint:
    endpoint = _keys(value, ENDPOINT_KEYS, path)
    if source == "profile" and "credential_binding" in endpoint:
        raise PolicyInvalid(
            "schema", f"{path}/credential_binding", "a sandbox policy field"
        )
    allowed = endpoint.get("allowed_ips")
    if allowed == []:
        allowed = None
    if "host" not in endpoint or endpoint.get("host") in (None, ""):
        if allowed is not None:
            raise PolicyInvalid("hostless", path, "hostless endpoints are refused")
        raise PolicyInvalid("hostless", f"{path}/host", "an endpoint names a host")
    host = parse_host(endpoint["host"], f"{path}/host")
    ports = _ports_of(endpoint, path)
    protocol = endpoint.get("protocol")
    if protocol is not None and protocol not in PROTOCOLS:
        raise PolicyInvalid("schema", f"{path}/protocol", "a known protocol")
    tls = endpoint.get("tls")
    if tls not in (None, "", "skip"):
        raise PolicyInvalid("schema", f"{path}/tls", "tls is skip or automatic")
    enforcement = endpoint.get("enforcement")
    if enforcement not in (None, "", *ENFORCEMENTS):
        raise PolicyInvalid("schema", f"{path}/enforcement", "enforce or audit")
    if enforcement == "":
        enforcement = None
    if protocol in (None, "tcp") and enforcement is not None and protocol == "tcp":
        raise PolicyInvalid(
            "schema", f"{path}/enforcement", "a tcp endpoint takes no request field"
        )
    if allowed is not None:
        if not isinstance(allowed, list) or allowed != FIXED_ALLOWED_IPS:
            raise PolicyInvalid(
                "allowed_ips_fixed",
                f"{path}/allowed_ips",
                f"allowed_ips is exactly {FIXED_ALLOWED_IPS}",
            )
    binding = endpoint.get("credential_binding")
    if binding is not None:
        _keys(binding, frozenset({"provider"}), f"{path}/credential_binding")
        _string(
            binding.get("provider"), f"{path}/credential_binding/provider", max_len=63
        )
    return Endpoint(
        path=path,
        rule=rule,
        host=host,
        ports=ports,
        protocol=protocol,
        enforcement=(enforcement or "audit") if protocol in L7_PROTOCOLS else None,
        tls_skip=tls == "skip",
        allowed_ips=allowed,
        source=source,
        credentialed=credentialed or binding is not None,
    )


def _binaries(value: Any, path: str, *, profile: bool) -> None:
    if value is None:
        return
    if not isinstance(value, list):
        raise PolicyInvalid("schema", path, "a list of binaries")
    for index, item in enumerate(value):
        where = f"{path}/{index}"
        if profile and isinstance(item, str):
            _string(item, where)
            continue
        binary = _keys(item, BINARY_KEYS, where)
        _string(binary.get("path"), f"{where}/path")


def _check_sections(policy: Mapping[str, Any]) -> None:
    _keys(policy, TOP_KEYS, "")
    _no_floats(policy, "")
    if (
        "version" not in policy
        or policy["version"] != 1
        or type(policy["version"]) is not int
    ):
        raise PolicyInvalid("version", "/version", "version is 1")
    if "filesystem_policy" in policy:
        filesystem = _keys(
            policy["filesystem_policy"], FILESYSTEM_KEYS, "/filesystem_policy"
        )
        if "include_workdir" in filesystem:
            _bool(filesystem["include_workdir"], "/filesystem_policy/include_workdir")
        for name in ("read_only", "read_write"):
            paths = filesystem.get(name)
            if paths is None:
                continue
            if not isinstance(paths, list) or len(paths) > 256:
                raise PolicyInvalid("schema", f"/filesystem_policy/{name}")
            for index, item in enumerate(paths):
                where = f"/filesystem_policy/{name}/{index}"
                text = _string(item, where)
                if not text.startswith("/") or ".." in text.split("/"):
                    raise PolicyInvalid("schema", where, "an absolute path without ..")
    if "landlock" in policy:
        landlock = _keys(policy["landlock"], LANDLOCK_KEYS, "/landlock")
        if landlock.get("compatibility", "best_effort") not in LANDLOCK_MODES:
            raise PolicyInvalid("schema", "/landlock/compatibility")
    process = policy.get("process")
    if process is None:
        raise PolicyInvalid(
            "identity_required", "/process", "the policy names the identity"
        )
    process = _keys(process, PROCESS_KEYS, "/process")
    for name in ("run_as_user", "run_as_group"):
        if name not in process or process[name] in (None, ""):
            raise PolicyInvalid("identity_required", f"/process/{name}")
        value = process[name]
        if not isinstance(value, str):
            raise PolicyInvalid("schema", f"/process/{name}", "a string")
        if value == "root" or (
            _NUMERIC_ID.fullmatch(value) is not None and int(value) == 0
        ):
            raise PolicyInvalid("identity_root", f"/process/{name}")
        if value != "sandbox" and (
            _NUMERIC_ID.fullmatch(value) is None or int(value) > 4294967294
        ):
            raise PolicyInvalid(
                "schema", f"/process/{name}", "sandbox or a numeric id 1..4294967294"
            )
    middlewares = policy.get("network_middlewares")
    if middlewares is not None:
        if not isinstance(middlewares, Mapping) or len(middlewares) > 10:
            raise PolicyInvalid("schema", "/network_middlewares")
        for key, value in middlewares.items():
            where = _pointer("network_middlewares", key)
            middleware = _keys(value, MIDDLEWARE_KEYS, where)
            builtin = middleware.get("middleware")
            if not isinstance(builtin, str) or not builtin.startswith(
                BUILTIN_MIDDLEWARE_PREFIX
            ):
                raise PolicyInvalid(
                    "middleware_not_offered",
                    f"{where}/middleware",
                    "only built-in openshell/ middleware is offered",
                )


def _policy_endpoints(policy: Mapping[str, Any]) -> list:
    rules = policy.get("network_policies")
    if rules is None:
        return []
    if not isinstance(rules, Mapping):
        raise PolicyInvalid("schema", "/network_policies", "a map of rules")
    out = []
    for key in rules:
        where = _pointer("network_policies", key)
        if not isinstance(key, str) or _RULE_KEY.fullmatch(key) is None:
            raise PolicyInvalid("schema", where, "a rule key")
        if key.startswith(PROVIDER_RULE_PREFIX):
            raise PolicyInvalid("provider_reserved_rule", where)
        rule = _keys(rules[key], RULE_KEYS, where)
        if "name" in rule:
            _string(rule["name"], f"{where}/name", max_len=128)
        _binaries(rule.get("binaries"), f"{where}/binaries", profile=False)
        endpoints = rule.get("endpoints") or []
        if not isinstance(endpoints, list):
            raise PolicyInvalid("schema", f"{where}/endpoints", "a list")
        for index, endpoint in enumerate(endpoints):
            out.append(_endpoint(endpoint, f"{where}/endpoints/{index}", key, "policy"))
    return out


@dataclass(frozen=True)
class Provider:
    """One attached provider: its name and profile (a JSON object)."""

    name: str
    profile: Mapping[str, Any]

    @property
    def sha256(self) -> str:
        return profile_sha256(self.profile)


def check_providers(providers: Sequence[Any]) -> list:
    """The create's providers (``[{name, profile}]``, 0 to 8, names unique) as ``Provider``s
    sorted by name; a profile's structure is checked by ``_profile_endpoints``."""
    if not isinstance(providers, (list, tuple)) or len(providers) > MAX_PROVIDERS:
        raise PolicyInvalid("schema", "/providers", "0 to 8 providers")
    out = []
    for index, item in enumerate(providers):
        where = f"/providers/{index}"
        if isinstance(item, Provider):
            name, profile = item.name, item.profile
        elif isinstance(item, Mapping) and set(item) == {"name", "profile"}:
            name, profile = item["name"], item["profile"]
        else:
            raise PolicyInvalid("schema", where, "{name, profile}")
        if not isinstance(name, str) or _PROVIDER_NAME.fullmatch(name) is None:
            raise PolicyInvalid("schema", f"{where}/name")
        if not isinstance(profile, Mapping):
            raise PolicyInvalid("schema", f"{where}/profile", "a JSON object")
        _no_floats(profile, f"{where}/profile")
        try:
            encoded = canonical(profile)
        except (TypeError, ValueError) as exc:
            raise PolicyInvalid("schema", f"{where}/profile", str(exc)) from None
        if len(encoded) > PROFILE_MAX_BYTES:
            raise PolicyInvalid("schema", f"{where}/profile", "at most 64 KiB")
        out.append(Provider(name, json.loads(encoded)))
    names = [provider.name for provider in out]
    if len(set(names)) != len(names):
        raise PolicyInvalid("schema", "/providers", "provider names are unique")
    return sorted(out, key=lambda provider: provider.name)


def _profile_endpoints(index: int, provider: Provider) -> list:
    where = f"/providers/{index}/profile"
    profile = _keys(provider.profile, PROFILE_KEYS, where)
    if (
        not isinstance(profile.get("id"), str)
        or _PROFILE_ID.fullmatch(profile["id"]) is None
    ):
        raise PolicyInvalid("schema", f"{where}/id", "a profile id")
    credentials = profile.get("credentials") or []
    if not isinstance(credentials, list):
        raise PolicyInvalid("schema", f"{where}/credentials", "a list")
    static = False
    for position, entry in enumerate(credentials):
        cwhere = f"{where}/credentials/{position}"
        credential = _keys(entry, CREDENTIAL_KEYS, cwhere)
        _string(credential.get("name"), f"{cwhere}/name", max_len=128)
        if credential.get("token_grant") is not None:
            raise PolicyInvalid(
                "provider_refresh_not_offered",
                f"{cwhere}/token_grant",
                "gateway-side token grants are not offered",
            )
        refresh = credential.get("refresh")
        if refresh is not None:
            if not isinstance(refresh, Mapping) or refresh.get("strategy") != "static":
                raise PolicyInvalid(
                    "provider_refresh_not_offered",
                    f"{cwhere}/refresh",
                    "only the static refresh strategy is offered",
                )
        env_vars = credential.get("env_vars") or []
        if not isinstance(env_vars, list) or not all(
            isinstance(key, str) and _ENV_KEY.fullmatch(key) for key in env_vars
        ):
            raise PolicyInvalid("schema", f"{cwhere}/env_vars", "environment keys")
        for key in env_vars:
            if not credential_env_name_allowed(key):
                raise PolicyInvalid(
                    "credential_env_name_not_allowed",
                    f"{cwhere}/env_vars",
                    f"{key} is not a credential name a provider may use",
                )
        static = static or bool(env_vars)
    _binaries(profile.get("binaries"), f"{where}/binaries", profile=True)
    endpoints = profile.get("endpoints") or []
    if not isinstance(endpoints, list):
        raise PolicyInvalid("schema", f"{where}/endpoints", "a list")
    rule = f"{PROVIDER_RULE_PREFIX}{provider.name}"
    return [
        _endpoint(
            endpoint,
            f"{where}/endpoints/{position}",
            rule,
            "profile",
            credentialed=static,
        )
        for position, endpoint in enumerate(endpoints)
    ]


def credential_env_name_allowed(name: Any) -> bool:
    """Whether a provider credential may use ``name`` as an environment name: a string of at
    most 64 characters, refused when it is one of ``CREDENTIAL_ENV_DENIED_NAMES``, starts with one
    of ``CREDENTIAL_ENV_DENIED_PREFIXES`` or ends with ``_PROXY`` in any case (these checks come
    first: ``SSL_CERT_KEY`` is refused although its suffix is a credential's), and otherwise
    allowed when it is one of ``CREDENTIAL_ENV_CATALOGUE`` or has the form
    ``<WORD>(_<WORD>)*_<SUFFIX>``, ``SUFFIX`` one of ``CREDENTIAL_ENV_SUFFIXES``."""
    if not isinstance(name, str) or not 1 <= len(name) <= 64:
        return False
    if (
        name in CREDENTIAL_ENV_DENIED_NAMES
        or name.startswith(CREDENTIAL_ENV_DENIED_PREFIXES)
        or name.upper().endswith("_PROXY")
    ):
        return False
    return (
        name in CREDENTIAL_ENV_CATALOGUE
        or _CREDENTIAL_ENV_NAME.fullmatch(name) is not None
    )


def profile_env_vars(profile: Mapping[str, Any]) -> list:
    """The environment keys a profile's credentials declare, sorted."""
    keys: set = set()
    for credential in profile.get("credentials") or []:
        if isinstance(credential, Mapping):
            keys.update(credential.get("env_vars") or [])
    return sorted(keys)


# --- cross-endpoint rules ----------------------------------------------------------------------


def _shares_port(first: Endpoint, second: Endpoint) -> bool:
    return bool(set(first.ports) & set(second.ports))


def _cross_checks(endpoints: Sequence[Endpoint]) -> set:
    """Refuse ``enforcement_conflict`` and ``tls_skip_with_credentials``; return the indexes of
    the endpoints that need the fixed address list (wildcards, and hosts a wildcard endpoint can
    match on a shared port)."""
    credentialed = [endpoint for endpoint in endpoints if endpoint.credentialed]
    for endpoint in endpoints:
        if not endpoint.tls_skip:
            continue
        if endpoint.credentialed or any(
            other.host.overlaps(endpoint.host) and _shares_port(other, endpoint)
            for other in credentialed
        ):
            raise PolicyInvalid(
                "tls_skip_with_credentials",
                f"{endpoint.path}/tls",
                "a provider credential can resolve on this endpoint",
            )
    inspected = [endpoint for endpoint in endpoints if endpoint.inspected]
    for index, first in enumerate(inspected):
        for second in inspected[index + 1 :]:
            if (
                first.enforcement != second.enforcement
                and first.host.overlaps(second.host)
                and _shares_port(first, second)
            ):
                raise PolicyInvalid(
                    "enforcement_conflict",
                    second.path,
                    f"overlaps {first.path} with another enforcement",
                )
    wildcards = [endpoint for endpoint in endpoints if not endpoint.host.exact]
    needs = set()
    for index, endpoint in enumerate(endpoints):
        if not endpoint.host.exact or any(
            other is not endpoint
            and other.host.overlaps(endpoint.host)
            and _shares_port(other, endpoint)
            for other in wildcards
        ):
            needs.add(index)
    return needs


def endpoint_list(endpoints: Iterable[Endpoint]) -> list:
    """``[Endpoint]`` records: one per ``(rule, host)``, ports joined; a second label for one
    ``(rule, host)`` is ``enforcement_conflict`` at that endpoint, more than 16 joined ports
    ``port`` at the first endpoint of the pair."""
    groups: dict = {}
    for endpoint in endpoints:
        key = (endpoint.rule, endpoint.host.text)
        entry = groups.setdefault(
            key, {"ports": set(), "label": endpoint.label, "path": endpoint.path}
        )
        if entry["label"] != endpoint.label:
            raise PolicyInvalid(
                "enforcement_conflict",
                endpoint.path,
                f"{endpoint.host.text} in {endpoint.rule} is {entry['label']} at "
                f"{entry['path']}",
            )
        entry["ports"].update(endpoint.ports)
    out = []
    for (rule, host), entry in sorted(groups.items()):
        ports = sorted(entry["ports"])
        if len(ports) > MAX_PORTS_PER_HOST:
            raise PolicyInvalid("port", entry["path"], "over 16 ports on one host")
        out.append(
            {"rule": rule, "host": host, "ports": ports, "enforcement": entry["label"]}
        )
    return out


def decision_enforcement(
    entries: Sequence[Mapping[str, Any]],
    rule: str | None,
    host: str | None,
    port: int | None,
) -> str | None:
    """The label an OpenShell decision carries (its ``enforcement``), from the ``Endpoint`` entries
    of the revision in force (``Compiled.endpoints``: policy and profiles): the entries whose host
    pattern matches ``host`` (lowercased) and that list ``port`` (any port when the decision has
    none); of those, the ones of the decision's ``rule`` (OpenShell's ``firewall_rule.name``) when
    any; the weakest label among them (``audit``, then ``l4``, then ``enforce``), so a decision is
    never labelled more enforced than an endpoint it could have matched; None when none matches (a
    refusal). sandboxd writes it and the verifier recomputes it."""
    if not isinstance(host, str):
        return None
    name = host.lower()
    matched = [
        entry
        for entry in entries
        if _pattern_matches_name(entry["host"], name)
        and (port is None or port in entry["ports"])
    ]
    named = [entry for entry in matched if entry["rule"] == rule]
    labels = {entry["enforcement"] for entry in (named or matched)}
    for label in LABEL_ORDER:
        if label in labels:
            return label
    return None


def _pattern_matches_name(pattern: str, name: str) -> bool:
    if pattern.startswith("**.") or pattern.startswith("*."):
        return name.endswith("." + pattern.split(".", 1)[1])
    return pattern == name


def fence_admits(plan: Mapping[str, Any], host: str | None, port: int | None) -> bool:
    """Whether a session's plan (the fence) lets ``host`` (and ``port`` when given) through in
    the agent phase: a rule of ``agent.allow`` matches it (SL-12 matching: ``*.s`` any strict
    subdomain, ``*`` any name), or it is a plan v2's relay name and port ("a host within
    the plan")."""
    if not isinstance(host, str):
        return False
    name = host.lower().rstrip(".")
    relay = plans.relay_of(plan)
    if relay is not None and name == relay["name"]:
        return port is None or port == relay["port"]
    for rule in plans.phase_rules(plan, "agent"):
        pattern = rule["host"]
        hit = (
            plans.is_hostname(name)
            if pattern == "*"
            else _pattern_matches_name(pattern, name)
        )
        ports = rule.get("ports", list(plans.DEFAULT_PORTS))
        if hit and (port is None or port in ports):
            return True
    return False


def audit_endpoints(entries: Iterable[Mapping[str, Any]]) -> list:
    return [dict(entry) for entry in entries if entry["enforcement"] == "audit"]


# --- compile ---------------------------------------------------------------------------------


@dataclass
class Compiled:
    """A compiled policy and everything derived from it."""

    received_sha256: str
    parsed: dict
    compiled: dict
    compiled_bytes: bytes
    compiled_sha256: str
    providers: list
    policy_endpoints: list = field(default_factory=list)
    profile_endpoints: list = field(default_factory=list)

    @property
    def endpoints(self) -> list:
        """The ``Endpoint`` records of the policy and the attached profiles together (a
        decision's label is read from these, ``decision_enforcement``)."""
        return endpoint_list(self.policy_endpoints + self.profile_endpoints)

    @property
    def policy_entries(self) -> list:
        """The ``Endpoint`` records of the policy's own rules."""
        return endpoint_list(self.policy_endpoints)

    @property
    def provider_entries(self) -> list:
        """The ``Endpoint`` records of the attached profiles (``_provider_<name>`` rules)."""
        return endpoint_list(self.profile_endpoints)

    @property
    def audit_endpoints(self) -> list:
        """The policy's own audit endpoints (``openshell_ready.base`` and a revision's
        ``audit_endpoints``)."""
        return audit_endpoints(self.policy_entries)

    @property
    def provider_names(self) -> list:
        return [provider.name for provider in self.providers]

    @property
    def providers_document(self) -> list:
        """The session's ``openshell.providers``: ``[{name, profile_sha256}]`` sorted by name."""
        return [
            {"name": provider.name, "profile_sha256": provider.sha256}
            for provider in self.providers
        ]

    @property
    def landlock(self) -> str:
        return (self.parsed.get("landlock") or {}).get("compatibility", "best_effort")

    @property
    def identity(self) -> tuple:
        process = self.parsed["process"]
        return process["run_as_user"], process["run_as_group"]


def compile_policy(
    data: bytes | str,
    providers: Sequence[Any] = (),
    *,
    hosted: bool = False,
) -> Compiled:
    """Parse, check and compile a policy with its attached providers. ``hosted``: a run-owned agent
    sandbox, whose one provider is the reserved ``run-relay``; a direct sandbox may not attach
    it."""
    raw = data.encode("utf-8") if isinstance(data, str) else bytes(data)
    parsed = parse_policy(raw)
    _check_sections(parsed)
    attached = check_providers(providers)
    names = [provider.name for provider in attached]
    if hosted and names != [RELAY_PROVIDER]:
        raise PolicyInvalid(
            "schema", "/providers", f"a hosted agent attaches {RELAY_PROVIDER} only"
        )
    if not hosted and RELAY_PROVIDER in names:
        raise PolicyInvalid("schema", "/providers", f"{RELAY_PROVIDER} is reserved")
    policy_endpoints = _policy_endpoints(parsed)
    profile_endpoints = []
    for index, provider in enumerate(attached):
        profile_endpoints.extend(_profile_endpoints(index, provider))
    # A ``credential_binding``'s provider must be attached: OpenShell refuses it otherwise.
    everything = policy_endpoints + profile_endpoints
    needs = _cross_checks(everything)
    for index in sorted(needs):
        endpoint = everything[index]
        if endpoint.source == "profile" and endpoint.allowed_ips != FIXED_ALLOWED_IPS:
            raise PolicyInvalid(
                "allowed_ips_fixed",
                f"{endpoint.path}/allowed_ips",
                f"a wildcard-reachable profile endpoint states {FIXED_ALLOWED_IPS}",
            )
    compiled = json.loads(json.dumps(parsed))
    rules = compiled.get("network_policies") or {}
    position = 0
    for key in rules:
        for endpoint in rules[key].get("endpoints") or []:
            source = policy_endpoints[position]
            if source.inspected:
                endpoint["enforcement"] = source.enforcement
            if everything.index(source) in needs:
                endpoint["allowed_ips"] = list(FIXED_ALLOWED_IPS)
            position += 1
    try:
        compiled_bytes = canonical(compiled)
    except (TypeError, ValueError) as exc:
        raise PolicyInvalid("schema", "", str(exc)) from None
    result = Compiled(
        received_sha256=sha256_hex(raw),
        parsed=parsed,
        compiled=compiled,
        compiled_bytes=compiled_bytes,
        compiled_sha256=sha256_hex(compiled_bytes),
        providers=attached,
        policy_endpoints=policy_endpoints,
        profile_endpoints=profile_endpoints,
    )
    result.endpoints  # merged labels and the per-host port bound
    return result


# --- the fence -------------------------------------------------------------------------------


def is_telemetry_name(name: str) -> bool:
    return name == TELEMETRY_NAME or name.endswith("." + TELEMETRY_NAME)


def _derived(endpoints: Sequence[Endpoint]) -> tuple:
    """``(rules, paths)``: the derived SL-12 rules sorted by host, and the first endpoint path of
    each rule's host (for refusals)."""
    hosts: dict = {}
    first: dict = {}
    for endpoint in endpoints:
        host = endpoint.host.rule_host
        hosts.setdefault(host, set()).update(endpoint.ports)
        first.setdefault(host, endpoint.path)
    rules = []
    for host in sorted(hosts):
        ports = sorted(hosts[host])
        if len(ports) > MAX_PORTS_PER_HOST:
            raise PolicyInvalid("port", first[host], f"{host} takes over 16 ports")
        rules.append({"host": host, "ports": ports})
    if len(rules) > MAX_FENCE_RULES:
        raise PolicyInvalid(
            "too_many_hosts", "/network_policies", "over 64 fence rules"
        )
    return rules, first


def _refuse_names(
    rules: Sequence[Mapping[str, Any]], paths: Mapping[str, str], platform
) -> None:
    for rule in rules:
        host = rule["host"]
        name = host[2:] if host.startswith("*.") else host
        if is_telemetry_name(name):
            raise OutsideFence("telemetry_endpoint", paths[host], host, rule["ports"])
        if plans.is_platform_name(name, platform):
            raise OutsideFence("platform_endpoint", paths[host], host, rule["ports"])


def check_relay(relay: Any) -> dict:
    """A hosted agent sandbox's relay ``{name, address, port}`` as the plan v2 names it (the
    egress plan module's rules); ValueError for anything else (it comes from sandbox-api's
    settings and the runner TD, never from a policy)."""
    probe = {
        "schema": plans.PLAN_SCHEMA_V2,
        "setup": None,
        "agent": {"allow": [], "relay": relay},
        "grading": None,
    }
    try:
        plans.validate_plan(probe, {"names": [], "cidrs": []}, allow_v2=True)
    except plans.EgressPlanError as exc:
        raise ValueError(f"the relay is not a plan v2 relay: {exc}") from None
    return {"address": relay["address"], "name": relay["name"], "port": relay["port"]}


def _relay_endpoints(compiled: Compiled, relay: Mapping[str, Any]) -> list:
    """The ``run-relay`` profile's endpoints, checked to be exactly one naming the relay's name
    and port (so ``agent.relay`` and the endpoint OpenShell enforces are the same)."""
    names = compiled.provider_names
    if names != [RELAY_PROVIDER]:
        raise PolicyInvalid(
            "schema", "/providers", f"a hosted agent attaches {RELAY_PROVIDER} only"
        )
    rule = f"{PROVIDER_RULE_PREFIX}{RELAY_PROVIDER}"
    endpoints = [e for e in compiled.profile_endpoints if e.rule == rule]
    where = "/providers/0/profile/endpoints"
    if len(endpoints) != 1:
        raise PolicyInvalid("schema", where, "the run-relay profile has one endpoint")
    endpoint = endpoints[0]
    if (
        not endpoint.host.exact
        or endpoint.host.text != relay["name"]
        or endpoint.ports != [relay["port"]]
    ):
        raise PolicyInvalid(
            "schema",
            endpoint.path,
            "the run-relay endpoint is the relay's name and port",
        )
    return endpoints


def derive_fence(
    compiled: Compiled,
    platform: Mapping[str, Any],
    *,
    explicit: Mapping[str, Any] | None = None,
    relay: Mapping[str, Any] | None = None,
    grading: Sequence[Mapping[str, Any]] | None = None,
) -> dict:
    """The SL-12 plan ``openshell-endpoints-v1`` derives. A direct sandbox (``relay`` None): plan
    v1 with the derived agent phase, ``setup`` and ``grading`` null. A hosted agent sandbox
    (``relay`` its ``{name, address, port}``, ``check_relay``; the policy compiled with
    ``hosted=True``): plan v2 whose ``agent.allow`` is derived without the ``run-relay`` profile's
    one endpoint (which must name the relay's name and port), ``agent.relay`` the relay and
    ``grading.allow`` the run's ``grading`` rules (``[]`` when None; within the agent phase).
    ``explicit``: the create's own egress plan (validated by the caller), an upper bound every
    derived rule must lie within.
    """
    if relay is None:
        if grading is not None:
            raise ValueError("grading rules belong to a hosted agent sandbox's plan v2")
        derived_from = compiled.policy_endpoints + compiled.profile_endpoints
    else:
        relay = check_relay(relay)
        relayed = {id(endpoint) for endpoint in _relay_endpoints(compiled, relay)}
        derived_from = compiled.policy_endpoints + [
            endpoint
            for endpoint in compiled.profile_endpoints
            if id(endpoint) not in relayed
        ]
    rules, paths = _derived(derived_from)
    _refuse_names(rules, paths, platform)
    plan: dict = {
        "schema": plans.PLAN_SCHEMA,
        "setup": None,
        "agent": {"allow": rules},
        "grading": None,
    }
    if relay is not None:
        plan = {
            "schema": plans.PLAN_SCHEMA_V2,
            "setup": None,
            "agent": {"allow": rules, "relay": relay},
            "grading": {"allow": [dict(rule) for rule in (grading or [])]},
        }
    try:
        plans.validate_plan(plan, platform, allow_v2=relay is not None)
    except plans.EgressPlanError as exc:
        index = _rule_index(exc.path)
        rule = (
            rules[index]
            if index is not None and index < len(rules)
            else {"host": "", "ports": []}
        )
        if exc.reason == "platform_endpoint":
            raise OutsideFence(
                "platform_endpoint",
                paths.get(rule["host"], ""),
                rule["host"],
                rule["ports"],
            ) from None
        raise PolicyInvalid("schema", paths.get(rule["host"], ""), str(exc)) from None
    if explicit is not None:
        outer = plans.phase_rules(explicit, "agent")
        for rule in rules:
            if not any(plans.rule_contains(candidate, rule) for candidate in outer):
                raise OutsideFence(
                    "outside", paths[rule["host"]], rule["host"], rule["ports"]
                )
    return plan


def _rule_index(path: str) -> int | None:
    match = re.search(r"agent\.allow\[(\d+)\]", path or "")
    return int(match.group(1)) if match else None


def fence_sha256(plan: Mapping[str, Any]) -> str:
    return plans.plan_sha256(plan)


# --- revisions -------------------------------------------------------------------------------


@dataclass
class Revision:
    """A checked revision: its compile, the endpoint diff against the policy in force and its
    audit endpoints."""

    compiled: Compiled
    added: list
    removed: list
    audit_endpoints: list


def check_revision(
    current: Compiled,
    data: bytes | str,
    session_plan: Mapping[str, Any],
    platform: Mapping[str, Any],
) -> Revision:
    """A live revision of the network sections : compiled with the create's providers, its static
    sections equal to the policy in force, and every rule its own endpoints derive contained in the
    session's agent phase. A hosted agent sandbox's policy is its run's: a revision of it is
    refused (``schema`` at ``/providers``; sandbox-api refuses it first, ``boundary_refused``
    ``set_by_run``)."""
    if RELAY_PROVIDER in current.provider_names:
        raise PolicyInvalid(
            "schema", "/providers", "a hosted agent sandbox's policy is set by its run"
        )
    revision = compile_policy(data, current.providers)
    for name in STATIC_SECTIONS:
        if canonical(revision.parsed.get(name)) != canonical(current.parsed.get(name)):
            raise PolicyInvalid(
                "static_section_changed",
                _pointer(name),
                "only network sections change live",
            )
    rules, paths = _derived(revision.policy_endpoints)
    _refuse_names(rules, paths, platform)
    outer = plans.phase_rules(session_plan, "agent")
    for rule in rules:
        if not any(plans.rule_contains(candidate, rule) for candidate in outer):
            raise OutsideFence(
                "outside", paths[rule["host"]], rule["host"], rule["ports"]
            )
    old = {(entry["rule"], entry["host"]): entry for entry in current.policy_entries}
    new = {(entry["rule"], entry["host"]): entry for entry in revision.policy_entries}
    added = [new[key] for key in sorted(new) if old.get(key) != new[key]]
    removed = [old[key] for key in sorted(old) if new.get(key) != old[key]]
    return Revision(
        compiled=revision,
        added=added,
        removed=removed,
        audit_endpoints=revision.audit_endpoints,
    )


# --- hosted installed-agent CLIs: hosted-policy-v1 and the run-relay profiles ------------------

HOSTED_POLICY = "hosted-policy-v1"
# A reserved name under a platform-owned suffix (the measured inventories'
# platform name ``internal``), resolvable only through the plan v2 relay.
RELAY_NAME = "model-relay.sandbox.chutes.internal"
INSTALLED_AGENTS = ("claude-code", "codex")
HARNESS_LABELS = {agent: f"{agent}+openshell" for agent in INSTALLED_AGENTS}
AGENT_UID = 1000
AGENT_GID = 1000
# The CLIs' native executables as the image installs them.
AGENT_BINARIES = {
    "claude-code": "/usr/local/lib/node_modules/@anthropic-ai/claude-code/bin/claude.exe",
    "codex": (
        "/usr/local/lib/node_modules/@openai/codex/node_modules/@openai/codex-linux-x64/"
        "vendor/x86_64-unknown-linux-musl/bin/codex"
    ),
}
# The qualified credential placement for each CLI.
RELAY_CREDENTIALS = {
    "claude-code": {
        "env": "ANTHROPIC_API_KEY",
        "auth_style": "header",
        "header": "x-api-key",
    },
    "codex": {
        "env": "RUN_RELAY_TOKEN",
        "auth_style": "bearer",
        "header": "authorization",
    },
}
# The rows the run-relay endpoint's layer-7 rules allow, exactly.
RELAY_RULES = (
    ("POST", "/v1/messages"),
    ("POST", "/v1/responses"),
    ("POST", "/v1/chat/completions"),
    ("GET", "/v1/models"),
    ("HEAD", "/api/hello"),
)
TASK_RULE = "task"
# The agent policy template (one per CLI; sandbox-api and the runner image hold the same bytes):
# the workload as the image's agent user, Landlock required, and no network rule of its own (the
# relay is the run-relay profile's, the task's hosts are ``hosted_policy``'s). The task's
# workdir and /tmp are writable; the openshell_ready image puts the agent user's HOME and
# the CLIs' state under /tmp. Landlock denies every path no rule names, devices included, so the
# devices a shell uses are named one by one (each exists in the workload container; a missing
# path fails a hard_requirement sandbox): /dev/null and /dev/tty read-write (the redirects,
# and a prompt's open of the controlling terminal, which a process without one is refused
# by the kernel), /dev/urandom and /dev/zero read-only. /dev/stdin, /dev/stdout, /dev/stderr
# and /dev/fd need no rule: they resolve through /proc to the process's own descriptors (pipes
# and sockets are never path-checked; a file or device behind them is checked as itself).
_TEMPLATE = {
    "version": 1,
    "filesystem_policy": {
        "include_workdir": True,
        "read_only": [
            "/bin",
            "/dev/urandom",
            "/dev/zero",
            "/etc",
            "/lib",
            "/lib64",
            "/opt",
            "/proc",
            "/sbin",
            "/usr",
        ],
        "read_write": ["/dev/null", "/dev/tty", "/tmp"],
    },
    "landlock": {"compatibility": "hard_requirement"},
    "process": {"run_as_user": str(AGENT_UID), "run_as_group": str(AGENT_GID)},
}
POLICY_TEMPLATES = {
    agent: json.loads(json.dumps(_TEMPLATE)) for agent in INSTALLED_AGENTS
}


def _agent(agent: Any) -> str:
    if not isinstance(agent, str) or agent not in INSTALLED_AGENTS:
        raise ValueError(f"not an installed agent CLI: {agent!r}")
    return agent


def policy_template_sha256(agent: str) -> str:
    """Run spec v4's ``openshell.policy_template_sha256``: ``sha256(canonical(template))``."""
    return sha256_hex(canonical(POLICY_TEMPLATES[_agent(agent)]))


def relay_profile(agent: str, port: int, name: str = RELAY_NAME) -> dict:
    """The ``run-relay`` provider profile of ``agent`` : one endpoint (the relay's name and port,
    ``rest``, ``enforce``, rules allowing exactly ``RELAY_RULES``), the qualified credential
    placement, and the CLI's executable as its one binary.
    """
    credential = RELAY_CREDENTIALS[_agent(agent)]
    if type(port) is not int or not 1 <= port <= 65535:
        raise ValueError("the relay port is 1..65535")
    return {
        "id": RELAY_PROVIDER,
        "display_name": RELAY_PROVIDER,
        "description": "The per-trial model relay token (not a model key)",
        "category": "other",
        "credentials": [
            {
                "name": "token",
                "description": "The trial's relay token, sealed by the runner TD",
                "env_vars": [credential["env"]],
                "required": True,
                "auth_style": credential["auth_style"],
                "header_name": credential["header"],
            }
        ],
        "endpoints": [
            {
                "host": name,
                "port": port,
                "protocol": "rest",
                "enforcement": "enforce",
                "rules": [
                    {"allow": {"method": method, "path": path}}
                    for method, path in RELAY_RULES
                ],
            }
        ],
        "binaries": [AGENT_BINARIES[agent]],
    }


def run_relay_profile_sha256(agent: str, port: int, name: str = RELAY_NAME) -> str:
    """Run spec v4's ``openshell.run_relay_profile_sha256`` and the agent session's one
    ``providers[].profile_sha256``."""
    return profile_sha256(relay_profile(agent, port, name))


def hosted_policy(agent: str, allow: Sequence[Mapping[str, Any]]) -> str:
    """``hosted-policy-v1``: the agent's template plus one rule ``task`` allowing the task's
    hosts (``allow``, SL-12 rules; ports default [443]) to every binary (``/**``: the agent's
    tools), inspected (``rest``, ``access: full``, ``enforce``); no rule at all when ``allow``
    is empty. The relay is the ``run-relay`` profile's (``relay_profile``), never a policy rule.
    A ``*`` rule has no fence form: ``host_pattern_unsupported`` when compiled. Returned as
    canonical JSON text (a JSON document is a YAML 1.2 document), so sandbox-api, the runner and
    the verifier build the same bytes."""
    policy = json.loads(json.dumps(POLICY_TEMPLATES[_agent(agent)]))
    endpoints = []
    for rule in allow:
        endpoint: dict = {
            "host": rule["host"],
            "protocol": "rest",
            "access": "full",
            "enforcement": "enforce",
        }
        ports = list(rule.get("ports", plans.DEFAULT_PORTS))
        if len(ports) == 1:
            endpoint["port"] = ports[0]
        else:
            endpoint["ports"] = ports
        endpoints.append(endpoint)
    if endpoints:
        policy["network_policies"] = {
            TASK_RULE: {
                "name": TASK_RULE,
                "endpoints": endpoints,
                "binaries": [{"path": "/**"}],
            }
        }
    return canonical(policy).decode("ascii")


def hosted_fence(
    agent: str,
    allow: Sequence[Mapping[str, Any]],
    grading: Sequence[Mapping[str, Any]],
    relay: Mapping[str, Any],
    platform: Mapping[str, Any],
) -> tuple:
    """``(compiled, plan)`` of a hosted agent sandbox: ``hosted_policy`` compiled with the
    agent's ``run-relay`` profile (``hosted=True``) and its plan v2 (``derive_fence`` with the
    relay and the run's grading rules). What sandbox-api builds for the run-owned create, what
    the TD derives at start and what the runner's pre-use check rebuilds."""
    relay = check_relay(relay)
    profile = relay_profile(agent, relay["port"], relay["name"])
    compiled = compile_policy(
        hosted_policy(agent, allow),
        [{"name": RELAY_PROVIDER, "profile": profile}],
        hosted=True,
    )
    plan = derive_fence(compiled, platform, relay=relay, grading=grading)
    return compiled, plan
