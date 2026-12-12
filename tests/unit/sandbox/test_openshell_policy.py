"""The OpenShell policy compiler and the outer fence ``openshell-endpoints-v1``."""

from __future__ import annotations

import json

import pytest
from chutes_sandbox_common import openshell_policy as op
from chutes_sandbox_common import sandbox_egress_plan as plans

PLATFORM = plans.platform_endpoints_document(
    ["internal", "sandbox-api", "telemetry.data.nvidia.com"],
    ["10.16.0.0/20"],
)

# The qualified base policy's form, its agent home directory written as /var/lib/agent (a path
# the compiler treats like any other).
BASE = """version: 1
filesystem_policy:
  include_workdir: true
  read_only: [/usr, /lib, /lib64, /bin, /sbin, /etc, /proc, /opt, /var/lib/agent]
  read_write: [/tmp]
landlock:
  compatibility: hard_requirement
process:
  run_as_user: "1000"
  run_as_group: "1000"
network_policies:
  github_ro:
    name: github-ro
    endpoints:
      - {host: api.github.com, port: 443, protocol: rest, enforcement: enforce, access: read-only}
    binaries: [{path: /usr/bin/curl}]
  npm_audit:
    name: npm-ro-audit
    endpoints:
      - {host: registry.npmjs.org, port: 443, protocol: rest, enforcement: audit, access: read-only}
    binaries: [{path: /usr/bin/curl}, {path: /usr/local/bin/python3.12}]
  echo:
    name: echo-curl
    endpoints:
      - {host: echo.example.org, port: 443, protocol: rest, enforcement: enforce, access: read-write}
    binaries: [{path: /usr/bin/curl}]
"""

ECHO_PROFILE = {
    "id": "os0b-echo",
    "display_name": "os0b-echo",
    "description": "dummy-credential test profile",
    "category": "other",
    "credentials": [
        {
            "name": "key",
            "description": "dummy value only",
            "env_vars": ["ECHO_TOKEN"],
            "required": True,
            "auth_style": "bearer",
            "header_name": "authorization",
        }
    ],
    "endpoints": [
        {
            "host": "echo.example.org",
            "port": 443,
            "protocol": "rest",
            "access": "read-write",
            "enforcement": "enforce",
        }
    ],
    "binaries": ["/usr/bin/curl"],
}


def policy(**changes) -> str:
    """BASE with ``network_policies`` replaced (a JSON policy is a YAML 1.2 document)."""
    document = {
        "version": 1,
        "process": {"run_as_user": "1000", "run_as_group": "1000"},
        "network_policies": changes.pop("rules", {}),
    }
    document.update(changes)
    return json.dumps(document)


def rule(*endpoints, binaries=("/usr/bin/curl",)) -> dict:
    return {
        "endpoints": list(endpoints),
        "binaries": [{"path": path} for path in binaries],
    }


def refused(reason: str, data, providers=()):
    with pytest.raises(op.PolicyInvalid) as caught:
        op.compile_policy(data, providers)
    assert caught.value.reason == reason, caught.value
    return caught.value


# --- parsing ---------------------------------------------------------------------------------


def test_the_base_compiles_to_fixed_digests_and_labels():
    compiled = op.compile_policy(BASE, [{"name": "echo1", "profile": ECHO_PROFILE}])
    assert compiled.received_sha256 == op.sha256_hex(BASE.encode())
    assert compiled.compiled_bytes == op.canonical(compiled.compiled)
    assert compiled.compiled_sha256 == op.sha256_hex(compiled.compiled_bytes)
    assert compiled.endpoints == [
        {
            "enforcement": "enforce",
            "host": "echo.example.org",
            "ports": [443],
            "rule": "_provider_echo1",
        },
        {
            "enforcement": "enforce",
            "host": "echo.example.org",
            "ports": [443],
            "rule": "echo",
        },
        {
            "enforcement": "enforce",
            "host": "api.github.com",
            "ports": [443],
            "rule": "github_ro",
        },
        {
            "enforcement": "audit",
            "host": "registry.npmjs.org",
            "ports": [443],
            "rule": "npm_audit",
        },
    ]
    assert compiled.audit_endpoints == [
        {
            "enforcement": "audit",
            "host": "registry.npmjs.org",
            "ports": [443],
            "rule": "npm_audit",
        }
    ]
    assert compiled.landlock == "hard_requirement"
    assert compiled.identity == ("1000", "1000")
    # The same bytes always give the same compile (the API, the TD, the client and the verifier).
    again = op.compile_policy(
        BASE.encode(), [{"name": "echo1", "profile": ECHO_PROFILE}]
    )
    assert again.compiled_sha256 == compiled.compiled_sha256


@pytest.mark.parametrize(
    "text",
    [
        "version: 1\nversion: 1\n",  # a duplicate key
        "a: &x 1\nb: *x\n",  # an anchor and an alias
        "version: !!int 1\n",  # a tag
        "version: 1\n---\nversion: 1\n",  # two documents
        "version: 0755\n",  # a YAML 1.1 octal
        "version: +1\n",  # a sign
        "version: 1_0\n",  # an underscore
        "version: 0x1\n",  # hexadecimal
        "version: 1\x00\n",  # U+0000
        "",  # empty
        "\xff",  # not UTF-8 once encoded? (a str is encoded; see the bytes case below)
    ],
)
def test_ambiguous_or_malformed_yaml_is_refused(text):
    data = text.encode("utf-8") if text != "\xff" else b"\xff\xfe"
    error = refused("yaml", data)
    assert error.details()["reason"] == "yaml"


def test_a_policy_over_four_mebibytes_is_refused():
    refused("yaml", b"#" * (op.POLICY_MAX_BYTES + 1))


def test_yaml_1_1_booleans_are_plain_strings():
    # ``yes`` is a string under YAML 1.2 (OpenShell's reading); the schema then refuses it.
    data = policy().replace(
        '"version": 1', '"version": 1, "landlock": {"compatibility": "yes"}'
    )
    refused("schema", data)


# --- schema and refusals ----------------------------------------------------------------------


def test_unknown_fields_are_refused_at_every_level_the_compiler_reads():
    refused("schema", policy(extra=1))
    refused(
        "schema",
        policy(rules={"a": {**rule({"host": "a.example.com", "port": 443}), "x": 1}}),
    )
    refused(
        "schema",
        policy(rules={"a": rule({"host": "a.example.com", "port": 443, "x": 1})}),
    )
    refused(
        "schema", policy(process={"run_as_user": "1", "run_as_group": "1", "x": "y"})
    )


def test_the_version_is_one():
    refused("version", policy().replace('"version": 1', '"version": 2'))


@pytest.mark.parametrize(
    "process, reason",
    [
        (None, "identity_required"),
        ({"run_as_user": "1000"}, "identity_required"),
        ({"run_as_user": "root", "run_as_group": "1000"}, "identity_root"),
        ({"run_as_user": "1000", "run_as_group": "0"}, "identity_root"),
        ({"run_as_user": 1000, "run_as_group": "1000"}, "schema"),
        ({"run_as_user": "4294967295", "run_as_group": "1000"}, "schema"),
    ],
)
def test_the_identity_is_the_policys_and_never_root(process, reason):
    document = json.loads(policy())
    if process is None:
        del document["process"]
    else:
        document["process"] = process
    refused(reason, json.dumps(document))


def test_sandbox_as_the_identity_is_accepted():
    data = policy(process={"run_as_user": "sandbox", "run_as_group": "sandbox"})
    assert op.compile_policy(data).identity == ("sandbox", "sandbox")


@pytest.mark.parametrize(
    "host, reason",
    [
        ("*-api.example.com", "host_pattern_unsupported"),
        ("api.*.example.com", "host_pattern_unsupported"),
        ("*.com", "host_pattern_unsupported"),
        ("localhost", "host_pattern_unsupported"),
        ("10.0.0.1", "ip_literal"),
        ("::1", "ip_literal"),
        ("[2001:db8::1]", "ip_literal"),
    ],
)
def test_hosts_the_fence_cannot_carry_are_refused(host, reason):
    refused(reason, policy(rules={"a": rule({"host": host, "port": 443})}))


def test_hostless_endpoints_are_refused_outright():
    refused(
        "hostless",
        policy(rules={"a": rule({"port": 443, "allowed_ips": ["198.18.0.0/16"]})}),
    )
    refused("hostless", policy(rules={"a": rule({"port": 443})}))


def test_allowed_ips_is_exactly_the_synthetic_range():
    refused(
        "allowed_ips_fixed",
        policy(
            rules={
                "a": rule(
                    {
                        "host": "a.example.com",
                        "port": 443,
                        "allowed_ips": ["10.0.0.0/8"],
                    }
                )
            }
        ),
    )
    compiled = op.compile_policy(
        policy(
            rules={
                "a": rule(
                    {
                        "host": "a.example.com",
                        "port": 443,
                        "allowed_ips": ["198.18.0.0/16"],
                    }
                )
            }
        )
    )
    assert compiled.compiled["network_policies"]["a"]["endpoints"][0][
        "allowed_ips"
    ] == ["198.18.0.0/16"]


def test_ports_are_bounded():
    """Every port refusal names the endpoint (the API's and the client's
    compilers' path, now the one compiler's)."""
    where = "/network_policies/a/endpoints/0"
    for endpoint in (
        {"host": "a.example.com", "port": 0},
        {"host": "a.example.com", "ports": list(range(1, 18))},
        {"host": "a.example.com", "ports": [443, 443]},
        {"host": "a.example.com"},
        {"host": "a.example.com", "port": 1, "ports": [2]},
    ):
        error = refused("port", policy(rules={"a": rule(endpoint)}))
        assert error.path == where, (endpoint, error)


def test_a_float_anywhere_is_schema_at_its_path():
    """Floats resolve as floats (YAML 1.2 core) and the schema refuses them where they are;
    an integer form YAML 1.1 reads otherwise stays ``yaml``."""
    error = refused("schema", b"version: 1.0\n")
    assert error.path == "/version"
    for text in ("process: {run_as_user: 1e3}", "a: .inf", "b: [.5]"):
        refused("schema", f"version: 1\n{text}\n".encode())
    deep = policy(rules={"a": rule({"host": "a.example.com", "port": 443})})
    document = json.loads(deep)
    document["network_policies"]["a"]["endpoints"][0]["port"] = 443.0
    error = refused("schema", json.dumps(document))
    assert error.path == "/network_policies/a/endpoints/0/port"
    for text in ("version: +1\n", "version: 017\n", "version: 1_0\n"):
        refused("yaml", text.encode())


def test_too_many_hosts_after_derivation_are_refused():
    rules = {
        f"r{index}": rule({"host": f"h{index}.example.com", "port": 443})
        for index in range(65)
    }
    compiled = op.compile_policy(policy(rules=rules))
    with pytest.raises(op.PolicyInvalid) as caught:
        op.derive_fence(compiled, PLATFORM)
    assert caught.value.reason == "too_many_hosts"


def test_middleware_is_built_in_only():
    refused(
        "middleware_not_offered",
        policy(
            network_middlewares={
                "m": {
                    "middleware": "my-service",
                    "endpoints": {"include": ["*.example.com"]},
                }
            }
        ),
    )
    op.compile_policy(
        policy(
            network_middlewares={
                "m": {
                    "middleware": "openshell/regex",
                    "endpoints": {"include": ["*.example.com"]},
                }
            }
        )
    )


def test_reserved_rule_keys_are_refused():
    refused(
        "provider_reserved_rule",
        policy(rules={"_provider_x": rule({"host": "a.example.com", "port": 443})}),
    )


def test_conflicting_enforcement_on_one_host_and_port_is_refused():
    # OpenShell refused this at create ("conflicting metadata: enforcement=2 vs 1").
    data = policy(
        rules={
            "a": rule(
                {
                    "host": "api.github.com",
                    "port": 443,
                    "protocol": "rest",
                    "enforcement": "enforce",
                    "access": "read-only",
                }
            ),
            "b": rule(
                {
                    "host": "api.github.com",
                    "port": 443,
                    "protocol": "rest",
                    "enforcement": "audit",
                    "access": "read-only",
                }
            ),
        }
    )
    error = refused("enforcement_conflict", data)
    assert error.path == "/network_policies/b/endpoints/0"
    # Through a wildcard too, and with an omitted enforcement (audit, OpenShell's default).
    data = policy(
        rules={
            "a": rule(
                {
                    "host": "*.github.com",
                    "port": 443,
                    "protocol": "rest",
                    "enforcement": "enforce",
                    "access": "read-only",
                }
            ),
            "b": rule(
                {
                    "host": "api.github.com",
                    "port": 443,
                    "protocol": "rest",
                    "access": "read-only",
                }
            ),
        }
    )
    refused("enforcement_conflict", data)


def test_tls_skip_where_a_credential_resolves_is_refused():
    profile = dict(ECHO_PROFILE)
    data = policy(
        rules={"a": rule({"host": "echo.example.org", "port": 443, "tls": "skip"})}
    )
    refused("tls_skip_with_credentials", data, [{"name": "echo1", "profile": profile}])
    data = policy(
        rules={
            "a": rule(
                {
                    "host": "x.example.org",
                    "port": 443,
                    "tls": "skip",
                    "credential_binding": {"provider": "p"},
                }
            )
        }
    )
    refused("tls_skip_with_credentials", data)
    # Elsewhere, tls: skip is allowed.
    op.compile_policy(
        policy(rules={"a": rule({"host": "x.example.org", "port": 443, "tls": "skip"})})
    )


def test_provider_refresh_and_token_grants_are_not_offered():
    profile = json.loads(json.dumps(ECHO_PROFILE))
    profile["credentials"][0]["refresh"] = {"strategy": "oauth2_client_credentials"}
    refused(
        "provider_refresh_not_offered", policy(), [{"name": "p", "profile": profile}]
    )
    profile["credentials"][0]["refresh"] = {"strategy": "static"}
    op.compile_policy(policy(), [{"name": "p", "profile": profile}])
    profile["credentials"][0]["token_grant"] = {"grant_type": "client_credentials"}
    refused(
        "provider_refresh_not_offered", policy(), [{"name": "p", "profile": profile}]
    )


# Names of the credential form, one for each suffix and shape (the platform's own known names are
# taken from the module's ``CREDENTIAL_ENV_CATALOGUE`` and ``RELAY_CREDENTIALS``).
ALLOWED_CREDENTIAL_NAMES = (
    "ECHO_TOKEN",
    "API_KEY",
    "RUN_RELAY_TOKEN",
    "REPO_TOKEN",
    "STORE4_TOKEN",
    "STORE_ACCESS_KEY_ID",
    "STORE_SECRET_ACCESS_KEY",
    "STORE_SESSION_TOKEN",
    "STORE_ACCESS_KEY",
    "STORE_ACCESS_TOKEN",
    "DATABASE_PASSWORD",
    "PAYMENT_SECRET",
    "BUCKET2_SECRET_KEY",
    "REPO_AUTH_TOKEN",
    "SERVICE_KEY_ID",
    "SERVICE_API_KEY",
    "REPO_PAT",
    "A" * 60 + "_KEY",
)
# The size of the platform's catalogue of known provider names.
CATALOGUE_SIZE = 18
REFUSED_CREDENTIAL_NAMES = (
    # The loader, libc, iconv and the allocator.
    "LD_PRELOAD",
    "LD_LIBRARY_PATH",
    "LD_AUDIT",
    "LD_SECRET_KEY",
    "GCONV_PATH",
    "GCONV_KEY",
    "GLIBC_TUNABLES",
    "MALLOC_CHECK_",
    "MALLOC_ARENA_KEY",
    # TLS trust, proxies (any case), interpreters and runtimes.
    "SSL_CERT_FILE",
    "SSL_CERT_KEY",
    "HTTPS_PROXY",
    "NO_PROXY",
    "ALL_PROXY",
    "PYTHONPATH",
    "PYTHONSTARTUP_TOKEN",
    "NODE_OPTIONS",
    "NODE_AUTH_TOKEN",
    "RUSTC_WRAPPER",
    "RUST_TOKEN",
    "REQUESTS_CA_BUNDLE",
    "CURL_CA_BUNDLE",
    "NODE_EXTRA_CA_CERTS",
    "BASH_ENV",
    "ENV",
    "DYLD_INSERT_LIBRARIES",
    # The OpenShell CLI's own: its fixed environment and every OPENSHELL_ setting.
    "PATH",
    "HOME",
    "LANG",
    "NO_COLOR",
    "XDG_CONFIG_HOME",
    "XDG_RUNTIME_KEY",
    "OPENSHELL_TELEMETRY_ENABLED",
    "OPENSHELL_GATEWAY_ENDPOINT",
    "OPENSHELL_TOKEN",
    # Not a credential's name.
    "ECHO_EXTRA",
    "TOKEN",
    "KEY",
    "_KEY",
    "ECHO__TOKEN",
    "ECHO_1_TOKEN",
    "1ECHO_TOKEN",
    "echo_token",
    "Echo_Token",
    "A" * 61 + "_KEY",
)


@pytest.mark.parametrize("name", ALLOWED_CREDENTIAL_NAMES)
def test_a_credential_names_an_allowed_environment_name(name):
    assert op.credential_env_name_allowed(name)
    profile = json.loads(json.dumps(ECHO_PROFILE))
    profile["credentials"][0]["env_vars"] = [name]
    compiled = op.compile_policy(policy(), [{"name": "p", "profile": profile}])
    assert op.profile_env_vars(compiled.providers[0].profile) == [name]


@pytest.mark.parametrize("name", REFUSED_CREDENTIAL_NAMES)
def test_a_credential_name_outside_the_allowlist_is_refused_at_its_env_vars(name):
    """A provider credential's names reach the environment of the CLI the TD starts to
    install its values, so a name the loader, libc, a TLS stack, an interpreter, a proxy setting
    or the CLI itself reads is refused at compile (the API refuses the create), even when its
    suffix is a credential's; a lowercase name stays ``schema``."""
    assert not op.credential_env_name_allowed(name)
    profile = json.loads(json.dumps(ECHO_PROFILE))
    profile["credentials"].append(
        {"name": "second", "env_vars": ["SECOND_TOKEN", name], "required": False}
    )
    reason = (
        "schema"
        if op._ENV_KEY.fullmatch(name) is None
        else "credential_env_name_not_allowed"
    )
    error = refused(reason, policy(), [{"name": "p", "profile": profile}])
    assert error.path == "/providers/0/profile/credentials/1/env_vars"
    assert error.details() == {"reason": reason, "path": error.path}


def test_the_credential_name_rules_are_the_reasons_and_lists_the_td_holds():
    assert "credential_env_name_not_allowed" in op.POLICY_REASONS
    assert not any(
        op.credential_env_name_allowed(value)
        for value in (None, 1, b"ECHO_TOKEN", "", "ECHO_TOKEN\n", " ECHO_TOKEN")
    )
    for prefix in op.CREDENTIAL_ENV_DENIED_PREFIXES:
        assert not op.credential_env_name_allowed(prefix + "X_TOKEN")
    for name in op.CREDENTIAL_ENV_DENIED_NAMES:
        assert not op.credential_env_name_allowed(name)
    for suffix in op.CREDENTIAL_ENV_SUFFIXES:
        assert op.credential_env_name_allowed(f"ECHO_{suffix}")
        assert not op.credential_env_name_allowed(f"ECHO_{suffix}_PROXY")
    assert not op.credential_env_name_allowed("ECHO_PAT_TOKENS")


def test_every_name_of_the_platforms_catalogue_is_allowed_and_compiles():
    """The catalogue holds exactly ``CATALOGUE_SIZE`` names, each of the credential form, each
    allowed and each compiling as a profile credential's ``env_vars``; the hosted runs' relay
    credentials are among them."""
    catalogue = op.CREDENTIAL_ENV_CATALOGUE
    assert isinstance(catalogue, frozenset) and len(catalogue) == CATALOGUE_SIZE
    relay_names = {credential["env"] for credential in op.RELAY_CREDENTIALS.values()}
    assert relay_names and relay_names <= catalogue
    for name in sorted(catalogue):
        assert op.credential_env_name_allowed(name), name
        assert op._CREDENTIAL_ENV_NAME.fullmatch(name) is not None, name
        assert not name.startswith(op.CREDENTIAL_ENV_DENIED_PREFIXES), name
        profile = json.loads(json.dumps(ECHO_PROFILE))
        profile["credentials"][0]["env_vars"] = [name]
        compiled = op.compile_policy(policy(), [{"name": "p", "profile": profile}])
        assert op.profile_env_vars(compiled.providers[0].profile) == [name]


def test_the_deny_checks_run_before_the_catalogue(monkeypatch):
    """A name the deny checks refuse stays refused even if the catalogue held it."""
    held = {
        "LD_PRELOAD",
        "SSL_CERT_KEY",
        "HTTPS_PROXY",
        "XDG_CONFIG_HOME",
        "OPENSHELL_X",
    }
    monkeypatch.setattr(
        op, "CREDENTIAL_ENV_CATALOGUE", op.CREDENTIAL_ENV_CATALOGUE | held
    )
    for name in held:
        assert not op.credential_env_name_allowed(name), name
    monkeypatch.setattr(
        op, "CREDENTIAL_ENV_CATALOGUE", op.CREDENTIAL_ENV_CATALOGUE | {"CUSTOM_NAME"}
    )
    assert op.credential_env_name_allowed("CUSTOM_NAME")


def test_run_relay_is_reserved_for_hosted_agents():
    relay = {"id": "run-relay", "endpoints": [], "credentials": []}
    refused("schema", policy(), [{"name": "run-relay", "profile": relay}])
    compiled = op.compile_policy(
        policy(), [{"name": "run-relay", "profile": relay}], hosted=True
    )
    assert [provider.name for provider in compiled.providers] == ["run-relay"]
    refused_hosted = pytest.raises(op.PolicyInvalid)
    with refused_hosted:
        op.compile_policy(policy(), [], hosted=True)


def test_providers_are_bounded_and_unique():
    profile = {"id": "p", "endpoints": []}
    refused(
        "schema", policy(), [{"name": f"p{i}", "profile": profile} for i in range(9)]
    )
    refused(
        "schema",
        policy(),
        [{"name": "p", "profile": profile}, {"name": "p", "profile": profile}],
    )
    refused("schema", policy(), [{"name": "Bad_Name", "profile": profile}])
    big = {"id": "p", "description": "x" * op.PROFILE_MAX_BYTES}
    refused("schema", policy(), [{"name": "p", "profile": big}])


# --- the compiled policy ----------------------------------------------------------------------


def test_enforcement_is_explicit_and_l4_endpoints_carry_none():
    data = policy(
        rules={
            "web": rule(
                {
                    "host": "a.example.com",
                    "port": 443,
                    "protocol": "rest",
                    "access": "read-only",
                }
            ),
            "raw": rule({"host": "b.example.com", "port": 22, "protocol": "tcp"}),
            "plain": rule({"host": "c.example.com", "port": 443}),
        }
    )
    compiled = op.compile_policy(data)
    endpoints = {
        key: value["endpoints"][0]
        for key, value in compiled.compiled["network_policies"].items()
    }
    assert endpoints["web"]["enforcement"] == "audit"
    assert (
        "enforcement" not in endpoints["raw"]
        and "enforcement" not in endpoints["plain"]
    )
    labels = {entry["rule"]: entry["enforcement"] for entry in compiled.endpoints}
    assert labels == {"web": "audit", "raw": "l4", "plain": "l4"}
    refused(
        "schema",
        policy(
            rules={
                "t": rule(
                    {
                        "host": "b.example.com",
                        "port": 22,
                        "protocol": "tcp",
                        "enforcement": "enforce",
                    }
                )
            }
        ),
    )


def test_wildcards_and_the_hosts_they_reach_get_the_synthetic_range():
    data = policy(
        rules={
            "wild": rule(
                {
                    "host": "*.github.com",
                    "port": 443,
                    "protocol": "rest",
                    "enforcement": "enforce",
                    "access": "read-only",
                }
            ),
            "under": rule(
                {
                    "host": "api.github.com",
                    "port": 443,
                    "protocol": "rest",
                    "enforcement": "enforce",
                    "access": "read-only",
                }
            ),
            "other_port": rule({"host": "raw.github.com", "port": 8443}),
            "elsewhere": rule({"host": "pypi.org", "port": 443}),
        }
    )
    compiled = op.compile_policy(data)
    rules = compiled.compiled["network_policies"]
    assert rules["wild"]["endpoints"][0]["allowed_ips"] == ["198.18.0.0/16"]
    assert rules["under"]["endpoints"][0]["allowed_ips"] == ["198.18.0.0/16"]
    assert "allowed_ips" not in rules["other_port"]["endpoints"][0]
    assert "allowed_ips" not in rules["elsewhere"]["endpoints"][0]


def test_a_wildcard_reachable_profile_endpoint_must_state_the_range():
    profile = {"id": "p", "endpoints": [{"host": "api.github.com", "port": 443}]}
    data = policy(rules={"wild": rule({"host": "*.github.com", "port": 443})})
    refused("allowed_ips_fixed", data, [{"name": "p", "profile": profile}])
    profile["endpoints"][0]["allowed_ips"] = ["198.18.0.0/16"]
    op.compile_policy(data, [{"name": "p", "profile": profile}])


def test_one_rule_naming_one_host_with_two_labels_is_a_conflict():
    """An Endpoint entry is one ``(rule, host)`` with one label, so two labels
    for one pair are ``enforcement_conflict`` at the second endpoint (fail closed; the API's and
    the client's rule), whatever the ports; one label merges the ports."""
    data = policy(
        rules={
            "mix": rule(
                {
                    "host": "a.example.com",
                    "port": 443,
                    "protocol": "rest",
                    "enforcement": "enforce",
                    "access": "read-only",
                },
                {"host": "a.example.com", "port": 22, "protocol": "tcp"},
            )
        }
    )
    error = refused("enforcement_conflict", data)
    assert error.path == "/network_policies/mix/endpoints/1"
    audit = policy(
        rules={
            "mix": rule(
                {"host": "a.example.com", "port": 443, "protocol": "rest"},
                {
                    "host": "a.example.com",
                    "port": 8443,
                    "protocol": "rest",
                    "enforcement": "enforce",
                },
            )
        }
    )
    refused("enforcement_conflict", audit)
    same = policy(
        rules={
            "mix": rule(
                {"host": "a.example.com", "port": 443, "protocol": "tcp"},
                {"host": "a.example.com", "port": 22},
            )
        }
    )
    (entry,) = op.compile_policy(same).endpoints
    assert entry == {
        "enforcement": "l4",
        "host": "a.example.com",
        "ports": [22, 443],
        "rule": "mix",
    }


# --- the fence ---------------------------------------------------------------------------------


def test_the_fence_is_one_sorted_rule_per_derived_host():
    data = policy(
        rules={
            "z": rule({"host": "zeta.example.com", "ports": [443, 80]}),
            "a": rule(
                {"host": "**.alpha.example.com", "port": 443},
                {"host": "zeta.example.com", "port": 8080},
            ),
            "b": rule({"host": "*.alpha.example.com", "port": 8443}),
            "c": rule({"host": "beta.alpha.example.com", "port": 443}),
        }
    )
    plan = op.derive_fence(op.compile_policy(data), PLATFORM)
    assert plan == {
        "schema": "chutes.sandbox-egress-plan.v1",
        "setup": None,
        "agent": {
            "allow": [
                {"host": "*.alpha.example.com", "ports": [443, 8443]},
                {"host": "beta.alpha.example.com", "ports": [443]},
                {"host": "zeta.example.com", "ports": [80, 443, 8080]},
            ]
        },
        "grading": None,
    }
    plans.validate_plan(plan, PLATFORM)
    assert op.fence_sha256(plan) == plans.plan_sha256(plan)


def test_profile_endpoints_widen_the_fence():
    compiled = op.compile_policy(
        BASE,
        [
            {
                "name": "echo1",
                "profile": {
                    **ECHO_PROFILE,
                    "endpoints": [
                        {
                            "host": "hooks.example.net",
                            "port": 443,
                            "protocol": "rest",
                            "access": "read-write",
                            "enforcement": "enforce",
                        }
                    ],
                },
            }
        ],
    )
    hosts = [
        rule["host"] for rule in op.derive_fence(compiled, PLATFORM)["agent"]["allow"]
    ]
    assert "hooks.example.net" in hosts


@pytest.mark.parametrize(
    "host, reason",
    [
        ("events.telemetry.data.nvidia.com", "telemetry_endpoint"),
        ("telemetry.data.nvidia.com", "telemetry_endpoint"),
        ("*.telemetry.data.nvidia.com", "telemetry_endpoint"),
        ("sandbox-api.internal", "platform_endpoint"),
        ("*.internal.example", None),
    ],
)
def test_platform_and_telemetry_names_are_outside_the_fence(host, reason):
    compiled = op.compile_policy(policy(rules={"a": rule({"host": host, "port": 443})}))
    if reason is None:
        op.derive_fence(compiled, PLATFORM)
        return
    with pytest.raises(op.OutsideFence) as caught:
        op.derive_fence(compiled, PLATFORM)
    assert caught.value.reason == reason
    assert caught.value.details()["host"] == host


def test_a_wildcard_above_the_telemetry_name_is_allowed_and_excluded_at_match_time():
    compiled = op.compile_policy(
        policy(rules={"a": rule({"host": "*.nvidia.com", "port": 443})})
    )
    plan = op.derive_fence(compiled, PLATFORM)
    assert (
        plans.dns_decision(plan, "agent", "events.telemetry.data.nvidia.com", PLATFORM)
        == "platform_endpoint"
    )
    assert plans.dns_decision(plan, "agent", "docs.nvidia.com", PLATFORM) is None


def test_an_explicit_egress_is_a_containment_check_never_an_intersection():
    compiled = op.compile_policy(BASE)
    wide = {
        "schema": plans.PLAN_SCHEMA,
        "agent": {
            "allow": [
                {"host": "*.github.com", "ports": [443]},
                {"host": "registry.npmjs.org"},
                {"host": "echo.example.org", "ports": [443, 80]},
            ]
        },
    }
    plan = op.derive_fence(compiled, PLATFORM, explicit=wide)
    assert plan["agent"]["allow"][0] == {"host": "api.github.com", "ports": [443]}
    narrow = {
        "schema": plans.PLAN_SCHEMA,
        "agent": {"allow": [{"host": "api.github.com", "ports": [443]}]},
    }
    with pytest.raises(op.OutsideFence) as caught:
        op.derive_fence(compiled, PLATFORM, explicit=narrow)
    assert caught.value.reason == "outside"
    assert caught.value.host == "echo.example.org"


# --- revisions ---------------------------------------------------------------------------------


def _session_plan() -> dict:
    return op.derive_fence(op.compile_policy(BASE), PLATFORM)


def test_a_narrowing_revision_lists_what_it_removed():
    base = op.compile_policy(BASE)
    narrowed = BASE.replace(
        """  echo:
    name: echo-curl
    endpoints:
      - {host: echo.example.org, port: 443, protocol: rest, enforcement: enforce, access: read-write}
    binaries: [{path: /usr/bin/curl}]
""",
        "",
    )
    revision = op.check_revision(base, narrowed, _session_plan(), PLATFORM)
    assert revision.added == []
    assert revision.removed == [
        {
            "enforcement": "enforce",
            "host": "echo.example.org",
            "ports": [443],
            "rule": "echo",
        }
    ]
    assert revision.audit_endpoints == base.audit_endpoints


def test_a_revision_inside_the_fence_may_change_labels_and_binaries():
    base = op.compile_policy(BASE)
    changed = BASE.replace("enforcement: audit", "enforcement: enforce")
    revision = op.check_revision(base, changed, _session_plan(), PLATFORM)
    assert revision.audit_endpoints == []
    assert revision.added == [
        {
            "enforcement": "enforce",
            "host": "registry.npmjs.org",
            "ports": [443],
            "rule": "npm_audit",
        }
    ]
    assert revision.removed == [
        {
            "enforcement": "audit",
            "host": "registry.npmjs.org",
            "ports": [443],
            "rule": "npm_audit",
        }
    ]


def test_a_revision_outside_the_fence_is_refused():
    base = op.compile_policy(BASE)
    wider = (
        BASE
        + """  outside:
    endpoints:
      - {host: example.com, port: 443}
    binaries: [{path: /usr/bin/curl}]
"""
    )
    with pytest.raises(op.OutsideFence) as caught:
        op.check_revision(base, wider, _session_plan(), PLATFORM)
    assert (caught.value.reason, caught.value.host) == ("outside", "example.com")
    another_port = BASE.replace(
        "{host: api.github.com, port: 443,", "{host: api.github.com, port: 8443,"
    )
    with pytest.raises(op.OutsideFence):
        op.check_revision(base, another_port, _session_plan(), PLATFORM)


def test_a_revision_never_changes_the_static_sections():
    base = op.compile_policy(BASE)
    for old, new in (
        ("compatibility: hard_requirement", "compatibility: best_effort"),
        ('run_as_user: "1000"', 'run_as_user: "1001"'),
        ("read_write: [/tmp]", "read_write: [/tmp, /var/tmp]"),
    ):
        with pytest.raises(op.PolicyInvalid) as caught:
            op.check_revision(base, BASE.replace(old, new), _session_plan(), PLATFORM)
        assert caught.value.reason == "static_section_changed"


def test_a_revision_keeps_the_create_time_providers():
    base = op.compile_policy(BASE, [{"name": "echo1", "profile": ECHO_PROFILE}])
    plan = op.derive_fence(base, PLATFORM)
    narrowed = BASE.replace(
        "{host: echo.example.org, port: 443, protocol: rest, enforcement: enforce, access: read-write}",
        "{host: api.github.com, port: 443, protocol: rest, enforcement: enforce, access: read-only}",
    )
    revision = op.check_revision(base, narrowed, plan, PLATFORM)
    assert [provider.name for provider in revision.compiled.providers] == ["echo1"]
    # The provider's rule stays in the effective endpoints (removing the user's echo rule
    # left echo reachable through _provider_echo1).
    assert any(
        entry["rule"] == "_provider_echo1" for entry in revision.compiled.endpoints
    )


def test_the_compiled_policy_is_its_own_fixed_point():
    """sandboxd recompiles the compiled bytes it wrote at the start: the same compile."""
    compiled = op.compile_policy(BASE, [{"name": "echo1", "profile": ECHO_PROFILE}])
    again = op.compile_policy(
        compiled.compiled_bytes, [{"name": "echo1", "profile": ECHO_PROFILE}]
    )
    assert again.compiled_bytes == compiled.compiled_bytes
    assert again.endpoints == compiled.endpoints


# --- the hosted template's filesystem rules ------------------------------------------------------

HOSTED_FILESYSTEM = {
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
}
HOSTED_TEMPLATE_SHA256 = "deec9e5cd1a488237ca92d1c5606116f97a3b8ad5266297bf44d8b3e27283752"


@pytest.mark.parametrize("agent", op.INSTALLED_AGENTS)
def test_the_hosted_template_names_the_shells_devices_and_nothing_wider(agent):
    # Landlock denies every path no rule names, devices included: the template names the four
    # devices a shell uses and no other device (/dev/random, /dev/full, /dev/shm, /dev/pts and
    # /dev itself stay out). Its digest is run spec v4's openshell.policy_template_sha256.
    template = op.POLICY_TEMPLATES[agent]
    assert template["filesystem_policy"] == HOSTED_FILESYSTEM
    assert template["landlock"] == {"compatibility": "hard_requirement"}
    filesystem = template["filesystem_policy"]
    devices = [
        path
        for paths in (filesystem["read_only"], filesystem["read_write"])
        for path in paths
        if path.startswith("/dev")
    ]
    assert sorted(devices) == ["/dev/null", "/dev/tty", "/dev/urandom", "/dev/zero"]
    assert op.policy_template_sha256(agent) == HOSTED_TEMPLATE_SHA256
