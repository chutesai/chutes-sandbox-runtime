"""The OpenShell variant's credential release ``chutes.sandbox-credential-release.v1``,
``seal_release``'s construction under its own schema string.

The round trip with fixed keys, every refusal of ``open_credential_release`` in its fixed
order, the AAD over the whole header, the sealer's bounds, and the separation from the runner key
release in both directions. All values are dummies, and no refusal message carries one.
Function-based tests only.
"""

from __future__ import annotations

import base64
import copy
import hashlib
import json
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[3]
FIXTURES = REPO / "tests" / "fixtures"
for _root in (REPO / "src" / "chutes-sandbox-common", FIXTURES):
    if str(_root) not in sys.path:
        sys.path.insert(0, str(_root))

import sandbox_runner_corpus as corpus  # noqa: E402
import sandbox_v5_vectors as v5  # noqa: E402
from chutes_sandbox_common import sandbox_session as ss  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import x25519  # noqa: E402
from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # noqa: E402

DIRECT = v5.variant_session("console")
HOSTED = v5.variant_session("agent")
SESSION = DIRECT["session"]
RECIPIENT = DIRECT["release_key"]
PROFILES = DIRECT["profiles"]
DUMMY = "dummy-echo-token-0123456789"
VALUES = {"echo": {"ECHO_TOKEN": DUMMY}, "github": {"GITHUB_TOKEN": "dummy-gh-value"}}
EPHEMERAL = x25519.X25519PrivateKey.from_private_bytes(
    hashlib.sha256(b"credential release fixture ephemeral").digest()
)


def sealed(values=VALUES, **kwargs) -> dict:
    kwargs.setdefault("ephemeral", EPHEMERAL)
    return ss.seal_credential_release(
        kwargs.pop("session", SESSION),
        values=values,
        profiles=kwargs.pop("profiles", PROFILES),
        **kwargs,
    )


def opened(envelope, **kwargs) -> dict:
    return ss.open_credential_release(
        envelope,
        session=kwargs.pop("session", SESSION),
        recipient=kwargs.pop("recipient", RECIPIENT),
        profiles=kwargs.pop("profiles", PROFILES),
        **kwargs,
    )


def refused(reason: str, envelope, **kwargs) -> None:
    with pytest.raises(ss.CredentialReleaseError) as caught:
        opened(envelope, **kwargs)
    assert caught.value.reason == reason
    assert caught.value.__cause__ is None and caught.value.__context__ is None
    for value in (DUMMY, "dummy-gh-value"):
        assert value not in str(caught.value)


def reseal(header: dict, plaintext: bytes) -> dict:
    """An envelope under ``header`` encrypting ``plaintext`` as given (a sealer that skipped
    its own checks), with the fixture's ephemeral key."""
    header = {**header, "ephemeral_x25519": ss.x25519_public_hex(EPHEMERAL)}
    recipient = x25519.X25519PublicKey.from_public_bytes(
        bytes.fromhex(header["recipient_x25519"])
    )
    key = ss._credential_key(EPHEMERAL.exchange(recipient), header)
    ciphertext = AESGCM(key).encrypt(b"\0" * 12, plaintext, ss.canonical(header))
    return {"header": header, "ciphertext": base64.b64encode(ciphertext).decode()}


# --- the round trip ------------------------------------------------------------------------------


def test_a_sealed_release_opens_to_its_values():
    envelope = sealed()
    header = envelope["header"]
    assert header == {
        "ephemeral_x25519": ss.x25519_public_hex(EPHEMERAL),
        "providers": [
            {
                "name": name,
                "profile_sha256": ss.openshell_profile_sha256(PROFILES[name]),
            }
            for name in ("echo", "github")
        ],
        "recipient_x25519": SESSION["keys"]["key_release_x25519"],
        "replace": False,
        "sandbox_id": SESSION["sandbox_id"],
        "schema": ss.CREDENTIAL_RELEASE_SCHEMA,
        "session_sha256": ss.session_sha256(SESSION),
    }
    assert opened(envelope) == {"providers": VALUES}
    assert sealed() == envelope  # fixed ephemeral: a fixed vector
    assert DUMMY not in json.dumps(envelope)
    digest = ss.credential_release_sha256(envelope)
    assert digest == hashlib.sha256(ss.canonical(envelope)).hexdigest()
    assert len(ss.canonical(envelope)) <= ss.MAX_CREDENTIAL_ENVELOPE


def test_a_fresh_ephemeral_key_per_envelope():
    first = ss.seal_credential_release(SESSION, values=VALUES, profiles=PROFILES)
    second = ss.seal_credential_release(SESSION, values=VALUES, profiles=PROFILES)
    assert first["header"]["ephemeral_x25519"] != second["header"]["ephemeral_x25519"]
    assert opened(first) == opened(second) == {"providers": VALUES}


def test_an_optional_key_may_be_sealed_and_a_subset_of_providers():
    values = {"echo": {"ECHO_EXTRA_KEY": "x", "ECHO_TOKEN": "y"}}
    envelope = sealed(values)
    assert [p["name"] for p in envelope["header"]["providers"]] == ["echo"]
    assert opened(envelope) == {"providers": values}


def test_the_hosted_relay_token_uses_the_same_release():
    values = {ss.OPENSHELL_RELAY_PROVIDER: {"ANTHROPIC_API_KEY": "dummy-relay-token"}}
    envelope = ss.seal_credential_release(
        HOSTED["session"],
        values=values,
        profiles=HOSTED["profiles"],
        ephemeral=EPHEMERAL,
    )
    assert ss.open_credential_release(
        envelope,
        session=HOSTED["session"],
        recipient=HOSTED["release_key"],
        profiles=HOSTED["profiles"],
    ) == {"providers": values}
    refused("sandbox", envelope)


def test_replace_reinstalls_and_without_it_an_installed_provider_is_refused():
    refused("installed", sealed(), installed=["github"])
    envelope = sealed(replace=True)
    assert opened(envelope, installed=["echo", "github"]) == {"providers": VALUES}
    assert opened(sealed(), installed=["other"]) == {"providers": VALUES}


# --- the refusals, in order ----------------------------------------------------------------------


def test_the_session_must_be_a_variant_session():
    v4_session = v5.v4.td_session("console", "tdx", label="credential/v4")["session"]
    refused("variant", sealed(), session=v4_session)
    refused("variant", sealed(), session={**SESSION, "sandbox_variant": "standard"})
    # The order: a malformed envelope against a session that is no variant's is "variant".
    refused("variant", {}, session=v4_session)


@pytest.mark.parametrize(
    "mutate",
    [
        lambda e: {},
        lambda e: [e],
        lambda e: {**e, "extra": 1},
        lambda e: {"header": e["header"]},
        lambda e: {**e, "ciphertext": e["ciphertext"] + "="},
        lambda e: {**e, "ciphertext": "!" + e["ciphertext"][1:]},
        lambda e: {**e, "ciphertext": base64.b64encode(b"x" * 16).decode()},
        lambda e: {**e, "ciphertext": base64.b64encode(b"x" * 65553).decode()},
        lambda e: {**e, "ciphertext": 7},
        lambda e: {**e, "header": {**e["header"], "schema": ss.RELEASE_SCHEMA}},
        lambda e: {**e, "header": {**e["header"], "extra": 1}},
        lambda e: {**e, "header": {**e["header"], "replace": "no"}},
        lambda e: {**e, "header": {**e["header"], "providers": []}},
        lambda e: {**e, "header": {**e["header"], "sandbox_id": "x"}},
        lambda e: {**e, "header": {**e["header"], "ephemeral_x25519": "AB" * 32}},
        lambda e: {
            **e,
            "header": {**e["header"], "providers": e["header"]["providers"][::-1]},
        },
        lambda e: {
            **e,
            "header": {
                **e["header"],
                "providers": [{**e["header"]["providers"][0], "name": "Echo"}],
            },
        },
    ],
)
def test_a_malformed_envelope_is_refused(mutate):
    refused("malformed", mutate(copy.deepcopy(sealed())))


def test_an_envelope_over_96_kib_is_malformed():
    envelope = sealed()
    raw = base64.b64decode(envelope["ciphertext"])
    padded = {**envelope, "ciphertext": base64.b64encode(raw * 1300).decode()}
    assert len(ss.canonical(padded)) > ss.MAX_CREDENTIAL_ENVELOPE
    refused("malformed", padded)


def test_the_header_names_this_sandbox_and_session():
    envelope = sealed()
    other = dict(envelope["header"], sandbox_id=HOSTED["session"]["sandbox_id"])
    refused("sandbox", {**envelope, "header": other})
    other = dict(envelope["header"], session_sha256=v5.digest("other session"))
    refused("session_sha256", {**envelope, "header": other})


def test_the_recipient_is_the_sessions_key_and_sandboxds():
    envelope = sealed()
    stranger = x25519.X25519PrivateKey.from_private_bytes(b"\x07" * 32)
    other = dict(envelope["header"], recipient_x25519=ss.x25519_public_hex(stranger))
    refused("recipient", {**envelope, "header": other})
    refused("recipient", envelope, recipient=stranger)


def test_the_providers_are_the_sessions_with_their_profiles():
    envelope = sealed()
    header = copy.deepcopy(envelope["header"])
    header["providers"][0]["profile_sha256"] = v5.digest("other profile")
    refused("providers", {**envelope, "header": header})
    header = copy.deepcopy(envelope["header"])
    header["providers"][0]["name"] = "aaa"
    refused("providers", {**envelope, "header": header})
    refused("providers", envelope, profiles={"github": PROFILES["github"]})
    tampered = {**PROFILES, "echo": {**PROFILES["echo"], "binaries": ["/bin/sh"]}}
    refused("providers", envelope, profiles=tampered)


@pytest.mark.parametrize(
    "path",
    [
        ("replace", True),
        ("ephemeral_x25519", None),
    ],
)
def test_the_aad_covers_the_header(path):
    envelope = sealed()
    name, value = path
    if value is None:
        value = ss.x25519_public_hex(
            x25519.X25519PrivateKey.from_private_bytes(b"\x09" * 32)
        )
    header = dict(envelope["header"], **{name: value})
    refused("decrypt", {**envelope, "header": header})


def test_a_tampered_ciphertext_fails_decrypt():
    envelope = sealed()
    raw = bytearray(base64.b64decode(envelope["ciphertext"]))
    raw[0] ^= 1
    refused("decrypt", {**envelope, "ciphertext": base64.b64encode(raw).decode()})


@pytest.mark.parametrize(
    "plaintext",
    [
        b'{"providers": {"echo": {"ECHO_TOKEN": "x"}, "github": {"GITHUB_TOKEN": "y"}}}',
        ss.canonical({"providers": {"echo": {"ECHO_TOKEN": "x"}}}),
        ss.canonical(
            {
                "providers": {
                    "echo": {"ECHO_TOKEN": "x", "OTHER": "z"},
                    "github": {"GITHUB_TOKEN": "y"},
                }
            }
        ),
        ss.canonical(
            {
                "providers": {
                    "echo": {"ECHO_EXTRA_KEY": "x"},
                    "github": {"GITHUB_TOKEN": "y"},
                }
            }
        ),
        ss.canonical(
            {"providers": {"echo": {"ECHO_TOKEN": ""}, "github": {"GITHUB_TOKEN": "y"}}}
        ),
        ss.canonical(
            {
                "providers": {
                    "echo": {"ECHO_TOKEN": "a\0b"},
                    "github": {"GITHUB_TOKEN": "y"},
                }
            }
        ),
        ss.canonical(
            {
                "providers": {
                    "echo": {"ECHO_TOKEN": "v" * 8193},
                    "github": {"GITHUB_TOKEN": "y"},
                }
            }
        ),
        ss.canonical(
            {"providers": {"echo": {"ECHO_TOKEN": 5}, "github": {"GITHUB_TOKEN": "y"}}}
        ),
        ss.canonical({"echo": {"ECHO_TOKEN": "x"}}),
        b"not json",
        b'{"providers": {"echo": {"ECHO_TOKEN": "x", "ECHO_TOKEN": "y"}}}',
    ],
)
def test_a_plaintext_outside_the_profiles_is_refused(plaintext):
    refused("plaintext", reseal(sealed()["header"], plaintext))


def test_a_value_of_8192_utf8_bytes_is_accepted():
    value = "é" * 4096
    assert len(value.encode("utf-8")) == 8192
    envelope = sealed({"echo": {"ECHO_TOKEN": value}})
    assert opened(envelope)["providers"]["echo"]["ECHO_TOKEN"] == value


# --- the sealer ----------------------------------------------------------------------------------


def test_the_sealer_refuses_what_the_opener_would():
    for values in (
        {},
        {"other": {"X": "y"}},
        {"echo": {"ECHO_EXTRA_KEY": "x"}},
        {"echo": {"ECHO_TOKEN": ""}},
        {"echo": {"ECHO_TOKEN": "a\0"}},
        {"echo": {"lower": "x", "ECHO_TOKEN": "y"}},
    ):
        with pytest.raises(ss.SessionError) as caught:
            sealed(values)
        assert DUMMY not in str(caught.value)
    with pytest.raises(ss.SessionError):
        sealed(
            profiles={
                "echo": {**PROFILES["echo"], "id": "x"},
                "github": PROFILES["github"],
            }
        )
    with pytest.raises(ss.SessionError):
        sealed(session={**SESSION, "schema": ss.SESSION_SCHEMA_V4})
    with pytest.raises(ss.SessionError):
        sealed(replace="yes")


def test_a_plaintext_over_64_kib_is_refused_by_the_sealer():
    names = [f"K{index}" for index in range(9)]
    big = {
        **PROFILES["echo"],
        "credentials": [{"env_vars": names, "required": False, "name": "many"}],
    }
    session = copy.deepcopy(SESSION)
    session["openshell"]["providers"] = [
        {"name": "big", "profile_sha256": ss.openshell_profile_sha256(big)}
    ]
    built = v5.resigned(DIRECT, session)
    values = {"big": {name: "v" * 8192 for name in names}}
    assert len(ss.canonical({"providers": values})) > ss.MAX_CREDENTIAL_PLAINTEXT
    with pytest.raises(ss.SessionError, match="65536"):
        ss.seal_credential_release(
            built["session"], values=values, profiles={"big": big}
        )
    seven = {"big": {name: "v" * 8192 for name in names[:7]}}
    envelope = ss.seal_credential_release(
        built["session"], values=seven, profiles={"big": big}
    )
    assert len(ss.canonical(envelope)) <= ss.MAX_CREDENTIAL_ENVELOPE
    assert ss.open_credential_release(
        envelope, session=built["session"], recipient=RECIPIENT, profiles={"big": big}
    ) == {"providers": seven}


# --- separation from the runner key release -------------------------------------------------------


def test_a_runner_release_is_no_credential_release_and_the_reverse():
    runner = corpus.make_runner_session(
        sandbox_id=corpus.uuid_from("credential/runner"),
        label="credential/runner",
        run_id=corpus.RUNNER_RUN_ID,
        run_spec_sha256=corpus.RUNNER_SPEC_SHA256,
        provider="chutes",
        version=3,
        tee="tdx",
    )
    runner_session, release_key = runner[0], runner[4]
    release = ss.seal_release(
        runner_session,
        credential="dummy-credential",
        provider="chutes",
        provider_key="dummy-provider-key",
        key_generation=1,
    )
    refused("malformed", release)
    with pytest.raises(ss.ReleaseError) as caught:
        ss.open_release(sealed(), session=runner_session, recipient=release_key)
    assert caught.value.reason == "malformed"
    with pytest.raises(ss.ReleaseError) as caught:
        ss.open_release(sealed(), session=SESSION, recipient=RECIPIENT)
    assert caught.value.reason == "role"
    # The same keys and header under the other schema's KDF info do not decrypt.
    envelope = sealed()
    recipient = x25519.X25519PublicKey.from_public_bytes(
        bytes.fromhex(envelope["header"]["recipient_x25519"])
    )
    shared = EPHEMERAL.exchange(recipient)
    assert ss._credential_key(shared, envelope["header"]) != ss._release_key(
        shared, envelope["header"]
    )


def test_the_refusals_are_listed_in_order():
    assert ss.CREDENTIAL_REFUSALS == (
        "variant",
        "malformed",
        "sandbox",
        "session_sha256",
        "recipient",
        "providers",
        "installed",
        "decrypt",
        "plaintext",
    )
    assert ss.CREDENTIAL_INFO_PREFIX == b"chutes.sandbox-credential-release.v1|"
    assert ss.CREDENTIAL_RELEASE_SCHEMA != ss.RELEASE_SCHEMA
