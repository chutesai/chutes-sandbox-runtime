"""The key release envelope ``chutes.runner-key-release.v1``.

Canary keys only. Every refusal of the release is its own test (wrong session, run or role, a
tampered header, an envelope replayed to a second runner TD); no canary reaches an error, the
envelope's cleartext or the ``begin`` record. Function-based tests only.
"""

from __future__ import annotations

import base64
import json
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[3]
for _root in (REPO / "src" / "chutes-sandbox-common",):
    if str(_root) not in sys.path:
        sys.path.insert(0, str(_root))

from chutes_sandbox_common import sandbox_session as ss  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import x25519  # noqa: E402

VECTORS = json.loads(
    (REPO / "tests/fixtures/sandbox_runner_v1/release_envelope.json").read_text("ascii")
)
SESSIONS = VECTORS["sessions"]
CANARIES = VECTORS["constants"]["canaries"]
VALID = {item["name"]: item for item in VECTORS["valid"]}
REFUSED = {item["name"]: item for item in VECTORS["refused"]}
SEALED = VALID["chutes_model_run"]["release"]


def session(name):
    return SESSIONS[name]["session"]


def key(name):
    return x25519.X25519PrivateKey.from_private_bytes(
        bytes.fromhex(SESSIONS[name]["recipient_private_x25519"])
    )


def refusal(release, session_name, key_name):
    with pytest.raises(ss.ReleaseError) as caught:
        ss.open_release(release, session=session(session_name), recipient=key(key_name))
    error = caught.value
    text = f"{error!s} {error!r} {error.args!r}"
    for canary in CANARIES:
        assert canary not in text
    assert error.__cause__ is None
    assert error.__context__ is None or error.__suppress_context__
    return error.reason


@pytest.mark.parametrize("name", sorted(VALID))
def test_sealing_reproduces_the_vector_and_opening_returns_the_plaintext(name):
    vector = VALID[name]
    plaintext = vector["plaintext"]
    ephemeral = x25519.X25519PrivateKey.from_private_bytes(
        bytes.fromhex(vector["ephemeral_private_x25519"])
    )
    sealed = ss.seal_release(
        session(vector["session"]),
        credential=plaintext["credential"],
        provider=plaintext["provider"],
        provider_key=plaintext["provider_key"],
        key_generation=vector["seal"]["key_generation"],
        ephemeral=ephemeral,
    )
    assert sealed == vector["release"]
    assert ss.release_sha256(sealed) == vector["release_sha256"]
    opened = ss.open_release(
        sealed, session=session(vector["session"]), recipient=key(vector["session"])
    )
    assert opened == plaintext


def test_the_header_binds_the_session_run_role_spec_and_recipient():
    runner = session("runner_a")
    header = SEALED["header"]
    assert sorted(header) == sorted(ss.RELEASE_HEADER_KEYS)
    assert header["schema"] == "chutes.runner-key-release.v1"
    assert header["sandbox_id"] == runner["sandbox_id"]
    assert header["run_id"] == runner["run_id"]
    assert header["role"] == "runner"
    assert header["session_sha256"] == ss.session_sha256(runner)
    assert header["run_spec_sha256"] == runner["run_spec_sha256"]
    assert header["recipient_x25519"] == runner["keys"]["key_release_x25519"]
    assert header["provider"] == "chutes" and header["key_generation"] == 3


def test_every_seal_uses_a_fresh_ephemeral_key():
    runner = session("runner_a")
    first, second = (
        ss.seal_release(
            runner,
            credential=CANARIES[0],
            provider="chutes",
            provider_key=CANARIES[1],
            key_generation=1,
        )
        for _ in range(2)
    )
    assert first["header"]["ephemeral_x25519"] != second["header"]["ephemeral_x25519"]
    assert first["ciphertext"] != second["ciphertext"]
    for sealed in (first, second):
        assert (
            ss.open_release(sealed, session=runner, recipient=key("runner_a"))[
                "provider_key"
            ]
            == CANARIES[1]
        )


def test_no_canary_appears_in_the_envelope_or_the_begin_record():
    for vector in VECTORS["valid"]:
        text = json.dumps(vector["release"])
        for canary in CANARIES:
            assert canary not in text
            assert canary.encode() not in base64.b64decode(
                vector["release"]["ciphertext"]
            )
    begin = {
        "if_session_sha256": SEALED["header"]["session_sha256"],
        "release_sha256": ss.release_sha256(SEALED),
        "provider": "chutes",
        "key_generation": 3,
    }
    assert sorted(begin) == sorted(ss.BEGIN_ACCEPT_V2_KEYS)
    for canary in CANARIES:
        assert canary not in json.dumps(begin)


@pytest.mark.parametrize("name", sorted(REFUSED))
def test_each_refusal_vector_gets_its_reason(name):
    vector = REFUSED[name]
    reason = refusal(
        vector["release"], vector["open_with_session"], vector["open_with_key"]
    )
    assert reason == vector["reason"]


def test_the_refusal_vectors_cover_every_reason():
    covered = {vector["reason"] for vector in VECTORS["refused"]}
    assert covered | {"session"} == set(ss.RELEASE_REFUSALS)


# the refusals, one test per case---------------------------------------------------------------


def test_refused_wrong_session():
    """A session re-issued for the same TD (another digest) does not open the envelope."""
    assert refusal(SEALED, "runner_a_reissued", "runner_a") == "session_sha256"


def test_refused_wrong_run():
    assert refusal(SEALED, "runner_other_run", "runner_other_run") == "sandbox"
    header = {**SEALED["header"], "run_id": session("runner_other_run")["run_id"]}
    assert refusal({**SEALED, "header": header}, "runner_a", "runner_a") == "run"


def test_refused_wrong_role():
    assert refusal(SEALED, "v1_agent", "runner_a") == "role"
    header = {**SEALED["header"], "role": "agent"}
    assert refusal({**SEALED, "header": header}, "runner_a", "runner_a") == "role"


@pytest.mark.parametrize(
    "field,value",
    [
        ("provider", "openrouter"),
        ("key_generation", 4),
        ("ephemeral_x25519", "11" * 32),
    ],
)
def test_refused_tampered_header(field, value):
    header = {**SEALED["header"], field: value}
    assert refusal({**SEALED, "header": header}, "runner_a", "runner_a") == "decrypt"


def test_refused_replay_to_a_second_runner_td():
    assert refusal(SEALED, "runner_b_same_run", "runner_b_same_run") == "sandbox"
    rebound = REFUSED["replay_rebound_to_the_second_td"]["release"]
    assert refusal(rebound, "runner_b_same_run", "runner_b_same_run") == "decrypt"


def test_refused_a_session_that_does_not_validate():
    broken = json.loads(json.dumps(session("runner_a")))
    broken["posture"]["read_only_root"] = False
    with pytest.raises(ss.ReleaseError) as caught:
        ss.open_release(SEALED, session=broken, recipient=key("runner_a"))
    assert caught.value.reason == "session"


def test_refused_the_wrong_recipient_key():
    assert refusal(SEALED, "runner_a", "runner_b_same_run") == "recipient"


def test_refused_malformed_envelopes():
    for bad in (
        None,
        [],
        {"header": SEALED["header"]},
        {**SEALED, "ciphertext": SEALED["ciphertext"] + "="},
        {**SEALED, "ciphertext": base64.b64encode(b"short").decode()},
        {**SEALED, "header": {**SEALED["header"], "extra": 1}},
        {**SEALED, "header": {**SEALED["header"], "recipient_x25519": "AB" * 32}},
    ):
        assert refusal(bad, "runner_a", "runner_a") == "malformed"


def test_seal_refuses_non_runner_sessions_and_bad_plaintext():
    with pytest.raises(ss.SessionError):
        ss.seal_release(
            session("v1_agent"),
            credential=CANARIES[0],
            provider="chutes",
            provider_key=CANARIES[1],
            key_generation=1,
        )
    runner = session("runner_a")
    for kwargs in (
        {"provider": "chutes", "provider_key": None, "key_generation": 1},
        {"provider": None, "provider_key": CANARIES[1], "key_generation": None},
        {"provider": None, "provider_key": None, "key_generation": 1},
        {"provider": "chutes", "provider_key": CANARIES[1], "key_generation": None},
        {"provider": "unknown-provider", "provider_key": CANARIES[1], "key_generation": 1},
    ):
        with pytest.raises(ss.SessionError) as caught:
            ss.seal_release(runner, credential=CANARIES[0], **kwargs)
        assert CANARIES[1] not in str(caught.value)
    with pytest.raises(ss.SessionError):
        ss.seal_release(
            runner,
            credential="",
            provider="chutes",
            provider_key=CANARIES[1],
            key_generation=1,
        )
