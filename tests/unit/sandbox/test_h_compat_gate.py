"""The v1 compatibility gate without an API checkout.

``tests/fixtures/h_compat/sandbox_session_h.py`` is the API's ``api/sandbox/session.py`` at
``0a0c9c62`` (then byte-identical to the owner's ``sandbox_session.py`` at ``b8d9bf5f``) with its
comments and docstrings since scrubbed for publication: its code is that file's, AST-equal, and its
v1 functions' texts equal the current module's (``test_session_v2``).
The gate asserts its sha256, loads it by path and runs its ``validate_session`` over every
non-runner session vector the generator produces (accepted) and every v2 runner session vector
(refused). A missing or changed copy fails; nothing here skips. Function-based tests only.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
FIXTURES = REPO / "tests" / "fixtures"
H_COPY = FIXTURES / "h_compat" / "sandbox_session_h.py"
H_SHA256 = "0b3f858c709a8ce3ca7006d4bcc82e51fe8abb5747cb1691d80b5445adc04435"
for _root in (REPO / "src" / "chutes-sandbox-common",):
    if str(_root) not in sys.path:
        sys.path.insert(0, str(_root))

from chutes_sandbox_common import sandbox_session as ss  # noqa: E402


def load_h():
    """The pinned parser, loaded from the byte copy by path (never from an installed package)."""
    name = "sandbox_session_h_gate"
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, H_COPY)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def read(name: str) -> dict:
    return json.loads((FIXTURES / name).read_text("ascii"))


def non_runner_sessions() -> list:
    """Every valid non-runner (v1) session the generator produces: the v1 session vectors (the
    transcript vectors name them) and the runner key-release vectors' v1 agent session."""
    found: dict = {}
    v1 = read("sandbox_session_v1.json")
    for item in v1["sessions"]:
        found[ss.session_sha256(item["session"])] = item["session"]
    names = {item["name"] for item in v1["sessions"]}
    assert {
        item["session"] for item in v1["transcripts"]
    } <= names  # transcripts name one
    for item in read("sandbox_runner_v1/release_envelope.json")["sessions"].values():
        if item["session"]["schema"] == ss.SESSION_SCHEMA:
            found[ss.session_sha256(item["session"])] = item["session"]
    return [found[key] for key in sorted(found)]


def runner_sessions() -> list:
    """Every v2 runner session the generator produces: the v2 runner session vectors and the
    runner key-release vectors' runner sessions."""
    found: dict = {}
    for item in read("sandbox_session_v2_runner.json")["sessions"]:
        found[ss.session_sha256(item["session"])] = item["session"]
    for item in read("sandbox_runner_v1/release_envelope.json")["sessions"].values():
        if item["session"]["schema"] == ss.SESSION_SCHEMA_V2:
            found[ss.session_sha256(item["session"])] = item["session"]
    return [found[key] for key in sorted(found)]


def refuses(module, session) -> bool:
    try:
        module.validate_session(session)
    except module.SessionError:
        return True
    return False


def test_the_h_copy_is_the_pinned_bytes():
    assert H_COPY.is_file(), "the pinned compatibility copy is missing"
    assert hashlib.sha256(H_COPY.read_bytes()).hexdigest() == H_SHA256


def test_the_h_parser_is_loaded_from_the_copy():
    h = load_h()
    assert Path(h.__file__).resolve() == H_COPY.resolve()
    assert h is not ss and h.SESSION_SCHEMA == ss.SESSION_SCHEMA
    assert not hasattr(h, "validate_session_v2")


def test_h_accepts_every_non_runner_session_vector():
    h = load_h()
    sessions = non_runner_sessions()
    assert len(sessions) >= 3 + 1
    for session in sessions:
        h.validate_session(session)
        ss.validate_any_session(session)


def test_h_refuses_every_v2_runner_session_vector():
    h = load_h()
    sessions = runner_sessions()
    assert len(sessions) >= 2 + 5
    for session in sessions:
        assert refuses(h, session), session["sandbox_id"]
        ss.validate_session_v2(session)


def test_h_refuses_v1_sessions_carrying_a_v2_field_and_the_schema_failures():
    h = load_h()
    for item in read("sandbox_session_v2_runner.json")[
        "v1_sessions_carrying_a_v2_field"
    ]:
        assert refuses(h, item["session"]), item["name"]
    for item in read("sandbox_session_v1.json")["invalid_sessions"]:
        if item["failure"] == "schema":
            assert refuses(h, item["session"]), item["name"]
