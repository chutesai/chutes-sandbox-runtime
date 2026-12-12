"""Test material: a prepared slot's seven credential files, built from the v4 fixtures.

``warm_files`` gives what the agent hands off to ``chutes-sandboxd-warm@<slot token>``: a signed v4
session of a console in slot ``i`` of a shared member (``sandbox_v4_vectors.td_session``), its
transcript and serving keys, its serving leaf, the member's boot certificate and the
``sandboxd.json`` the warm start writes (``launch.launch_config`` with the slot's port, the
``ledger_open`` and ``image_store`` and the token as ``object_key``). Every session is built over
the fixture member's ledger at ``member_open``, and ``ledger_open`` is the link after its
``slot_open`` appended there, as memberd would append it over the session's ``ledger_head_at_start``
(on a copy of the member built from the same label, so the shared member's head never moves). Every
key is derived from a fixed label (the fixtures' rule), so no private key is committed.
"""

from __future__ import annotations

import functools
import json
import sys
from pathlib import Path

from chutes_sandbox import launch
from chutes_sandbox_common import sandbox_session as ss
from chutes_sandboxd.objects import parse_slot_token, slot_token
from chutes_sandboxd.podman import member_store_view
from cryptography.hazmat.primitives import serialization

REPO = Path(__file__).resolve().parents[3]
FIXTURES = REPO / "tests" / "fixtures"
if str(FIXTURES) not in sys.path:
    sys.path.insert(0, str(FIXTURES))

import generate_sandbox_fixtures as GEN  # noqa: E402
import sandbox_v4_vectors as V4  # noqa: E402

LISTEN_HOST = "10.80.0.23"


def _private(key) -> bytes:
    return key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )


def client_certificate_pem() -> bytes:
    """The fixtures' sandbox-api client certificate (the sessions' ``client_spki_sha256``)."""
    return GEN.client_certificate(GEN.ec_key("sandbox-api-client")).public_bytes(
        serialization.Encoding.PEM
    )


MEMBER_LABEL = "k10/member"


@functools.lru_cache(maxsize=None)
def member(tee: str = "tdx", label: str = MEMBER_LABEL) -> V4.Member:
    return V4.Member(label, tee, "direct")


@functools.lru_cache(maxsize=None)
def _built(index: int, slot_class: str, tee: str, label: str) -> dict:
    """The built session, with ``ledger_open``: the link after its ``slot_open`` (the module
    docstring)."""
    built = V4.td_session(
        "console",
        tee,
        label=label,
        member=member(tee),
        slot=index,
        slot_class=slot_class,
    )
    ledger = V4.Member(MEMBER_LABEL, tee, "direct")
    assert (
        ledger.head() == built["session"]["boundary"]["member"]["ledger_head_at_start"]
    )
    return dict(built, ledger_open=ledger.open_slot(built))


def warm_files(
    token: str = "slot-3-0",
    *,
    slot_class: str = "medium",
    tee: str = "tdx",
    label: str | None = None,
    config: dict | None = None,
) -> tuple[dict, dict]:
    """``(files, session)`` for the prepared slot ``token``: the seven files of its handoff.
    ``config`` overrides sandboxd.json's fields (a test's defect)."""
    index, _generation = parse_slot_token(token)
    label = label or f"k10/{tee}/{slot_class}/{index}"
    built = _built(index, slot_class, tee, label)
    session = built["session"]
    sandboxd = json.loads(
        launch.launch_config(
            session["sandbox_id"],
            LISTEN_HOST,
            "scratch",
            listen_port=ss.slot_port(index),
            ledger_open=built["ledger_open"],
            image_store=member_store_view(),
            object_key=token,
        )
    )
    sandboxd.update(config or {})
    files = {
        "transcript.key": _private(built["transcript_key"]),
        "serving.key": _private(GEN.ec_key(f"{label}/serving")),
        "serving.crt": built["leaf"].public_bytes(serialization.Encoding.PEM),
        "issuer.crt": session["keys"]["issuer_cert_pem"].encode("ascii"),
        "session.json": ss.canonical(session),
        "session.sig": built["signature"].encode("ascii"),
        "sandboxd.json": json.dumps(sandboxd, sort_keys=True).encode("ascii"),
    }
    return files, session


def isolated_files(label: str = "k10/isolated") -> tuple[dict, dict]:
    """A v4 session of an isolated shape (never a prepared slot's)."""
    built = V4.td_session("console", "tdx", label=label)
    session = built["session"]
    files = {
        "transcript.key": _private(built["transcript_key"]),
        "serving.key": _private(GEN.ec_key(f"{label}/serving")),
        "serving.crt": built["leaf"].public_bytes(serialization.Encoding.PEM),
        "issuer.crt": session["keys"]["issuer_cert_pem"].encode("ascii"),
        "session.json": ss.canonical(session),
        "session.sig": built["signature"].encode("ascii"),
        # a prepared slot's sandboxd.json keys, which launch_config never writes for an
        # isolated session
        "sandboxd.json": json.dumps(
            {
                "listen_host": LISTEN_HOST,
                "listen_port": ss.slot_port(3),
                "object_key": slot_token(3, 0),
                "sandbox_id": session["sandbox_id"],
                "storage_mode": session["runtime"]["storage_mode"],
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("ascii"),
    }
    return files, session
