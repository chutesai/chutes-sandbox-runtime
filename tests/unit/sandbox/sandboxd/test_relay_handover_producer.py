"""OpenShell: the relay handover of a variant run's runner.

The runner TD's agent makes a P-256 relay root in TD memory before it signs the runner session,
which names it (``keys.relay_root_cert_pem``, ``relay_root_spki_sha256``); the root key signs one
relay leaf for a P-256 key made in TD memory and is dropped (``chutes_sandbox.start.relay_handover``;
the boot key signs no relay certificate); the handover ``{address, chain_pem, key_pem}`` (the leaf,
then the root) reaches sandboxd only as its ``relay.json`` credential
(``chutes_sandboxd.config.load_relay``), and the runner only in the SL-19 handover
(``RunnerLink``), checked each time with the shared module's ``check_relay_handover`` and
``check_relay_leaf(session=...)``. A standard TLS client trusting only the root accepts the
produced chain. Function-based tests."""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from chutes_sandbox import keys, launch
from chutes_sandbox.errors import SessionFailed
from chutes_sandbox.host import Host
from chutes_sandbox.serving_leaf import (
    build_relay_leaf,
    build_relay_root,
    build_serving_leaf,
)
from chutes_sandbox.start import relay_handover
from chutes_sandbox_common import sandbox_session as ss
from chutes_sandbox_common.openshell_policy import RELAY_NAME
from chutes_sandboxd import config as sandboxd_config
from chutes_sandboxd import runner_link
from chutes_sandboxd.runner_link import RunnerLink
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from .harness import CORPUS, GEN, RunnerHarness, as_v4, runner_handover_material

ADDRESS = "10.80.0.23"


def _private(key) -> bytes:
    return key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )


def _root_for(session: dict, root_key=None):
    """The relay root the agent makes for ``session`` (as ``sign_sandbox_session`` does): from the
    session's ``issued_at`` at whole seconds, for its lifetime."""
    root_key = root_key or ec.generate_private_key(ec.SECP256R1())
    lifetime = timedelta(seconds=session["lifetime_max_seconds"])
    start = (ss.session_lifetime_end(session) - lifetime).replace(microsecond=0)
    root = build_relay_root(
        root_key, not_before=start, not_after=start + lifetime, name=ss.RELAY_ROOT_NAME
    )
    return root_key, root


def _session(
    label: str, *, v5: bool = True, issued: datetime | None = None, lifetime=None
):
    """A runner session (v5 for a variant run's runner, naming its relay root) issued now; its
    boot key, the root's key, the transcript and release keys."""
    session, _sig, _payload, transcript_key, release = CORPUS.make_runner_session(
        label=label, version=3
    )
    session = as_v4(session)
    session["issued_at"] = ss.wall_time(issued)
    if lifetime is not None:
        session["lifetime_max_seconds"] = lifetime
    root_key = None
    if v5:
        session.update(
            schema=ss.SESSION_SCHEMA_V5,
            sandbox_variant=ss.OPENSHELL_VARIANT,
            openshell=None,
            oci_runtime=None,
        )
        root_key, root = _root_for(session)
        session["keys"]["relay_root_cert_pem"] = root.public_bytes(
            serialization.Encoding.PEM
        ).decode("ascii")
        session["keys"]["relay_root_spki_sha256"] = ss.spki_sha256(root)
    (ss.validate_session_v5 if v5 else ss.validate_session_v4)(session)
    boot_key = GEN.ec_key(f"{label}/boot")
    boot_cert = GEN.boot_certificate(boot_key, f"{label}/boot")
    assert ss.spki_sha256(boot_cert) == session["keys"]["issuer_spki_sha256"]
    return session, boot_key, boot_cert, transcript_key, release, root_key


def _check(relay: dict, session: dict) -> x509.Certificate:
    ss.check_relay_handover(relay)
    return ss.check_relay_leaf(
        relay["chain_pem"], session=session, name=ss.RELAY_ROOT_NAME
    )


def _tls(chain_pem: str, key_pem: str, ca_pem: str, server_name: str) -> str | None:
    """A standard TLS client (Python's ``ssl``, default verification, ``ca_pem`` its only CA)
    against a server presenting ``chain_pem``; None when it connects, else OpenSSL's reason.
    """
    import socket
    import ssl
    import tempfile
    import threading

    with tempfile.TemporaryDirectory() as work:
        chain_path, key_path = Path(work) / "chain.pem", Path(work) / "key.pem"
        chain_path.write_text(chain_pem)
        key_path.write_text(key_pem)
        server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        server.load_cert_chain(chain_path, key_path)
    client = ssl.create_default_context(cadata=ca_pem)
    left, right = socket.socketpair()

    def serve():
        try:
            with server.wrap_socket(left, server_side=True) as tls:
                tls.recv(1)
        except (ssl.SSLError, OSError):
            pass

    thread = threading.Thread(target=serve)
    thread.start()
    try:
        with client.wrap_socket(right, server_hostname=server_name) as tls:
            tls.send(b"x")
        return None
    except ssl.SSLError as exc:
        return str(exc)
    finally:
        right.close()
        thread.join(timeout=10)


# --- the producer (the agent) -------------------------------------------------------------------


def test_the_relay_root_has_check_relay_roots_profile():
    session, *_rest, root_key = _session("relay/root")
    root = ss.check_relay_root(session["keys"]["relay_root_cert_pem"], session=session)
    assert ss.spki_sha256(root) == ss.spki_sha256(root_key.public_key())
    with pytest.raises(ss.SessionError):
        build_relay_root(
            root_key,
            not_before=datetime(2030, 1, 1),  # naive
            not_after=datetime(2030, 1, 2),
            name=ss.RELAY_ROOT_NAME,
        )
    p384 = ec.generate_private_key(ec.SECP384R1())
    with pytest.raises(ss.SessionError, match="P-256"):
        build_relay_root(
            p384,
            not_before=root.not_valid_before_utc,
            not_after=root.not_valid_after_utc,
            name=ss.RELAY_ROOT_NAME,
        )


def test_the_agent_makes_one_p256_relay_leaf_signed_by_the_relay_root(tmp_path):
    session, boot_key, boot_cert, _t, _r, root_key = _session("relay/produce")
    raw = relay_handover(session, ADDRESS, root_key)
    relay = json.loads(raw)
    assert ss.canonical(relay) == raw and sorted(relay) == list(ss.RELAY_HANDOVER_KEYS)
    assert relay["address"] == ADDRESS
    leaf = _check(relay, session)
    chain = x509.load_pem_x509_certificates(relay["chain_pem"].encode())
    root = x509.load_pem_x509_certificate(
        session["keys"]["relay_root_cert_pem"].encode()
    )
    assert chain[1] == root  # the leaf, then the relay root
    assert boot_cert not in chain  # the boot key signs no relay certificate
    leaf.verify_directly_issued_by(root)
    authority = leaf.extensions.get_extension_for_class(x509.AuthorityKeyIdentifier)
    assert authority.value.key_identifier == (
        x509.SubjectKeyIdentifier.from_public_key(root.public_key()).digest
    )
    key = serialization.load_pem_private_key(relay["key_pem"].encode(), None)
    assert isinstance(key, ec.EllipticCurvePrivateKey)
    assert isinstance(key.curve, ec.SECP256R1)
    assert ss.spki_sha256(key.public_key()) == ss.spki_sha256(leaf)
    # Only the relay name; no claims extension of the serving or the member leaf.
    names = leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    assert list(names) == [x509.DNSName(RELAY_NAME)]
    oids = {extension.oid.dotted_string for extension in leaf.extensions}
    assert ss.SANDBOX_SERVING_LEAF_OID not in oids
    assert ss.SANDBOX_MEMBER_LEAF_OID not in oids
    # Within the root's validity and the runner session.
    assert root.not_valid_before_utc <= leaf.not_valid_before_utc
    assert leaf.not_valid_after_utc <= root.not_valid_after_utc
    assert leaf.not_valid_after_utc <= ss.session_lifetime_end(session)
    # Each handover makes a key of its own.
    again = json.loads(relay_handover(session, ADDRESS, root_key))
    assert again["key_pem"] != relay["key_pem"]


def test_a_standard_tls_client_trusting_only_the_root_accepts_the_produced_chain():
    """The relay root fix, end to end on the producer's own output: Python's ``ssl``
    with default verification and the relay root as its only CA connects to the produced chain
    for the relay name; the boot certificate as the CA, another name, and another root are
    refused."""
    session, boot_key, boot_cert, _t, _r, root_key = _session("relay/tls")
    relay = json.loads(relay_handover(session, ADDRESS, root_key))
    root_pem = session["keys"]["relay_root_cert_pem"]
    assert _tls(relay["chain_pem"], relay["key_pem"], root_pem, RELAY_NAME) is None
    boot_pem = boot_cert.public_bytes(serialization.Encoding.PEM).decode()
    assert _tls(relay["chain_pem"], relay["key_pem"], boot_pem, RELAY_NAME) is not None
    assert (
        _tls(relay["chain_pem"], relay["key_pem"], root_pem, "llm.chutes.ai")
        is not None
    )
    _other_key, other_root = _root_for(session)
    other_pem = other_root.public_bytes(serialization.Encoding.PEM).decode()
    assert _tls(relay["chain_pem"], relay["key_pem"], other_pem, RELAY_NAME) is not None


def test_a_root_key_the_session_does_not_name_signs_no_handover(tmp_path):
    session, *_rest, _root_key = _session("relay/other-root")
    stranger = ec.generate_private_key(ec.SECP256R1())
    with pytest.raises(SessionFailed, match="the relay handover is refused"):
        relay_handover(session, ADDRESS, stranger)
    no_root = json.loads(json.dumps(session))
    del no_root["keys"]["relay_root_cert_pem"]
    with pytest.raises(SessionFailed, match="the relay handover is refused"):
        relay_handover(no_root, ADDRESS, stranger)


def test_the_relay_leaf_ends_with_the_root_when_that_comes_first(tmp_path):
    session, *_rest, root_key = _session("relay/root-first")
    root = x509.load_pem_x509_certificate(
        session["keys"]["relay_root_cert_pem"].encode()
    )
    late = root.not_valid_after_utc + timedelta(days=30)
    leaf = build_relay_leaf(
        issuer_certificate=root,
        issuer_private_key=root_key,
        leaf_public_key=ec.generate_private_key(ec.SECP256R1()).public_key(),
        name=RELAY_NAME,
        not_after=late,
    )
    assert leaf.not_valid_after_utc == root.not_valid_after_utc
    with pytest.raises(ss.SessionError):
        build_relay_leaf(
            issuer_certificate=root,
            issuer_private_key=root_key,
            leaf_public_key=ec.generate_private_key(ec.SECP256R1()).public_key(),
            name=RELAY_NAME,
            not_after=datetime(2030, 1, 1),  # naive
        )


def test_the_serving_leaf_profile_is_unchanged_by_the_relay_leaf_builder():
    """``_build_leaf`` gained an optional claims extension and end cap: a deterministic serving
    leaf is byte-equal to its own rebuild, with its claims extension last as before."""
    boot_key = GEN.ec_key("relay/serving/boot")
    boot_cert = GEN.boot_certificate(boot_key, "relay/serving/boot")
    kwargs = dict(
        issuer_certificate=boot_cert,
        issuer_private_key=boot_key,
        leaf_public_key=GEN.ec_key("relay/serving/leaf").public_key(),
        sandbox_id="6a1b2c3d-4e5f-4a6b-8c7d-8e9f0a1b2c3d",
        start_request_sha256="a" * 64,
        now=datetime(2026, 11, 1, tzinfo=timezone.utc),
        serial_number=7,
        deterministic=True,
    )
    leaf = build_serving_leaf(**kwargs)
    assert leaf == build_serving_leaf(**kwargs)
    assert list(leaf.extensions)[-1].oid.dotted_string == ss.SANDBOX_SERVING_LEAF_OID
    assert leaf.not_valid_after_utc == boot_cert.not_valid_after_utc


def test_the_producer_refuses_an_address_outside_the_vpc_ranges(tmp_path):
    session, *_rest, root_key = _session("relay/address")
    with pytest.raises(SessionFailed, match="the relay handover is refused"):
        relay_handover(session, "198.51.100.7", root_key)


def test_the_relay_credential_is_a_variant_runners_only():
    assert launch.credentials_for("runner", relay=True) == launch.RUNNER_CREDENTIALS + (
        launch.RELAY_CREDENTIAL,
    )
    assert launch.RELAY_CREDENTIAL not in launch.credentials_for("runner")
    with pytest.raises(SessionFailed):
        launch.credentials_for("agent", keyed=True, relay=True)
    host = Host()
    sandbox_id = "6a1b2c3d-4e5f-4a6b-8c7d-8e9f0a1b2c3d"
    creds = f"/run/chutes-sandbox/{sandbox_id}/creds"
    assert launch.runner_dropin_text(host, sandbox_id, relay=True) == (
        "[Service]\n"
        f"LoadCredential=release.key:{creds}/release.key\n"
        f"LoadCredential=relay.json:{creds}/relay.json\n"
    )
    assert "relay.json" not in launch.runner_dropin_text(host, sandbox_id)


# --- sandboxd's launch -------------------------------------------------------------------------


def _write_launch(
    tmp_path: Path,
    label: str,
    *,
    v5: bool = True,
    relay: bytes | None = None,
    built: tuple | None = None,
):
    """sandboxd's launch credentials for ``label``'s runner session (``built``: a session
    ``_session`` already made, whose relay root the handover names)."""
    session, boot_key, boot_cert, transcript_key, release, _root = built or _session(
        label, v5=v5
    )
    signature = ss.sign_session(session, boot_key)
    serving_key = GEN.ec_key(f"{label}/serving")
    leaf = build_serving_leaf(
        issuer_certificate=boot_cert,
        issuer_private_key=boot_key,
        leaf_public_key=serving_key.public_key(),
        sandbox_id=session["sandbox_id"],
        start_request_sha256=session["start_request_sha256"],
        deterministic=True,
    )
    directory = tmp_path / "c"
    directory.mkdir(parents=True)
    files = {
        "transcript.key": _private(transcript_key),
        "serving.key": _private(serving_key),
        "serving.crt": leaf.public_bytes(serialization.Encoding.PEM),
        "issuer.crt": boot_cert.public_bytes(serialization.Encoding.PEM),
        "session.json": ss.canonical(session),
        "session.sig": signature.encode(),
        "sandboxd.json": json.dumps(
            {
                "sandbox_id": session["sandbox_id"],
                "listen_host": ADDRESS,
                "listen_port": 8002,
                "storage_mode": session["runtime"]["storage_mode"],
            }
        ).encode(),
        "release.key": keys.private_pem(release),
    }
    if relay is not None:
        files["relay.json"] = relay
    for name, data in files.items():
        (directory / name).write_bytes(data)
    client = tmp_path / "client.crt"
    client.write_bytes(
        GEN.client_certificate(GEN.ec_key("sandbox-api-client")).public_bytes(
            serialization.Encoding.PEM
        )
    )
    return session, boot_key, boot_cert, directory, client


def _produced(tmp_path: Path, label: str) -> tuple:
    """A handover for a variant runner session of ``label``, and that session (``_session``'s
    tuple) for ``_write_launch``."""
    built = _session(label)
    return relay_handover(built[0], ADDRESS, built[-1]), built


@pytest.fixture
def boot_dir(tmp_path):
    (tmp_path / "boot").mkdir()
    return tmp_path


def test_sandboxd_loads_a_variant_runners_relay_handover(boot_dir):
    raw, built = _produced(boot_dir, "relay/launch")
    session, _k, _c, directory, client = _write_launch(
        boot_dir, "relay/launch", relay=raw, built=built
    )
    loaded = sandboxd_config.load_launch(session["sandbox_id"], directory, client)
    assert loaded.relay == json.loads(raw)


def test_a_variant_runner_without_its_relay_handover_does_not_launch(boot_dir):
    session, _k, _c, directory, client = _write_launch(boot_dir, "relay/missing")
    with pytest.raises(sandboxd_config.LaunchError, match="relay.json is unreadable"):
        sandboxd_config.load_launch(session["sandbox_id"], directory, client)


def test_no_other_session_carries_a_relay_handover(boot_dir):
    raw, _built = _produced(boot_dir, "relay/v4")
    session, _k, _c, directory, client = _write_launch(
        boot_dir, "relay/v4", v5=False, relay=raw
    )
    with pytest.raises(sandboxd_config.LaunchError, match="variant run's runner"):
        sandboxd_config.load_launch(session["sandbox_id"], directory, client)


def _tampered(raw: bytes, change) -> bytes:
    relay = json.loads(raw)
    change(relay)
    return ss.canonical(relay)


def _other_key(relay):
    relay["key_pem"] = keys.private_pem(
        ec.generate_private_key(ec.SECP256R1())
    ).decode()


def _other_issuer(relay):
    """A leaf signed by a relay root the session does not name (same profile, another key)."""
    chain = x509.load_pem_x509_certificates(relay["chain_pem"].encode())
    named = chain[1]
    stranger = ec.generate_private_key(ec.SECP256R1())
    stranger_root = build_relay_root(
        stranger,
        not_before=named.not_valid_before_utc,
        not_after=named.not_valid_after_utc,
        name=ss.RELAY_ROOT_NAME,
    )
    key = ec.generate_private_key(ec.SECP256R1())
    leaf = build_relay_leaf(
        issuer_certificate=stranger_root,
        issuer_private_key=stranger,
        leaf_public_key=key.public_key(),
        name=RELAY_NAME,
        not_after=named.not_valid_after_utc,
    )
    relay["chain_pem"] = (
        leaf.public_bytes(serialization.Encoding.PEM)
        + stranger_root.public_bytes(serialization.Encoding.PEM)
    ).decode()
    relay["key_pem"] = keys.private_pem(key).decode()


def _boot_signed(relay):
    """The earlier chain: a leaf the boot key signed, then the boot certificate."""
    boot = GEN.ec_key("relay/tamper/boot")
    boot_cert = GEN.boot_certificate(boot, "relay/tamper/boot")
    key = ec.generate_private_key(ec.SECP256R1())
    leaf = build_relay_leaf(
        issuer_certificate=boot_cert,
        issuer_private_key=boot,
        leaf_public_key=key.public_key(),
        name=RELAY_NAME,
        not_after=datetime.now(timezone.utc) + timedelta(hours=1),
    )
    relay["chain_pem"] = (
        leaf.public_bytes(serialization.Encoding.PEM)
        + boot_cert.public_bytes(serialization.Encoding.PEM)
    ).decode()
    relay["key_pem"] = keys.private_pem(key).decode()


@pytest.mark.parametrize(
    "change, word",
    [
        (_other_key, "not the relay leaf's"),
        (_other_issuer, "refused"),
        (_boot_signed, "refused"),
        (lambda relay: relay.update(address="8.8.8.8"), "refused"),
        (lambda relay: relay.pop("key_pem"), "refused"),
        (lambda relay: relay.update(extra=1), "refused"),
    ],
    ids=[
        "other-key",
        "other-root",
        "boot-signed",
        "public-address",
        "no-key",
        "extra-key",
    ],
)
def test_a_relay_handover_that_is_not_custodys_does_not_launch(boot_dir, change, word):
    produced, built = _produced(boot_dir, "relay/tamper")
    raw = _tampered(produced, change)
    session, _k, _c, directory, client = _write_launch(
        boot_dir, "relay/tamper", relay=raw, built=built
    )
    with pytest.raises(sandboxd_config.LaunchError, match=word):
        sandboxd_config.load_launch(session["sandbox_id"], directory, client)


def test_a_non_canonical_relay_handover_does_not_launch(boot_dir):
    produced, built = _produced(boot_dir, "relay/canon")
    raw = json.dumps(json.loads(produced), indent=1).encode()
    session, _k, _c, directory, client = _write_launch(
        boot_dir, "relay/canon", relay=raw, built=built
    )
    with pytest.raises(sandboxd_config.LaunchError, match="canonical"):
        sandboxd_config.load_launch(session["sandbox_id"], directory, client)


# --- the SL-19 handover ------------------------------------------------------------------------


async def _guarded():
    """The TD's relay guard read back as measured (``runner_link.read_relay_guard``)."""
    return None


def _v5_material(label: str, **changes):
    session, boot_key, boot_cert, transcript_key, release, root_key = _session(
        label, **changes
    )
    return (session, ss.sign_session(session, boot_key), transcript_key, release), (
        boot_key,
        boot_cert,
        root_key,
    )


@pytest.mark.asyncio
async def test_the_handover_of_a_variant_runner_carries_its_relay_once(tmp_path):
    material, (_boot_key, _boot_cert, root_key) = _v5_material("relay/sl19")
    session = material[0]
    relay = json.loads(relay_handover(session, ADDRESS, root_key))
    h = RunnerHarness(tmp_path, material=material, label="relay/sl19")
    opened = []

    def open_listener(address, port):  # the relay listener, on loopback in a test
        opened.append((address, port))
        return runner_link.open_relay_listener("127.0.0.1", 0, mark=None)

    h.runner = RunnerLink(
        h.daemon,
        tmp_path / "run" / h.sandbox_id / "runner",
        release_key=h.release_key,
        material=runner_handover_material(),
        wait_exit=h.container.wait,
        peer_ok=lambda writer: True,
        relay=relay,
        open_listener=open_listener,
        relay_guard=_guarded,
    )
    h.daemon.runner = h.runner
    await h.runner.check_relay_guard()  # serve() reads it; the TD's relay guard is in place
    await h.begin()
    reply = await h.line({"op": "handover"})
    assert reply["relay"] == relay and "credential" in reply
    assert set(reply) == {
        "session", "session_sha256", "run_spec_sha256", "api", "platform_endpoints",
        "credential", "provider", "provider_key", "relay",
    }  # fmt: skip
    _check(reply["relay"], session)
    # The variant handover opens the relay listener on its relay's address, once.
    assert opened == [(ADDRESS, runner_link.RELAY_PORT)] and h.runner.listening
    h.runner.drop()  # the reply was written: the plaintext and the relay key go with it
    assert h.runner._relay is None and not h.runner.holds_plaintext
    again = await h.line({"op": "handover"})
    assert again["error_code"] == "handover_taken"
    assert opened == [(ADDRESS, runner_link.RELAY_PORT)]
    h.runner.close_listener()
    # The relay key is in no record of the chain.
    chain = json.dumps([entry["record"] for entry in h.daemon.sequencer.entries])
    assert relay["key_pem"] not in chain


@pytest.mark.asyncio
async def test_a_variant_runner_with_no_valid_relay_gets_no_handover(tmp_path):
    """Fail closed: a relay leaf no longer valid (or none held) refuses the handover."""
    past = datetime.now(timezone.utc) - timedelta(hours=2)
    material, (_boot_key, _boot_cert, root_key) = _v5_material(
        "relay/expired", issued=past, lifetime=3 * 3600
    )
    session = material[0]
    h = RunnerHarness(tmp_path, material=material, label="relay/expired")
    await h.begin()
    reply = await h.line({"op": "handover"})
    assert reply["error_code"] == "closed" and "relay" in reply["message"]
    root = x509.load_pem_x509_certificate(
        session["keys"]["relay_root_cert_pem"].encode()
    )
    key = ec.generate_private_key(ec.SECP256R1())
    leaf = build_relay_leaf(
        issuer_certificate=root,
        issuer_private_key=root_key,
        leaf_public_key=key.public_key(),
        name=RELAY_NAME,
        not_after=root.not_valid_before_utc + timedelta(minutes=30),
        now=root.not_valid_before_utc,
    )
    h.runner._relay = {
        "address": ADDRESS,
        "chain_pem": (
            leaf.public_bytes(serialization.Encoding.PEM)
            + root.public_bytes(serialization.Encoding.PEM)
        ).decode(),
        "key_pem": keys.private_pem(key).decode(),
    }
    reply = await h.line({"op": "handover"})
    assert reply["error_code"] == "closed" and "valid now" in reply["message"]
    assert session["schema"] == ss.SESSION_SCHEMA_V5


@pytest.mark.asyncio
async def test_a_standard_runner_never_holds_a_relay(tmp_path):
    h = RunnerHarness(tmp_path)
    with pytest.raises(ValueError, match="variant run's runner only"):
        RunnerLink(
            h.daemon,
            tmp_path / "x",
            release_key=h.release_key,
            material=runner_handover_material(),
            relay={"address": ADDRESS, "chain_pem": "x", "key_pem": "y"},
        )
    await h.begin()
    reply = await h.line({"op": "handover"})
    assert "relay" not in reply and "credential" in reply
