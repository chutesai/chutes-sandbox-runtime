"""The transport: a real TLS 1.3 handshake on loopback with a self-signed, pinned client
certificate; S chains to the boot certificate."""

from __future__ import annotations

import asyncio
import json
import ssl
from datetime import datetime, timedelta, timezone

import pytest
from aiohttp import web
from chutes_sandbox.keys import private_pem
from chutes_sandbox_common import sandbox_session as ss
from chutes_sandboxd.app import build_app
from chutes_sandboxd.tls import server_context
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from .harness import GEN, Harness

pytestmark = pytest.mark.asyncio


def _pem(cert) -> bytes:
    return cert.public_bytes(serialization.Encoding.PEM)


def _self_signed_client(name: str):
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    now = datetime.now(timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False
        )
        .sign(key, hashes.SHA256())
    )
    return key, cert


async def _serve(h: Harness, client_cert, client_spki: str, tmp_path):
    boot_key = GEN.rsa_key("boot-rsa")
    serving_key = GEN.ec_key("serving-leaf")
    context = server_context(
        _pem(h.leaf),
        private_pem(serving_key),
        _pem(h.boot_cert),
        _pem(client_cert),
    )
    assert boot_key is not None
    runner = web.AppRunner(
        build_app(h.daemon, client_spki_sha256=client_spki), access_log=None
    )
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", 0, ssl_context=context)
    await site.start()
    port = site._server.sockets[0].getsockname()[1]
    return runner, port


def _client_context(tmp_path, key=None, cert=None, *, tls12=False) -> ssl.SSLContext:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = (
        ssl.CERT_NONE
    )  # sandbox-api checks S itself before writing a request byte
    if tls12:
        context.maximum_version = ssl.TLSVersion.TLSv1_2
    if key is not None:
        cert_path, key_path = tmp_path / "client.crt", tmp_path / "client.key"
        cert_path.write_bytes(_pem(cert))
        key_path.write_bytes(private_pem(key))
        context.load_cert_chain(cert_path, key_path)
    return context


async def _get_state(port: int, context: ssl.SSLContext):
    reader, writer = await asyncio.open_connection("127.0.0.1", port, ssl=context)
    peer = writer.get_extra_info("ssl_object").getpeercert(binary_form=True)
    writer.write(b"GET /state HTTP/1.1\r\nHost: sandbox\r\nConnection: close\r\n\r\n")
    await writer.drain()
    data = await reader.read()
    writer.close()
    return data, peer


async def test_the_pinned_client_certificate_is_served(tmp_path):
    h = Harness(tmp_path)
    await h.daemon.open()
    key = GEN.ec_key("sandbox-api-client")
    cert = GEN.client_certificate(key)
    spki = ss.spki_sha256(cert)
    assert spki == h.session["keys"]["client_spki_sha256"]
    runner, port = await _serve(h, cert, spki, tmp_path)
    try:
        data, peer = await _get_state(port, _client_context(tmp_path, key, cert))
        assert data.startswith(b"HTTP/1.1 200")
        body = json.loads(data.split(b"\r\n\r\n", 1)[1])
        assert body["state"] == "bootstrap" and body["head"]["seq"] == 0
        served = x509.load_der_x509_certificate(peer)
        ss.verify_serving_leaf(
            _pem(served),
            _pem(h.boot_cert),
            sandbox_id=h.sandbox_id,
            start_request_sha256=h.session["start_request_sha256"],
            now=datetime(2026, 10, 9, tzinfo=timezone.utc),
        )
    finally:
        await runner.cleanup()


async def test_no_client_certificate_fails_the_handshake(tmp_path):
    h = Harness(tmp_path)
    key = GEN.ec_key("sandbox-api-client")
    cert = GEN.client_certificate(key)
    runner, port = await _serve(h, cert, ss.spki_sha256(cert), tmp_path)
    try:
        with pytest.raises((ssl.SSLError, ConnectionError, OSError)):
            data, _ = await _get_state(port, _client_context(tmp_path))
            if not data:
                raise ConnectionError("closed without a response")
    finally:
        await runner.cleanup()


async def test_another_client_certificate_fails_the_handshake(tmp_path):
    h = Harness(tmp_path)
    key = GEN.ec_key("sandbox-api-client")
    cert = GEN.client_certificate(key)
    other_key, other_cert = _self_signed_client("intruder")
    runner, port = await _serve(h, cert, ss.spki_sha256(cert), tmp_path)
    try:
        with pytest.raises((ssl.SSLError, ConnectionError, OSError)):
            data, _ = await _get_state(
                port, _client_context(tmp_path, other_key, other_cert)
            )
            if not data:
                raise ConnectionError("closed without a response")
    finally:
        await runner.cleanup()


async def test_the_right_certificate_with_another_payload_spki_is_refused(tmp_path):
    h = Harness(tmp_path)
    key = GEN.ec_key("sandbox-api-client")
    cert = GEN.client_certificate(key)
    runner, port = await _serve(h, cert, "0" * 64, tmp_path)
    try:
        try:
            data, _ = await _get_state(port, _client_context(tmp_path, key, cert))
        except (ssl.SSLError, ConnectionError, OSError):
            data = b""
        assert not data.startswith(b"HTTP/1.1 200")
    finally:
        await runner.cleanup()


async def test_tls_1_2_is_refused(tmp_path):
    h = Harness(tmp_path)
    key = GEN.ec_key("sandbox-api-client")
    cert = GEN.client_certificate(key)
    runner, port = await _serve(h, cert, ss.spki_sha256(cert), tmp_path)
    try:
        with pytest.raises((ssl.SSLError, ConnectionError, OSError)):
            await _get_state(port, _client_context(tmp_path, key, cert, tls12=True))
    finally:
        await runner.cleanup()
