"""sandboxd's TLS: TLS 1.3 only, served with S chained to the boot certificate, with a
pinned client certificate.

The only certificate the server accepts from a client is the baked, public sandbox-api client
certificate (``/etc/chutes-sandbox/sandbox-api-client.crt``, self-signed, ``clientAuth``): it is
the context's one trust anchor, so the handshake fails without it. After the handshake its SPKI
sha256 must also equal the start payload's ``client_spki_sha256`` (the session's
``keys.client_spki_sha256``), else the request is refused before it is read.
"""

from __future__ import annotations

import hashlib
import os
import ssl
import tempfile

from cryptography import x509
from cryptography.hazmat.primitives import serialization


def server_context(
    serving_cert_pem: bytes,
    serving_key_pem: bytes,
    issuer_cert_pem: bytes,
    client_cert_pem: bytes,
) -> ssl.SSLContext:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.maximum_version = ssl.TLSVersion.TLSv1_3
    context.verify_mode = ssl.CERT_REQUIRED
    context.load_verify_locations(cadata=client_cert_pem.decode("ascii"))
    # load_cert_chain reads files: write the chain and key into a private temporary directory
    # inside the unit's RuntimeDirectory (or the system temp in tests) and remove it at once.
    directory = tempfile.mkdtemp(
        prefix="sandboxd-tls-", dir=os.environ.get("RUNTIME_DIRECTORY")
    )
    try:
        chain = os.path.join(directory, "chain.pem")
        key = os.path.join(directory, "key.pem")
        for path, data in (
            (chain, serving_cert_pem + issuer_cert_pem),
            (key, serving_key_pem),
        ):
            fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            with os.fdopen(fd, "wb") as handle:
                handle.write(data)
        context.load_cert_chain(chain, key)
    finally:
        for name in ("chain.pem", "key.pem"):
            try:
                os.unlink(os.path.join(directory, name))
            except FileNotFoundError:
                pass
        os.rmdir(directory)
    return context


def spki_sha256_of_der(certificate_der: bytes) -> str:
    certificate = x509.load_der_x509_certificate(certificate_der)
    return hashlib.sha256(
        certificate.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        )
    ).hexdigest()


def peer_allowed(ssl_object, client_spki_sha256: str) -> bool:
    """The peer presented the pinned certificate over TLS 1.3."""
    if ssl_object is None or ssl_object.version() != "TLSv1.3":
        return False
    der = ssl_object.getpeercert(binary_form=True)
    if not der:
        return False
    return spki_sha256_of_der(der) == client_spki_sha256
