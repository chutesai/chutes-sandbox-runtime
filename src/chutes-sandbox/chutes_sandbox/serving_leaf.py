"""The sandbox serving leaf S: an X.509 ``serverAuth`` end-entity certificate for the
sandbox's P-256 key, signed by the TD's boot key, carrying canonical
``{sandbox_id, start_request_sha256, issuer_spki_sha256}`` under ``SANDBOX_SERVING_LEAF_OID``.

The leaf profile follows the workload-leaf builder (``chutes_agent.workload_credentials``) but
uses its own OID, never ``DELEGATION_EXTENSION_OID``. It is valid only inside the boot
certificate's validity. The boot key signs exactly this leaf and the session; it never leaves the
agent process (sandboxd receives the public boot certificate only).

memberd's serving leaf (``build_member_leaf``) has the same profile with the
member's claims, canonical ``{member_id, claim_request_sha256, issuer_spki_sha256}``, under
``SANDBOX_MEMBER_LEAF_OID`` instead; sandbox-api checks it with ``verify_member_leaf`` before it
calls port 8001.

The relay's chain: the boot key is not a CA and signs no relay certificate. For a variant run's
runner the agent makes a P-256 relay root in TD memory before it signs the runner session
(``build_relay_root``: self-signed, a critical CA basicConstraints with path length 0, a critical
keyUsage of keyCertSign only, a critical nameConstraints permitting the relay name
``ss.RELAY_ROOT_NAME`` only, its key's subjectKeyIdentifier, valid within the runner session's
lifetime), and the session names it (the boot key's signature over the session is the binding).
The root key signs exactly one relay leaf (``build_relay_leaf``: a P-256 key the agent made, the
relay name its only DNS subject alternative name, ``serverAuth``, not a CA, the root's
authorityKeyIdentifier, within the root's validity, neither leaf's claims) and is then dropped.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from chutes_sandbox_common.sandbox_session import (
    SANDBOX_MEMBER_LEAF_OID,
    SANDBOX_SERVING_LEAF_OID,
    SessionError,
    member_leaf_claims,
    serving_leaf_claims,
    spki_sha256,
)
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

LEAF_NOT_BEFORE_SKEW = timedelta(minutes=5)


def build_serving_leaf(
    *,
    issuer_certificate: x509.Certificate,
    issuer_private_key,
    leaf_public_key: ec.EllipticCurvePublicKey,
    sandbox_id: str,
    start_request_sha256: str,
    now: datetime | None = None,
    serial_number: int | None = None,
    deterministic: bool = False,
) -> x509.Certificate:
    """Sign S with the boot key. ``now``/``serial_number``/``deterministic`` exist for the fixture
    generator only; production callers pass none of them."""
    claims = serving_leaf_claims(
        sandbox_id, start_request_sha256, spki_sha256(issuer_certificate)
    )
    return _build_leaf(
        issuer_certificate=issuer_certificate,
        issuer_private_key=issuer_private_key,
        leaf_public_key=leaf_public_key,
        common_name=f"sandbox-{sandbox_id}",
        oid=SANDBOX_SERVING_LEAF_OID,
        claims=claims,
        now=now,
        serial_number=serial_number,
        deterministic=deterministic,
    )


def build_member_leaf(
    *,
    issuer_certificate: x509.Certificate,
    issuer_private_key,
    leaf_public_key: ec.EllipticCurvePublicKey,
    member_id: str,
    claim_request_sha256: str,
    now: datetime | None = None,
    serial_number: int | None = None,
    deterministic: bool = False,
) -> x509.Certificate:
    """memberd's serving leaf, signed by the boot key: S's profile with the member's claims under
    ``SANDBOX_MEMBER_LEAF_OID``."""
    claims = member_leaf_claims(
        member_id, claim_request_sha256, spki_sha256(issuer_certificate)
    )
    return _build_leaf(
        issuer_certificate=issuer_certificate,
        issuer_private_key=issuer_private_key,
        leaf_public_key=leaf_public_key,
        common_name=f"member-{member_id}",
        oid=SANDBOX_MEMBER_LEAF_OID,
        claims=claims,
        now=now,
        serial_number=serial_number,
        deterministic=deterministic,
    )


def build_relay_root(
    root_private_key: ec.EllipticCurvePrivateKey,
    *,
    not_before: datetime,
    not_after: datetime,
    name: str,
) -> x509.Certificate:
    """The relay root of a variant run's runner (the module docstring; ``ss.check_relay_root``'s
    profile): self-signed by ``root_private_key`` (P-256), valid from ``not_before`` to
    ``not_after`` (the runner session's ``issued_at`` at whole seconds, and no later than its
    lifetime's end), name-constrained to ``name`` (``ss.RELAY_ROOT_NAME``)."""
    if not isinstance(root_private_key, ec.EllipticCurvePrivateKey) or not isinstance(
        root_private_key.curve, ec.SECP256R1
    ):
        raise SessionError("the relay root is a P-256 key")
    for moment in (not_before, not_after):
        if not isinstance(moment, datetime) or moment.tzinfo is None:
            raise SessionError("the relay root's validity is aware datetimes")
    if not not_before < not_after:
        raise SessionError("the relay root's validity is empty")
    public_key = root_private_key.public_key()
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "chutes relay root")])
    return (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(public_key)
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_before)
        .not_valid_after(not_after)
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=False,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.NameConstraints(
                permitted_subtrees=[x509.DNSName(name)], excluded_subtrees=None
            ),
            critical=True,
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(public_key), critical=False
        )
        .sign(root_private_key, hashes.SHA256())
    )


def build_relay_leaf(
    *,
    issuer_certificate: x509.Certificate,
    issuer_private_key,
    leaf_public_key: ec.EllipticCurvePublicKey,
    name: str,
    not_after: datetime,
    now: datetime | None = None,
) -> x509.Certificate:
    """The relay leaf of a variant run's runner, signed with the relay root's key (the module
    docstring; ``issuer_certificate`` is the root): ``name`` its only DNS name, no claims
    extension, the root's authorityKeyIdentifier, valid from the root's start until
    ``not_after`` (the runner session's end, ``ss.session_lifetime_end``) or the root's end,
    whichever is first."""
    if not isinstance(not_after, datetime) or not_after.tzinfo is None:
        raise SessionError("the relay leaf's end is an aware datetime")
    return _build_leaf(
        issuer_certificate=issuer_certificate,
        issuer_private_key=issuer_private_key,
        leaf_public_key=leaf_public_key,
        common_name=name,
        oid=None,
        claims=b"",
        now=now,
        serial_number=None,
        deterministic=False,
        not_after_cap=not_after,
    )


def _build_leaf(
    *,
    issuer_certificate: x509.Certificate,
    issuer_private_key,
    leaf_public_key: ec.EllipticCurvePublicKey,
    common_name: str,
    oid: str | None,
    claims: bytes,
    now: datetime | None,
    serial_number: int | None,
    deterministic: bool,
    not_after_cap: datetime | None = None,
) -> x509.Certificate:
    if not isinstance(
        issuer_private_key, (rsa.RSAPrivateKey, ec.EllipticCurvePrivateKey)
    ):
        raise SessionError("the boot key must be RSA or EC")
    if spki_sha256(issuer_private_key.public_key()) != spki_sha256(issuer_certificate):
        raise SessionError("the boot key does not match the boot certificate")
    if not isinstance(leaf_public_key, ec.EllipticCurvePublicKey) or not isinstance(
        leaf_public_key.curve, ec.SECP256R1
    ):
        raise SessionError("a serving leaf is a P-256 key")
    moment = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    not_before = max(
        moment - LEAF_NOT_BEFORE_SKEW, issuer_certificate.not_valid_before_utc
    )
    not_after = issuer_certificate.not_valid_after_utc
    if not_after_cap is not None:
        not_after = min(not_after, not_after_cap.astimezone(timezone.utc))
    if not not_before < not_after:
        raise SessionError("the boot certificate is outside its validity")
    builder = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)]))
        .issuer_name(issuer_certificate.subject)
        .public_key(leaf_public_key)
        .serial_number(serial_number or x509.random_serial_number())
        .not_valid_before(not_before)
        .not_valid_after(not_after)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False
        )
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName(common_name)]), critical=False
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(leaf_public_key), critical=False
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(
                issuer_certificate.public_key()
            ),
            critical=False,
        )
    )
    if oid is not None:
        builder = builder.add_extension(
            x509.UnrecognizedExtension(x509.ObjectIdentifier(oid), claims),
            critical=False,
        )
    if isinstance(issuer_private_key, ec.EllipticCurvePrivateKey):
        return builder.sign(
            issuer_private_key, hashes.SHA256(), ecdsa_deterministic=deterministic
        )
    return builder.sign(issuer_private_key, hashes.SHA256())
