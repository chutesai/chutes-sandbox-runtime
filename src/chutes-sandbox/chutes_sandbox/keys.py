"""The sandbox's own keys, generated in memory at start.

T (Ed25519) signs the transcript records; S (P-256) is the TLS serving key whose leaf the boot
key signs. Both reach sandboxd only through ``LoadCredential=`` from the root-only staging
directory, which the agent removes after ``READY=1``; the agent then drops its references (best
effort: Python cannot zeroize).

R (X25519) is the key-release key of a runner TD, generated only in
role ``runner``: its public half enters the session (``keys.key_release_x25519``) and its private
half reaches sandboxd the same way as T and S (``release.key``), never the container. No other
role generates it.

A shared member's claim generates memberd's two keys the same way (``generate_member``): the
ledger key L (Ed25519), which signs every member record and whose public half the member session
names, and memberd's serving key (P-256), whose leaf the boot key signs.
Both reach memberd only through its ``LoadCredential=`` staging directory.

**The boot key's check, once per key.** ``load_boot_key`` reads the boot key file at every load
(each signing's ``SessionSigner``) and parses it. OpenSSL's RSA key check (``RSA_check_key``: p
and q prime, n = pq, d, the CRT values) runs on the first load of a key's bytes in this process;
a later load of the same bytes, which gives the same key, skips that repeated check. The image's
boot key is RSA-4096 (``setup-tls-certs.sh``), whose check took 185 ms on a Zen 4 core, against
under 0.1 ms for the parse. The bytes that passed are remembered only by an HMAC-SHA-256 under a
key made at random in this process (``_CHECK_KEY``), never by the key or a plain digest of it;
any other bytes are checked again. The loaded key's lifetime is the caller's: each signer drops
it once its session is signed, and nothing here holds a key.
"""

from __future__ import annotations

import hashlib
import hmac
import os
from dataclasses import dataclass

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, x25519

# The key of the marks of checked boot-key bytes: made at random in this process, never written.
_CHECK_KEY = os.urandom(32)
# The mark of the boot-key bytes OpenSSL's key check passed, by the file they were read from.
_CHECKED: dict[str, bytes] = {}


@dataclass
class SandboxKeys:
    transcript: ed25519.Ed25519PrivateKey
    serving: ec.EllipticCurvePrivateKey


@dataclass
class MemberKeys:
    ledger: ed25519.Ed25519PrivateKey
    serving: ec.EllipticCurvePrivateKey


def generate_member() -> MemberKeys:
    """L and memberd's serving key, for one claim."""
    return MemberKeys(
        ledger=ed25519.Ed25519PrivateKey.generate(),
        serving=ec.generate_private_key(ec.SECP256R1()),
    )


def generate() -> SandboxKeys:
    return SandboxKeys(
        transcript=ed25519.Ed25519PrivateKey.generate(),
        serving=ec.generate_private_key(ec.SECP256R1()),
    )


def generate_release() -> x25519.X25519PrivateKey:
    """R, for a runner TD only (the caller decides by role)."""
    return x25519.X25519PrivateKey.generate()


def release_public_hex(key: x25519.X25519PrivateKey) -> str:
    """The session's ``keys.key_release_x25519``: the raw public key as lowercase hex."""
    return (
        key.public_key()
        .public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        .hex()
    )


def private_pem(key) -> bytes:
    return key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )


def load_boot_key(path) -> object:
    """The TD's boot key (held by the agent; never staged for sandboxd), read from ``path`` at
    every call. OpenSSL's key check runs on the first load of the file's bytes and on any bytes
    other than the last that passed it (the module docstring, "The boot key's check, once per
    key"); ValueError when the key does not parse or fails the check, and then nothing is
    remembered."""
    with open(path, "rb") as handle:
        data = handle.read()
    mark = hmac.new(_CHECK_KEY, data, hashlib.sha256).digest()
    where = str(path)
    checked = _CHECKED.get(where)
    if checked is not None and hmac.compare_digest(checked, mark):
        return _load_checked_before(data)
    key = _load_with_check(data)
    _CHECKED[where] = mark
    return key


def _load_with_check(data: bytes) -> object:
    """The PEM key with OpenSSL's key check (an RSA key's ``RSA_check_key``)."""
    return serialization.load_pem_private_key(data, password=None)


def _load_checked_before(data: bytes) -> object:
    """The PEM key whose very bytes passed ``_load_with_check`` in this process: the same key,
    without running its check again."""
    return serialization.load_pem_private_key(
        data, password=None, unsafe_skip_rsa_key_validation=True
    )
