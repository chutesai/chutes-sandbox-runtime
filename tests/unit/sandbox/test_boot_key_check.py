"""The boot key's OpenSSL check runs on a key's first load in the agent's process, and on any other
bytes; every load still reads the file (``keys.load_boot_key``, the module docstring's "The boot
key's check, once per key"). Function-based tests.
"""

from __future__ import annotations

import hashlib
import hmac

import pytest
from chutes_sandbox import keys, start
from chutes_sandbox.errors import SessionFailed
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa

from .fakes import FakeTD, boot_material


def _pem(key) -> bytes:
    return key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )


def _inconsistent_rsa_pem() -> bytes:
    """An RSA key whose private exponent is not the inverse of e (its CRT values are right, so
    it still signs): OpenSSL's key check refuses it."""
    numbers = rsa.generate_private_key(
        public_exponent=65537, key_size=2048
    ).private_numbers()
    bad = rsa.RSAPrivateNumbers(
        p=numbers.p,
        q=numbers.q,
        d=numbers.d + 2,
        dmp1=numbers.dmp1,
        dmq1=numbers.dmq1,
        iqmp=numbers.iqmp,
        public_numbers=numbers.public_numbers,
    ).private_key(unsafe_skip_rsa_key_validation=True)
    return _pem(bad)


@pytest.fixture
def checks(monkeypatch):
    """Each PEM load's ``unsafe_skip_rsa_key_validation`` (False: OpenSSL's check ran), with a
    fresh record of checked keys."""
    monkeypatch.setattr(keys, "_CHECKED", {})
    seen: list[bool] = []
    real = serialization.load_pem_private_key

    def load(data, password=None, *args, **kwargs):
        seen.append(bool(kwargs.get("unsafe_skip_rsa_key_validation")))
        return real(data, password, *args, **kwargs)

    monkeypatch.setattr(serialization, "load_pem_private_key", load)
    return seen


def test_a_boot_key_is_checked_on_its_first_load_only(tmp_path, checks):
    key, _cert = boot_material("rsa")
    path = tmp_path / "server.key"
    path.write_bytes(_pem(key))
    first = keys.load_boot_key(path)
    second = keys.load_boot_key(path)
    third = keys.load_boot_key(path)
    assert checks == [False, True, True]
    assert (
        first.private_numbers()
        == second.private_numbers()
        == third.private_numbers()
        == key.private_numbers()
    )
    message = b"session"
    signature = third.sign(message, padding.PKCS1v15(), hashes.SHA256())
    key.public_key().verify(signature, message, padding.PKCS1v15(), hashes.SHA256())


def test_other_bytes_at_the_path_are_checked_and_only_the_last_passed_is_remembered(
    tmp_path, checks
):
    path = tmp_path / "server.key"
    first = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    other = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    path.write_bytes(_pem(first))
    keys.load_boot_key(path)
    path.write_bytes(_pem(other))
    loaded = keys.load_boot_key(path)
    assert loaded.private_numbers() == other.private_numbers()
    path.write_bytes(_pem(first))
    loaded = keys.load_boot_key(path)
    assert loaded.private_numbers() == first.private_numbers()
    assert checks == [False, False, False]
    keys.load_boot_key(path)
    assert checks == [False, False, False, True]


def test_a_key_that_fails_the_check_is_refused_at_every_load(tmp_path, checks):
    good, _cert = boot_material("rsa")
    path = tmp_path / "server.key"
    path.write_bytes(_pem(good))
    keys.load_boot_key(path)
    path.write_bytes(_inconsistent_rsa_pem())
    for _attempt in range(2):
        with pytest.raises(ValueError):
            keys.load_boot_key(path)
    # a refused key is never remembered: the good key's bytes are still the checked ones
    path.write_bytes(_pem(good))
    keys.load_boot_key(path)
    assert checks == [False, False, False, True]
    fresh = tmp_path / "fresh.key"
    fresh.write_bytes(_inconsistent_rsa_pem())
    for _attempt in range(2):
        with pytest.raises(ValueError):
            keys.load_boot_key(fresh)
    assert str(fresh) not in keys._CHECKED


def test_only_a_mark_keyed_in_this_process_is_remembered(tmp_path, checks):
    key, _cert = boot_material("rsa")
    data = _pem(key)
    path = tmp_path / "server.key"
    path.write_bytes(data)
    keys.load_boot_key(path)
    mark = keys._CHECKED[str(path)]
    assert mark == hmac.new(keys._CHECK_KEY, data, hashlib.sha256).digest()
    assert mark != hashlib.sha256(data).digest() and data not in mark
    assert len(keys._CHECK_KEY) == 32
    assert list(keys._CHECKED.values()) == [mark]


def test_an_ec_boot_key_loads_the_same_way(tmp_path, checks):
    key = ec.generate_private_key(ec.SECP256R1())
    path = tmp_path / "server.key"
    path.write_bytes(_pem(key))
    first = keys.load_boot_key(path)
    second = keys.load_boot_key(path)
    assert first.private_numbers() == second.private_numbers() == key.private_numbers()
    assert checks == [False, True]


def test_every_signing_reads_the_key_file_and_checks_a_new_key(tmp_path, checks):
    """``start.load_boot`` (each ``SessionSigner``'s) reads the file at every load: a key
    written meanwhile is the one loaded, and checked; an unreadable or refused key is
    ``session_failed``."""
    td = FakeTD(tmp_path)
    _certificate, first = start.load_boot(td.host)
    _certificate, again = start.load_boot(td.host)
    assert first.private_numbers() == again.private_numbers()
    replaced = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    td.host.paths.boot_key.write_bytes(_pem(replaced))
    _certificate, loaded = start.load_boot(td.host)
    assert loaded.private_numbers() == replaced.private_numbers()
    assert checks == [False, True, False]
    td.host.paths.boot_key.write_bytes(_inconsistent_rsa_pem())
    with pytest.raises(SessionFailed):
        start.load_boot(td.host)
    td.host.paths.boot_key.unlink()
    with pytest.raises(SessionFailed):
        start.load_boot(td.host)
