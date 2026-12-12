"""Seeded mutation tests of each hand-written parser in place of fuzzing (fixed seeds, 20 000 cases
each): every input either parses or raises the parser's own error type, in bounded time. A parser
error denies, never admits."""

from __future__ import annotations

import random
import struct
import time

import pytest
from chutes_sandbox_egress import dns, peek

from .test_broker import client_hello

CASES = 20_000
TIME_BOUND_SECONDS = 30


def _mutate(rng: random.Random, data: bytes) -> bytes:
    data = bytearray(data)
    for _ in range(rng.randint(1, 4)):
        choice = rng.randrange(7)
        if choice == 0 and data:
            data[rng.randrange(len(data))] = rng.randrange(256)
        elif choice == 1 and data:
            del data[rng.randrange(len(data)) :]
        elif choice == 2:
            position = rng.randrange(len(data) + 1)
            data[position:position] = bytes(
                rng.randrange(256) for _ in range(rng.randint(1, 8))
            )
        elif choice == 3 and len(data) >= 2:
            position = rng.randrange(len(data) - 1)
            data[position : position + 2] = struct.pack(
                "!H", rng.choice((0, 1, 0xFFFF, 0x3FFF, rng.randrange(65536)))
            )
        elif choice == 4 and data:
            position = rng.randrange(len(data))
            data[position] = rng.choice((0x00, 0x3F, 0x40, 0xC0, 0xFF))
        elif choice == 5 and data:
            start = rng.randrange(len(data))
            data += data[start : start + rng.randint(1, 64)]
        elif choice == 6:
            data = bytearray(
                bytes(rng.randrange(256) for _ in range(rng.randint(0, 64)))
            )
    return bytes(data)


def _run(parser, seeds, error, seed):
    rng = random.Random(seed)
    started = time.monotonic()
    outcomes = {"parsed": 0, "refused": 0}
    for index in range(CASES):
        sample = _mutate(rng, seeds[index % len(seeds)])
        try:
            parser(sample)
            outcomes["parsed"] += 1
        except error:
            outcomes["refused"] += 1
    elapsed = time.monotonic() - started
    assert elapsed < TIME_BOUND_SECONDS, elapsed
    assert outcomes["refused"] > 0
    return outcomes


def _answer(name: str, addresses: list[str], ident: int = 5) -> bytes:
    query = dns.build_query(name, ident=ident)
    header = struct.pack("!6H", ident, 0x8180, 1, len(addresses), 0, 0)
    answers = b""
    for address in addresses:
        answers += struct.pack("!HHHIH", 0xC00C, 1, 1, 60, 4) + bytes(
            int(part) for part in address.split(".")
        )
    return header + query[12:] + answers


@pytest.mark.parametrize("seed", [1, 2])
def test_dns_query_parser(seed):
    seeds = [
        dns.build_query(name, qtype)
        for name, qtype in (("pypi.org", 1), ("a.b.example.com", 28), ("x.io", 65))
    ]
    _run(dns.parse_query, seeds, dns.DnsError, seed)


@pytest.mark.parametrize("seed", [3, 4])
def test_dot_response_parser(seed):
    seeds = [
        _answer("pypi.org", ["151.101.0.223", "151.101.64.223"]),
        _answer("x.io", []),
    ]
    _run(lambda data: dns.parse_a_answers(data, 5), seeds, dns.DnsError, seed)


@pytest.mark.parametrize("seed", [5, 6])
def test_clienthello_parser(seed):
    seeds = [client_hello("pypi.org"), client_hello("a.very.long.name.example.com")]
    _run(peek.authority, seeds, peek.PeekError, seed)


@pytest.mark.parametrize("seed", [7, 8])
def test_http_head_parser(seed):
    seeds = [
        b"GET /simple/ HTTP/1.1\r\nHost: pypi.org\r\nAccept: */*\r\n\r\n",
        b"POST /x HTTP/1.0\r\nhost: example.com:8443\r\nContent-Length: 0\r\n\r\n",
    ]
    _run(peek.authority, seeds, peek.PeekError, seed)


def test_the_unmutated_seeds_parse():
    assert peek.authority(client_hello("pypi.org")) == ("sni", "pypi.org")
    assert peek.authority(b"GET / HTTP/1.1\r\nHost: PyPI.org:443\r\n\r\n") == (
        "host",
        "pypi.org",
    )
    assert peek.authority(b"GET / HTTP/1.1\r\nHost: pypi.org\r\n") is None
    assert dns.parse_a_answers(_answer("pypi.org", ["1.2.3.4"]), 5) == ["1.2.3.4"]
    query = dns.parse_query(dns.build_query("PyPI.org", 28, ident=3))
    assert (query.name, query.qtype, query.id) == ("pypi.org", 28, 3)
    with pytest.raises(peek.PeekError):
        peek.authority(b"SSH-2.0-OpenSSH\r\n")
    with pytest.raises(peek.PeekError):
        peek.authority(b"GET / HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n")
