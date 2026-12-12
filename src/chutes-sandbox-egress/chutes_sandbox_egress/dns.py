"""DNS wire format for the TD resolver: a hand-written, length-bounded parser of one
query and builders for the three answers the resolver gives.

* A for an allowed, non-platform name: that name's synthetic ``198.18.0.0/15`` address;
* AAAA and every other type for an allowed name: NOERROR with no data (not counted);
* any refused name, for every type: REFUSED (counted once per query by the caller).

A malformed query raises ``DnsError`` (the caller answers FORMERR when it can, else drops).
Compression pointers are refused in a query's question. Names are lower-cased ASCII.
"""

from __future__ import annotations

import ipaddress
import struct
from dataclasses import dataclass

MAX_MESSAGE = 4096
MAX_NAME = 255
TYPE_A = 1
TYPE_AAAA = 28
CLASS_IN = 1
RCODE_NOERROR = 0
RCODE_FORMERR = 1
RCODE_REFUSED = 5
TTL = 60


class DnsError(ValueError):
    """A query this parser refuses (malformed, oversized, or not a standard query)."""


@dataclass(frozen=True)
class Query:
    id: int
    flags: int
    name: str
    qtype: int
    qclass: int
    question: bytes  # the question section as received (re-emitted in answers)


def parse_query(message: bytes) -> Query:
    if (
        not isinstance(message, (bytes, bytearray))
        or not 12 <= len(message) <= MAX_MESSAGE
    ):
        raise DnsError("message length")
    ident, flags, qdcount, ancount, nscount, _arcount = struct.unpack_from(
        "!6H", message, 0
    )
    if flags & 0x8000:
        raise DnsError("a response, not a query")
    if (flags >> 11) & 0xF != 0:
        raise DnsError("not a standard query")
    if qdcount != 1 or ancount != 0 or nscount != 0:
        raise DnsError("exactly one question")
    offset = 12
    labels = []
    total = 0
    while True:
        if offset >= len(message):
            raise DnsError("truncated name")
        length = message[offset]
        if length & 0xC0:
            raise DnsError("compression or extended label in a question")
        offset += 1
        if length == 0:
            break
        if offset + length > len(message):
            raise DnsError("truncated label")
        label = bytes(message[offset : offset + length])
        offset += length
        total += length + 1
        if total > MAX_NAME:
            raise DnsError("name too long")
        try:
            text = label.decode("ascii")
        except UnicodeDecodeError as exc:
            raise DnsError("non-ASCII label") from exc
        if not text.isprintable() or "." in text or " " in text:
            raise DnsError("label characters")
        labels.append(text.lower())
    if offset + 4 > len(message):
        raise DnsError("truncated question")
    qtype, qclass = struct.unpack_from("!2H", message, offset)
    question = bytes(message[12 : offset + 4])
    return Query(ident, flags, ".".join(labels), qtype, qclass, question)


def _header(query: Query, rcode: int, ancount: int) -> bytes:
    rd = query.flags & 0x0100
    flags = 0x8000 | rd | 0x0080 | (rcode & 0xF)  # QR, RD copied, RA, RCODE
    return struct.pack("!6H", query.id, flags, 1, ancount, 0, 0)


def answer_a(query: Query, address: str) -> bytes:
    rdata = ipaddress.IPv4Address(address).packed
    record = struct.pack("!HHHIH", 0xC00C, TYPE_A, CLASS_IN, TTL, 4) + rdata
    return _header(query, RCODE_NOERROR, 1) + query.question + record


def answer_empty(query: Query) -> bytes:
    return _header(query, RCODE_NOERROR, 0) + query.question


def answer_refused(query: Query) -> bytes:
    return _header(query, RCODE_REFUSED, 0) + query.question


def formerr(message: bytes) -> bytes | None:
    """A FORMERR answer for a message with at least a header, else None (dropped)."""
    if len(message) < 12:
        return None
    ident, flags = struct.unpack_from("!2H", message, 0)
    if flags & 0x8000:
        return None
    return struct.pack(
        "!6H", ident, 0x8000 | (flags & 0x0100) | 0x0080 | RCODE_FORMERR, 0, 0, 0, 0
    )


def build_query(name: str, qtype: int = TYPE_A, ident: int = 0) -> bytes:
    """A standard recursive query (the DoT client's and the tests')."""
    labels = b""
    for label in name.rstrip(".").split("."):
        encoded = label.encode("ascii")
        if not 0 < len(encoded) < 64:
            raise DnsError("label length")
        labels += bytes([len(encoded)]) + encoded
    return (
        struct.pack("!6H", ident, 0x0100, 1, 0, 0, 0)
        + labels
        + b"\x00"
        + struct.pack("!2H", qtype, CLASS_IN)
    )


def _skip_name(message: bytes, offset: int) -> int:
    """Skip an encoded name (compression allowed in responses); returns the next offset."""
    jumps = 0
    while True:
        if offset >= len(message):
            raise DnsError("truncated name")
        length = message[offset]
        if length & 0xC0 == 0xC0:
            if offset + 2 > len(message):
                raise DnsError("truncated pointer")
            jumps += 1
            if jumps > 64:
                raise DnsError("pointer loop")
            return offset + 2
        if length & 0xC0:
            raise DnsError("extended label")
        offset += 1 + length
        if length == 0:
            return offset


def parse_a_answers(message: bytes, ident: int) -> list[str]:
    """The IPv4 addresses of a resolver's answer to our query ``ident`` (DoT responses)."""
    if not 12 <= len(message) <= 65535:
        raise DnsError("response length")
    rid, flags, qdcount, ancount, _ns, _ar = struct.unpack_from("!6H", message, 0)
    if rid != ident or not flags & 0x8000:
        raise DnsError("not the answer to this query")
    rcode = flags & 0xF
    if rcode != RCODE_NOERROR:
        raise DnsError(f"rcode {rcode}")
    if qdcount > 4 or ancount > 64:
        raise DnsError("too many records")
    offset = 12
    for _ in range(qdcount):
        offset = _skip_name(message, offset) + 4
        if offset > len(message):
            raise DnsError("truncated question")
    addresses = []
    for _ in range(ancount):
        offset = _skip_name(message, offset)
        if offset + 10 > len(message):
            raise DnsError("truncated record")
        rtype, rclass, _ttl, rdlength = struct.unpack_from("!HHIH", message, offset)
        offset += 10
        if offset + rdlength > len(message):
            raise DnsError("truncated rdata")
        if rtype == TYPE_A and rclass == CLASS_IN:
            if rdlength != 4:
                raise DnsError("A rdata length")
            addresses.append(str(ipaddress.IPv4Address(message[offset : offset + 4])))
        offset += rdlength
    return addresses
