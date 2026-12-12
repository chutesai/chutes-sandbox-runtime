"""The broker's authority peek: the TLS ClientHello SNI or the HTTP/1.x ``Host``, from at
most 16 KiB of the client's first bytes. Hand-written, length-bounded parsers; a parser error
denies (``authority_required``), never admits.

``authority(data)`` returns ``("sni", name)`` or ``("host", name)``; ``None`` when more bytes are
needed; raises ``PeekError`` when the bytes can carry no authority (another protocol, no SNI, a
malformed head). An HTTP request whose target names a host (``CONNECT host:port`` or an
absolute-form ``http://host/...``) must name the same host as its ``Host`` header.

Only the connection's first ClientHello or request head is inspected: later requests on a
kept-alive connection and the ``Host`` inside TLS are not, so an allowed name served by a CDN
that routes on ``Host`` can reach that CDN's other tenants (domain fronting; a stated residual,
``docs/sandbox-class.md``).
"""

from __future__ import annotations

import struct

MAX_PEEK = 16384
_METHODS = (
    b"GET",
    b"POST",
    b"PUT",
    b"HEAD",
    b"DELETE",
    b"OPTIONS",
    b"PATCH",
    b"CONNECT",
    b"TRACE",
)


class PeekError(ValueError):
    pass


def _clienthello_body(data: bytes) -> bytes | None:
    """Concatenate handshake fragments from consecutive TLS records into the ClientHello."""
    fragments = b""
    offset = 0
    while True:
        if len(data) < offset + 5:
            return None
        content_type, major, _minor, length = struct.unpack_from("!BBBH", data, offset)
        if content_type != 22 or major != 3 or not 0 < length <= 16384 + 2048:
            raise PeekError("not a TLS handshake record")
        if len(data) < offset + 5 + length:
            return None
        fragments += data[offset + 5 : offset + 5 + length]
        offset += 5 + length
        if len(fragments) >= 4:
            if fragments[0] != 1:
                raise PeekError("not a ClientHello")
            needed = int.from_bytes(fragments[1:4], "big")
            if needed > MAX_PEEK:
                raise PeekError("ClientHello too large")
            if len(fragments) >= 4 + needed:
                return fragments[4 : 4 + needed]
        if offset >= MAX_PEEK:
            raise PeekError("ClientHello exceeds the peek")


def _take(body: bytes, offset: int, size: int) -> tuple[bytes, int]:
    if size < 0 or offset + size > len(body):
        raise PeekError("truncated ClientHello")
    return body[offset : offset + size], offset + size


def server_name(body: bytes) -> str:
    """The SNI host_name of a ClientHello body (raises PeekError when absent)."""
    offset = 2 + 32  # client_version, random
    raw, offset = _take(body, offset, 1)
    session_length = raw[0]
    if session_length > 32:
        raise PeekError("session id length")
    _, offset = _take(body, offset, session_length)
    raw, offset = _take(body, offset, 2)
    suites = int.from_bytes(raw, "big")
    if suites % 2 or suites == 0:
        raise PeekError("cipher suites length")
    _, offset = _take(body, offset, suites)
    raw, offset = _take(body, offset, 1)
    _, offset = _take(body, offset, raw[0])
    if offset == len(body):
        raise PeekError("no extensions")
    raw, offset = _take(body, offset, 2)
    end = offset + int.from_bytes(raw, "big")
    if end > len(body):
        raise PeekError("extensions length")
    while offset + 4 <= end:
        ext_type, ext_length = struct.unpack_from("!HH", body, offset)
        offset += 4
        ext, offset = _take(body, offset, ext_length)
        if offset > end:
            raise PeekError("extension overruns")
        if ext_type != 0:
            continue
        if len(ext) < 2:
            raise PeekError("server_name list")
        list_end = 2 + int.from_bytes(ext[:2], "big")
        if list_end > len(ext):
            raise PeekError("server_name list length")
        cursor = 2
        while cursor + 3 <= list_end:
            name_type = ext[cursor]
            name_length = int.from_bytes(ext[cursor + 1 : cursor + 3], "big")
            cursor += 3
            if cursor + name_length > list_end:
                raise PeekError("server_name length")
            if name_type == 0:
                try:
                    name = ext[cursor : cursor + name_length].decode("ascii")
                except UnicodeDecodeError as exc:
                    raise PeekError("non-ASCII server name") from exc
                if not name or not name.isprintable():
                    raise PeekError("server name characters")
                return name.lower().rstrip(".")
            cursor += name_length
        raise PeekError("no host_name entry")
    raise PeekError("no server_name extension")


def http_host(data: bytes) -> str | None:
    """The ``Host`` of an HTTP/1.x request head; None until the head is complete."""
    first = data.find(b"\r\n")
    if first >= 0:
        request = data[:first].split(b" ")
        if (
            len(request) != 3
            or request[0] not in _METHODS
            or not request[2].startswith(b"HTTP/1.")
        ):
            raise PeekError("not an HTTP/1.x request")
    elif len(data) > 8 and data.split(b" ", 1)[0] not in _METHODS:
        raise PeekError("not an HTTP/1.x request")
    end = data.find(b"\r\n\r\n")
    if end < 0:
        if len(data) >= MAX_PEEK:
            raise PeekError("HTTP head exceeds the peek")
        return None
    lines = data[:end].split(b"\r\n")
    hosts = []
    for line in lines[1:]:
        name, sep, value = line.partition(b":")
        if not sep or not name or name != name.strip():
            raise PeekError("malformed header")
        if name.lower() == b"host":
            hosts.append(value.strip())
    if len(hosts) != 1:
        raise PeekError("exactly one Host header")
    try:
        host = hosts[0].decode("ascii")
    except UnicodeDecodeError as exc:
        raise PeekError("non-ASCII Host") from exc
    if host.startswith("["):
        raise PeekError("an IP literal Host")
    name = host.rsplit(":", 1)[0] if ":" in host else host
    if not name or not name.isprintable() or " " in name:
        raise PeekError("Host characters")
    name = name.lower().rstrip(".")
    target = _target_host(lines[0].split(b" ")[0], lines[0].split(b" ")[1])
    if target is not None and target != name:
        raise PeekError("the request target names another host than Host")
    return name


def _target_host(method: bytes, target: bytes) -> str | None:
    """The host a CONNECT (authority-form) or absolute-form request target names, else None."""
    if method == b"CONNECT":
        authority = target
    elif target[:7].lower() == b"http://" or target[:8].lower() == b"https://":
        authority = target.split(b"://", 1)[1].split(b"/", 1)[0].split(b"?", 1)[0]
        authority = authority.rsplit(b"@", 1)[-1]
    else:
        return None
    try:
        text = authority.decode("ascii")
    except UnicodeDecodeError as exc:
        raise PeekError("non-ASCII request target") from exc
    if text.startswith("["):
        raise PeekError("an IP literal request target")
    return (text.rsplit(":", 1)[0] if ":" in text else text).lower().rstrip(".")


def authority(data: bytes) -> tuple[str, str] | None:
    if not data:
        return None
    if len(data) > MAX_PEEK:
        data = data[:MAX_PEEK]
    if data[0] == 22:
        body = _clienthello_body(data)
        if body is None:
            if len(data) >= MAX_PEEK:
                raise PeekError("ClientHello exceeds the peek")
            return None
        return ("sni", server_name(body))
    if data[:1].isalpha():
        host = http_host(data)
        return None if host is None else ("host", host)
    raise PeekError("neither TLS nor HTTP/1.x")
