"""``python -m chutes_sandbox_egress <sandbox_id>`` (``chutes-sandbox-egress@<id>.service``).

The socket unit (``NetworkNamespacePath=/run/netns/sbx-<id>``) passes three listening sockets
from the sandbox's namespace: UDP and TCP ``127.0.0.53:53`` and TCP ``127.0.0.1:15001``. The
process itself runs in the TD's root namespace as a dynamic user with no capabilities, so its
upstream DoT and destination connections originate there. It starts fenced, links to sandboxd
and takes phases only from it. It signals ``READY=1`` (``Type=notify``) only after sandboxd has
accepted the link and acknowledged its first health record, so the agent never acks a start
whose egress link is not up.

A runner TD's relay socket unit (started by the agent in role ``runner`` only) passes
a fourth socket, TCP ``127.0.0.1:15002``: the API relay (``relay.py``). Without it no relay
listens; any other socket, or a missing one of the three, refuses the start.

The instance is the sandbox's object key, its sandbox id or a
prepared slot's token (``chutes_sandboxd.objects``), under which its namespace, its socket unit
and sandboxd's link socket are named; anything else refuses the start.

A prepared slot's instance starts with the slot, before any start. It connects to
the link socket its slot's waiting sandboxd bound and signals ``READY=1`` once its ``hello`` and
first ``health`` are written (started, fenced, waiting); it serves nothing until sandboxd, at the
slot's start, accepts the link and acknowledges that health, and that sandboxd answers the agent's
handoff only then, so a start is never acknowledged before its egress link is up. A cold start's
instance signals ``READY=1`` once that health is acknowledged.

The link comes up before the resolver and the broker serve anything, and
every denial is reported over it before it takes effect (``Policy``). sandboxd takes one link per
sandbox life, so an instance systemd restarts is refused at its link and exits before it serves:
no denial is ever made that sandboxd was not told of.

Before it serves, and whenever its DoT lookups have drained, the service gives
freed heap back to the kernel (``release_heap``); its DoT lookups, their TLS buffers and its TCP
resolver's connections are bounded (``dot.Lookups``, ``dot.bound_tls_buffers``,
``resolver.TcpConnections``).
"""

from __future__ import annotations

import asyncio
import ctypes
import json
import logging
import os
import socket
import sys
from pathlib import Path

from chutes_sandbox_common import sandbox_egress_plan as plans
from chutes_sandboxd.objects import egress_socket_path, is_slot_token

from .broker import STREAM_LIMIT, Broker
from .dot import Lookups, bound_tls_buffers, client_context
from .link import SandboxdLink
from .policy import Policy
from .relay import Relay
from .resolver import TCP_READ_SIZE, TcpConnections, UdpResolver, tcp_resolver

ETC = Path("/etc/chutes-sandbox")
RUN_ROOT = Path("/run/chutes-sandbox")
LISTEN_FDS_START = 3
RESOLVER = ("127.0.0.53", 53)
BROKER = ("127.0.0.1", 15001)
RELAY = ("127.0.0.1", 15002)

logger = logging.getLogger("chutes_sandbox_egress")


def activated_sockets(environ=os.environ) -> list[socket.socket]:
    """The sockets systemd passed (sd_listen_fds(3))."""
    if environ.get("LISTEN_PID") not in (None, str(os.getpid())):
        raise RuntimeError("the passed sockets belong to another process")
    count = int(environ.get("LISTEN_FDS", "0"))
    return [socket.socket(fileno=LISTEN_FDS_START + index) for index in range(count)]


def sd_notify(message: str, environ=os.environ) -> None:
    address = environ.get("NOTIFY_SOCKET")
    if not address:
        return
    if address.startswith("@"):
        address = "\0" + address[1:]
    with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as sock:
        sock.connect(address)
        sock.sendall(message.encode())


def release_heap(load=ctypes.CDLL) -> bool:
    """Return freed heap to the kernel (glibc's ``malloc_trim(0)``): once before serving, and
    again whenever the DoT lookups have drained (``dot.Lookups``). The image carries sources only
    (the dm-verity role removes all bytecode before the root is sealed) and the unit sets
    ``PYTHONDONTWRITEBYTECODE``, so each start compiles the shared modules; ``sandbox_session``
    alone is about 15,000 lines, and glibc keeps the compiler's freed memory, about 24 MiB, inside
    the process, as it keeps a burst of lookups' TLS buffers, where the unit's ``MemoryMax`` counts
    them. False when the C library has no ``malloc_trim``.
    """
    try:
        trim = load(None).malloc_trim
    except (OSError, AttributeError):
        return False
    trim.argtypes = [ctypes.c_size_t]
    trim(0)
    return True


def classify(sockets: list[socket.socket]) -> dict:
    """The passed sockets by role: the resolver's two and the broker's, and the relay's only in
    a runner TD. A socket that is none of these, or one passed twice, refuses the start.
    """
    roles = {}
    for sock in sockets:
        address = sock.getsockname()[:2]
        if address == RESOLVER and sock.type == socket.SOCK_DGRAM:
            role = "dns_udp"
        elif address == RESOLVER and sock.type == socket.SOCK_STREAM:
            role = "dns_tcp"
        elif address == BROKER and sock.type == socket.SOCK_STREAM:
            role = "broker"
        elif address == RELAY and sock.type == socket.SOCK_STREAM:
            role = "relay"
        else:
            raise RuntimeError(f"the socket unit passed an unknown socket {address}")
        if role in roles:
            raise RuntimeError(f"the socket unit passed {role} twice")
        roles[role] = sock
    if set(roles) - {"relay"} != {"dns_udp", "dns_tcp", "broker"}:
        raise RuntimeError(f"the socket unit passed {sorted(roles)}")
    return roles


async def serve(key: str) -> int:
    """``key``: the unit's instance, the sandbox's object key."""
    socket_path = egress_socket_path(key, RUN_ROOT)  # ValueError: not an object key
    platform = plans.validate_platform_endpoints(
        json.loads((ETC / "platform-endpoints.json").read_text("utf-8"))
    )
    upstreams = json.loads((ETC / "dns-upstreams.json").read_text("utf-8"))
    context = client_context(ETC / "ca-bundle.pem")
    roles = classify(activated_sockets())
    policy = Policy(platform)
    link = SandboxdLink(socket_path, policy)
    policy.reporter = link

    bound_tls_buffers()  # this process's TLS connections are its DoT attempts
    lookups = Lookups(release=release_heap)  # bounded, each with a deadline

    async def resolve_name(name: str) -> list[str]:
        return await lookups.resolve(name, upstreams, context)

    broker = Broker(policy, link, resolve_name)
    warm = is_slot_token(key)
    release_heap()
    # The link first: an instance sandboxd refuses (a restart) never serves.
    if warm:  # a prepared slot's: READY once waiting on the link (the module docstring)
        await link.start(first_ack_seconds=None, connected=lambda: sd_notify("READY=1"))
    else:
        await link.start()  # raises LinkLost when sandboxd refuses the peer
    loop = asyncio.get_running_loop()
    await loop.create_datagram_endpoint(
        lambda: UdpResolver(policy), sock=roles["dns_udp"]
    )
    tcp_connections = TcpConnections()
    await asyncio.start_server(
        lambda r, w: tcp_resolver(policy, r, w, tcp_connections),
        sock=roles["dns_tcp"],
        limit=TCP_READ_SIZE,
    )
    await asyncio.start_server(broker.handle, sock=roles["broker"], limit=STREAM_LIMIT)
    if "relay" in roles:
        relay = Relay(broker)
        await asyncio.start_server(
            relay.handle, sock=roles["relay"], limit=STREAM_LIMIT
        )
    if not warm:
        sd_notify("READY=1")
    await link.lost.wait()
    logger.error("the sandboxd link is lost: fenced for the sandbox's life")
    return 1


def main(argv: list[str]) -> int:
    logging.basicConfig(level=logging.INFO, stream=sys.stderr)
    if len(argv) != 1:
        print("usage: python -m chutes_sandbox_egress <sandbox_id>", file=sys.stderr)
        return 2
    return asyncio.run(serve(argv[0]))


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
