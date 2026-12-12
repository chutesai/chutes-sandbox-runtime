"""The sandbox network namespace and its nftables table.

Netns ``sbx-<id>`` holds only ``lo``; IPv6 is enabled on ``lo`` alone (below); the AnyIP route
``local 0.0.0.0/0 dev lo`` makes every IPv4 destination local, and the ``inet sbx_egress``
table sends DNS (TCP or UDP port 53, any address) to the TD resolver on ``127.0.0.53:53`` and any
other TCP to the broker on ``127.0.0.1:15001``; other UDP is rejected and everything else
dropped; ``127.0.0.0/8`` and ``::1`` stay container-local. ``net.ipv4.ip_unprivileged_port_start
= 0`` (the netns belongs to the init user namespace, so the uid-mapped container's
``CAP_NET_BIND_SERVICE`` does not apply to it). The full read-back (the links and lo's addresses,
the routes, the ruleset and the four sysctls) must equal the expected state, else
``namespace_failed`` or ``readback_mismatch``.

**IPv6 loopback**: as Docker's
default gives a container, ``lo`` carries ``::1/128`` and the constant ``/etc/hosts`` names it
(``::1 localhost ip6-localhost ip6-loopback``), so a workload can bind and connect on ``[::1]``
(DeepSWE's eicrud needs it). There is no other IPv6: ``net.ipv6.conf.all`` and ``.default`` keep
``disable_ipv6 = 1`` (any interface that appeared would have none) and only ``lo`` is set to 0,
before it comes up, which gives it ``::1``; the read-back requires lo's addresses to be exactly
``127.0.0.1/8`` and ``::1/128`` and every IPv6 route to be lo's ``::1`` (the ``local`` one; some
kernels add a ``main``-table one too, also admitted, and nothing else). With no IPv6 route out, a
connect or send to any other IPv6 address fails ``ENETUNREACH``, as in a Docker container whose
network has no IPv6; the table adds ``ip6 daddr ::1`` beside each ``ip daddr 127.0.0.0/8`` rule
(``return`` in ``nat_out``, ``accept`` in ``filter_out``), and every other IPv6 packet meets
``filter_out``'s policy drop (UDP its reject). A runc workload uses the namespace's kernel stack;
a gVisor workload's hostinet sockets are made in the same namespace, so both runtimes
agree (measured on podman 5.7.0 / runc 1.4.0 and runsc release-20261116.0).

The expected iproute2 and libnftables JSON are measured (nftables 1.1.6, iproute2 6.19.0; the
table loads only with each chain's closing brace on its own line, and nft lists the bare
``reject`` as an ICMPx port-unreachable).

Role ``runner`` only: the namespace loads the measured
``sbx_egress_runner.nft`` instead, the same table with one more ``nat_out`` rule ahead of the
broker DNAT, ``ip daddr <address> tcp dport <port> counter dnat ip to 127.0.0.1:15002``, for the
measured ``api-endpoint.json`` (the relay's socket). Its read-back must equal that table for
that endpoint. Other roles have no such rule. The rule's libnftables JSON was measured with
nftables 1.1.6 in an unprivileged user and network namespace.

``<id>`` is the sandbox's object key, its sandbox id or a prepared
slot's token (``netns_name``); a prepared slot's namespace and table are made before its sandbox
id is known, with the same commands and read-back.

**Entering the namespace.** Every command after ``ip netns add`` runs in the namespace through
``nsenter --net=/run/netns/<name>`` (``in_namespace``), which joins its network namespace
(``setns``) and nothing else. ``ip -n`` and ``ip netns exec`` join it the same way and then copy
the agent's whole mount namespace and remount ``/sys`` for each command, which none of these
commands reads (``ip`` and ``nft`` use netlink, ``sysctl`` the network namespace's
``/proc/sys/net``) and whose cost grows with the member's mount table. The four sysctls are set
in one ``sysctl -w`` and read in one ``sysctl -n``, in ``SYSCTLS``' order, so a read-back runs
five commands and a setup five.
"""

from __future__ import annotations

import copy
import json
import os
from typing import Any

from .errors import NamespaceFailed, ReadbackMismatch
from .host import Host, HostCommandError

TABLE_FILE = "sbx_egress.nft"
RUNNER_TABLE_FILE = "sbx_egress_runner.nft"
TABLE_TEXT = """table inet sbx_egress {
  chain nat_out    { type nat hook output priority -100; policy accept;
    ip daddr 127.0.0.0/8 return
    ip6 daddr ::1 return
    meta l4proto { tcp, udp } th dport 53 counter dnat ip to 127.0.0.53:53
    meta l4proto tcp counter dnat ip to 127.0.0.1:15001
  }
  chain filter_out { type filter hook output priority 0; policy drop;
    ct state established,related accept
    ip daddr 127.0.0.0/8 accept
    ip6 daddr ::1 accept
    meta l4proto udp counter reject
    counter drop
  }
}
"""
RESOLVER = ("127.0.0.53", 53)
BROKER = ("127.0.0.1", 15001)
RELAY = ("127.0.0.1", 15002)
_BROKER_RULE = "    meta l4proto tcp counter dnat ip to 127.0.0.1:15001\n"
SYNTHETIC_RANGE = "198.18.0.0/15"
# In this order (one ``sysctl -w``): ``all`` (which writes every interface's value) and ``default``
# off, then ``lo`` on (IPv6 loopback only).
SYSCTLS = {
    "net.ipv6.conf.all.disable_ipv6": "1",
    "net.ipv6.conf.default.disable_ipv6": "1",
    "net.ipv6.conf.lo.disable_ipv6": "0",
    "net.ipv4.ip_unprivileged_port_start": "0",
}
# iproute2's NETNS_RUN_DIR: ``ip netns add <name>`` binds the namespace at <dir>/<name>.
NETNS_RUN_DIR = "/run/netns"
# (type, dst, table) of every IPv4 route the namespace may hold.
EXPECTED_ROUTES = {
    ("local", "127.0.0.0/8", "local"),
    ("local", "127.0.0.1", "local"),
    ("broadcast", "127.255.255.255", "local"),
    ("local", "0.0.0.0/0", "local"),
}
# lo's addresses, exactly ((family, local, prefixlen, scope), ``ip -j addr``), and its IPv6
# routes: the ``local`` route of ``::1`` always; a ``main``-table route of ``::1`` on lo is admitted
# too (some kernels add one); every IPv6 route is on lo.
LOOPBACK_ADDRESSES = {
    ("inet", "127.0.0.1", 8, "host"),
    ("inet6", "::1", 128, "host"),
}
EXPECTED_ROUTES6 = {("local", "::1", "local")}
ADMITTED_ROUTES6 = EXPECTED_ROUTES6 | {("unicast", "::1", "main")}
_COUNTER = {"counter": {"packets": 0, "bytes": 0}}
_LOOPBACK = {
    "match": {
        "op": "==",
        "left": {"payload": {"protocol": "ip", "field": "daddr"}},
        "right": {"prefix": {"addr": "127.0.0.0", "len": 8}},
    }
}
# ``ip6 daddr ::1`` (measured with nftables 1.1.6)
_LOOPBACK6 = {
    "match": {
        "op": "==",
        "left": {"payload": {"protocol": "ip6", "field": "daddr"}},
        "right": "::1",
    }
}


def _l4(value: Any) -> dict:
    return {"match": {"op": "==", "left": {"meta": {"key": "l4proto"}}, "right": value}}


# The libnftables JSON of TABLE_TEXT, handles dropped and counters zeroed.
EXPECTED_RULESET = [
    {"table": {"family": "inet", "name": "sbx_egress"}},
    {
        "chain": {
            "family": "inet",
            "table": "sbx_egress",
            "name": "nat_out",
            "type": "nat",
            "hook": "output",
            "prio": -100,
            "policy": "accept",
        }
    },
    {
        "chain": {
            "family": "inet",
            "table": "sbx_egress",
            "name": "filter_out",
            "type": "filter",
            "hook": "output",
            "prio": 0,
            "policy": "drop",
        }
    },
    {
        "rule": {
            "family": "inet",
            "table": "sbx_egress",
            "chain": "nat_out",
            "expr": [_LOOPBACK, {"return": None}],
        }
    },
    {
        "rule": {
            "family": "inet",
            "table": "sbx_egress",
            "chain": "nat_out",
            "expr": [_LOOPBACK6, {"return": None}],
        }
    },
    {
        "rule": {
            "family": "inet",
            "table": "sbx_egress",
            "chain": "nat_out",
            "expr": [
                _l4({"set": ["tcp", "udp"]}),
                {
                    "match": {
                        "op": "==",
                        "left": {"payload": {"protocol": "th", "field": "dport"}},
                        "right": 53,
                    }
                },
                _COUNTER,
                {"dnat": {"family": "ip", "addr": RESOLVER[0], "port": RESOLVER[1]}},
            ],
        }
    },
    {
        "rule": {
            "family": "inet",
            "table": "sbx_egress",
            "chain": "nat_out",
            "expr": [
                _l4("tcp"),
                _COUNTER,
                {"dnat": {"family": "ip", "addr": BROKER[0], "port": BROKER[1]}},
            ],
        }
    },
    {
        "rule": {
            "family": "inet",
            "table": "sbx_egress",
            "chain": "filter_out",
            "expr": [
                {
                    "match": {
                        "op": "in",
                        "left": {"ct": {"key": "state"}},
                        "right": ["established", "related"],
                    }
                },
                {"accept": None},
            ],
        }
    },
    {
        "rule": {
            "family": "inet",
            "table": "sbx_egress",
            "chain": "filter_out",
            "expr": [_LOOPBACK, {"accept": None}],
        }
    },
    {
        "rule": {
            "family": "inet",
            "table": "sbx_egress",
            "chain": "filter_out",
            "expr": [_LOOPBACK6, {"accept": None}],
        }
    },
    {
        "rule": {
            "family": "inet",
            "table": "sbx_egress",
            "chain": "filter_out",
            "expr": [
                _l4("udp"),
                _COUNTER,
                {"reject": {"type": "icmpx", "expr": "port-unreachable"}},
            ],
        }
    },
    {
        "rule": {
            "family": "inet",
            "table": "sbx_egress",
            "chain": "filter_out",
            "expr": [_COUNTER, {"drop": None}],
        }
    },
]


def runner_table_text(api_endpoint: Any) -> str:
    """The runner table: ``TABLE_TEXT`` with the API rule just ahead of the broker DNAT."""
    rule = (
        f"    ip daddr {api_endpoint['address']} tcp dport {api_endpoint['port']} "
        f"counter dnat ip to {RELAY[0]}:{RELAY[1]}\n"
    )
    assert TABLE_TEXT.count(_BROKER_RULE) == 1
    return TABLE_TEXT.replace(_BROKER_RULE, rule + _BROKER_RULE)


def expected_ruleset(api_endpoint: Any = None) -> list:
    """``EXPECTED_RULESET``, or for a runner TD the same with the API rule before the broker's."""
    if api_endpoint is None:
        return EXPECTED_RULESET
    rule = {
        "rule": {
            "family": "inet",
            "table": "sbx_egress",
            "chain": "nat_out",
            "expr": [
                {
                    "match": {
                        "op": "==",
                        "left": {"payload": {"protocol": "ip", "field": "daddr"}},
                        "right": api_endpoint["address"],
                    }
                },
                {
                    "match": {
                        "op": "==",
                        "left": {"payload": {"protocol": "tcp", "field": "dport"}},
                        "right": api_endpoint["port"],
                    }
                },
                _COUNTER,
                {"dnat": {"family": "ip", "addr": RELAY[0], "port": RELAY[1]}},
            ],
        }
    }
    broker_dnat = {"dnat": {"family": "ip", "addr": BROKER[0], "port": BROKER[1]}}
    broker = next(
        index
        for index, item in enumerate(EXPECTED_RULESET)
        if broker_dnat in item.get("rule", {}).get("expr", [])
    )
    return [*EXPECTED_RULESET[:broker], rule, *EXPECTED_RULESET[broker:]]


def netns_name(key: str) -> str:
    """The sandbox's network namespace, ``sbx-<key>``, by its object key
    (``chutes_sandboxd.objects``): the sandbox id, or a prepared slot's token. Every function
    here takes that key where it says ``sandbox_id``."""
    return f"sbx-{key}"


def netns_inode(key: str, *, netns_dir: str = NETNS_RUN_DIR) -> int | None:
    """The inode of the sandbox's network namespace (the file ``ip netns add`` binds at
    ``<netns_dir>/sbx-<key>``), or None when it cannot be read. A gVisor slot's begin
    probe compares it with the Sentry's ``/proc/<pid>/ns/net``, which proves hostinet's sockets
    are made in the fenced namespace."""
    try:
        return os.stat(f"{netns_dir}/{netns_name(key)}").st_ino
    except OSError:
        return None


def process_netns_inode(pid: int, *, proc_root: str = "/proc") -> int | None:
    """The inode of a host process's network namespace (``/proc/<pid>/ns/net``), or None."""
    try:
        return os.stat(f"{proc_root}/{pid}/ns/net").st_ino
    except OSError:
        return None


def in_namespace(name: str, *argv: str) -> list[str]:
    """``argv`` run in the network namespace ``name`` (the module docstring, "Entering the
    namespace"): ``nsenter --net=/run/netns/<name> -- argv``, the file ``ip netns add`` binds.
    """
    return ["nsenter", f"--net={NETNS_RUN_DIR}/{name}", "--", *argv]


def setup_commands(sandbox_id: str, table_path: str) -> list[list[str]]:
    """The namespace's commands, in order: IPv6 is disabled everywhere but on ``lo`` (and the port
    floor set) before ``lo`` comes up, which gives it ``::1``."""
    name = netns_name(sandbox_id)
    return [
        ["ip", "netns", "add", name],
        in_namespace(
            name,
            "sysctl",
            "-q",
            "-w",
            *(f"{key}={value}" for key, value in SYSCTLS.items()),
        ),
        in_namespace(name, "ip", "link", "set", "lo", "up"),
        in_namespace(
            name,
            "ip",
            "route",
            "add",
            "local",
            "0.0.0.0/0",
            "dev",
            "lo",
            "table",
            "local",
        ),
        in_namespace(name, "nft", "-f", table_path),
    ]


async def create_namespace(
    host: Host, sandbox_id: str, *, api_endpoint: Any = None
) -> dict:
    """``api_endpoint`` (the measured one) is given exactly for role ``runner``."""
    table = TABLE_FILE if api_endpoint is None else RUNNER_TABLE_FILE
    table_path = str(host.paths.etc_sandbox / table)
    try:
        for argv in setup_commands(sandbox_id, table_path):
            await host.check(argv, " ".join(argv[:4]))
    except HostCommandError as exc:
        raise NamespaceFailed(str(exc)) from exc
    return await readback_namespace(host, sandbox_id, api_endpoint=api_endpoint)


def normalise_ruleset(document: Any) -> list:
    """libnftables JSON without metainfo and handles, with every counter zeroed."""
    items = []
    for item in (document or {}).get("nftables", []):
        if "metainfo" in item:
            continue
        item = copy.deepcopy(item)
        for value in item.values():
            if isinstance(value, dict):
                value.pop("handle", None)
                for expression in value.get("expr", []) or []:
                    if isinstance(expression, dict) and "counter" in expression:
                        expression["counter"] = {"packets": 0, "bytes": 0}
        items.append(item)
    return items


def counters(document: Any) -> dict:
    """``udp_drops`` (the filter_out reject counter) and ``icmp_drops`` (its final drop)."""
    result = {"udp_drops": None, "icmp_drops": None}
    for item in (document or {}).get("nftables", []):
        rule = item.get("rule")
        if not rule or rule.get("chain") != "filter_out":
            continue
        expressions = rule.get("expr", [])
        packets = next(
            (e["counter"].get("packets") for e in expressions if "counter" in e), None
        )
        if any("reject" in e for e in expressions):
            result["udp_drops"] = packets
        elif any("drop" in e for e in expressions):
            result["icmp_drops"] = packets
    return result


def _route_key(route: dict) -> tuple:
    dst = route.get("dst")
    if dst == "default":
        dst = "0.0.0.0/0"
    return (route.get("type", "unicast"), dst, route.get("table", "main"))


async def readback_namespace(
    host: Host, sandbox_id: str, *, api_endpoint: Any = None
) -> dict:
    name = netns_name(sandbox_id)
    try:
        # the links with their addresses (``addr`` lists each link as ``link`` does,
        # with its addresses; one command)
        links = json.loads(
            await host.check(in_namespace(name, "ip", "-j", "addr", "show"), "links")
        )
        routes4 = json.loads(
            await host.check(
                in_namespace(name, "ip", "-4", "-j", "route", "show", "table", "all"),
                "r4",
            )
        )
        routes6 = json.loads(
            await host.check(
                in_namespace(name, "ip", "-6", "-j", "route", "show", "table", "all"),
                "r6",
            )
            or "[]"
        )
        ruleset = json.loads(
            await host.check(in_namespace(name, "nft", "-j", "list", "ruleset"), "nft")
        )
        # one value per line, in the order the keys are given
        values = (
            await host.check(in_namespace(name, "sysctl", "-n", *SYSCTLS), "sysctls")
        ).splitlines()
    except (HostCommandError, ValueError) as exc:
        raise NamespaceFailed(f"namespace read-back failed: {exc}") from exc
    if len(values) != len(SYSCTLS):
        raise ReadbackMismatch(
            f"the namespace sysctls read back as {len(values)} values for {len(SYSCTLS)} keys"
        )
    sysctls = {key: value.strip() for key, value in zip(SYSCTLS, values)}
    names = [link.get("ifname") for link in links]
    if names != ["lo"] or "UP" not in links[0].get("flags", []):
        raise ReadbackMismatch(f"the namespace holds links {names}")
    observed_routes = {_route_key(route) for route in routes4}
    if observed_routes != EXPECTED_ROUTES or len(routes4) != len(EXPECTED_ROUTES):
        raise ReadbackMismatch(f"the namespace routes are {sorted(observed_routes)}")
    addresses = [
        (
            item.get("family"),
            item.get("local"),
            item.get("prefixlen"),
            item.get("scope"),
        )
        for item in links[0].get("addr_info") or []
    ]
    if set(addresses) != LOOPBACK_ADDRESSES or len(addresses) != len(
        LOOPBACK_ADDRESSES
    ):
        raise ReadbackMismatch(f"lo holds the addresses {sorted(map(str, addresses))}")
    observed6 = [_route_key(route) for route in routes6]
    if (
        any(route.get("dev") != "lo" for route in routes6)
        or len(set(observed6)) != len(observed6)
        or not EXPECTED_ROUTES6 <= set(observed6) <= ADMITTED_ROUTES6
    ):
        raise ReadbackMismatch(
            f"the namespace IPv6 routes are {sorted(map(str, observed6))}"
        )
    if normalise_ruleset(ruleset) != expected_ruleset(api_endpoint):
        raise ReadbackMismatch("the namespace ruleset is not the sbx_egress table")
    if sysctls != SYSCTLS:
        raise ReadbackMismatch(f"the namespace sysctls are {sysctls}")
    return {"netns": name, "routes": sorted(observed_routes), "sysctls": sysctls}


async def remove_namespace(host: Host, sandbox_id: str) -> None:
    await host.run(["ip", "netns", "delete", netns_name(sandbox_id)], 30)


async def read_counters(host: Host, sandbox_id: str) -> dict:
    name = netns_name(sandbox_id)
    result = await host.run(
        in_namespace(name, "nft", "-j", "list", "table", "inet", "sbx_egress"), 10
    )
    if result.rc != 0:
        return {"udp_drops": None, "icmp_drops": None}
    try:
        return counters(json.loads(result.stdout))
    except ValueError:
        return {"udp_drops": None, "icmp_drops": None}
