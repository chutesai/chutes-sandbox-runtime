"""SL-19, the runner socket of a runner TD.

Only a sandboxd whose session is ``chutes.sandbox-session.v3`` with role ``runner``
(``ss.runner_session``) has this link. It holds the key-release key R (``release.key``), opens the
one sealed release ``begin`` carries (``open_release``; at most one per TD life) and serves
the runner container on ``/run/chutes-sandbox/<id>/runner/sandboxd.sock``, bound at
``/run/chutes-runner/sandboxd.sock``.

* **Peer.** ``SO_PEERCRED``: the peer's cgroup is the runner container's (under
  ``/sys/fs/cgroup/chutes-sandboxes/<id>/``, not the ``pull``/``helpers`` leaves) and its uid lies
  in the runner container's host range; anything else is closed unanswered.
* **Framing.** JSON lines, one reply per request line. A line (without its newline) of more than
  262,144 bytes is ``invalid_record`` before any record. A reply is ``{seq, chain_sha256,
  mono_start_ns, mono_end_ns, wall_time}`` for an append (``APPEND_REPLY_KEYS``: the appended
  record's seq and the chain's head, and the timing the sequencer signed in that record, so the
  runner reads the same values J10 re-derives an in-run latency re-run from), the handover
  document for ``{"op":"handover"}``, or ``{error_code, message}``.
* **When.** Lines are answered only once the ``begin`` outcome is recorded: before it they wait;
  after a ``begin`` that did not complete, and after ``runner_exit``, every line is ``closed``.
* **Handover**, once: ``{session, session_sha256, run_spec_sha256, api {url, ca_pem},
  platform_endpoints, credential, provider, provider_key}``; ``api.url`` from the session's
  ``egress.api_endpoint``, the CA and platform endpoints from measured configuration (each bound
  to the signed session by its digest). A variant run's runner's (session v5) adds ``relay
  {address, chain_pem, key_pem}``: the relay key and leaf the agent made in TD memory, checked at
  launch (``config.load_relay``) and again here (``ss.check_relay_handover``,
  ``ss.check_relay_leaf(session=...)``: the leaf, then the relay root the signed runner session
  names). The plaintext copy, the relay key with it, is dropped once the reply is written, and in
  any case at ``runner_exit`` or the close. A second handover is ``handover_taken``.
* **The relay listener**: the model relay of a variant run's runner serves on the TD's VPC address
  and ``RELAY_PORT`` (18443), which the agent TDs' supervisors reach from the member network. The
  runner's network namespace holds only ``lo``, so sandboxd (the TD's network namespace) makes the
  one listening socket, bound to the address the relay handover names (``open_relay_listener``), at
  the variant handover and passes it to the runner with that reply only: ``SCM_RIGHTS`` with one
  descriptor on the reply's first byte (``send_with_rights``), the reply's bytes the same JSON line.
  The runner accepts on it, so each connection carries the agent TD's own address. Every other
  reply, a standard runner's handover included, is written with no ancillary data. The session's
  schema is the framing's version: a v5 runner session's handover carries exactly one descriptor,
  any other none. A second handover is ``handover_taken`` before any socket is made. sandboxd keeps
  its own copy and ends the listener at ``runner_exit`` (``close_listener``: a shutdown, which stops
  a listening socket for every holder, then the close), so nothing listens on the port before the
  variant handover or after the runner's exit. The listener and the connections accepted on it are
  sockets of the TD's network namespace, and the runner could turn one into a client (a shut-down
  listener reconnects from its bound address and port; a disconnected accepted connection reconnects
  from an ephemeral port). So sandboxd marks the listener (``SO_MARK`` ``RELAY_MARK``, which every
  accepted connection inherits and which the runner, holding no ``CAP_NET_ADMIN`` over the TD's
  network namespace, cannot change), and the TD's measured relay ingress (the sandbox class's own
  table ``inet chutes_sandbox_relay``, loaded after the base ingress policy) drops every flow a
  marked socket starts (``relay_origin_guard``: ``meta mark`` and ``ct direction original``; the
  replies of accepted flows are the other direction and pass), and drops every packet to the port
  from anywhere but loopback and the member network (``relay_input``), while the base policy admits
  the port through its ``validator_tcp`` set. sandboxd reads the table and the set back when it
  starts serving (``read_relay_guard``) and makes no listener unless the table is exactly the
  guard and the source restriction, the restriction's network one of the measured platform
  endpoint networks (``relay_guard_problem``), and the set holds the port
  (``relay_admit_problem``): the handover is then ``closed``.
* **Append**: the shared intake (``intake_line``: the envelope, the kind and stage, the ``call_id``
  form and the legal order; never record content), then the sequencer, which stamps
  ``chutes.sandbox-record.v3`` (the runner kinds are v2's, unchanged), ``observer: "runner"``, no
  request, the TD's egress fields and sandboxd's own clock, and validates with
  ``validate_record_v3(mode="intake")``. The store's reserve line is ``transcript_unavailable``; a
  refusal changes neither the chain nor the legal order. A variant run's runner (session v5) takes
  the v5 runner kinds (``ss.runner_kind_stages``: v2's plus the model relay's ``relay_call``) and
  its records are v5.
* **Finishing.** ``runner_exit {exit_code, oom_kill, cause}`` once; from then on the socket answers
  ``closed``; each runner accept still open is settled by sandboxd (``{call_id, status:
  "outcome_unknown", settled_by: "sandboxd", cause}``) in accept-seq order, before the close
  outcome. S1 (the runner exits): ``runner_exit {exited}``, then the self-close ``runner_exited``.
  S2 (a requested close, the lifetime or SIGTERM while the runner lives): the close accept, the
  container stopped (SIGTERM, 10 s, kill; at once on SIGTERM), then ``runner_exit {close}``. Neither
  powers the TD off; the evidence reads keep answering.
"""

from __future__ import annotations

import asyncio
import contextlib
import functools
import hashlib
import ipaddress
import json
import logging
import os
import socket
import struct
from pathlib import Path
from typing import Any, Awaitable, Callable, Mapping, Sequence

from chutes_sandbox_common import sandbox_session as ss

from .podman import CHILD_CGROUPS, SANDBOX_CGROUP_BASE
from .sequencer import TranscriptUnavailable
from .store import StoreFull

logger = logging.getLogger("chutes_sandboxd")

SOCKET_NAME = "sandboxd.sock"
MAX_LINE = ss.MAX_RUNNER_LINE_BYTES
READ_CHUNK = 65536
# The runner container's host uid range (chutes_sandbox.container.RUNNER_UID_MAP 0:300000:65536).
RUNNER_UID_RANGE = range(300000, 300000 + 65536)
# S2: podman stop's grace before it kills, and how long sandboxd then waits for the
# container's exit to be observed before it kills and records the exit anyway.
STOP_GRACE_SECONDS = 10
STOP_WAIT_SECONDS = 20
# On SIGTERM the close is signed within 5 s: the runner is killed at once and its exit awaited
# this long at most.
SIGTERM_STOP_SECONDS = 1.0
ETC_SANDBOX = Path("/etc/chutes-sandbox")
CERTS_D = Path("/etc/containers/certs.d")
# The relay listener (module docstring): the runner role's relay port (chutes-sandboxes'
# ``agents.RELAY_PORT``, sandbox-api's ``SANDBOX_OPENSHELL_RELAY_PORT`` default), the one the
# measured relay ingress admits from the member network on a TDX sandbox image (the sandbox-node
# role's ``sandbox_relay_ingress_from``); the backlog until the runner's server sets its own.
RELAY_PORT = 18443
RELAY_BACKLOG = 128
# The listener's mark (module docstring), which the measured guard matches; no other mark is used
# in the guest.
RELAY_MARK = 0x18443
# How long the variant handover's reply waits for room in the socket to carry its descriptor.
SEND_RIGHTS_SECONDS = 10.0
# The measured relay ingress (the sandbox-node role's sbx_relay_ingress.nft.j2): its own table as
# nft lists it, holding the two chains below (libnftables JSON, counters zeroed), the base ingress
# policy's set that admits the port, and the reads' bound.
RELAY_TABLE = "chutes_sandbox_relay"
RELAY_GUARD_COMMAND = ("nft", "-j", "list", "table", "inet", RELAY_TABLE)
RELAY_ADMIT_COMMAND = (
    "nft",
    "-j",
    "list",
    "set",
    "inet",
    "chutes_ingress",
    "validator_tcp",
)
# The only keys the table's own item may carry (no ``flags``, e.g. ``dormant``).
RELAY_TABLE_KEYS = frozenset({"family", "name", "handle"})
# Each chain: its type, hook and policy.
RELAY_CHAINS = {
    "relay_input": {"type": "filter", "hook": "input", "policy": "accept"},
    "relay_origin_guard": {"type": "filter", "hook": "output", "policy": "accept"},
}
RELAY_GUARD_RULE = [
    {
        "match": {
            "op": "==",
            "left": {"meta": {"key": "mark"}},
            "right": RELAY_MARK,
        }
    },
    {
        "match": {
            "op": "==",
            "left": {"ct": {"key": "direction"}},
            "right": "original",
        }
    },
    {"counter": {"packets": 0, "bytes": 0}},
    {"drop": None},
]
RELAY_GUARD_SECONDS = 10.0


def _relay_port_match() -> dict:
    return {
        "match": {
            "op": "==",
            "left": {"payload": {"protocol": "tcp", "field": "dport"}},
            "right": RELAY_PORT,
        }
    }


def relay_input_rules(network: ipaddress.IPv4Network) -> list:
    """``relay_input``'s three rules (libnftables JSON, counters zeroed) for the member network
    ``network``: loopback passes, the port passes from the network, the port is dropped from
    anywhere else."""
    return [
        [
            {
                "match": {
                    "op": "==",
                    "left": {"meta": {"key": "iifname"}},
                    "right": "lo",
                }
            },
            {"accept": None},
        ],
        [
            {
                "match": {
                    "op": "==",
                    "left": {"payload": {"protocol": "ip", "field": "saddr"}},
                    "right": {
                        "prefix": {
                            "addr": str(network.network_address),
                            "len": network.prefixlen,
                        }
                    },
                }
            },
            _relay_port_match(),
            {"accept": None},
        ],
        [_relay_port_match(), {"counter": {"packets": 0, "bytes": 0}}, {"drop": None}],
    ]


ExitWaiter = Callable[[], Awaitable[tuple]]
ListenerOpener = Callable[[str, int], socket.socket]
GuardReader = Callable[[], Awaitable["str | None"]]


# An append's reply (module docstring, "Framing"): the appended record's seq, the chain's head, and
# the timing fields the sequencer signed in that record. The runner keeps them with its copy of the
# record, so the in-run re-run rule it applies (``ss.trial_rerun_decision``'s provider latency, which
# measures the records' ``mono_end_ns`` and ``wall_time``) reads the values J10 reads in the chain.
APPEND_REPLY_KEYS = ("seq", "chain_sha256", "mono_start_ns", "mono_end_ns", "wall_time")


def append_reply(record: Mapping[str, Any], chain_sha256: str) -> dict:
    """The reply to an accepted append (``APPEND_REPLY_KEYS``): nothing of it but what the signed
    record holds and the chain's head after it."""
    return {
        "seq": record["seq"],
        "chain_sha256": chain_sha256,
        "mono_start_ns": record["mono_start_ns"],
        "mono_end_ns": record["mono_end_ns"],
        "wall_time": record["wall_time"],
    }


class LinkRefused(Exception):
    """One SL-19 line refused: ``code`` is the reply's ``error_code``."""

    def __init__(self, code: str, message: str = ""):
        super().__init__(message or code)
        self.code = code
        self.message = message or code


def handover_material(
    session: Mapping[str, Any],
    *,
    etc_sandbox: Path = ETC_SANDBOX,
    certs_d: Path = CERTS_D,
) -> dict:
    """The measured, non-secret part of the handover: ``api {url, ca_pem}`` and the platform
    endpoints. The CA is the validator CA podman trusts for the mirror and the endpoints are the
    measured document; each must have the digest the signed session names. Raises ValueError.
    """
    endpoint = ss.api_endpoint_ok(session["egress"]["api_endpoint"])
    ca_path = certs_d / session["task_image"]["mirror"] / "ca.crt"
    ca_pem = ca_path.read_bytes()
    if hashlib.sha256(ca_pem).hexdigest() != session["task_image"]["mirror_ca_sha256"]:
        raise ValueError("the stack CA is not the one the session names")
    raw = (etc_sandbox / "platform-endpoints.json").read_bytes()
    platform = json.loads(raw)
    if ss.canonical_sha256(platform) != session["egress"]["platform_endpoints_sha256"]:
        raise ValueError("the platform endpoints are not the ones the session names")
    return {
        "api": {
            "url": f"https://{endpoint['address']}:{endpoint['port']}",
            "ca_pem": ca_pem.decode("ascii"),
        },
        "platform_endpoints": platform,
    }


def platform_networks(material: Mapping[str, Any]) -> list:
    """The measured platform endpoint networks of the handover material (its
    ``platform_endpoints`` document's ``cidrs``, bound to the signed session by its digest).
    """
    platform = material.get("platform_endpoints")
    cidrs = platform.get("cidrs") if isinstance(platform, Mapping) else None
    return [cidr for cidr in cidrs if isinstance(cidr, str)] if cidrs else []


def peer_credentials(sock: socket.socket) -> tuple[int, int, int]:
    raw = sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
    return struct.unpack("3i", raw)


def peer_is_the_runner(
    pid: int,
    uid: int,
    sandbox_id: str,
    *,
    proc_root: Path = Path("/proc"),
    uid_range: range = RUNNER_UID_RANGE,
) -> bool:
    """The peer is a process of the runner container: its cgroup lies under the sandbox's
    container cgroup (``/chutes-sandboxes/<id>/<container>...``, not a ``pull``/``helpers``
    leaf) and its uid maps into the container's range (never a host uid such as root).
    """
    if uid not in uid_range:
        return False
    try:
        text = (proc_root / str(pid) / "cgroup").read_text()
    except OSError:
        return False
    for line in text.splitlines():
        parts = line.split(":", 2)[-1].strip("/").split("/")
        if (
            len(parts) >= 3
            and parts[0] == SANDBOX_CGROUP_BASE
            and parts[1] == sandbox_id
            and parts[2] not in CHILD_CGROUPS
        ):
            return True
    return False


def _rule_exprs(rule: Mapping[str, Any]) -> list:
    expr = [dict(e) for e in rule.get("expr") or [] if isinstance(e, dict)]
    for e in expr:
        if "counter" in e:
            e["counter"] = {"packets": 0, "bytes": 0}
    return expr


def _ipv4_networks(cidrs: Sequence[str]) -> set:
    networks = set()
    for cidr in cidrs:
        try:
            networks.add(ipaddress.IPv4Network(cidr))
        except ValueError:
            continue
    return networks


def _input_network(rules: list) -> ipaddress.IPv4Network | None:
    """The member network ``relay_input``'s second rule names, or None."""
    try:
        prefix = rules[1][0]["match"]["right"]["prefix"]
        return ipaddress.IPv4Network(f"{prefix['addr']}/{prefix['len']}")
    except (IndexError, KeyError, TypeError, ValueError):
        return None


def relay_guard_problem(
    document: Any, networks: Sequence[str] | None = None
) -> str | None:
    """None when ``document`` (``nft -j list table inet chutes_sandbox_relay``) is the measured
    relay ingress: the table itself carries nothing but its family, name and handle (no
    ``flags``: a ``dormant`` table keeps its chains and rules listed but registers no hook),
    and holds exactly its two chains, ``relay_origin_guard`` (an output filter chain, policy
    accept) holding exactly ``RELAY_GUARD_RULE`` and ``relay_input`` (an input filter chain,
    policy accept) holding exactly ``relay_input_rules`` of one IPv4 network, and nothing else;
    with ``networks`` (the measured platform endpoint networks) that network is one of them.
    Else what differs."""
    items = (document or {}).get("nftables") if isinstance(document, Mapping) else None
    if not isinstance(items, list):
        return "the relay guard does not read back"
    chains: dict[str, Mapping[str, Any]] = {}
    rules: dict[str, list] = {}
    tables = 0
    for item in items:
        if not isinstance(item, dict) or len(item) != 1:
            return "the relay guard does not read back"
        ((kind, value),) = item.items()
        if kind == "metainfo":
            continue
        if kind == "table":
            tables += 1
            if (
                not isinstance(value, Mapping)
                or set(value) - RELAY_TABLE_KEYS
                or value.get("family") != "inet"
                or value.get("name") != RELAY_TABLE
            ):
                return "the relay guard's table carries flags or other settings"
            continue
        if not isinstance(value, Mapping) or value.get("table") != RELAY_TABLE:
            return "the relay guard does not read back"
        if kind == "chain":
            chains[value.get("name")] = value
        elif kind == "rule":
            rules.setdefault(value.get("chain"), []).append(_rule_exprs(value))
        else:
            return f"the relay guard's table holds a {kind}"
    if tables != 1:
        return "the relay guard's table does not read back"
    if set(chains) != set(RELAY_CHAINS) or set(rules) - set(RELAY_CHAINS):
        return "the relay guard's table does not hold exactly its two chains"
    for name, wanted in RELAY_CHAINS.items():
        if {key: chains[name].get(key) for key in wanted} != wanted:
            return f"{name} is not an {wanted['hook']} filter chain of policy accept"
    if rules.get("relay_origin_guard") != [RELAY_GUARD_RULE]:
        return "the relay guard does not hold exactly its one rule"
    received = rules.get("relay_input") or []
    network = _input_network(received)
    if network is None or received != relay_input_rules(network):
        return (
            "the relay port's source restriction does not hold exactly its three rules"
        )
    if networks is not None and network not in _ipv4_networks(networks):
        return f"the relay port is admitted from {network}, not a platform network"
    return None


def relay_admit_problem(document: Any) -> str | None:
    """None when ``document`` (``nft -j list set inet chutes_ingress validator_tcp``) holds the
    relay port, so the base ingress policy admits it; else what is wrong."""
    items = (document or {}).get("nftables") if isinstance(document, Mapping) else None
    if not isinstance(items, list):
        return "the base ingress policy's set does not read back"
    sets = [
        item["set"]
        for item in items
        if isinstance(item, dict)
        and isinstance(item.get("set"), Mapping)
        and item["set"].get("name") == "validator_tcp"
        and item["set"].get("table") == "chutes_ingress"
    ]
    if len(sets) != 1 or RELAY_PORT not in (sets[0].get("elem") or []):
        return "the base ingress policy does not admit the relay port"
    return None


async def _nft_json(command: tuple, timeout: float) -> tuple[Any, str | None]:
    """``command``'s JSON document, or None with what went wrong."""
    try:
        process = await asyncio.create_subprocess_exec(
            *command,
            stdin=asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.DEVNULL,
        )
    except OSError:
        return None, "the relay guard cannot be read (no nft)"
    try:
        out, _ = await asyncio.wait_for(process.communicate(), timeout)
    except asyncio.TimeoutError:
        process.kill()
        await process.wait()
        return None, "the relay guard read did not finish"
    if process.returncode != 0:
        return None, f"{' '.join(command[3:])} is not loaded"
    try:
        return json.loads(out), None
    except ValueError:
        return None, "the relay guard does not read back"


async def read_relay_guard(
    timeout: float = RELAY_GUARD_SECONDS, *, networks: Sequence[str] | None = None
) -> str | None:
    """The TD's live relay ingress: its table (``RELAY_GUARD_COMMAND``) held to
    ``relay_guard_problem`` over ``networks``, and the base policy's set
    (``RELAY_ADMIT_COMMAND``) to ``relay_admit_problem``; what is wrong, or None."""
    document, problem = await _nft_json(RELAY_GUARD_COMMAND, timeout)
    if problem is not None:
        return problem
    problem = relay_guard_problem(document, networks)
    if problem is not None:
        return problem
    document, problem = await _nft_json(RELAY_ADMIT_COMMAND, timeout)
    if problem is not None:
        return problem
    return relay_admit_problem(document)


def open_relay_listener(
    address: str, port: int = RELAY_PORT, *, mark: int | None = RELAY_MARK
) -> socket.socket:
    """The relay's one listening socket (module docstring): TCP over IPv4, made here in the TD's
    network namespace, marked ``mark`` (``SO_MARK``, which needs sandboxd's ``CAP_NET_ADMIN``;
    None in tests that hold none) and bound to ``address``:``port`` (the TD's VPC address the
    relay handover names; never a wildcard, so the attestation front's 127.0.0.1:18443 is another
    socket). Close-on-exec, as every socket Python makes. Raises OSError."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        if mark is not None:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_MARK, mark)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((address, port))
        sock.listen(RELAY_BACKLOG)
    except BaseException:
        sock.close()
        raise
    return sock


async def send_with_rights(
    writer: asyncio.StreamWriter,
    data: bytes,
    fd: int,
    *,
    timeout: float = SEND_RIGHTS_SECONDS,
) -> None:
    """Write ``data`` with ``fd`` passed as ``SCM_RIGHTS`` on its first byte (the module
    docstring's relay listener). The transport's buffer is flushed first, so the bytes keep their
    order; the first ``sendmsg`` carries the descriptor and what it does not take goes through the
    transport. ConnectionError when the peer leaves no room within ``timeout``."""
    transport = writer.transport
    transport.set_write_buffer_limits(0)  # drain() now waits for an empty buffer
    try:
        await writer.drain()
    finally:
        transport.set_write_buffer_limits()
    loop = asyncio.get_running_loop()
    deadline = loop.time() + timeout
    transport_socket = writer.get_extra_info("socket")
    if transport_socket is None or writer.is_closing():
        raise ConnectionError("the runner socket is closed")
    raw = socket.socket(fileno=os.dup(transport_socket.fileno()))
    try:
        raw.setblocking(False)
        rights = [(socket.SOL_SOCKET, socket.SCM_RIGHTS, struct.pack("i", fd))]
        while True:
            try:
                sent = raw.sendmsg([data], rights)
                break
            except (BlockingIOError, InterruptedError):
                left = deadline - loop.time()
                if left <= 0:
                    raise ConnectionError(
                        "no room for the handover's descriptor"
                    ) from None
                await _writable(loop, raw, left)
    finally:
        raw.close()  # the duplicate only; the transport keeps its socket
    if sent < len(data):
        writer.write(data[sent:])
        await writer.drain()


async def _writable(loop, sock: socket.socket, timeout: float) -> None:
    ready = loop.create_future()

    def wake() -> None:
        if not ready.done():
            ready.set_result(None)

    loop.add_writer(sock.fileno(), wake)
    try:
        await asyncio.wait_for(ready, timeout)
    except asyncio.TimeoutError:
        raise ConnectionError("no room for the handover's descriptor") from None
    finally:
        loop.remove_writer(sock.fileno())


def podman_exit_waiter(podman) -> ExitWaiter:
    """``(exit_code | None, oom_kill)`` once the container's main process has ended."""

    async def wait() -> tuple:
        result = await podman.run("wait", podman.container, timeout=None)
        text = result.stdout.decode("ascii", "replace").strip()
        code = int(text) if result.rc == 0 and text.lstrip("-").isdigit() else None
        inspect = await podman.run(
            "container",
            "inspect",
            "--format",
            "{{.State.OOMKilled}}",
            podman.container,
            timeout=30,
        )
        oom = inspect.rc == 0 and inspect.stdout.strip() == b"true"
        return code, oom

    return wait


class RunnerLink:
    def __init__(
        self,
        daemon,
        socket_dir: Path,
        *,
        release_key,
        material: Mapping[str, Any],
        wait_exit: ExitWaiter | None = None,
        peer_ok: Callable[[Any], bool] | None = None,
        relay: Mapping[str, Any] | None = None,
        open_listener: ListenerOpener | None = None,
        relay_guard: GuardReader | None = None,
    ):
        self.daemon = daemon
        self.socket_dir = socket_dir
        self.socket_path = socket_dir / SOCKET_NAME
        self._release_key = release_key
        # A variant run's runner's relay handover (session v5 runner only; ``config.load_relay``
        # requires it at launch). Without one, such a runner's handover is refused ``closed``.
        variant_runner = daemon.session.get("schema") == ss.SESSION_SCHEMA_V5
        if relay is not None and not variant_runner:
            raise ValueError("a relay handover belongs to a variant run's runner only")
        self._relay: dict | None = dict(relay) if relay is not None else None
        # The relay listener (module docstring): made at the variant handover (tests give their
        # own opener), passed with its reply once, ended at ``runner_exit``.
        self._open_listener = open_listener or open_relay_listener
        self._listener: socket.socket | None = None
        self._listener_unsent = False
        # The TD's relay guard (module docstring), read by ``check_relay_guard`` (``serve``):
        # what is wrong with it, None once it is the measured guard; its source restriction is
        # held to the measured platform endpoint networks.
        self._relay_guard = relay_guard or functools.partial(
            read_relay_guard, networks=platform_networks(material)
        )
        self._guard_problem: str | None = "the relay guard was not read"
        self.material = dict(material)
        self._wait_exit = wait_exit or podman_exit_waiter(daemon.podman)
        self._peer_ok = peer_ok
        self.order = ss.RunnerOrder()
        # The runner kinds this session's chain admits (``ss.runner_kind_stages``).
        self.kinds = ss.runner_kind_stages(daemon.session)
        self.opened = False
        self._plaintext: dict | None = None
        self.handed_over = False
        self.ready = asyncio.Event()
        # The begin outcome ``completed`` is recorded: the runner process was started.
        self.started = False
        self.hastened = False
        self._hasten = asyncio.Event()
        self.exit_recorded = False
        self.exit_seen = asyncio.Event()
        self.exit_status: tuple = (None, False)
        self.watcher: asyncio.Task | None = None
        self.server: asyncio.AbstractServer | None = None

    # the release --------------------------------------------------------------------------------

    @property
    def holds_plaintext(self) -> bool:
        return self._plaintext is not None

    def open_release(self, release: Any) -> dict:
        """Open ``begin``'s release against this TD's own session; keep the plaintext until the
        handover. Returns the begin accept's runner fields. Raises ``ss.ReleaseError`` (a refused
        envelope) or ``RuntimeError`` (a release was already opened: at most one per TD life).
        """
        if self.opened or self._release_key is None:
            raise RuntimeError("a release was already opened")
        plaintext = ss.open_release(
            release, session=self.daemon.session, recipient=self._release_key
        )
        self.opened = True
        self._plaintext = plaintext
        header = release["header"]
        return {
            "release_sha256": ss.release_sha256(release),
            "provider": header["provider"],
            "key_generation": header["key_generation"],
        }

    def release_accepted(self) -> None:
        """The begin accept naming the release is recorded: R is no longer needed."""
        self._release_key = None

    def release_not_accepted(self) -> None:
        """The begin accept could not be recorded: drop the plaintext; R may open a resend."""
        self.opened = False
        self._plaintext = None

    def drop(self) -> None:
        """Drop the plaintext copy and the relay key (Python cannot overwrite them; they are
        unreferenced)."""
        self._plaintext = None
        self._relay = None

    @property
    def listening(self) -> bool:
        """The relay listener is open (a variant runner's, from its handover to its exit)."""
        return self._listener is not None

    def close_listener(self) -> None:
        """End the relay listener (module docstring): shut down for reading, which stops a
        listening socket for every holder of it (the runner's copy too), then sandboxd's copy
        closed. Idempotent."""
        listener, self._listener = self._listener, None
        self._listener_unsent = False
        if listener is None:
            return
        with contextlib.suppress(OSError):
            listener.shutdown(socket.SHUT_RDWR)
        listener.close()

    def _take_unsent_listener(self) -> int | None:
        """A duplicate of the listener's descriptor for the variant handover's reply, once (the
        caller closes it; a ``close_listener`` meanwhile cannot make its number another file's);
        None for every other reply."""
        if not self._listener_unsent or self._listener is None:
            return None
        self._listener_unsent = False
        return os.dup(self._listener.fileno())

    def closing(self) -> None:
        """A close has begun: drop the plaintext and release every waiting line (a TD that
        never began answers ``closed``)."""
        self.drop()
        self.ready.set()

    # begin and the runner's life ---------------------------------------------------------------

    def begun(self, status: str | None) -> None:
        """Called with the ``begin`` outcome's record (its status, or None when none could be
        recorded): serve lines; on ``completed`` watch the runner, else drop the plaintext.
        """
        if status != "completed":
            self.drop()
        elif not self.started:
            self.started = True
            self.watcher = asyncio.ensure_future(self._watch())
        self.ready.set()

    def hasten(self) -> None:
        """SIGTERM: a stop in progress kills at once and waits no longer than on SIGTERM."""
        self.hastened = True
        self._hasten.set()

    async def _watch(self) -> None:
        try:
            status = await self._wait_exit()
        except asyncio.CancelledError:
            raise
        except (
            Exception
        ):  # noqa: BLE001 - an unobservable exit is an exit (fail closed)
            logger.exception("the runner's exit could not be observed")
            status = (None, False)
        self.exit_status = (status[0], bool(status[1]))
        self.exit_seen.set()
        if self.daemon.close_entry is None and not self.exit_recorded:
            from . import close as closing

            await closing.self_close(self.daemon, "runner_exited")

    @property
    def runner_lives(self) -> bool:
        """The runner process was started and its exit is not recorded."""
        return self.started and not self.exit_recorded

    async def stop(self, *, sigterm: bool) -> None:
        """S2: stop the container (``podman stop --time=10``: SIGTERM, 10 s, then SIGKILL; a
        SIGKILL at once on SIGTERM) and wait, bounded, for its exit to be observed; a container
        whose exit is not seen in time is killed. A SIGTERM meanwhile cuts the wait short.
        """
        podman = self.daemon.podman

        async def kill() -> None:
            try:
                await podman.run(
                    "kill",
                    "--signal=KILL",
                    podman.container,
                    timeout=SIGTERM_STOP_SECONDS,
                )
            except Exception:  # noqa: BLE001 - the exit is recorded regardless
                logger.exception("the runner container could not be killed")

        async def wait_seen(bound: float) -> bool:
            waiters = {asyncio.ensure_future(self.exit_seen.wait())}
            if not sigterm:
                waiters.add(asyncio.ensure_future(self._hasten.wait()))
            try:
                await asyncio.wait(
                    waiters, timeout=bound, return_when=asyncio.FIRST_COMPLETED
                )
            finally:
                for waiter in waiters:
                    waiter.cancel()
            return self.exit_seen.is_set()

        if sigterm:
            await kill()
            await wait_seen(SIGTERM_STOP_SECONDS)
            return
        stopping = asyncio.ensure_future(
            podman.run(
                "stop",
                f"--time={STOP_GRACE_SECONDS}",
                podman.container,
                timeout=STOP_GRACE_SECONDS + 20,
            )
        )
        try:
            if await wait_seen(STOP_WAIT_SECONDS):
                return
            if self.hastened:
                await kill()
                await wait_seen(SIGTERM_STOP_SECONDS)
                return
            logger.error(
                "the runner's exit was not seen within %s s", STOP_WAIT_SECONDS
            )
            await kill()
        finally:
            if not stopping.done():
                stopping.cancel()
            await asyncio.gather(stopping, return_exceptions=True)

    async def record_exit(self, cause: str) -> dict | None:
        """``runner_exit`` (once): S1 ``exited`` with the observed status, S2 ``close``. From
        here every line is ``closed`` and the plaintext copy is gone."""
        sequencer = self.daemon.sequencer
        async with sequencer.lock:
            if self.exit_recorded:
                return None
            self.exit_recorded = True
            self.order.runner_exit()
            self.drop()
            self.close_listener()  # nothing listens on the relay port after the runner
            exit_code, oom_kill = self.exit_status
            try:
                return sequencer.append_locked(
                    "runner_exit",
                    "event",
                    {
                        "exit_code": exit_code if cause == "exited" else None,
                        "oom_kill": bool(oom_kill),
                        "cause": cause,
                    },
                    terminal=True,
                )
            except TranscriptUnavailable:
                logger.exception("runner_exit could not be recorded")
                return None

    async def settle(self, cause: str) -> int:
        """One sandboxd outcome per runner accept still open, in accept-seq order."""
        sequencer = self.daemon.sequencer
        settled = 0
        async with sequencer.lock:
            for call_id, kind, _seq in self.order.unsettled():
                try:
                    sequencer.append_locked(
                        kind,
                        "outcome",
                        {
                            "call_id": call_id,
                            "status": "outcome_unknown",
                            "settled_by": "sandboxd",
                            "cause": cause,
                        },
                        terminal=True,
                    )
                except TranscriptUnavailable:
                    logger.exception(
                        "the runner accept %s could not be settled", call_id
                    )
                    return settled
                self.order.settle(kind, call_id)
                settled += 1
        return settled

    def cancel_watch(self) -> None:
        if self.watcher is not None and not self.watcher.done():
            self.watcher.cancel()

    # lines --------------------------------------------------------------------------------------

    async def handle_line(self, line: bytes | None) -> dict:
        """One request line (``None`` for a line over the bound) -> its reply document. The
        record's ``mono_start_ns`` is when sandboxd starts handling the line (after the begin
        outcome), its ``mono_end_ns`` when it is appended."""
        sequencer = self.daemon.sequencer
        await self.ready.wait()
        received_ns = sequencer.clock.monotonic_ns()
        try:
            if not self.started or self.order.exited:
                raise LinkRefused("closed", "the runner socket is closed")
            if line is None:
                raise LinkRefused("invalid_record", f"a line over {MAX_LINE} bytes")
            async with sequencer.lock:
                if self.order.exited:
                    raise LinkRefused("closed", "the runner has exited")
                seq = len(sequencer.entries)
                saved = self.order.state()
                try:
                    # The session's runner kinds: v5's (``relay_call``) for a variant run's
                    # runner, v2's for every other.
                    request = ss.intake_line(self.order, line, seq, kinds=self.kinds)
                except ss.IntakeError as exc:
                    raise LinkRefused(exc.code, exc.detail) from None
                if request["op"] == "handover":
                    return self._handover_locked()
                try:
                    record = sequencer.append_locked(
                        request["kind"],
                        request["stage"],
                        request["data"],
                        observer="runner",
                        mono_start_ns=received_ns,
                    )
                except TranscriptUnavailable as exc:
                    self.order = ss.RunnerOrder(saved)
                    if isinstance(exc.__cause__, StoreFull):
                        raise LinkRefused(
                            "transcript_unavailable", "the store is at its reserve line"
                        ) from None
                    raise LinkRefused("invalid_record", str(exc)) from None
                return append_reply(record, sequencer.prev)
        except LinkRefused as exc:
            return {"error_code": exc.code, "message": exc.message}

    def _handover_locked(self) -> dict:
        if self.handed_over:
            raise LinkRefused("handover_taken", "the handover was taken")
        if self._plaintext is None:
            raise LinkRefused("closed", "no release is held")
        session = self.daemon.session
        relay = None
        if session.get("schema") == ss.SESSION_SCHEMA_V5:
            relay = self._relay_checked(session)
            self._listen(relay["address"])
        self.handed_over = True
        handover = {
            "session": session,
            "session_sha256": self.daemon.session_sha256,
            "run_spec_sha256": session["run_spec_sha256"],
            "api": dict(self.material["api"]),
            "platform_endpoints": self.material["platform_endpoints"],
            "credential": self._plaintext["credential"],
            "provider": self._plaintext["provider"],
            "provider_key": self._plaintext["provider_key"],
        }
        if relay is not None:
            handover["relay"] = relay
        return handover

    def _relay_checked(self, session: Mapping[str, Any]) -> dict:
        """The relay handover, held to the shared module's rules at the moment it is handed
        over (the leaf still valid, within the session's end); ``closed`` when it is gone or
        no longer valid (the runner then refuses its relay: fail closed)."""
        relay = self._relay
        if relay is None:
            raise LinkRefused("closed", "no relay handover is held")
        try:
            ss.check_relay_handover(relay)
            ss.check_relay_leaf(
                relay["chain_pem"], session=session, name=ss.RELAY_ROOT_NAME
            )
        except ss.SessionError as exc:
            raise LinkRefused(
                "closed", f"the relay handover is refused: {exc}"
            ) from None
        return dict(relay)

    async def check_relay_guard(self) -> None:
        """Read the TD's relay guard (module docstring); a variant runner gets no listener until
        it read back as the measured guard."""
        self._guard_problem = await self._relay_guard()
        if self._guard_problem is not None:
            logger.error("no relay listener will be made: %s", self._guard_problem)

    def _listen(self, address: str) -> None:
        """The relay listener for the variant handover (module docstring), on the address its
        relay names: made once (a later handover is ``handover_taken`` before it gets here);
        ``closed`` when the TD's relay guard did not read back as measured or the listener
        cannot be made (the runner then has no relay: fail closed).
        """
        if self._listener is not None:
            raise LinkRefused("handover_taken", "the relay listener was handed over")
        if self._guard_problem is not None:
            raise LinkRefused(
                "closed", f"the relay listener is not made: {self._guard_problem}"
            )
        try:
            listener = self._open_listener(address, RELAY_PORT)
        except OSError as exc:
            raise LinkRefused(
                "closed", f"the relay listener did not open ({type(exc).__name__})"
            ) from None
        self._listener = listener
        self._listener_unsent = True

    # the socket ---------------------------------------------------------------------------------

    async def serve(self) -> None:
        """Listen on ``<socket_dir>/sandboxd.sock`` (the agent made the directory root 0711);
        the socket is 0666 and the peer check decides."""
        try:
            self.socket_path.unlink()
        except FileNotFoundError:
            pass
        if self._relay is not None:  # a variant run's runner (module docstring)
            await self.check_relay_guard()
        self.server = await asyncio.start_unix_server(
            self._client, path=str(self.socket_path)
        )
        os.chmod(self.socket_path, 0o666)

    def peer_ok(self, writer: asyncio.StreamWriter) -> bool:
        if self._peer_ok is not None:
            return self._peer_ok(writer)
        try:
            pid, uid, _gid = peer_credentials(writer.get_extra_info("socket"))
        except OSError:
            return False
        return peer_is_the_runner(pid, uid, self.daemon.sandbox_id)

    async def _client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        if not self.peer_ok(writer):
            writer.close()
            return
        try:
            async for line in read_lines(reader):
                reply = await self.handle_line(line)
                try:
                    # The variant handover's reply carries the relay listener; every other
                    # reply is written without it.
                    fd = self._take_unsent_listener() if "credential" in reply else None
                    if fd is None:
                        writer.write(ss.canonical(reply) + b"\n")
                        await writer.drain()
                    else:
                        try:
                            await send_with_rights(
                                writer, ss.canonical(reply) + b"\n", fd
                            )
                        finally:
                            os.close(fd)
                finally:
                    if "credential" in reply:
                        self.drop()  # the handover reply is written (or never will be)
                        reply.clear()
        except (ConnectionError, OSError):
            pass
        finally:
            try:
                writer.close()
            except Exception:  # noqa: BLE001 - closing a dead transport
                pass


async def read_lines(reader: asyncio.StreamReader):
    """Request lines without their newline; ``None`` stands for a line over ``MAX_LINE`` bytes,
    which is read to its end and discarded (never buffered past the bound)."""
    buffer = bytearray()
    oversize = False
    while True:
        chunk = await reader.read(READ_CHUNK)
        if not chunk:
            return
        buffer += chunk
        while True:
            index = buffer.find(b"\n")
            if index < 0:
                if len(buffer) > MAX_LINE:
                    oversize = True
                    buffer.clear()
                break
            line = bytes(buffer[:index])
            del buffer[: index + 1]
            if oversize or len(line) > MAX_LINE:
                oversize = False
                yield None
            else:
                yield line
