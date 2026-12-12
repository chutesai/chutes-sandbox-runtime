"""memberd, the shared VM's member-ledger service.

Its one sequencer (compare-and-append on ``expect_head``, every record checked with the member
ledger's own rules before it is signed), its root-only local socket and the peer checks that
admit the agent (head and append) and the slots' sandboxd units, cold or warm (head only), its
TLS service on port 8001 with the pinned client certificate, and its launch inputs. The member
is the fixture member (``sandbox_v4_vectors``). Function-based tests.
"""

from __future__ import annotations

import asyncio
import copy
import json
import ssl
import sys
import time
from pathlib import Path

import pytest
from aiohttp import ClientSession, TCPConnector, web
from chutes_sandbox.keys import private_pem
from chutes_sandbox_common import sandbox_session as ss
from chutes_sandbox_member import MEMBERD_VERSION
from chutes_sandbox_member import config as member_config
from chutes_sandbox_member.app import build_app
from chutes_sandbox_member.ledger import (
    Ledger,
    LedgerError,
    Refused,
    Sealed,
    StaleHead,
)
from chutes_sandbox_member.local import LocalServer, peer_role
from chutes_sandboxd.config import LaunchError
from chutes_sandboxd.member_link import (
    AppendRefused,
    LedgerSealed,
    MemberLink,
    MemberLinkError,
)
from chutes_sandboxd.member_link import StaleHead as LinkStale
from chutes_sandboxd.member_link import read_head
from chutes_sandboxd.tls import server_context
from cryptography.hazmat.primitives import serialization

from .fakes import FIXTURES
from .sandboxd.harness import GEN

if str(FIXTURES) not in sys.path:
    sys.path.insert(0, str(FIXTURES))

import sandbox_v4_vectors as V4  # noqa: E402

pytestmark = pytest.mark.asyncio


def _member(label: str = "memberd/fixture", tee: str = "tdx", kind: str = "direct"):
    return V4.Member(label, tee, kind)


def _ledger(member) -> Ledger:
    ledger = Ledger(
        member.session,
        member.signature,
        member.ledger_key,
        monotonic_ns=time.monotonic_ns,
    )
    ledger.open(member.entries[0]["record"]["data"])
    return ledger


def _slot(member, label: str, index: int, slot_class: str = "small", **changes) -> dict:
    """A slot_open's data for a fixture TD in slot ``index`` of ``member``."""
    built = V4.td_session(
        "console", "tdx", label=label, member=member, slot=index, slot_class=slot_class
    )
    session = built["session"]
    boundary = session["boundary"]
    data = {
        "class": slot_class,
        "control_cpus_effective": V4.control_cpus_effective(member.row),
        "cpuset": session["resources"]["cpu"]["cpuset"],
        "image_manifest_digest": session["task_image"]["manifest_digest"],
        "inode_limit": ss.slot_inode_limit(member.row, slot_class),
        "port": boundary["slot"]["port"],
        "project_quota_id": boundary["slot"]["project_quota_id"],
        "role": "console",
        "run_id": None,
        "sandbox_id": session["sandbox_id"],
        "session_sha256": ss.session_sha256(session),
        "slot": index,
        "start_request_sha256": session["start_request_sha256"],
        "trial_id": None,
        "trust_domain_id": member.domain["id"],
        "uid_base": boundary["slot"]["uid_base"],
    }
    data.update(changes)
    return data


def _close(data: dict, status: str = "released") -> dict:
    failed = status == "teardown_failed"
    return {
        "close": None,
        "egress_slice_oom": None,
        "sandbox_id": data["sandbox_id"],
        "slot": data["slot"],
        "status": status,
        "teardown": {
            name: ("failed" if failed and name == "storage" else "removed")
            for name in ss.SLOT_TEARDOWN_KEYS
        },
    }


def _check(ledger: Ledger) -> dict:
    return ss.check_member_ledger(
        ledger.session, ledger.session_signature, ledger.entries
    )


# the ledger -----------------------------------------------------------------------------------


async def test_member_open_is_seq_0_and_every_append_chains_and_verifies():
    member = _member()
    ledger = _ledger(member)
    assert ledger.head["seq"] == 0 and ledger.live == 0
    a = _slot(member, "memberd/a", 0)
    link = ledger.append("slot_open", a, expect_head=ledger.head)
    assert link == ledger.head == {"seq": 1, "sha256": ledger.prev}
    assert ledger.view() == {"head": link, "live": 1, "state": "open"}
    ledger.append("slot_close", _close(a), expect_head=ledger.head)
    assert ledger.live == 0
    checked = _check(ledger)
    assert checked["state"] == "open" and checked["records"] == 3
    assert checked["head"] == ledger.head
    assert [s["status"] for s in checked["slots"]] == ["released"]
    with pytest.raises(Refused):
        ledger.open(member.entries[0]["record"]["data"])


async def test_an_append_whose_expect_head_moved_is_refused_and_changes_nothing():
    member = _member()
    ledger = _ledger(member)
    start = ledger.head
    ledger.append("slot_open", _slot(member, "memberd/a", 0), expect_head=start)
    entries = list(ledger.entries)
    for stale in (start, None, {"seq": 1, "sha256": "0" * 64}, {"seq": 1}):
        with pytest.raises(StaleHead):
            ledger.append("slot_open", _slot(member, "memberd/b", 1), expect_head=stale)
    assert ledger.entries == entries
    ledger.append("slot_open", _slot(member, "memberd/b", 1), expect_head=ledger.head)
    assert _check(ledger)["state"] == "open"


@pytest.mark.parametrize(
    "case",
    [
        "foreign_domain",
        "runner",
        "reopened_while_live",
        "quarantined_reopened",
        "exclusive_cpu_shared",
        "five_small_in_a_group",
        "close_of_no_live_slot",
        "malformed",
        "member_open_again",
        "egress_slice_off_the_control_cpus",
        "control_slice_off_the_control_cpus",
        "inode_limit_not_the_classs",
        "slice_counters_inconsistent",
    ],
)
async def test_a_record_the_ledger_rules_refuse_is_never_signed(case):
    """memberd checks every record as a verifier will: the trust domain, the roles, the slot
    states (a teardown_failed index never reopens), the capacity (an exclusive CPU is never
    shared, at most four small slots on a CPU) and the schema; a refused record leaves the
    ledger as it was."""
    member = _member()
    ledger = _ledger(member)
    a = _slot(member, "memberd/a", 0, "medium", cpuset="2")
    ledger.append("slot_open", a, expect_head=ledger.head)
    kind, data = "slot_open", None
    if case == "foreign_domain":
        data = _slot(member, "memberd/x", 1, trust_domain_id="f" * 64)
    elif case == "runner":
        data = _slot(member, "memberd/x", 1, role="runner")
    elif case == "reopened_while_live":
        data = _slot(member, "memberd/x", 0)
    elif case == "quarantined_reopened":
        ledger.append(
            "slot_close", _close(a, "teardown_failed"), expect_head=ledger.head
        )
        data = _slot(member, "memberd/x", 0)
    elif case == "exclusive_cpu_shared":
        data = _slot(member, "memberd/x", 1, cpuset="2")
    elif case == "five_small_in_a_group":
        for index in range(1, 5):
            ledger.append(
                "slot_open",
                _slot(member, f"memberd/s{index}", index, cpuset="3"),
                expect_head=ledger.head,
            )
        data = _slot(member, "memberd/x", 5, cpuset="3")
    elif case == "close_of_no_live_slot":
        kind, data = "slot_close", _close(_slot(member, "memberd/x", 6))
    elif case == "malformed":
        data = {**_slot(member, "memberd/x", 1), "port": 9999}
    elif case == "egress_slice_off_the_control_cpus":
        # step 1's unpinned egress slice: its brokers could run on the slots' CPUs
        data = _slot(
            member,
            "memberd/x",
            1,
            control_cpus_effective={"control_slice": "0", "egress_slice": "0-7"},
        )
    elif case == "control_slice_off_the_control_cpus":
        data = _slot(
            member,
            "memberd/x",
            1,
            control_cpus_effective={"control_slice": "0-1", "egress_slice": "0"},
        )
    elif case == "inode_limit_not_the_classs":
        data = _slot(member, "memberd/x", 1, inode_limit=6_504_448)
    elif case == "slice_counters_inconsistent":
        kind, data = "slot_close", {
            **_close(a),
            "egress_slice_oom": {
                "local_oom": 1,
                "oom": 0,
                "oom_kill": 0,
            },
        }
    else:
        kind, data = "member_open", member.entries[0]["record"]["data"]
    entries = list(ledger.entries)
    with pytest.raises(Refused):
        ledger.append(kind, data, expect_head=ledger.head)
    assert ledger.entries == entries
    assert _check(ledger)["state"] == "open"


def _prepare(member, index: int, cpuset: str, token: str, slot_class: str = "small"):
    """A slot_prepare's data for slot ``index`` of ``member``."""
    return {
        "class": slot_class,
        "container_image": "sha256:" + "a" * 64,
        "container_reference": "198.51.100.10:5002/sandbox/library/python@sha256:"
        + "a" * 64,
        "cpuset": cpuset,
        "images": ["sha256:" + "a" * 64],
        "port": ss.slot_port(index),
        "project_quota_id": ss.slot_project_quota_id(index),
        "slot": index,
        "token": token,
        "trust_domain_id": member.domain["id"],
        "uid_base": ss.slot_uid_base(index),
    }


def _walk_state(ledger: Ledger) -> dict:
    """memberd's walk as it stands (everything ``step`` changes)."""
    return copy.deepcopy(
        {
            name: value
            for name, value in vars(ledger._walk).items()
            if name not in ("session", "row", "domain")
        }
    )


@pytest.mark.parametrize(
    "change",
    [{"cpuset": "4"}, {"class": "medium", "cpuset": "5"}],
    ids=["another_cpu", "another_class"],
)
async def test_a_refused_slot_open_at_a_prepared_index_leaves_memberds_walk_as_it_was(
    change,
):
    """memberd walks each record before it signs it and keeps its walk after a refusal. A
    ``slot_open`` at a prepared index with another CPU group or class is refused, and the walk still
    holds the prepared slot: a second ``slot_prepare`` of the index is refused too, the open of its
    class and CPU group takes it, and the ledger memberd serves walks."""
    member = _member()
    ledger = _ledger(member)
    ledger.append(
        "slot_prepare", _prepare(member, 1, "3", "slot-1-0"), expect_head=ledger.head
    )
    before = _walk_state(ledger)
    entries = list(ledger.entries)
    bad = _slot(member, "memberd/x", 1, **change)
    with pytest.raises(Refused):
        ledger.append("slot_open", bad, expect_head=ledger.head)
    assert ledger.entries == entries
    assert _walk_state(ledger) == before
    with pytest.raises(Refused):
        ledger.append(
            "slot_prepare",
            _prepare(member, 1, "3", "slot-1-1"),
            expect_head=ledger.head,
        )
    ledger.append(
        "slot_open", _slot(member, "memberd/x", 1, cpuset="3"), expect_head=ledger.head
    )
    checked = _check(ledger)
    assert checked["state"] == "open", checked
    assert [(e["token"], e["state"]) for e in checked["prepared"]] == [
        ("slot-1-0", "taken")
    ]


async def test_member_close_seals_the_ledger():
    member = _member()
    ledger = _ledger(member)
    ledger.append("slot_open", _slot(member, "memberd/a", 0), expect_head=ledger.head)
    counters = {"local_oom": 0, "oom": 3, "oom_kill": 2}
    ledger.close("sigterm", egress_slice_oom=counters)
    assert ledger.entries[-1]["record"]["data"]["egress_slice_oom"] == counters
    assert ledger.sealed and ledger.view()["state"] == "sealed"
    checked = _check(ledger)
    assert checked["state"] == "sealed"
    assert checked["close"] == {"seq": 2, "reason": "sigterm"}
    with pytest.raises(Sealed):
        ledger.append(
            "slot_open", _slot(member, "memberd/b", 1), expect_head=ledger.head
        )
    with pytest.raises(Refused):
        ledger.append("member_open", {}, expect_head=ledger.head)


async def test_the_ledger_is_bounded_and_takes_only_its_own_key():
    member = _member()
    small = Ledger(member.session, member.signature, member.ledger_key, max_records=2)
    small.open(member.entries[0]["record"]["data"])
    small.append("slot_open", _slot(member, "memberd/a", 0), expect_head=small.head)
    with pytest.raises(Refused, match="full"):
        small.append("slot_open", _slot(member, "memberd/b", 1), expect_head=small.head)
    with pytest.raises(ValueError, match="ledger key"):
        Ledger(member.session, member.signature, GEN.ed25519_key("another L"))


async def test_mono_ns_never_goes_back_and_starts_at_the_anchor():
    member = _member()
    ticks = iter([5, 3, 2])
    ledger = Ledger(
        member.session,
        member.signature,
        member.ledger_key,
        monotonic_ns=lambda: next(ticks),
    )
    ledger.open(member.entries[0]["record"]["data"])
    ledger.append("slot_open", _slot(member, "memberd/a", 0), expect_head=ledger.head)
    ledger.append("slot_open", _slot(member, "memberd/b", 1), expect_head=ledger.head)
    stamps = [entry["record"]["mono_ns"] for entry in ledger.entries]
    assert stamps == sorted(stamps)
    assert stamps[0] >= member.session["monotonic_anchor_ns"]
    assert _check(ledger)["state"] == "open"


# the local socket ----------------------------------------------------------------------------------


async def _serve(tmp_path, ledger, role="agent"):
    roles = {"value": role}
    server = LocalServer(
        ledger, tmp_path / "m.sock", role_of=lambda writer: roles["value"]
    )
    await server.serve()
    return server, roles


async def test_the_agent_appends_over_the_socket_and_a_moved_head_is_stale(tmp_path):
    member = _member()
    ledger = _ledger(member)
    server, _roles = await _serve(tmp_path, ledger)
    try:
        assert oct((tmp_path / "m.sock").stat().st_mode & 0o777) == "0o600"
        link = MemberLink(tmp_path / "m.sock")
        view = await link.head()
        assert view == {"head": ledger.head, "live": 0, "state": "open"}
        a = _slot(member, "memberd/a", 0)
        appended = await link.append("slot_open", a, expect_head=view["head"])
        assert appended == ledger.head
        with pytest.raises(LinkStale) as raised:
            await link.append(
                "slot_open", _slot(member, "memberd/b", 1), expect_head=view["head"]
            )
        assert raised.value.view == {"head": ledger.head, "live": 1, "state": "open"}
        with pytest.raises(AppendRefused):
            await link.append(
                "slot_open",
                _slot(member, "memberd/c", 0),
                expect_head=ledger.head,
            )
        await link.append(
            "member_close",
            {
                "egress_slice_oom": dict(V4.EGRESS_SLICE_OOM),
                "head_sha256": ledger.prev,
                "reason": "released",
                "records": len(ledger.entries),
            },
            expect_head=ledger.head,
        )
        with pytest.raises(LedgerSealed):
            await link.append(
                "slot_open", _slot(member, "memberd/d", 2), expect_head=ledger.head
            )
        with pytest.raises(ValueError):
            await link.append("member_open", {}, expect_head=ledger.head)
        assert _check(ledger)["state"] == "sealed"
    finally:
        await server.close()


async def test_a_slots_sandboxd_reads_the_head_only_and_a_stranger_gets_nothing(
    tmp_path,
):
    member = _member()
    ledger = _ledger(member)
    server, roles = await _serve(tmp_path, ledger, role="sandboxd")
    try:
        assert await read_head(tmp_path / "m.sock", 2.0) == ledger.head
        link = MemberLink(tmp_path / "m.sock")
        with pytest.raises(MemberLinkError):
            await link.append(
                "slot_open", _slot(member, "memberd/a", 0), expect_head=ledger.head
            )
        assert len(ledger.entries) == 1
        roles["value"] = None
        assert await read_head(tmp_path / "m.sock", 1.0) is None
        with pytest.raises(MemberLinkError):
            await link.head()
    finally:
        await server.close()
    # memberd gone: the head is unread, never invented
    assert await read_head(tmp_path / "m.sock", 0.5) is None


async def test_the_socket_answers_malformed_requests_without_appending(tmp_path):
    member = _member()
    ledger = _ledger(member)
    server = LocalServer(ledger, tmp_path / "m.sock", role_of=lambda writer: "agent")
    assert server.answer("agent", b"not json")["status"] == "invalid"
    assert server.answer("agent", b'{"op": "delete"}')["status"] == "invalid"
    assert (
        server.answer("agent", b'{"op": "append", "kind": "slot_open"}')["status"]
        == "invalid"
    )
    assert server.answer("sandboxd", b'{"op": "append"}')["status"] == "invalid"
    assert server.answer("sandboxd", b'{"op": "head"}')["status"] == "ok"
    assert len(ledger.entries) == 1


def _proc(tmp_path, pid: int, cgroup: str):
    directory = tmp_path / "proc" / str(pid)
    directory.mkdir(parents=True)
    (directory / "cgroup").write_text(cgroup)
    return tmp_path / "proc"


@pytest.mark.parametrize(
    ("uid", "cgroup", "role"),
    [
        (0, "0::/chutes.slice/chutes-control.slice/chutes-agent.service\n", "agent"),
        (
            0,
            "0::/chutes.slice/chutes-control.slice/"
            "chutes-sandboxd@6a1b2c3d-4e5f-4a6b-8c7d-8e9f0a1b2c3d.service\n",
            "sandboxd",
        ),
        (
            0,
            "0::/chutes.slice/chutes-control.slice/chutes-sandboxd-warm@slot-3-1.service\n",
            "sandboxd",
        ),
        (1000, "0::/chutes.slice/chutes-control.slice/chutes-agent.service\n", None),
        (
            0,
            "0::/chutes.slice/chutes-sandbox.slice/chutes-sandbox-egress.slice/"
            "chutes-sandbox-egress@6a1b2c3d-4e5f-4a6b-8c7d-8e9f0a1b2c3d.service\n",
            None,
        ),
        (
            0,
            "0::/chutes-sandboxes/6a1b2c3d-4e5f-4a6b-8c7d-8e9f0a1b2c3d/helpers\n",
            None,
        ),
        (0, "0::/system.slice/chutes-sandboxd@x.service\n", None),
        (0, "0::/system.slice/chutes-sandboxd-warm@slot-a-1.service\n", None),
        # each template's instance in its own canonical form (chutes_sandboxd.objects)
        (0, "0::/chutes.slice/chutes-sandboxd-warm@slot-03-1.service\n", None),
        (0, "0::/chutes.slice/chutes-sandboxd-warm@slot-3-01.service\n", None),
        (0, "0::/chutes.slice/chutes-sandboxd@slot-3-1.service\n", None),
        (
            0,
            "0::/chutes.slice/"
            "chutes-sandboxd-warm@6a1b2c3d-4e5f-4a6b-8c7d-8e9f0a1b2c3d.service\n",
            None,
        ),
        (0, "1:name=systemd:/chutes-agent.service\n", None),
        (0, "0::/chutes.slice/chutes-control.slice/chutes-agent.service/extra\n", None),
    ],
)
async def test_the_peer_check_admits_the_agent_and_the_slots_sandboxd_units(
    tmp_path, uid, cgroup, role
):
    proc = _proc(tmp_path, 4242, cgroup)
    assert peer_role(4242, uid, proc_root=proc) == role
    assert peer_role(4243, 0, proc_root=proc) is None  # no such process


# the TLS service -------------------------------------------------------------------------------------


def _pem(certificate) -> bytes:
    return certificate.public_bytes(serialization.Encoding.PEM)


async def test_the_tls_service_serves_the_session_ledger_and_head_to_the_pinned_client(
    tmp_path,
):
    member = _member()
    ledger = _ledger(member)
    ledger.append("slot_open", _slot(member, "memberd/a", 0), expect_head=ledger.head)
    leaf = V4.member_leaf(member)
    client_key = GEN.ec_key("sandbox-api-client")
    client_cert = GEN.client_certificate(client_key)
    context = server_context(
        _pem(leaf),
        private_pem(member.serving_key),
        _pem(member.boot_cert),
        _pem(client_cert),
    )
    app = build_app(
        ledger,
        serving_cert_pem=_pem(leaf).decode(),
        client_spki_sha256=ss.spki_sha256(client_cert),
    )
    runner = web.AppRunner(app, access_log=None)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", 0, ssl_context=context)
    await site.start()
    port = site._server.sockets[0].getsockname()[1]
    certs = tmp_path / "client"
    certs.mkdir()
    (certs / "key.pem").write_bytes(private_pem(client_key))
    (certs / "cert.pem").write_bytes(_pem(client_cert))
    client = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    client.check_hostname = False
    client.verify_mode = ssl.CERT_NONE  # sandbox-api checks the member leaf itself
    client.load_cert_chain(certs / "cert.pem", certs / "key.pem")
    try:
        async with ClientSession(connector=TCPConnector(ssl=client)) as http:
            base = f"https://127.0.0.1:{port}"
            async with http.get(f"{base}/member/session") as response:
                session = await response.json()
            assert session["session"] == member.session
            assert session["signature"] == member.signature
            ss.verify_member_leaf(
                session["serving_cert_pem"],
                session["issuer_cert_pem"],
                member_id=member.member_id,
                claim_request_sha256=member.session["claim_request_sha256"],
            )
            async with http.get(f"{base}/member/ledger?from_seq=1&limit=5") as response:
                page = await response.json()
            assert page["head"] == ledger.head
            assert page["records"] == ledger.entries[1:]
            async with http.get(f"{base}/member/head") as response:
                assert await response.json() == ledger.view()
            async with http.get(f"{base}/member/ledger?limit=0") as response:
                assert response.status == 400
        # another client certificate is refused at the handshake
        other_key = GEN.ec_key("not sandbox-api")
        (certs / "other.pem").write_bytes(private_pem(other_key))
        (certs / "other.crt").write_bytes(_pem(GEN.client_certificate(other_key)))
        stranger = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        stranger.check_hostname = False
        stranger.verify_mode = ssl.CERT_NONE
        stranger.load_cert_chain(certs / "other.crt", certs / "other.pem")
        async with ClientSession(connector=TCPConnector(ssl=stranger)) as http:
            with pytest.raises(Exception):
                async with http.get(
                    f"https://127.0.0.1:{port}/member/head"
                ) as response:
                    assert response.status != 200
    finally:
        await runner.cleanup()


async def test_the_tls_service_relays_a_warm_start_to_the_agent_for_the_pinned_client(
    tmp_path,
):
    """memberd's app mounts ``POST /slots/start`` beside its ledger routes, behind the same pinned
    client certificate: a start's bytes reach the agent's start socket unchanged and its answer
    comes back unchanged; nothing is appended to the ledger.
    """
    from chutes_sandbox.slot_relay import AgentStartSocket

    member = _member()
    ledger = _ledger(member)
    leaf = V4.member_leaf(member)
    client_key = GEN.ec_key("sandbox-api-client")
    client_cert = GEN.client_certificate(client_key)
    context = server_context(
        _pem(leaf),
        private_pem(member.serving_key),
        _pem(member.boot_cert),
        _pem(client_cert),
    )
    bodies: list = []

    async def agent_start(body: bytes) -> bytes:
        bodies.append(body)
        return b'{"detail":"{}","status":"ok"}'

    agent = AgentStartSocket(
        agent_start, path=tmp_path / "a" / "start.sock", peer_ok=lambda writer: True
    )
    await agent.start()
    app = build_app(
        ledger,
        serving_cert_pem=_pem(leaf).decode(),
        client_spki_sha256=ss.spki_sha256(client_cert),
        agent_socket=agent.path,
        relay_timeout=5,
    )
    runner = web.AppRunner(app, access_log=None)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", 0, ssl_context=context)
    await site.start()
    port = site._server.sockets[0].getsockname()[1]
    certs = tmp_path / "client"
    certs.mkdir()
    (certs / "key.pem").write_bytes(private_pem(client_key))
    (certs / "cert.pem").write_bytes(_pem(client_cert))
    client = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    client.check_hostname = False
    client.verify_mode = ssl.CERT_NONE  # sandbox-api checks the member leaf itself
    client.load_cert_chain(certs / "cert.pem", certs / "key.pem")
    body = b'{ "sandbox_id" : "not canonical" }\n'
    try:
        async with ClientSession(connector=TCPConnector(ssl=client)) as http:
            base = f"https://127.0.0.1:{port}"
            async with http.post(f"{base}/slots/start", data=body) as response:
                assert response.status == 200
                assert await response.read() == b'{"detail":"{}","status":"ok"}'
            assert bodies == [body]
            assert ledger.head["seq"] == 0  # memberd appends nothing for a start
            await agent.close()
            async with http.post(f"{base}/slots/start", data=body) as response:
                assert response.status == 503
                assert await response.json() == {
                    "error_code": "agent_unavailable",
                    "message": "the agent's start socket did not accept the start",
                }
        other_key = GEN.ec_key("not sandbox-api")
        (certs / "other.pem").write_bytes(private_pem(other_key))
        (certs / "other.crt").write_bytes(_pem(GEN.client_certificate(other_key)))
        stranger = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        stranger.check_hostname = False
        stranger.verify_mode = ssl.CERT_NONE
        stranger.load_cert_chain(certs / "other.crt", certs / "other.pem")
        async with ClientSession(connector=TCPConnector(ssl=stranger)) as http:
            with pytest.raises(Exception):
                async with http.post(
                    f"https://127.0.0.1:{port}/slots/start", data=body
                ) as response:
                    assert response.status != 200
        assert bodies == [body]
    finally:
        await agent.close()
        await runner.cleanup()


# the launch inputs --------------------------------------------------------------------------------


def _write_creds(tmp_path, member, **changes) -> tuple:
    leaf = changes.pop("leaf", None) or V4.member_leaf(member)
    session = changes.pop("session", member.session)
    config = changes.pop(
        "config",
        {
            "listen_host": "10.80.0.23",
            "listen_port": 8001,
            "lower_layers": "idmapped_shared",
            "member_id": member.member_id,
        },
    )
    files = {
        "ledger.key": private_pem(changes.pop("ledger_key", member.ledger_key)),
        "serving.key": private_pem(member.serving_key),
        "serving.crt": _pem(leaf),
        "issuer.crt": _pem(member.boot_cert),
        "member-session.json": ss.canonical(session),
        "member-session.sig": changes.pop("signature", member.signature).encode(),
        "memberd.json": json.dumps(config).encode(),
    }
    creds = tmp_path / "creds"
    creds.mkdir()
    for name, data in files.items():
        (creds / name).write_bytes(data)
    client = tmp_path / "client.crt"
    client.write_bytes(_pem(GEN.client_certificate(GEN.ec_key("sandbox-api-client"))))
    return creds, client


def _versioned(member):
    """The fixture member re-signed with this memberd's version label."""
    session = {**member.session, "memberd_version": MEMBERD_VERSION}
    member.session = session
    member.signature = ss.sign_member_session(
        session, member.boot_key, deterministic=True
    )
    return member


async def test_memberd_loads_its_credentials_cross_checked(tmp_path):
    member = _versioned(_member())
    creds, client = _write_creds(tmp_path, member)
    launch = member_config.load_member_launch(creds, client)
    assert launch.session == member.session and launch.listen_port == 8001
    assert launch.lower_layers == "idmapped_shared"
    assert member_config.MEMBERD_CONFIG_KEYS == (
        "listen_host",
        "listen_port",
        "lower_layers",
        "member_id",
    )
    assert ss.transcript_public_hex(launch.ledger_key) == (
        member.session["keys"]["ledger_ed25519"]
    )
    assert member_config.CREDENTIAL_NAMES == tuple(
        __import__("chutes_sandbox.launch", fromlist=["x"]).MEMBER_CREDENTIALS
    )


@pytest.mark.parametrize(
    "change",
    [
        "ledger_key",
        "member_id",
        "port",
        "version",
        "signature",
        "leaf",
        "config_keys",
        "lower_layers_absent",
        "lower_layers_unknown",
    ],
)
async def test_memberd_refuses_launch_inputs_that_disagree(tmp_path, change):
    member = _versioned(_member())
    kwargs: dict = {}
    if change == "ledger_key":
        kwargs["ledger_key"] = GEN.ed25519_key("another L")
    elif change == "member_id":
        kwargs["config"] = {
            "listen_host": "10.80.0.23",
            "listen_port": 8001,
            "lower_layers": "per_slot_copy",
            "member_id": V4.corpus.uuid_from("another member"),
        }
    elif change == "port":
        kwargs["config"] = {
            "listen_host": "10.80.0.23",
            "listen_port": 8002,
            "lower_layers": "per_slot_copy",
            "member_id": member.member_id,
        }
    elif change.startswith("lower_layers"):
        # memberd signs only a mode the agent named, and one of the two
        kwargs["config"] = {
            "listen_host": "10.80.0.23",
            "listen_port": 8001,
            "member_id": member.member_id,
        }
        if change == "lower_layers_unknown":
            kwargs["config"]["lower_layers"] = "idmapped"
    elif change == "version":
        session = {**member.session, "memberd_version": "memberd-v0"}
        kwargs["session"] = session
        kwargs["signature"] = ss.sign_member_session(
            session, member.boot_key, deterministic=True
        )
    elif change == "signature":
        kwargs["signature"] = _versioned(_member("memberd/other")).signature
    elif change == "leaf":
        kwargs["leaf"] = V4.member_leaf(_versioned(_member("memberd/other")))
    else:
        kwargs["config"] = {
            "listen_host": "10.80.0.23",
            "listen_port": 8001,
            "lower_layers": "per_slot_copy",
        }
    creds, client = _write_creds(tmp_path, member, **kwargs)
    with pytest.raises(LaunchError):
        member_config.load_member_launch(creds, client)


async def test_ksm_must_be_off_and_the_sibling_map_is_read_canonical(tmp_path):
    run = tmp_path / "ksm"
    assert member_config.ksm_state(run) == "off"  # a kernel without KSM
    run.write_text("0\n")
    assert member_config.ksm_state(run) == "off"
    run.write_text("1\n")
    with pytest.raises(LaunchError, match="KSM is on"):
        member_config.ksm_state(run)
    cpus = tmp_path / "cpu"
    for cpu, text in enumerate(["0,2", "1,3", "0,2", "1-1,3"]):
        path = cpus / f"cpu{cpu}" / "topology" / "thread_siblings_list"
        path.parent.mkdir(parents=True)
        path.write_text(text + "\n")
    assert member_config.cpu_siblings(4, cpus) == ["0,2", "1,3", "0,2", "1,3"]
    with pytest.raises(LaunchError):
        member_config.cpu_siblings(5, cpus)


@pytest.mark.parametrize("mode", ["idmapped_shared", "per_slot_copy"])
async def test_member_open_signs_the_self_check_ksm_the_shape_siblings_mode_and_domain(
    mode,
):
    member = _versioned(_member())
    data = member_config.open_data(
        member.session,
        GEN.ISOLATION_V3["tdx"],
        ksm="off",
        siblings=V4.thread_siblings(8),
        lower_layers=mode,
    )
    assert data["isolation"] == {**GEN.ISOLATION_V3["tdx"], "ksm": "off"}
    assert data["shape"] == member.session["shape"]
    assert data["trust_domain"] == member.session["trust_domain"]
    assert data["lower_layers"] == mode
    assert sorted(data) == sorted(ss.MEMBER_OPEN_KEYS)
    ledger = Ledger(member.session, member.signature, member.ledger_key)
    ledger.open(data)
    checked = _check(ledger)
    assert checked["state"] == "open" and checked["lower_layers"] == mode


async def test_memberd_refuses_to_sign_a_member_open_without_a_known_mode():
    """memberd walks member_open before it signs it, so an unknown or missing mode is never signed
    (the verifier's schema refuses both)."""
    member = _versioned(_member())
    data = member_config.open_data(
        member.session,
        GEN.ISOLATION_V3["tdx"],
        ksm="off",
        siblings=V4.thread_siblings(8),
        lower_layers="idmapped",
    )
    ledger = Ledger(member.session, member.signature, member.ledger_key)
    with pytest.raises(LedgerError):
        ledger.open(data)
    del data["lower_layers"]
    with pytest.raises(LedgerError):
        ledger.open(data)
    assert ledger.entries == []


async def test_memberd_main_takes_no_arguments():
    from chutes_sandbox_member.__main__ import main

    assert main(["extra"]) == 2


async def test_a_sigterm_seals_an_open_ledger_once(tmp_path, monkeypatch):
    """``__main__``'s SIGTERM: ``member_close {sigterm}`` unless the agent sealed it already."""
    member = _member()
    ledger = _ledger(member)
    ledger.close("sigterm")
    with pytest.raises(Sealed):
        ledger.close("sigterm")
    assert _check(ledger)["close"]["reason"] == "sigterm"
    await asyncio.sleep(0)


# The slices' effective CPUs and the egress slice's OOM counters -------------------


def _events(path, oom, oom_kill) -> None:
    path.write_text(
        f"low 0\nhigh 0\nmax {oom}\noom {oom}\noom_kill {oom_kill}\noom_group_kill 0\n"
    )


async def test_the_slices_are_read_from_cgroupfs_canonical(tmp_path):
    """``cpuset.cpus.effective`` of both slices in the canonical form, and the egress slice's
    counters from ``memory.events`` (the slice and its brokers) and ``memory.events.local``
    (the slice's own); unreadable counters are None, unreadable CPUs refuse."""
    from chutes_sandbox_member import slices

    control = tmp_path / "chutes.slice" / "chutes-control.slice"
    egress = (
        tmp_path
        / "chutes.slice"
        / "chutes-sandbox.slice"
        / "chutes-sandbox-egress.slice"
    )
    for directory in (control, egress):
        directory.mkdir(parents=True)
    # systemd's naming rule: each dash a level below the root slice
    assert slices.slice_path("chutes-control.slice") == Path(
        "chutes.slice/chutes-control.slice"
    )
    for bad in ("chutes-.slice", "x.service", ".slice", "a\\x2db.slice"):
        with pytest.raises(ValueError):
            slices.slice_path(bad)
    # a flat path (where nothing is) is not read
    (tmp_path / "chutes-control.slice").mkdir()
    (tmp_path / "chutes-control.slice" / "cpuset.cpus.effective").write_text("0-7\n")
    (control / "cpuset.cpus.effective").write_text("0\n")
    (egress / "cpuset.cpus.effective").write_text("0,1\n")
    assert slices.control_cpus_effective(tmp_path) == {
        "control_slice": "0",
        "egress_slice": "0-1",
    }
    assert slices.egress_slice_oom(tmp_path) is None
    _events(egress / "memory.events", 2, 1)
    _events(egress / "memory.events.local", 0, 0)
    assert slices.egress_slice_oom(tmp_path) == {
        "local_oom": 0,
        "oom": 2,
        "oom_kill": 1,
    }
    (egress / "memory.events.local").write_text("low 0\noom x\noom_kill 0\n")
    assert slices.egress_slice_oom(tmp_path) is None
    for text in ("", "0-a", "3-1", "\n"):
        (egress / "cpuset.cpus.effective").write_text(text)
        with pytest.raises(slices.SliceReadError):
            slices.control_cpus_effective(tmp_path)
    (egress / "cpuset.cpus.effective").unlink()
    with pytest.raises(slices.SliceReadError):
        slices.control_cpus_effective(tmp_path)
