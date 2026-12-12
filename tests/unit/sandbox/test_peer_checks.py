"""The local sockets' peer checks. A prepared slot's handoff socket takes the agent only, and the
agent's relayed start socket memberd only. The egress link takes the egress service of the sandbox's
object key, so a warm slot's egress units, started under its token, are not refused. memberd's own
ledger socket and its peer check (``head`` for the agent and a cold or warm sandboxd, ``append`` for
the agent) are memberd's (``chutes_sandbox_member.local.peer_role``) and tested there.
Function-based tests over a fake ``/proc``.
"""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

import pytest
from chutes_sandboxd import egress_link, peers
from chutes_sandboxd.egress_link import EgressLink, peer_is_the_egress_service

SANDBOX_ID = "6a1b2c3d-4e5f-4a6b-8c7d-8e9f0a1b2c3d"
TOKEN = "slot-3-0"
DYNAMIC_UID = 61200
CONTROL = "/chutes.slice/chutes-control.slice"
UNITS = {
    1: f"{CONTROL}/chutes-agent.service",
    2: f"{CONTROL}/chutes-sandbox-member.service",
    3: f"{CONTROL}/chutes-sandboxd@{SANDBOX_ID}.service",
    4: f"{CONTROL}/chutes-sandboxd-warm@{TOKEN}.service",
    5: f"/chutes.slice/chutes-sandbox-egress.slice/chutes-sandbox-egress@{TOKEN}.service",
    6: f"{CONTROL}/chutes-sandboxd@{TOKEN}.service",  # a token on the cold template
    7: f"{CONTROL}/chutes-sandboxd-warm@{SANDBOX_ID}.service",  # an id on the warm one
    8: "/system.slice/ssh.service",
    9: f"/chutes-sandboxes/{TOKEN}/libpod-abc/container",
    10: "/",
}


@pytest.fixture
def proc(tmp_path) -> Path:
    for pid, path in UNITS.items():
        (tmp_path / str(pid)).mkdir()
        (tmp_path / str(pid) / "cgroup").write_text(f"0::{path}\n")
    # a mixed v1/v2 host: only the unified line names the unit
    (tmp_path / "11").mkdir()
    (tmp_path / "11" / "cgroup").write_text(
        "12:pids:/chutes-agent.service\n0::/system.slice/other.service\n"
    )
    return tmp_path


def test_the_peer_unit_is_the_last_component_of_its_unified_cgroup(proc):
    assert peers.peer_unit(1, proc) == "chutes-agent.service"
    assert peers.peer_unit(4, proc) == f"chutes-sandboxd-warm@{TOKEN}.service"
    assert peers.peer_unit(11, proc) == "other.service"
    assert peers.peer_unit(10, proc) is None  # the root cgroup
    assert peers.peer_unit(99, proc) is None  # gone


def test_the_handoff_takes_the_agent_and_the_relayed_start_takes_memberd(proc):
    assert peers.agent_peer(1, 0, proc_root=proc)
    assert not any(peers.agent_peer(pid, 0, proc_root=proc) for pid in (2, 3, 4, 8, 11))
    assert peers.member_peer(2, 0, proc_root=proc)
    assert not any(peers.member_peer(pid, 0, proc_root=proc) for pid in (1, 3, 4, 8))
    assert not peers.member_peer(2, 1000, proc_root=proc)


# the egress link (egress_link.py:150-160), keyed by the object key -----------------------------------


def test_the_egress_peer_is_the_egress_service_of_the_object_key(tmp_path):
    (tmp_path / "5").mkdir()
    (tmp_path / "5" / "cgroup").write_text(f"0::{UNITS[5]}\n")
    check = peer_is_the_egress_service
    assert check(5, DYNAMIC_UID, TOKEN, proc_root=tmp_path)
    assert not check(5, DYNAMIC_UID, SANDBOX_ID, proc_root=tmp_path)
    assert not check(5, 0, TOKEN, proc_root=tmp_path)  # never root
    assert not check(5, 1000, TOKEN, proc_root=tmp_path)  # not a dynamic user
    assert not check(5, DYNAMIC_UID, "../x", proc_root=tmp_path)  # not an object key


def _link(monkeypatch, *, object_key=None) -> EgressLink:
    monkeypatch.setattr(
        egress_link, "peer_credentials", lambda sock: (5, DYNAMIC_UID, DYNAMIC_UID)
    )
    monkeypatch.setattr(
        egress_link, "cgroup_of", lambda pid, proc_root=None: f"0::{UNITS[5]}\n"
    )
    daemon = SimpleNamespace(sandbox_id=SANDBOX_ID)
    kwargs = {} if object_key is None else {"object_key": object_key}
    return EgressLink(daemon, Path("/nonexistent/egress.sock"), **kwargs)


def test_a_warm_slots_link_takes_the_egress_service_started_under_its_token(
    monkeypatch,
):
    writer = SimpleNamespace(get_extra_info=lambda name: None)
    assert _link(monkeypatch, object_key=TOKEN).peer_ok(writer)
    # keyed by the sandbox id, the same peer is another sandbox's service: refused
    assert not _link(monkeypatch).peer_ok(writer)


@pytest.mark.asyncio
async def test_the_egress_service_connects_to_its_keys_link_and_takes_no_other_instance(
    monkeypatch, tmp_path
):
    from chutes_sandbox_egress import __main__ as egress_main

    monkeypatch.setattr(egress_main, "RUN_ROOT", tmp_path)
    seen = []

    class Stop(Exception):
        pass

    def link(path, policy):
        seen.append(path)
        raise Stop

    monkeypatch.setattr(egress_main, "SandboxdLink", link)
    monkeypatch.setattr(egress_main, "ETC", tmp_path / "etc")
    monkeypatch.setattr(egress_main, "client_context", lambda path: None)
    monkeypatch.setattr(egress_main, "activated_sockets", lambda: [])
    monkeypatch.setattr(egress_main, "classify", lambda sockets: {})
    monkeypatch.setattr(
        egress_main.plans, "validate_platform_endpoints", lambda value: value
    )
    (tmp_path / "etc").mkdir()
    for name in ("platform-endpoints.json", "dns-upstreams.json"):
        (tmp_path / "etc" / name).write_text("{}")
    with pytest.raises(Stop):
        await egress_main.serve(TOKEN)
    assert seen == [tmp_path / TOKEN / "egress" / "egress.sock"]
    for instance in ("../x", "", f"{TOKEN}/../{SANDBOX_ID}"):
        with pytest.raises(ValueError, match="neither a sandbox id nor a slot token"):
            await egress_main.serve(instance)
    assert len(seen) == 1
