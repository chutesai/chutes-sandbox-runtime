"""Single use across agent restarts (the state file on the agent's tmpfs)."""

from __future__ import annotations

import asyncio
import json

import pytest
from chutes_sandbox.dispatch import build_sandbox_handler
from chutes_sandbox.start import SandboxStarter
from chutes_sandbox.state import StateFile

from .fakes import START, FakeTD, payload
from .test_start import Clock

pytestmark = pytest.mark.asyncio
SANDBOX_ID = payload()["sandbox_id"]
UNIT = f"chutes-sandboxd@{SANDBOX_ID}.service"


def _handler(td: FakeTD, clock: Clock):
    starter = SandboxStarter(
        server_id=START["registration"]["server_id"],
        provision_sentinel_path="/nonexistent",
        owner_ssh_user="chutes",
        host=td.host,
        sleep=clock.sleep,
        monotonic=clock.monotonic,
        dot_probe=lambda *args: asyncio.sleep(0),
        provisioned_boot_reason=lambda path, user: None,
    )
    return build_sandbox_handler(object(), starter=starter), starter


def _poweroffs(td: FakeTD) -> int:
    return sum(
        1 for call in td.calls if call == ["systemctl", "--no-block", "poweroff"]
    )


async def _run_background(starter, clock, steps=40):
    for _ in range(steps):
        await asyncio.sleep(0)
        clock.advance(0.5)
    await asyncio.wait_for(starter.drain(), 5)


async def test_no_state_file_is_a_normal_start(tmp_path):
    td = FakeTD(tmp_path)
    clock = Clock()
    handler, starter = _handler(td, clock)
    assert handler.restarted is False
    ack = await handler("start_sandbox", payload())
    assert ack["status"] == "ok"
    await _run_background(starter, clock)
    assert _poweroffs(td) == 0


@pytest.mark.parametrize("state", ["starting", "bootstrap", "failed", "unreadable"])
async def test_a_state_file_in_any_state_refuses_stops_sandboxd_and_powers_off_once(
    tmp_path, state
):
    td = FakeTD(tmp_path)
    clock = Clock()
    if state == "unreadable":
        td.paths.state_dir.mkdir(parents=True)
        td.paths.state_file.write_text("{garbage")
    else:
        StateFile(td.paths.state_file).create(SANDBOX_ID, "a" * 64)
        StateFile(td.paths.state_file).update(state=state)
    td.units[UNIT] = "active"
    handler, starter = _handler(td, clock)
    assert handler.restarted is True
    ack = await handler("start_sandbox", payload())
    assert ack["status"] == "failed"
    assert json.loads(ack["detail"])["code"] == "already_started"
    assert (await handler("deploy_chute", {}))["detail"] == "sandbox_class"
    assert td.podman_calls == []
    await _run_background(starter, clock)
    assert _poweroffs(td) == 1
    if state == "unreadable":
        assert ["systemctl", "stop", "chutes-sandboxd@*.service"] in td.calls
        # And every prepared slot's sandboxd (the warm template)
        assert ["systemctl", "stop", "chutes-sandboxd-warm@*.service"] in td.calls
    else:
        assert ["systemctl", "stop", "--no-block", UNIT] in td.calls
        stop = td.calls.index(["systemctl", "stop", "--no-block", UNIT])
        poweroff = td.calls.index(["systemctl", "--no-block", "poweroff"])
        assert stop < poweroff


async def test_the_wait_for_sandboxd_is_bounded_at_ten_seconds(tmp_path):
    td = FakeTD(tmp_path)
    clock = Clock()
    StateFile(td.paths.state_file).create(SANDBOX_ID, "a" * 64)
    td.units[UNIT] = "active"

    async def stubborn(argv, timeout=None, input=None):
        from chutes_sandbox.host import CommandResult

        td.calls.append(list(argv))
        if argv[:2] == ["systemctl", "is-active"]:
            return CommandResult(0, "deactivating\n", "")
        return CommandResult(0, "", "")

    td.host.runner = stubborn
    handler, starter = _handler(td, clock)
    for _ in range(60):
        await asyncio.sleep(0)
        clock.advance(0.5)
    await asyncio.wait_for(starter.drain(), 5)
    checks = [call for call in td.calls if call[:2] == ["systemctl", "is-active"]]
    assert 15 <= len(checks) <= 21  # every 0.5 s for at most 10 s
    assert td.calls[-1] == ["systemctl", "--no-block", "poweroff"]


async def test_the_stop_bound_counts_slow_systemctl_calls(tmp_path):
    """Each systemctl call may take almost its whole timeout: the 10 s bound covers the stop
    request, every status query and every sleep."""
    from chutes_sandbox.host import CommandResult, Host
    from chutes_sandbox.launch import stop_sandboxd_bounded

    now = 0.0
    timeouts = []

    async def slow(argv, timeout=None, input=None):
        nonlocal now
        timeouts.append(timeout)
        now += min(4.9, timeout)  # a slow call ends at its timeout at the latest
        return CommandResult(0, "deactivating\n", "")

    async def sleep(seconds):
        nonlocal now
        now += seconds

    stopped = await stop_sandboxd_bounded(
        Host(runner=slow), SANDBOX_ID, sleep=sleep, monotonic=lambda: now
    )
    assert stopped is False
    assert now <= 10.0 + 1e-9, now
    assert all(0 < timeout <= 5 for timeout in timeouts), timeouts


async def test_state_file_is_root_only_and_exclusive(tmp_path):
    td = FakeTD(tmp_path)
    state = StateFile(td.paths.state_file)
    state.create(SANDBOX_ID, "a" * 64)
    assert oct(td.paths.state_file.stat().st_mode & 0o777) == "0o600"
    with pytest.raises(FileExistsError):
        state.create(SANDBOX_ID, "b" * 64)
    state.update(state="bootstrap", ack={"status": "ok", "detail": "{}"})
    assert oct(td.paths.state_file.stat().st_mode & 0o777) == "0o600"
    with pytest.raises(ValueError):
        state.update(state="running")


async def test_every_sandboxd_of_both_templates_is_stopped_at_once(tmp_path):
    """An agent that cannot name its sandboxd stops every cold and every warm one; the two stops run
    together, so neither waits out the other's bound."""
    from chutes_sandbox import launch

    td = FakeTD(tmp_path)
    stopping: list[str] = []
    both = asyncio.Event()
    original = td.run

    async def run(argv, timeout=None, input=None):
        if argv[:2] == ["systemctl", "stop"]:
            stopping.append(argv[2])
            if len(stopping) == 2:
                both.set()
            await asyncio.wait_for(both.wait(), 5)
        return await original(argv, timeout, input)

    td.host.runner = run
    await asyncio.wait_for(launch.stop_every_sandboxd(td.host), 10)
    assert sorted(stopping) == [
        "chutes-sandboxd-warm@*.service",
        "chutes-sandboxd@*.service",
    ]
