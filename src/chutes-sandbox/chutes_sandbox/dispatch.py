"""The sandbox class's command handler (``service.py`` selects it).

The class of the TD's shape (its ``platform-shapes.json`` row for its CPU count, a row of
``ss.SHAPES_V4``) decides who takes the commands:

* an isolated shape: ``start_sandbox`` goes to the single-use starter; ``claim_member``,
  ``prepare_slots``, ``release_slot`` and ``release_member`` answer ``class_refused`` and change
  nothing, so the start stays single use;
* a shared shape: ``claim_member``, ``prepare_slots``, ``start_sandbox``, ``release_slot``
  and ``release_member`` go to the ``MemberStarter`` (``chutes_sandbox.member``); a start memberd
  relays (``POST /slots/start``) is this handler's ``start_sandbox`` too;
* a TD whose shape cannot be told (the measured configuration is unreadable, or no row names its
  CPU count): ``start_sandbox`` goes to the single-use starter, which refuses it with the same
  code and powers off; the member commands answer that code.

The four ordinary commands answer ``{status: "rejected", detail: "sandbox_class"}``; anything
else answers ``unknown_command``, as the ordinary handler does.

A sandbox-class agent that starts and finds the state file (in any state) is a restart in
the same boot. It refuses every command (a start gets ``already_started``), stops
``chutes-sandboxd@<id>`` (SIGTERM: sandboxd signs ``close`` with ``monitor_lost``), waits until
the unit is inactive (at most 10 s), then powers the TD off. A shared member's agent that finds
``member-state.json`` refuses every command (``already_claimed``), stops every sandboxd, seals the
member ledger (``member_close {reason: "agent_restart"}``), stops memberd and powers off
(``member.retire_after_member_restart``). Across a reboot the state files are gone with the tmpfs,
and VM deletion is the backstop.
"""

from __future__ import annotations

import asyncio
import logging
from typing import Any, Awaitable, Callable

from .errors import ClassRefused, StartError
from .host import Host
from .measured import load_measured, shape_class
from .member import MemberStarter, retire_after_member_restart
from .start import SandboxStarter, error_ack, failed_ack
from .state import MemberStateFile, StateFile

logger = logging.getLogger("chutes_sandbox.dispatch")

ORDINARY_COMMANDS = (
    "deploy_chute",
    "stop_instance",
    "seal_egress",
    "collect_runtime_evidence",
)
START_COMMAND = "start_sandbox"
MEMBER_COMMANDS = ("claim_member", "prepare_slots", "release_slot", "release_member")
SANDBOX_CLASS_REJECTION = {"status": "rejected", "detail": "sandbox_class"}

CommandHandler = Callable[[str, dict], Awaitable[dict]]


def classify(host: Host) -> tuple[str | None, StartError | None]:
    """``(class, None)`` for the TD's shape, or ``(None, error)`` when it cannot be told."""
    try:
        measured = load_measured(host.paths.etc_sandbox, host.paths.certs_d)
        return shape_class(measured.shape_for(host.cpus())), None
    except StartError as exc:
        return None, exc


def build_sandbox_handler(
    runner: Any,
    *,
    host: Host | None = None,
    starter: SandboxStarter | None = None,
    member: MemberStarter | None = None,
) -> CommandHandler:
    """Build the handler over the agent's runner (its config and server id)."""
    host = host or (starter.host if starter is not None else Host())
    config = getattr(runner, "config", None)
    if starter is None:
        starter = SandboxStarter(
            server_id=runner.server_id,
            provision_sentinel_path=config.provision_sentinel_path,
            owner_ssh_user=config.owner_ssh_user,
            host=host,
        )
    kind, error = classify(starter.host)
    if member is None and kind == "shared_vm":
        member = MemberStarter(
            server_id=runner.server_id,
            provision_sentinel_path=config.provision_sentinel_path,
            owner_ssh_user=config.owner_ssh_user,
            host=starter.host,
        )
    state = StateFile(starter.host.paths.state_file)
    restarted = state.exists()
    member_state = MemberStateFile(starter.host.paths.member_state_file)
    member_restarted = member_state.exists()
    if restarted:
        try:
            record = state.read() or {}
        except (OSError, ValueError):
            record = {}
        logger.error(
            "the sandbox agent restarted after a start: refusing and powering off"
        )
        starter.poweroff_requested = True
        task = asyncio.ensure_future(
            _retire_after_restart(starter, record.get("sandbox_id"))
        )
        starter._background.add(task)
        task.add_done_callback(starter._background.discard)
    elif member_restarted:
        logger.error(
            "the sandbox agent restarted after a member claim: refusing and powering off"
        )
        starter.poweroff_requested = True
        if member is not None:
            member.poweroff_requested = True
        task = asyncio.ensure_future(
            retire_after_member_restart(
                starter.host, member.link if member is not None else None
            )
        )
        starter._background.add(task)
        task.add_done_callback(starter._background.discard)

    async def handler(command: str, data: dict) -> dict:
        if command in ORDINARY_COMMANDS:
            return dict(SANDBOX_CLASS_REJECTION)
        if command != START_COMMAND and command not in MEMBER_COMMANDS:
            return {"status": "unknown_command", "detail": command}
        if member_restarted:
            return failed_ack(
                "already_claimed", "the sandbox agent restarted after a member claim"
            )
        if command == START_COMMAND:
            if restarted:
                return failed_ack(
                    "already_started", "the sandbox agent restarted after a start"
                )
            if kind == "shared_vm":
                return await member.start(data)
            return await starter.start(data)
        if kind == "shared_vm":
            return await getattr(member, MEMBER_METHODS[command])(data)
        if kind is None:
            return error_ack(error)
        return error_ack(ClassRefused(f"{command} on an isolated shape"))

    if member is not None:
        # A start memberd relays (``POST /slots/start``) is this handler's start_sandbox, so
        # it meets every check a command-channel start meets, a restarted agent's refusal too.
        async def relayed_start(payload: dict) -> dict:
            return await handler(START_COMMAND, payload)

        member.relay_start = relayed_start
    handler.starter = starter  # type: ignore[attr-defined]
    handler.member = member  # type: ignore[attr-defined]
    handler.restarted = restarted or member_restarted  # type: ignore[attr-defined]
    return handler


MEMBER_METHODS = {
    "claim_member": "claim",
    "prepare_slots": "prepare_slots",
    "release_slot": "release_slot",
    "release_member": "release_member",
}


async def _retire_after_restart(
    starter: SandboxStarter, sandbox_id: str | None
) -> None:
    from . import launch

    if sandbox_id:
        await launch.stop_sandboxd_bounded(
            starter.host, sandbox_id, sleep=starter.sleep, monotonic=starter.monotonic
        )
    else:
        await launch.stop_every_sandboxd(starter.host)
    await launch.request_poweroff(starter.host)
