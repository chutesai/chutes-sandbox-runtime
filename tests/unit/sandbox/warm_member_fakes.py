"""Fakes: the shared member TD whose prepared (warm) slots' sandboxd units run in
process.

``WarmMemberTD`` is ``member_fakes.MemberTD`` with a short runtime root (the handoff and relay
sockets stay within AF_UNIX's 108 bytes) whose systemd also runs the warm template:

* ``systemctl start chutes-sandboxd-warm@<token>.service`` starts that slot's sandboxd as the
  unit's ``serve --warm`` does up to its READY=1: a real ``HandoffServer`` waiting on the slot's
  handoff socket. The bundle it takes is checked by sandboxd's own ``load_warm_launch`` (the
  signatures, the leaf, ``ledger_open`` and the slot) and the launch is kept in ``launches`` by
  sandbox id, as a cold slot's;
* stopping a warm unit whose sandboxd took its handoff writes its close report as sandboxd does
  (a close outcome signed by its T, at ``/run/chutes-sandbox/<token>/close.json``); a waiting one
  exits with nothing.

``member`` builds the real ``MemberStarter`` over it, ``claimed`` claims it, and ``memberd_app``
is memberd's real app (the ``build_app``: the ledger routes and the ``POST /slots/start`` relay)
over the TD's real ledger, relaying to the agent's start socket. Nothing here runs a real command.
"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

from aiohttp import web
from chutes_sandbox import slot_relay
from chutes_sandbox.member import MemberStarter
from chutes_sandbox_common import sandbox_session as ss
from chutes_sandbox_member.app import build_app
from chutes_sandboxd.config import CREDENTIAL_NAMES, LaunchError, load_warm_launch
from chutes_sandboxd.handoff import HandoffError, HandoffServer
from chutes_sandboxd.member_link import MemberLink
from chutes_sandboxd.objects import WARM_SANDBOXD_UNIT, parse_slot_token

from .fakes import START_V4
from .member_fakes import MemberTD, claims, shared_payload

WARM_PREFIX = "chutes-sandboxd-warm@"


def warm_unit(token: str) -> str:
    return WARM_SANDBOXD_UNIT.format(token)


class WarmMemberTD(MemberTD):
    """A shared member's TD with in-process warm sandboxd units (the module docstring)."""

    def __init__(self, tmp_path: Path, **kwargs):
        super().__init__(tmp_path, **kwargs)
        self.paths.run_root = tmp_path / "r"
        self.paths.run_root.mkdir()
        self.waiting: dict[str, asyncio.Task] = {}
        self.warm_launched: dict[str, object] = {}
        self.handoffs: list[str] = []
        self.refuse_handoff: set[str] = set()

    async def run(self, argv, timeout=None, input=None):
        argv = list(argv)
        if argv[:2] == ["systemctl", "start"] and argv[2].startswith(WARM_PREFIX):
            failed = self._failed(argv)
            if failed is None:
                token = argv[2][len(WARM_PREFIX) : -len(".service")]
                assert parse_slot_token(token) is not None, token
                server = HandoffServer(
                    token,
                    CREDENTIAL_NAMES,
                    run_root=self.paths.run_root,
                    peer_ok=lambda writer: True,
                )
                await server.start()  # READY=1: the unit's start returns once it waits
                self.waiting[token] = asyncio.ensure_future(
                    self._sandboxd(server, token)
                )
        if argv[:2] == ["systemctl", "stop"] and not self._failed(argv):
            for unit in [item for item in argv[2:] if item.startswith(WARM_PREFIX)]:
                token = unit[len(WARM_PREFIX) : -len(".service")]
                task = self.waiting.pop(token, None)
                if task is not None:
                    task.cancel()
                self._warm_close_report(token)
        return await super().run(argv, timeout, input)

    async def _sandboxd(self, server: HandoffServer, token: str) -> None:
        try:
            files = await server.receive()
            if token in self.refuse_handoff:
                raise LaunchError("a refused handoff (test)")
            launch = load_warm_launch(
                token,
                files,
                self.paths.etc_sandbox / "sandbox-api-client.crt",
                image_store_view=self.view_path,
                runtime_file=self.paths.oci_runtime_gvisor,
            )
        except (HandoffError, LaunchError) as exc:
            await server.answer(False, str(exc))
            return
        except asyncio.CancelledError:
            await server.close()
            raise
        self.handoffs.append(token)
        self.warm_launched[token] = launch
        self.launches[launch.sandbox_id] = launch
        await server.answer(True)

    def _warm_close_report(self, token: str) -> None:
        started = self.warm_launched.get(token)
        directory = self.paths.run_root / token
        if self.silent_close or started is None or not directory.is_dir():
            return
        record = {
            "schema": ss.RECORD_SCHEMA_V4,
            "sandbox_id": started.sandbox_id,
            "session_sha256": ss.session_sha256(started.session),
            "seq": 9,
            "op": "close",
            "stage": "outcome",
        }
        signature = ss.sign_record(record, started.transcript_key)
        (directory / "close.json").write_bytes(
            ss.canonical({"record": record, "signature": signature})
        )
        self.close_reports.append(started.sandbox_id)

    async def stop_waiting(self) -> None:
        for task in list(self.waiting.values()):
            task.cancel()
        await asyncio.gather(*self.waiting.values(), return_exceptions=True)
        self.waiting.clear()


class Clock:
    def __init__(self):
        self.now = 0.0
        self.waiters: list = []

    async def sleep(self, seconds: float) -> None:
        future = asyncio.get_running_loop().create_future()
        self.waiters.append((self.now + seconds, future))
        try:
            await future
        finally:
            self.waiters = [(d, f) for d, f in self.waiters if f is not future]

    def advance(self, seconds: float) -> None:
        self.now += seconds
        for deadline, future in list(self.waiters):
            if deadline <= self.now and not future.done():
                future.set_result(None)

    def monotonic(self) -> float:
        return self.now


def member(td: WarmMemberTD, clock: Clock | None = None, **kwargs) -> MemberStarter:
    async def probe(upstreams, ca_bundle):
        return None

    clock = clock or Clock()
    starter = MemberStarter(
        server_id=START_V4["registrations"][td.tee]["shared_vm"]["server_id"],
        provision_sentinel_path=str(td.root / "run/chutes-provision/provisioned"),
        owner_ssh_user="chutes",
        host=td.host,
        sleep=clock.sleep,
        monotonic=clock.monotonic,
        link=kwargs.pop("link", None) or MemberLink(td.member_socket),
        dot_probe=kwargs.pop("dot_probe", probe),
        provisioned_boot_reason=kwargs.pop(
            "provisioned_boot_reason", lambda path, user: None
        ),
        relay_peer_ok=kwargs.pop("relay_peer_ok", lambda writer: True),
        **kwargs,
    )
    starter.test_clock = clock  # type: ignore[attr-defined]
    return starter


async def settle(starter: MemberStarter) -> None:
    """Let the background retirement run (its poweroff delay on the test clock) and close the
    relayed start socket."""
    clock = starter.test_clock  # type: ignore[attr-defined]
    for _ in range(40):
        await asyncio.sleep(0)
        clock.advance(1)
    await asyncio.wait_for(starter.drain(), 5)


async def claimed(
    tmp_path: Path,
    *,
    tee: str = "tdx",
    kind: str = "direct",
    copies: bool = True,
    **kwargs,
):
    """A claimed warm member; ``copies``: its lower-layer mode (``MemberTD``)."""
    gvisor = kwargs.pop("gvisor", False)
    td = WarmMemberTD(tmp_path, tee=tee, copies=copies)
    claim = claims()[f"{kind}_{tee}"]
    if gvisor:  # A gVisor member (its measured runtime file installed first)
        from .gvisor_fakes import gvisor_claim, install_runtime

        install_runtime(td)
        claim = gvisor_claim(claim)
    starter = member(td, **kwargs)
    ack = await starter.claim(claim)
    assert ack["status"] == "ok", ack
    return td, starter


def detail(ack: dict) -> dict:
    return json.loads(ack["detail"])


def slot_payload(base: str, index: int, slot_class: str, sandbox_id: str) -> dict:
    """A shared start vector moved to slot ``index`` of ``slot_class``, its own sandbox id."""
    payload = shared_payload(base)
    payload["sandbox_id"] = sandbox_id
    payload["boundary"]["slot"] = {"class": slot_class, "index": index}
    payload["runtime"] = json.loads(
        json.dumps(START_V4["runtime_policies"][slot_class])
    )
    return payload


def prepare_payload(
    starter: MemberStarter,
    prepare: list,
    *,
    images: list,
    discard: list | None = None,
    **changes,
) -> dict:
    claim = starter.claim_payload
    payload = {
        "discard": list(discard or []),
        "images": [json.loads(json.dumps(image)) for image in images],
        "member_id": claim["member_id"],
        "prepare": [{"class": c, "index": i} for i, c in prepare],
        "trust_domain": dict(claim["trust_domain"]),
    }
    payload.update(changes)
    return payload


def memberd_app(td: WarmMemberTD, *, timeout: float = 30.0) -> web.Application:
    """memberd's real app over the TD's real ledger, relaying to the agent's start socket."""
    return build_app(
        td.ledger,
        serving_cert_pem=td.member_launch.serving_cert_pem.decode("ascii"),
        client_spki_sha256=None,
        agent_socket=td.host.paths.agent_socket,
        relay_timeout=timeout,
    )


__all__ = [
    "Clock",
    "WarmMemberTD",
    "claimed",
    "detail",
    "member",
    "memberd_app",
    "prepare_payload",
    "settle",
    "slot_payload",
    "slot_relay",
    "warm_unit",
]
