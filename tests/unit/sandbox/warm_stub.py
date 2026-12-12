"""memberd's app and a stand-in for the warm branch of the ``MemberStarter.start``, over
``chutes_sandbox.slot_relay`` and ``chutes_sandbox.warm``, for the warm start's end-to-end and
latency tests.

* ``memberd_app`` is memberd's real app, the ``chutes_sandbox_member.app.build_app`` (its
  pinned-client middleware, ``client_max_size=1024``, its ledger routes and the relay route it
  mounts with ``slot_relay.add_routes``), over a ledger of the fixtures' member at
  ``member_open``.
* ``WarmStartStub.start`` stands in for ``MemberStarter.start(payload)``'s warm branch
  (``chutes_sandbox/member.py``) in the relay protocol's tests (``test_slot_relay.py``); the real
  branch, with ``prepare_slots``, runs end to end in ``test_member_warm.py`` and
  ``test_warm_latency.py``. Under one lock it first looks the sandbox id up (the
  ``SlotTable.by_sandbox``): a start already recorded is answered with its recorded ack when its
  ``start_request_sha256`` is the recorded one, and ``already_started`` otherwise. Then it runs the
  warm start as ``chutes_sandbox.warm``'s docstring says: take the prepared slot the payload names
  (start payload v3's ``boundary.slot``), record the entry, acquire the payload's image with the
  token as holder, create the container ``sbx-<sandbox id>`` under the slot's token, hand the seven
  files off to the slot's waiting sandboxd, start its egress service, and record the ack. It signs
  nothing: the session is the fixture for the slot, with its ``slot_open`` link (the member builds
  and signs session v4, reads the container back with the slot's posture and appends ``slot_open``;
  none of that is stubbed here).

``WarmTD`` is the ``SharedTD`` whose ``systemctl start chutes-sandboxd-warm@<token>.service``
starts that slot's sandboxd in process: a real ``HandoffServer`` that takes the bundle, runs the
real ``config.load_warm_launch`` checks on it (signatures, leaf, slot) and answers, as the unit's
``serve --warm`` does once it serves.
"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

from aiohttp import web
from chutes_sandbox import container, pull, slot_relay, warm
from chutes_sandbox.errors import StartError
from chutes_sandbox.image_store import MemberImageStore
from chutes_sandbox.start import failed_ack, ok_ack, request_digest
from chutes_sandbox_common import sandbox_session as ss
from chutes_sandbox_member.app import build_app
from chutes_sandbox_member.ledger import Ledger
from chutes_sandboxd.config import (
    CREDENTIAL_NAMES,
    LaunchError,
    load_warm_launch,
)
from chutes_sandboxd.handoff import HandoffError, HandoffServer
from chutes_sandboxd.objects import WARM_SANDBOXD_UNIT, parse_slot_token
from cryptography.hazmat.primitives import serialization

from .storage_fakes import GIB, SharedTD
from .warm_material import (
    GEN,
    V4,
    _built,
    client_certificate_pem,
    member,
    warm_files,
)

# The shared TDX shape the prepared slots are of (each class's inode limit).
TDX_SHARED = ss.SHAPES_V4[("tdx", "c3-standard-8")]

# The fixtures' mirror (the v4 sessions' task image comes from it).
MIRROR = {"endpoint": GEN.MIRROR_ENDPOINT, "repository_prefix": "sandbox/"}


class WarmTD(SharedTD):
    """A shared member whose warm sandboxd units are in-process handoff servers."""

    def __init__(self, tmp_path: Path, **kwargs):
        super().__init__(tmp_path, **kwargs)
        # a short runtime root: the handoff sockets stay within AF_UNIX's 108 bytes
        self.paths.run_root = tmp_path / "r"
        self.paths.run_root.mkdir()
        self.client_cert = tmp_path / "client.crt"
        self.client_cert.write_bytes(client_certificate_pem())
        self.launched: dict = {}
        self.sandboxd_tasks: dict[str, asyncio.Task] = {}

    async def run(self, argv, timeout=None, input=None):
        argv = list(argv)
        if argv[:2] == ["systemctl", "start"] and argv[2].startswith(
            "chutes-sandboxd-warm@"
        ):
            token = argv[2][len("chutes-sandboxd-warm@") : -len(".service")]
            assert parse_slot_token(token) is not None, token
            server = HandoffServer(
                token,
                CREDENTIAL_NAMES,
                run_root=self.paths.run_root,
                peer_ok=lambda writer: True,
            )
            await server.start()  # READY=1: the unit's start returns once it waits
            self.sandboxd_tasks[token] = asyncio.ensure_future(
                self._sandboxd(server, token)
            )
        elif argv[:2] == ["systemctl", "stop"]:
            for unit in argv[2:]:
                if unit.startswith("chutes-sandboxd-warm@"):
                    task = self.sandboxd_tasks.pop(
                        unit[len("chutes-sandboxd-warm@") : -len(".service")], None
                    )
                    if task is not None:
                        task.cancel()
        return await super().run(argv, timeout, input)

    async def _sandboxd(self, server: HandoffServer, token: str) -> None:
        try:
            files = await server.receive()
            launch = load_warm_launch(token, files, self.client_cert)
        except (HandoffError, LaunchError) as exc:
            await server.answer(False, str(exc))
            return
        except asyncio.CancelledError:
            await server.close()
            raise
        self.launched[token] = launch
        await server.answer(True)


def slot_payload(index: int, slot_class: str = "small", tee: str = "tdx") -> dict:
    """The start payload v3 of the fixture console in slot ``index`` (its session's own)."""
    label = f"k10/{tee}/{slot_class}/{index}"
    return json.loads(json.dumps(_built(index, slot_class, tee, label)["payload"]))


async def warm_member(tmp_path: Path, *, store_gib: int = 10) -> tuple:
    """A claimed member's TD, its prepared member image store with the fixtures' task image
    on the mirror, and its prepared-slot registry."""
    td = WarmTD(tmp_path)
    store = MemberImageStore(td.host, quota_bytes=store_gib * GIB, mirror=MIRROR)
    await store.prepare()
    image = slot_payload(0)["image"]
    td.mirror_images[pull.image_reference(image)] = (GIB // 4, 10)
    return td, store, warm.WarmSlots(td.host, row=TDX_SHARED, image_store=store)


def memberd_app(
    *,
    socket_path: Path = slot_relay.AGENT_START_SOCKET,
    timeout: float = slot_relay.RELAY_TIMEOUT_SECONDS,
    client_spki_sha256: str | None = None,
    tee: str = "tdx",
) -> web.Application:
    """memberd's app (the ``build_app``) over a ledger of the fixtures' member, relaying to the
    agent's start socket ``socket_path`` (the module docstring)."""
    fixture = member(tee)
    ledger = Ledger(fixture.session, fixture.signature, fixture.ledger_key)
    ledger.open(fixture.entries[0]["record"]["data"])
    return build_app(
        ledger,
        serving_cert_pem=V4.member_leaf(fixture)
        .public_bytes(serialization.Encoding.PEM)
        .decode("ascii"),
        client_spki_sha256=client_spki_sha256,
        agent_socket=socket_path,
        relay_timeout=timeout,
    )


class WarmStartStub:
    """The stand-in for ``MemberStarter.start``'s warm branch (the module docstring)."""

    def __init__(self, td: WarmTD, store: MemberImageStore, slots: warm.WarmSlots):
        self.td = td
        self.store = store
        self.slots = slots
        # MemberStarter serializes its commands under one lock.
        self.lock = asyncio.Lock()
        # The SlotTable.by_sandbox: sandbox id -> {start_request_sha256, ack}.
        self.by_sandbox: dict[str, dict] = {}
        self.started = 0

    def credentials(self, slot: warm.PreparedSlot) -> dict:
        """The member builds and signs the session v4 for the slot; the stub takes the fixture."""
        files, session = warm_files(slot.token, slot_class=slot.slot_class)
        assert session["sandbox_id"] == slot.sandbox_id
        return files

    async def start(self, payload) -> dict:
        digest = request_digest(payload)
        async with self.lock:
            sandbox_id = (
                payload.get("sandbox_id") if isinstance(payload, dict) else None
            )
            previous = (
                self.by_sandbox.get(sandbox_id) if isinstance(sandbox_id, str) else None
            )
            if previous is not None:
                if previous["start_request_sha256"] == digest and previous["ack"]:
                    return dict(previous["ack"])
                return failed_ack(
                    "already_started", f"this member already started {sandbox_id}"
                )
            boundary = payload["boundary"]
            slot = self.slots.take(
                boundary["slot"]["class"],
                payload["sandbox_id"],
                index=boundary["slot"]["index"],
                image_reference=pull.image_reference(payload["image"]),
            )
            if slot is None:  # a refusal: nothing is recorded
                return failed_ack("slot_unavailable", "no prepared slot for the start")
            # The SlotTable.reserve records the entry before any effect.
            entry = self.by_sandbox[sandbox_id] = {
                "start_request_sha256": digest,
                "ack": None,
            }
            self.started += 1
            try:
                ack = await self._warm_start(payload, digest, slot)
            except StartError as exc:
                ack = failed_ack(exc.code, str(exc))
            entry["ack"] = ack
            return dict(ack)

    async def _warm_start(self, payload, digest: str, slot: warm.PreparedSlot) -> dict:
        image = await self.store.acquire(
            payload["image"],
            slot.token,
            sandbox_id=slot.token,
            slot_quota_bytes=slot.quota_bytes,
        )
        podman = self.td.host.podman(
            slot.token,
            "scratch",
            image_store=self.store.view,
            sandbox_id=slot.sandbox_id,
        )
        await container.create_container(
            podman,
            slot.sandbox_id,
            image["reference"],
            payload["process"],
            payload["runtime"],
            container.workload_masks(self.td.paths.sys_root),
            key=slot.token,
        )
        files = self.credentials(slot)
        session = json.loads(files["session.json"])
        await warm.hand_off(self.td.host, slot, files)
        files.clear()
        # the slot's egress service started with it: no unit starts here
        return ok_ack(digest, ss.session_sha256(session))


def warm_unit(token: str) -> str:
    return WARM_SANDBOXD_UNIT.format(token)


__all__ = [
    "MIRROR",
    "V4",
    "WarmStartStub",
    "WarmTD",
    "memberd_app",
    "slot_payload",
    "warm_member",
    "warm_unit",
]
