"""The warm start relay, memberd's ``POST /slots/start`` and the
agent's relayed start socket.

**The path.** sandbox-api sends a warm ``start_sandbox`` to memberd's ``POST /slots/start``, over
memberd's pinned TLS (port 8001, the sandbox-api client certificate), instead of chutes-api's
agent command channel; cold claims keep that channel. memberd relays the request body byte for
byte to the agent's local socket and returns the agent's answer byte for byte as the response
body. memberd parses neither and never reads the boot key: the agent validates the payload
exactly as a command-channel start's, and signs every session, so the boot key's holders and
the validation are those of the command channel.

**The agent's socket.** ``/run/chutes-sandbox/agent/start.sock`` (the directory root 0700, the
socket 0600; not under ``/run/chutes-agent``, which memberd's unit hides as sandboxd's does). Its
only peer is memberd, uid 0 in ``chutes-sandbox-member.service``
(``chutes_sandboxd.peers.member_peer``); any other peer is closed unanswered. One start per
connection: the body, then the end of the stream (the client shuts its write side), at most
``MAX_START_BYTES``; then the answer, then the end of the stream. The agent's answer is the start
ack as the command channel carries it (``{status, detail}``), as canonical JSON.

**The agent's handler** is its command handler's ``start_sandbox``
(``json_start_handler(lambda payload: handler("start_sandbox", payload))`` over
``dispatch.build_sandbox_handler``'s handler), so a relayed start meets exactly the checks of a
command-channel start, the restarted agent's refusal included; on a shared shape that is
``MemberStarter.start`` (``chutes_sandbox.member``).

**memberd's route** (``add_routes``):

* ``POST /slots/start``, a body of at most ``MAX_START_BYTES``: ``200`` with the agent's answer
  (``application/json``), or memberd's own error, never the agent's, in the body memberd's other
  routes use (``chutes_sandbox_member.app``): ``{"error_code": <code>, "message": <text>}``.
  The codes: ``413`` ``body_too_large``; ``503`` ``agent_unavailable`` (the socket is absent or
  refuses: nothing was delivered); ``504`` ``agent_timeout`` (no answer within
  ``RELAY_TIMEOUT_SECONDS``, the agent's 900 s start bound and a margin); ``502``
  ``agent_no_answer`` (the agent closed without one).
* **Redelivery.** After a ``502``, ``503`` or ``504`` sandbox-api sends the same bytes again, as
  on the command channel; ``413`` is definitive. A redelivered start is answered from the
  agent's record, not started again: ``MemberStarter.start`` looks the sandbox id up in its
  slot table (``SlotTable.by_sandbox``) under its member lock, before any check or effect, and
  returns that entry's recorded ack when the start's ``start_request_sha256``
  (``start.request_digest``) is the recorded one, or ``already_started`` for any other start of
  that sandbox id. Every start that got past its refusals has its ack recorded, ok or failed. A
  refusal records nothing and changes nothing, so its redelivery is checked again over the same
  member. A redelivery that arrives while the first delivery still runs waits for that start to
  end (its entry's ``finished``; the starts of other slots run beside it), then gets the
  recorded ack. A warm start is covered the same way: its branch runs inside
  ``MemberStarter.start`` after that look-up, with its ``SlotEntry`` registered by sandbox id
  before the slot is taken and its ack recorded (``chutes_sandbox.warm``).

**memberd's app.** memberd itself is ``chutes-sandbox-member``: its TLS app on 8001, its ledger
socket and its unit. ``chutes_sandbox_member.app.build_app`` mounts this route with
``add_routes`` on the app it builds, behind its pinned-client middleware. That app's
``client_max_size`` (1024) does not bound this route: the body is read as a stream, bounded by
``MAX_START_BYTES``. The agent serves its start socket from a successful ``claim_member`` until
its ``release_member`` (``MemberStarter``); before the claim, and on an isolated
shape, memberd does not run.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import stat
from pathlib import Path
from typing import Any, Awaitable, Callable

from chutes_sandbox_common import sandbox_session as ss
from chutes_sandboxd.handoff import read_to_end
from chutes_sandboxd.peers import PROC_ROOT, ROOT_UID, member_peer, peer_credentials

logger = logging.getLogger("chutes_sandbox.slot_relay")

ROUTE = "/slots/start"
AGENT_START_SOCKET = Path("/run/chutes-sandbox/agent/start.sock")
MAX_START_BYTES = 1 << 20
MAX_ANSWER_BYTES = 1 << 16
# The agent bounds a start at 900 s, its failed ack included (start.START_DEADLINE_SECONDS).
RELAY_TIMEOUT_SECONDS = 900 + 30
CONNECT_TIMEOUT_SECONDS = 5.0
BODY_READ_SECONDS = 30.0
Handler = Callable[[bytes], Awaitable[bytes]]
# memberd's own errors: code -> the response's message (its status is RelayError.status).
RELAY_MESSAGES = {
    "body_too_large": f"the start body exceeds {MAX_START_BYTES} bytes",
    "agent_unavailable": "the agent's start socket did not accept the start",
    "agent_timeout": "the agent did not answer the start in time",
    "agent_no_answer": "the agent closed the start without an answer",
}


class RelayError(RuntimeError):
    """memberd could not relay a start: ``code`` is its error code, ``status`` its HTTP status."""

    def __init__(self, code: str, status: int, message: str = ""):
        super().__init__(message or code)
        self.code = code
        self.status = status


# the agent's side ---------------------------------------------------------------------------------


def json_start_handler(start: Callable[[Any], Awaitable[dict]]) -> Handler:
    """The agent's handler over its start (``start(payload) -> ack``: the command handler's
    ``start_sandbox``, the module docstring): the body is parsed as JSON and started; the ack is
    answered as canonical JSON. A body that is not JSON is the start's ``body_invalid`` failure,
    without a start."""
    from .start import failed_ack

    async def handle(body: bytes) -> bytes:
        try:
            payload = json.loads(body)
        except (ValueError, UnicodeDecodeError) as exc:
            return ss.canonical(
                failed_ack("body_invalid", f"the start is not JSON: {exc}")
            )
        return ss.canonical(await start(payload))

    return handle


class AgentStartSocket:
    """The agent's relayed start socket: one start per connection, from memberd only."""

    def __init__(
        self,
        handler: Handler,
        *,
        path: Path = AGENT_START_SOCKET,
        peer_ok: Callable[[Any], bool] | None = None,
        proc_root: Path = PROC_ROOT,
        root_uid: int = ROOT_UID,
        read_seconds: float = BODY_READ_SECONDS,
    ):
        self.handler = handler
        self.path = path
        self._peer_ok = peer_ok
        self._proc_root = proc_root
        self._root_uid = root_uid
        self._read_seconds = read_seconds
        self.server: asyncio.AbstractServer | None = None
        self.refused = 0
        self._tasks: set[asyncio.Task] = set()

    async def start(self) -> None:
        """Listen (the directory made root 0700 if absent, and required to be; a stale socket of
        an earlier agent in this boot is replaced: the agent is its only server)."""
        directory = self.path.parent
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        info = os.lstat(directory)
        if (
            not stat.S_ISDIR(info.st_mode)
            or stat.S_IMODE(info.st_mode) != 0o700
            or info.st_uid != os.geteuid()
        ):
            raise OSError(f"{directory} is not a private directory of this user")
        try:
            os.unlink(self.path)
        except FileNotFoundError:
            pass
        self.server = await asyncio.start_unix_server(self._client, path=str(self.path))
        os.chmod(self.path, 0o600)

    async def close(self) -> None:
        if self.server is not None:
            self.server.close()
            self.server = None
        try:
            os.unlink(self.path)
        except FileNotFoundError:
            pass

    def peer_ok(self, writer: asyncio.StreamWriter) -> bool:
        if self._peer_ok is not None:
            return self._peer_ok(writer)
        try:
            pid, uid, _gid = peer_credentials(writer.get_extra_info("socket"))
        except OSError:
            return False
        return member_peer(pid, uid, proc_root=self._proc_root, root_uid=self._root_uid)

    async def _client(self, reader, writer) -> None:
        try:
            if not self.peer_ok(writer):
                self.refused += 1
                logger.warning(
                    "the relayed start socket refused a peer other than memberd"
                )
                return
            try:
                body = await asyncio.wait_for(
                    read_to_end(reader, MAX_START_BYTES), self._read_seconds
                )
            except (ValueError, asyncio.TimeoutError, ConnectionError) as exc:
                logger.warning("a relayed start was not read: %s", exc or type(exc))
                return
            try:
                answer = await self.handler(body)
            except (
                Exception
            ):  # noqa: BLE001 - no answer: memberd answers agent_no_answer
                logger.exception("a relayed start's handler failed")
                return
            writer.write(answer)
            await writer.drain()
            writer.write_eof()
        except (ConnectionError, RuntimeError) as exc:
            logger.warning("a relayed start's answer was not delivered: %s", exc)
        finally:
            writer.close()


# memberd's side -----------------------------------------------------------------------------------


async def relay_start(
    body: bytes,
    *,
    socket_path: Path = AGENT_START_SOCKET,
    timeout: float = RELAY_TIMEOUT_SECONDS,
) -> bytes:
    """Relay one start's bytes to the agent and return its answer's bytes, both unchanged.
    RelayError otherwise."""
    if len(body) > MAX_START_BYTES:
        raise RelayError("body_too_large", 413)
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_unix_connection(str(socket_path)), CONNECT_TIMEOUT_SECONDS
        )
    except (OSError, asyncio.TimeoutError) as exc:
        raise RelayError("agent_unavailable", 503, str(exc)) from exc
    try:
        writer.write(body)
        await writer.drain()
        writer.write_eof()
        answer = await asyncio.wait_for(read_to_end(reader, MAX_ANSWER_BYTES), timeout)
    except asyncio.TimeoutError as exc:
        raise RelayError("agent_timeout", 504) from exc
    except (OSError, ValueError) as exc:
        raise RelayError("agent_no_answer", 502, str(exc)) from exc
    finally:
        writer.close()
    if not answer:
        raise RelayError("agent_no_answer", 502)
    return answer


async def _request_body(request, limit: int) -> bytes:
    chunks: list[bytes] = []
    size = 0
    while True:
        chunk = await request.content.read(65536)
        if not chunk:
            return b"".join(chunks)
        size += len(chunk)
        if size > limit:
            raise RelayError("body_too_large", 413)
        chunks.append(chunk)


def add_routes(
    app,
    *,
    socket_path: Path = AGENT_START_SOCKET,
    timeout: float = RELAY_TIMEOUT_SECONDS,
) -> None:
    """Mount ``POST /slots/start`` on memberd's app (``chutes_sandbox_member.app.build_app``;
    its TLS and pinned client certificate stay the app's). memberd's own errors use the body of
    its other routes, ``{"error_code", "message"}``."""
    from aiohttp import web

    async def start(request):
        try:
            body = await _request_body(request, MAX_START_BYTES)
            answer = await relay_start(body, socket_path=socket_path, timeout=timeout)
        except RelayError as exc:
            logger.warning("relayed start failed: %s (%s)", exc.code, exc)
            return web.json_response(
                {"error_code": exc.code, "message": RELAY_MESSAGES[exc.code]},
                status=exc.status,
            )
        return web.Response(status=200, body=answer, content_type="application/json")

    app.router.add_post(ROUTE, start)
