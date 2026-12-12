"""A prepared slot's credential handoff, sandboxd's side.

``chutes-sandboxd-warm@<slot token>.service`` is identical to ``chutes-sandboxd@.service`` except
that its seven credential files (a cold unit's set, ``config.CREDENTIAL_NAMES``) do not come from
``LoadCredential=``: the agent starts the unit while it prepares the slot, before the slot's
sandbox exists, and sandboxd waits on a root-only handoff socket,
``/run/chutes-sandbox/slots/<i>/handoff.sock`` (its directory root 0700, the socket 0600; ``i`` is
the token's slot index). Once it listens it signals ``READY=1``: the slot's waiting state.

**The bundle.** The agent connects, sends one canonical JSON document and shuts its write side
(the end of the stream ends the bundle; at most ``MAX_BUNDLE_BYTES``)::

    {"credentials": {<name>: <base64 of the file>, ...the seven names},
     "object_key": <the slot token>, "schema": "chutes.sandbox-warm-handoff.v1"}

**Exactly one.** Only the agent may hand off: uid 0 in ``chutes-agent.service``
(``peers.agent_peer``); any other peer is closed unanswered and never takes the handoff. The
first connection from the agent takes it, whatever its bundle holds, and every later one is
answered ``refused`` (``already_handed_off``) and closed. sandboxd then proceeds exactly as a cold
start does (self-check, ``config.load_warm_launch``, ``open``, the egress link and TLS) and only
then answers the agent, ``ok`` (what ``READY=1`` is to a cold start) or ``failed`` with the reason;
it then closes the socket for good and removes it. The answer is canonical JSON followed by the
end of the stream: ``{"status": "ok"}``, ``{"message": ..., "status": "failed"}`` or
``{"reason": "already_handed_off", "status": "refused"}``.

The agent's side is ``chutes_sandbox.warm.hand_off``; both use ``encode_bundle`` and
``decode_bundle`` from here.
"""

from __future__ import annotations

import asyncio
import base64
import binascii
import json
import logging
import os
import stat
from pathlib import Path
from typing import Any, Callable, Mapping

from chutes_sandbox_common import sandbox_session as ss

from .objects import RUN_ROOT, handoff_socket, parse_slot_token
from .peers import PROC_ROOT, ROOT_UID, agent_peer, peer_credentials

logger = logging.getLogger("chutes_sandboxd")

HANDOFF_SCHEMA = "chutes.sandbox-warm-handoff.v1"
BUNDLE_KEYS = ("credentials", "object_key", "schema")
# The seven files are a few KiB of PEM and a session of at most 64 KiB, base64-encoded.
MAX_BUNDLE_BYTES = 1 << 20
MAX_ANSWER_BYTES = 1 << 16
# A connected agent's bundle arrives within this; past it the handoff fails.
BUNDLE_READ_SECONDS = 30.0
ANSWER_WRITE_SECONDS = 10.0
REFUSED = {"reason": "already_handed_off", "status": "refused"}


class HandoffError(RuntimeError):
    """The one handoff failed: a malformed or oversized bundle, or none in time."""


def encode_bundle(token: str, files: Mapping[str, bytes]) -> bytes:
    """The handoff document for a slot token and its credential files (the agent sends it)."""
    if parse_slot_token(token) is None:
        raise ValueError(f"{token!r} is not a slot token")
    return ss.canonical(
        {
            "credentials": {
                name: base64.b64encode(bytes(files[name])).decode("ascii")
                for name in sorted(files)
            },
            "object_key": token,
            "schema": HANDOFF_SCHEMA,
        }
    )


def decode_bundle(raw: bytes, token: str, names: tuple[str, ...]) -> dict[str, bytes]:
    """The credential files of a handoff document for ``token``: exactly ``names``, each
    base64. ValueError for anything else."""
    if len(raw) > MAX_BUNDLE_BYTES:
        raise ValueError(f"the bundle exceeds {MAX_BUNDLE_BYTES} bytes")
    try:
        document = json.loads(raw)
    except (ValueError, UnicodeDecodeError) as exc:
        raise ValueError(f"the bundle is not JSON: {exc}") from None
    if not isinstance(document, dict) or set(document) != set(BUNDLE_KEYS):
        raise ValueError(f"the bundle's keys are {BUNDLE_KEYS}")
    if document["schema"] != HANDOFF_SCHEMA:
        raise ValueError(f"the bundle is not {HANDOFF_SCHEMA}")
    if document["object_key"] != token:
        raise ValueError(f"the bundle is for {document['object_key']!r}, not {token}")
    credentials = document["credentials"]
    if not isinstance(credentials, dict) or set(credentials) != set(names):
        raise ValueError(f"the bundle carries exactly {names}")
    files = {}
    for name in names:
        value = credentials[name]
        if not isinstance(value, str):
            raise ValueError(f"{name} is not base64 text")
        try:
            files[name] = base64.b64decode(value.encode("ascii"), validate=True)
        except (binascii.Error, UnicodeEncodeError) as exc:
            raise ValueError(f"{name} is not base64: {exc}") from None
    return files


async def read_to_end(reader: asyncio.StreamReader, limit: int) -> bytes:
    """Everything up to the end of the stream; ValueError past ``limit`` bytes."""
    chunks: list[bytes] = []
    size = 0
    while True:
        chunk = await reader.read(65536)
        if not chunk:
            return b"".join(chunks)
        size += len(chunk)
        if size > limit:
            raise ValueError(f"more than {limit} bytes before the end of the stream")
        chunks.append(chunk)


class HandoffServer:
    """sandboxd's one handoff, for the slot token ``token``."""

    def __init__(
        self,
        token: str,
        names: tuple[str, ...],
        *,
        run_root: Path = RUN_ROOT,
        peer_ok: Callable[[Any], bool] | None = None,
        proc_root: Path = PROC_ROOT,
        root_uid: int = ROOT_UID,
        read_seconds: float = BUNDLE_READ_SECONDS,
    ):
        self.token = token
        self.names = tuple(names)
        self.path = handoff_socket(token, run_root)
        self._peer_ok = peer_ok
        self._proc_root = proc_root
        self._root_uid = root_uid
        self._read_seconds = read_seconds
        self.server: asyncio.AbstractServer | None = None
        self.taken = False
        self.refused = 0
        self.answered: dict | None = None
        self._bundle: asyncio.Future | None = None
        self._answer: asyncio.Future | None = None
        self._sent: asyncio.Future | None = None

    async def start(self) -> None:
        """Listen on the slot's handoff socket. Its directory is made root 0700 if absent and
        must be a root-owned 0700 directory; a socket already there is refused (another unit
        of this index may still be waiting on it)."""
        loop = asyncio.get_running_loop()
        self._bundle = loop.create_future()
        self._answer = loop.create_future()
        self._sent = loop.create_future()
        directory = self.path.parent
        directory.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        directory.mkdir(mode=0o700, exist_ok=True)
        info = os.lstat(directory)
        if (
            not stat.S_ISDIR(info.st_mode)
            or stat.S_IMODE(info.st_mode) != 0o700
            or info.st_uid != os.geteuid()
        ):
            raise HandoffError(f"{directory} is not a private directory of this user")
        if os.path.lexists(self.path):
            raise HandoffError(f"{self.path} already exists")
        self.server = await asyncio.start_unix_server(self._client, path=str(self.path))
        os.chmod(self.path, 0o600)

    def peer_ok(self, writer: asyncio.StreamWriter) -> bool:
        if self._peer_ok is not None:
            return self._peer_ok(writer)
        try:
            pid, uid, _gid = peer_credentials(writer.get_extra_info("socket"))
        except OSError:
            return False
        return agent_peer(pid, uid, proc_root=self._proc_root, root_uid=self._root_uid)

    async def _client(self, reader, writer) -> None:
        taker = False
        try:
            if not self.peer_ok(writer):
                logger.warning("handoff %s: a peer other than the agent", self.token)
                return
            if self.taken:
                self.refused += 1
                logger.warning("handoff %s: a second handoff, refused", self.token)
                try:  # read it (and drop it), so the refusal is not lost to a reset
                    await asyncio.wait_for(
                        read_to_end(reader, MAX_BUNDLE_BYTES), self._read_seconds
                    )
                except (ValueError, asyncio.TimeoutError, ConnectionError):
                    pass
                await self._send(writer, REFUSED)
                return
            self.taken = taker = True
            try:
                raw = await asyncio.wait_for(
                    read_to_end(reader, MAX_BUNDLE_BYTES), self._read_seconds
                )
                files = decode_bundle(raw, self.token, self.names)
            except (ValueError, asyncio.TimeoutError, ConnectionError) as exc:
                reason = str(exc) or type(exc).__name__
                self._bundle.set_exception(
                    HandoffError(f"the handoff failed: {reason}")
                )
            else:
                self._bundle.set_result(files)
            answer = await self._answer
            await self._send(writer, answer)
        finally:
            writer.close()
            if taker and not self._sent.done():
                self._sent.set_result(None)

    async def _send(self, writer, answer: Mapping[str, Any]) -> None:
        try:
            writer.write(ss.canonical(dict(answer)))
            await asyncio.wait_for(writer.drain(), ANSWER_WRITE_SECONDS)
            writer.write_eof()
        except (OSError, asyncio.TimeoutError, RuntimeError):
            pass

    async def receive(self) -> dict[str, bytes]:
        """The one bundle's files, once the agent sent it; HandoffError when it failed (the
        agent is then answered by ``answer``)."""
        return await asyncio.shield(self._bundle)

    async def answer(self, ok: bool, message: str = "") -> None:
        """Answer the agent (``ok``, or ``failed`` with ``message``) and close the socket for
        good. Once only; a handoff that never came is simply closed."""
        if self._answer is not None and not self._answer.done():
            answer = (
                {"status": "ok"}
                if ok
                else {"message": message[:500] or "failed", "status": "failed"}
            )
            self.answered = answer
            self._answer.set_result(answer)
        await self.close()

    async def close(self) -> None:
        """Stop listening and remove the socket; a taken connection still unanswered is
        answered ``failed``, and its answer is written (bounded) before this returns."""
        if self.server is not None:
            self.server.close()
            self.server = None
        try:
            os.unlink(self.path)
        except FileNotFoundError:
            pass
        if self._answer is not None and not self._answer.done():
            self._answer.set_result(
                {"message": "sandboxd stopped before the start", "status": "failed"}
            )
        if self.taken and self._sent is not None:
            try:
                await asyncio.wait_for(
                    asyncio.shield(self._sent), ANSWER_WRITE_SECONDS + 1
                )
            except asyncio.TimeoutError:
                pass
