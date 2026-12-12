"""memberd's root-only local socket (the protocol is ``chutes_sandboxd.member_link``'s).

``/run/chutes-sandbox/member/ledger.sock`` (0600, its directory root 0700). A peer is admitted
only by ``SO_PEERCRED``: uid 0 and a process whose unified cgroup is the agent's unit
(``chutes-agent.service``: ``head`` and the compare-and-``append``) or a slot's sandboxd unit,
``chutes-sandboxd@<sandbox id>.service`` or a prepared slot's ``chutes-sandboxd-warm@<slot
token>.service`` (``head`` only), each instance in its own template's object key form
(``chutes_sandboxd.objects``: a lowercase uuid4, or a canonical slot token). Anything else is
closed without an answer. Every record the socket appends is the agent's request; memberd's own
are ``member_open`` and its SIGTERM ``member_close``.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import socket
import struct
from pathlib import Path
from typing import Any, Callable, Mapping

from chutes_sandbox_common import sandbox_session as ss
from chutes_sandboxd.member_link import MAX_LINE
from chutes_sandboxd.objects import SANDBOXD_UNIT, WARM_SANDBOXD_UNIT, is_slot_token

from .ledger import Ledger, LedgerError, Refused, Sealed, StaleHead

logger = logging.getLogger("chutes_sandbox_member")

AGENT_UNIT = "chutes-agent.service"
CLIENT_TIMEOUT_SECONDS = 10.0
ROLE_OPS = {"agent": ("head", "append"), "sandboxd": ("head",)}


def _instance(unit: str, template: str) -> str | None:
    """The instance of ``unit`` when it is an instance of ``template`` (``name@{}.service``)."""
    prefix, suffix = template.split("{}")
    if unit.startswith(prefix) and unit.endswith(suffix):
        return unit[len(prefix) : len(unit) - len(suffix)]
    return None


def sandboxd_unit(unit: str) -> bool:
    """A slot's sandboxd unit (``chutes_sandboxd.objects``): started cold,
    ``chutes-sandboxd@<sandbox id>.service``, or prepared ahead,
    ``chutes-sandboxd-warm@<slot token>.service``; each template's instance in its own form.
    """
    cold = _instance(unit, SANDBOXD_UNIT)
    if cold is not None:
        return ss.is_uuid4(cold)
    warm = _instance(unit, WARM_SANDBOXD_UNIT)
    return warm is not None and is_slot_token(warm)


def peer_credentials(sock: socket.socket) -> tuple[int, int, int]:
    raw = sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
    return struct.unpack("3i", raw)


def unified_cgroup(pid: int, proc_root: Path = Path("/proc")) -> str | None:
    """The process's cgroup v2 path (``0::<path>`` in ``/proc/<pid>/cgroup``), or None."""
    try:
        lines = (proc_root / str(pid) / "cgroup").read_text().splitlines()
    except OSError:
        return None
    for line in lines:
        if line.startswith("0::"):
            return line[3:]
    return None


def peer_role(pid: int, uid: int, *, proc_root: Path = Path("/proc")) -> str | None:
    """``agent``, ``sandboxd`` or None (refused) for a peer: root, in the agent's unit or a
    slot's (cold or warm) sandboxd unit (the last component of its unified cgroup path).
    """
    if uid != 0:
        return None
    path = unified_cgroup(pid, proc_root)
    if not path:
        return None
    unit = path.rstrip("/").rsplit("/", 1)[-1]
    if unit == AGENT_UNIT:
        return "agent"
    if sandboxd_unit(unit):
        return "sandboxd"
    return None


class LocalServer:
    """The socket server over one ``Ledger``."""

    def __init__(
        self,
        ledger: Ledger,
        socket_path: Path,
        *,
        role_of: Callable[[Any], str | None] | None = None,
    ):
        self.ledger = ledger
        self.socket_path = socket_path
        self._role_of = role_of
        self.server: asyncio.AbstractServer | None = None

    async def serve(self) -> None:
        directory = self.socket_path.parent
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        os.chmod(directory, 0o700)
        if os.path.lexists(self.socket_path):
            os.unlink(self.socket_path)
        self.server = await asyncio.start_unix_server(
            self._client, path=str(self.socket_path), limit=MAX_LINE
        )
        os.chmod(self.socket_path, 0o600)

    async def close(self) -> None:
        if self.server is not None:
            self.server.close()
            await self.server.wait_closed()

    def role_of(self, writer: asyncio.StreamWriter) -> str | None:
        if self._role_of is not None:
            return self._role_of(writer)
        try:
            pid, uid, _gid = peer_credentials(writer.get_extra_info("socket"))
        except OSError:
            return None
        return peer_role(pid, uid)

    async def _client(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        try:
            role = self.role_of(writer)
            if role is None:
                logger.warning("memberd refused a local peer")
                return
            try:
                line = await asyncio.wait_for(reader.readline(), CLIENT_TIMEOUT_SECONDS)
            except (asyncio.TimeoutError, ValueError, ConnectionError):
                return
            answer = self.answer(role, line)
            writer.write(ss.canonical(answer) + b"\n")
            await writer.drain()
        except (OSError, ConnectionError):
            pass
        finally:
            writer.close()

    def answer(self, role: str, line: bytes) -> dict:
        """The answer to one request line from a peer of ``role``."""
        try:
            request = json.loads(line)
        except ValueError:
            return {"status": "invalid", "reason": "the request is not JSON"}
        if not isinstance(request, dict) or request.get("op") not in ROLE_OPS.get(
            role, ()
        ):
            return {"status": "invalid", "reason": f"no such request for the {role}"}
        if request["op"] == "head":
            return {"status": "ok", **self.ledger.view()}
        return self._append(request)

    def _append(self, request: Mapping[str, Any]) -> dict:
        if set(request) != {"op", "kind", "data", "expect_head"} or not isinstance(
            request["data"], dict
        ):
            return {
                "status": "invalid",
                "reason": "append is {kind, data, expect_head}",
            }
        try:
            link = self.ledger.append(
                request["kind"], request["data"], expect_head=request["expect_head"]
            )
        except StaleHead:
            return {"status": "stale", **self.ledger.view()}
        except Sealed:
            return {"status": "sealed", **self.ledger.view()}
        except Refused as exc:
            logger.error("memberd refused a %s: %s", request.get("kind"), exc)
            return {"status": "refused", "reason": str(exc)[:300]}
        except LedgerError as exc:  # pragma: no cover - every subclass is named above
            return {"status": "refused", "reason": str(exc)[:300]}
        logger.info("member ledger: %s at seq %d", request["kind"], link["seq"])
        return {"status": "ok", "link": link, **self.ledger.view()}
