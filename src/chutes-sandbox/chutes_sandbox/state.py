"""The single-use state file ``/run/chutes-agent/sandbox/state.json``.

Root 0600 on the agent's tmpfs, created with ``O_CREAT | O_EXCL`` by the first start; it records
``start_request_sha256``, the state (``starting``, ``bootstrap``, ``failed``) and the ack, so a
redelivery of the same payload returns the recorded ack byte for byte with no side effect, a
different payload gets ``already_started``, and an agent restart that finds it (in any state)
refuses everything and powers the TD off. Across a reboot, VM deletion is the backstop.

A shared member has its own single-use file instead,
``/run/chutes-agent/sandbox/member-state.json`` (``MemberStateFile``), created the same way by the
first ``claim_member``: it records ``claim_request_sha256``, ``member_id``, the state
(``claiming``, ``claimed``, ``failed``, ``released``) and the claim's ack. A second claim gets
``already_claimed``, a redelivery of the same claim its recorded ack, and an agent restart that
finds the file refuses everything, stops every sandboxd and memberd, and powers the VM off.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

STATE_SCHEMA = "chutes.sandbox-agent-state.v1"
STATES = ("starting", "bootstrap", "failed")
MEMBER_STATE_SCHEMA = "chutes.sandbox-member-state.v1"
MEMBER_STATES = ("claiming", "claimed", "failed", "released")


class StateFile:
    schema = STATE_SCHEMA
    states = STATES

    def __init__(self, path: Path):
        self.path = path

    def read(self) -> dict | None:
        try:
            return json.loads(self.path.read_text("ascii"))
        except FileNotFoundError:
            return None

    def exists(self) -> bool:
        return os.path.lexists(self.path)

    def create(self, sandbox_id: str | None, start_request_sha256: str) -> dict:
        """Create the file atomically; FileExistsError when a start already exists."""
        self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        record = {
            "schema": STATE_SCHEMA,
            "sandbox_id": sandbox_id,
            "start_request_sha256": start_request_sha256,
            "state": "starting",
            "ack": None,
            "failure": None,
        }
        fd = os.open(self.path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        with os.fdopen(fd, "w", encoding="ascii") as handle:
            json.dump(record, handle, sort_keys=True)
            handle.flush()
            os.fsync(handle.fileno())
        return record

    def update(self, **changes: Any) -> dict:
        record = self.read() or {}
        record.update(changes)
        if record.get("state") not in self.states:
            raise ValueError(f"unknown sandbox state {record.get('state')!r}")
        temporary = self.path.with_suffix(".tmp")
        fd = os.open(temporary, os.O_CREAT | os.O_TRUNC | os.O_WRONLY, 0o600)
        with os.fdopen(fd, "w", encoding="ascii") as handle:
            json.dump(record, handle, sort_keys=True)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, self.path)
        return record


class MemberStateFile(StateFile):
    """The shared member's single-use claim record (``member-state.json``)."""

    schema = MEMBER_STATE_SCHEMA
    states = MEMBER_STATES

    def create(  # type: ignore[override]
        self, member_id: str | None, claim_request_sha256: str
    ) -> dict:
        """Create the file atomically; FileExistsError when a claim already exists."""
        self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        record = {
            "schema": MEMBER_STATE_SCHEMA,
            "member_id": member_id,
            "claim_request_sha256": claim_request_sha256,
            "state": "claiming",
            "ack": None,
            "failure": None,
        }
        fd = os.open(self.path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        with os.fdopen(fd, "w", encoding="ascii") as handle:
            json.dump(record, handle, sort_keys=True)
            handle.flush()
            os.fsync(handle.fileno())
        return record
