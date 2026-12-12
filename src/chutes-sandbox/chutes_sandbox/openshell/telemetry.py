"""Telemetry off, checked.

OpenShell's release binaries send anonymous telemetry to ``events.telemetry.data.nvidia.com`` by
default, and the gateway TOML has no key for it. Three things hold for every variant sandbox:

* the gateway unit's environment sets ``OPENSHELL_TELEMETRY_ENABLED=false``
  (``chutes-sandbox-openshell-gateway@.service``);
* **before** the gateway starts, the agent reads the unit's effective environment back
  (``systemctl show -p Environment``) and refuses to start it unless the setting is there exactly
  ``false``, once; **after** it starts and before the first sandbox create, it reads
  ``/proc/<gateway pid>/environ`` and refuses the same way (the gateway is stopped and the start
  fails ``sandbox_start_failed``, reason ``openshell_telemetry``); the posture read-back checks
  the supervisor's environment too, wherever the setting appears there;
* the fence denies NVIDIA's telemetry names under every rule (they are platform endpoint names of
  the variant image; ``release.DENIED_NAMES``).
"""

from __future__ import annotations

import shlex
from pathlib import Path
from typing import Iterable, Mapping

SETTING_NAME = "OPENSHELL_TELEMETRY_ENABLED"
SETTING_VALUE = "false"
SETTING = f"{SETTING_NAME}={SETTING_VALUE}"
REASON = "openshell_telemetry"


class TelemetryRefused(RuntimeError):
    """The telemetry setting is missing, repeated or not ``false``."""

    reason = REASON


def _check(assignments: Iterable[str], where: str) -> None:
    values = [
        entry.split("=", 1)[1]
        for entry in assignments
        if entry.split("=", 1)[0] == SETTING_NAME and "=" in entry
    ]
    if values != [SETTING_VALUE]:
        raise TelemetryRefused(
            f"{where}: {SETTING_NAME} is {values!r}, not exactly [{SETTING_VALUE!r}]"
        )


def check_unit_environment(systemctl_show: str) -> None:
    """``systemctl show -p Environment <unit>``'s output (``Environment=A=1 B="x y"``)."""
    lines = [line for line in systemctl_show.splitlines() if line.strip()]
    if len(lines) != 1 or not lines[0].startswith("Environment="):
        raise TelemetryRefused("the unit's environment did not read back")
    try:
        assignments = shlex.split(lines[0][len("Environment=") :])
    except ValueError as exc:
        raise TelemetryRefused(f"the unit's environment is unreadable: {exc}") from None
    _check(assignments, "the gateway unit")


def check_process_environ(environ: bytes) -> None:
    """``/proc/<pid>/environ`` of the running gateway."""
    entries = [
        entry.decode("utf-8", "replace") for entry in environ.split(b"\0") if entry
    ]
    _check(entries, "the gateway process")


def read_process_environ(pid: int, proc_root: Path = Path("/proc")) -> bytes:
    try:
        return (proc_root / str(pid) / "environ").read_bytes()
    except OSError as exc:
        raise TelemetryRefused(
            f"the gateway's environment is unreadable: {exc}"
        ) from exc


def check_container_environment(env: Iterable[str] | None, where: str) -> None:
    """A container's ``Config.Env`` (or its init's environ): when the setting appears, it must
    appear once and be ``false``."""
    entries = list(env or [])
    if any(entry.split("=", 1)[0] == SETTING_NAME for entry in entries):
        _check(entries, where)


def session_block(denied_names: Iterable[str]) -> Mapping[str, object]:
    """``openshell.telemetry`` once both checks passed."""
    return {
        "checked": True,
        "denied_names": sorted(set(denied_names)),
        "enabled": False,
        "setting": SETTING,
    }
