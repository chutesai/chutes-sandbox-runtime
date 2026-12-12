"""The decision-log capture.

Two sources, both outside both containers:

* the supervisor's stderr, which carries one ``<RFC 3339 time> OCSF-JSON {...}`` line per OCSF
  event among its other lines; under ``podman-service-v1`` it lands in the supervisor
  container's k8s-file log in the per-sandbox service's store (bounded at 64 MiB, truncated in
  place by Podman when full);
* the gateway's OCSF file (``rotation = "never"``) in the sandbox's gateway directory.

sandboxd follows each (``LogTail``: offset and inode, a shrink or a new inode a ``truncated``
gap, a read failure ``capture_error``), and appends every line it reads, without the k8s-file
prefix and with LF as the line end, to its own capture file per source (``CaptureFile``:
``supervisor-stderr.log`` keeps every stderr line, OCSF or not; ``gateway-ocsf.jsonl``), each
capped at 32 MiB for the export (``capped`` past that, lines counted only: a decision on a line
past the cap is counted in the summary's ``counts`` and ``beyond_cap`` and never recorded, as no
exported line backs it). Each line goes through the shared module's mapping
(``openshell_line_decision``); a marked line that is not an OCSF event is a ``parse_error`` gap.
``Recorder`` completes each decision (the revision in force by the supervisor's own load times,
the ``revision_window``, the matched endpoint's ``enforcement``, the relay flag, the binary
correlated by ``correlation_uid`` when the event names none), applies the cap (1,000 decision
records, only deny, audit and cut past 900, the relay's allows outside it) and keeps every count
for ``openshell_decision_summary``. The policy-load events (class 5019) give each revision's
``loaded_at_ms`` and the supervisor's ``policy_hash``.

OpenShell's logs are best effort: gaps are recorded, never hidden; the broker's records stay the
complete account of connections.

**The line bound**: no stored capture line takes
more than ``ss.CAPTURE_LINE_MAX_BYTES`` bytes with its LF, the bound the shared module's summary rule
holds a truncated capture file to (a file that reached its cap holds more than the cap less one
stored line). ``Capture.lines``, the one store point, refuses a longer line for either source
(``len(line) + 1 <= ss.CAPTURE_LINE_MAX_BYTES``); ``LogTail`` never builds one: it stops joining a
k8s-file line's ``P`` pieces once the joined line would pass the bound and discards through its
``F`` piece, and it drops every raw line over ``MAX_PENDING_LINE`` (1 MiB), whatever the read
boundaries: a complete one as it is split off, a pending one once it passes the
bound, after which it skips to the next LF, so a dropped line's tail is never read as a line of
its own. The same input always gives the same capture file. An over-bound line is a ``parse_error``
gap: never stored, never mapped, never counted. It is not held whole (that is the bound on
sandboxd's memory), so its decision, if it carries one, cannot be mapped; counting it would invent
a count key. The gap reports it.

**The record budget**: decisions and gaps are charged below the store's
reserve line (their own budget, never the terminal reserve); a decision the store refuses is
counted only (``Recorder.unrecord``) and reported by a ``counted_only`` gap; past
``ss.RELAY_DECISION_CAP`` relay allows are counted only the same way; at most ``ss.LOG_GAP_CAP``
gap records reach the chain (``GapBudget``: one record per gap while the budget lasts, then one
aggregated record per source and kind before the summary). ``BrokerMatch`` counts the broker's
admissions with no OpenShell Open event (``unmatched_broker``).
"""

from __future__ import annotations

import hashlib
import json
import os
import re
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping, Sequence

from chutes_sandbox_common import openshell_policy as op
from chutes_sandbox_common import sandbox_session as ss

READ_CHUNK = 1024 * 1024
MAX_PENDING_LINE = 1024 * 1024
# The most bytes a stored capture line takes without its LF (the shared bound less the LF).
MAX_STORED_LINE = ss.CAPTURE_LINE_MAX_BYTES - 1
_K8S_LINE = re.compile(rb"(\S+) (stdout|stderr) ([PF]) (.*)", re.DOTALL)
_RELOADED = re.compile(r"\[policy_hash:([0-9a-f]{64})\]")
_VERSION = re.compile(r"\[version:(\d+)\]")


@dataclass
class CaptureFile:
    """sandboxd's capture file of one source (the export's copy)."""

    path: Path
    source: str
    cap: int = ss.CAPTURE_EXPORT_MAX_BYTES
    written: int = 0
    truncated: bool = False
    lines_beyond: int = 0
    digest: Any = field(default_factory=hashlib.sha256)

    def __post_init__(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.handle = open(self.path, "wb")

    def append(self, line: bytes) -> bool:
        """Store one line (LF added); False, counted only, once the cap is reached."""
        data = line + b"\n"
        if self.truncated or self.written + len(data) > self.cap:
            self.truncated = True
            self.lines_beyond += 1
            return False
        self.handle.write(data)
        self.handle.flush()
        self.digest.update(data)
        self.written += len(data)
        return True

    def entry(self) -> dict:
        return {
            "bytes": self.written,
            "name": ss.OCSF_CAPTURE_NAMES[self.source],
            "sha256": self.digest.hexdigest(),
            "source": self.source,
            "truncated": self.truncated,
        }

    def close(self) -> None:
        self.handle.close()


@dataclass
class Gap:
    source: str
    kind: str
    count: int
    detail: str | None = None

    def data(self) -> dict:
        return {
            "count": self.count,
            "detail": None if self.detail is None else self.detail[:512],
            "kind": self.kind,
            "source": self.source,
        }


HEAD_BYTES = 4096


class LogTail:
    """Follow one log file by offset, inode and the head it read: a shrink, a new inode or a
    changed head (a file replaced under a reused inode, or rewritten in place) is a
    ``truncated`` gap and the file is read again from its start. ``k8s_file``: Podman's k8s-file
    format, whose stderr lines (partial ``P`` pieces joined up to their ``F``) are kept without
    the prefix."""

    def __init__(
        self, source: str, locate: Callable[[], Path | None], *, k8s_file: bool
    ):
        self.source = source
        self.locate = locate
        self.k8s_file = k8s_file
        self.inode: int | None = None
        self.offset = 0
        self.head = b""
        self.pending = b""
        self.partial = b""
        # A raw line over MAX_PENDING_LINE was dropped: its tail, up to the next LF, is skipped.
        self.skipping = False
        # A joined k8s-file line passed the line bound: its pieces up to its ``F`` are dropped.
        self.dropping = False

    def _head_changed(self, path: Path) -> bool:
        if not self.head:
            return False
        try:
            with open(path, "rb") as handle:
                return handle.read(len(self.head)) != self.head
        except OSError:
            return True

    def poll(self) -> tuple[list, list]:
        """``(lines, gaps)`` read since the last poll."""
        gaps: list = []
        path = self.locate()
        if path is None:
            return [], gaps
        try:
            stat = os.stat(path)
        except FileNotFoundError:
            return [], gaps
        except OSError as exc:
            return [], [Gap(self.source, "capture_error", 1, str(exc))]
        if self.inode is not None and (
            stat.st_ino != self.inode
            or stat.st_size < self.offset
            or self._head_changed(path)
        ):
            gaps.append(
                Gap(
                    self.source,
                    "truncated",
                    1,
                    f"inode, size or head changed at {self.offset}",
                )
            )
            self.offset = 0
            self.head = b""
            self.pending = b""
            self.partial = b""
            self.skipping = False
            self.dropping = False
        self.inode = stat.st_ino
        if stat.st_size == self.offset:
            return [], gaps
        try:
            with open(path, "rb") as handle:
                handle.seek(self.offset)
                data = handle.read(min(READ_CHUNK, stat.st_size - self.offset))
        except OSError as exc:
            return [], gaps + [Gap(self.source, "capture_error", 1, str(exc))]
        if len(self.head) < HEAD_BYTES and self.offset < HEAD_BYTES:
            self.head += data[: HEAD_BYTES - self.offset]
        self.offset += len(data)
        buffer = self.pending + data
        *complete, self.pending = buffer.split(b"\n")
        if self.skipping:
            # The dropped line's tail, through its LF, is never a line of its own.
            if complete:
                complete = complete[1:]
                self.skipping = False
            else:
                self.pending = b""
        if len(self.pending) > MAX_PENDING_LINE:
            gaps.append(Gap(self.source, "parse_error", 1, "a line over 1 MiB"))
            self.pending = b""
            self.skipping = True
        lines = []
        for raw in complete:
            if len(raw) > MAX_PENDING_LINE:
                # Every raw line over 1 MiB is dropped, wherever the reads fell.
                gaps.append(Gap(self.source, "parse_error", 1, "a line over 1 MiB"))
                continue
            raw = raw.rstrip(b"\r")
            if not self.k8s_file:
                if raw:
                    lines.append(raw)
                continue
            match = _K8S_LINE.fullmatch(raw)
            if match is None:
                gaps.append(
                    Gap(self.source, "parse_error", 1, "a k8s-file line without prefix")
                )
                continue
            _, stream, tag, message = match.groups()
            if stream != b"stderr":
                continue
            # The joined line is bounded while it accumulates; one over the bound is
            # dropped through its F piece and reported, never held whole.
            over = len(self.partial) + len(message) > MAX_STORED_LINE
            if tag == b"P":
                if self.dropping:
                    continue
                if over:
                    self.partial = b""
                    self.dropping = True
                    continue
                self.partial += message
                continue
            if self.dropping or over:
                gaps.append(
                    Gap(
                        self.source,
                        "parse_error",
                        1,
                        f"a joined stderr line over {MAX_STORED_LINE} bytes",
                    )
                )
                self.partial = b""
                self.dropping = False
                continue
            lines.append(self.partial + message)
            self.partial = b""
        return lines, gaps


def enforcement_of(
    endpoints: Sequence[Mapping[str, Any]],
    rule: str | None,
    host: str | None,
    port: int | None,
) -> str | None:
    """A decision's label: the shared module's ``decision_enforcement`` (the one rule sandboxd
    writes and the verifier recomputes): of the endpoints of the
    revision in force that match the host and port, those of the decision's named rule
    (``firewall_rule.name``) when any, the weakest label among them; None for a refusal.
    """
    return op.decision_enforcement(endpoints, rule, host, port)


@dataclass
class LoadedRevision:
    revision: int
    loaded_at_ms: int
    endpoints: list


class Revisions:
    """Which revision was in force at an OCSF time (the supervisor's own clock and load times)."""

    def __init__(self, base_endpoints: list, base_loaded_at_ms: int = 0):
        self.loaded = [LoadedRevision(0, base_loaded_at_ms, base_endpoints)]
        self.in_flight: tuple | None = None  # (revision, accept wall ms)

    @property
    def current(self) -> LoadedRevision:
        return self.loaded[-1]

    def accept(self, revision: int, wall_ms: int) -> None:
        self.in_flight = (revision, wall_ms)

    def settle(self) -> None:
        self.in_flight = None

    def complete(self, revision: int, loaded_at_ms: int, endpoints: list) -> None:
        if (
            revision != self.current.revision + 1
            or loaded_at_ms < self.current.loaded_at_ms
        ):
            raise ValueError("revisions load in order, at times that never go back")
        self.loaded.append(LoadedRevision(revision, loaded_at_ms, endpoints))
        self.in_flight = None

    def at(self, time_ms: int) -> tuple:
        """``(revision, window, endpoints)`` for a decision at ``time_ms``."""
        chosen = self.loaded[0]
        for entry in self.loaded:
            if entry.loaded_at_ms <= time_ms:
                chosen = entry
        window = bool(
            self.in_flight is not None
            and chosen is self.current
            and time_ms >= self.in_flight[1]
        )
        return chosen.revision, window, chosen.endpoints


class Recorder:
    """The decision records and the summary's counts of one sandbox."""

    def __init__(self, session: Mapping[str, Any], revisions: Revisions):
        self.agent = session.get("role") == "agent"
        relay = (session.get("openshell") or {}).get("relay") or {}
        self.relay_name = relay.get("name")
        self.revisions = revisions
        self.recorded = 0
        self.relay_recorded = 0
        self.beyond_cap = 0
        self.counts: dict = {}
        self.correlations: dict = {}
        # The decisions counted only because a record budget refused them (the relay
        # cap, or the store's line), by source, that no ``counted_only`` gap has reported.
        self.counted_only: dict = {}

    def complete(self, fields: Mapping[str, Any]) -> dict:
        data = {
            name: value for name, value in fields.items() if name != "correlation_uid"
        }
        correlation = fields.get("correlation_uid")
        if data["binary"] is not None and correlation:
            self.correlations[correlation] = data["binary"]
        elif data["binary"] is None and correlation in self.correlations:
            data["binary"] = self.correlations[correlation]
            data["binary_source"] = "correlated"
        revision, window, endpoints = self.revisions.at(data["ocsf_time_ms"])
        enforcement = (
            None
            if data["protocol"] == "dns"
            else enforcement_of(endpoints, data["policy"], data["host"], data["port"])
        )
        data.update(
            {
                "revision": revision,
                "revision_window": window,
                "enforcement": enforcement,
                "binary_sha256": None,
                "relay": bool(
                    self.agent
                    and data["host"] is not None
                    and data["host"] == self.relay_name
                ),
            }
        )
        return data

    def _count(self, fields: Mapping[str, Any]) -> dict:
        data = self.complete(fields)
        key = (
            data["binary"],
            data["host"],
            data["method"],
            data["decision"],
            data["enforcement"],
        )
        self.counts[key] = self.counts.get(key, 0) + 1
        return data

    def count_only(self, fields: Mapping[str, Any]) -> None:
        """A decision whose line is past its capture file's export cap: counted in the
        summary (``counts`` and ``beyond_cap``), never recorded, since no exported line would
        back its ``source_line_sha256`` (``capped``: later lines are counted only). A relay
        allow too: it reached the relay, and the verifier reads the gap."""
        self._count(fields)
        self.beyond_cap += 1

    def take(
        self, fields: Mapping[str, Any], source: str = "supervisor"
    ) -> dict | None:
        """The decision record's data, or None when the cap leaves it counted only. Past
        ``ss.RELAY_DECISION_CAP`` recorded relay allows, a relay allow is counted only too, for a
        ``counted_only`` gap of ``source``."""
        data = self._count(fields)
        if data["relay"] and data["decision"] == "allow":
            if self.relay_recorded < ss.RELAY_DECISION_CAP:
                self.relay_recorded += 1
                return data
            self._counted_only(source)
            return None
        if self.recorded < ss.DECISION_CAP_ANY or (
            self.recorded < ss.DECISION_CAP and data["decision"] in ss.CAPPED_DECISIONS
        ):
            self.recorded += 1
            return data
        self.beyond_cap += 1
        return None

    def _counted_only(self, source: str) -> None:
        self.beyond_cap += 1
        self.counted_only[source] = self.counted_only.get(source, 0) + 1

    def unrecord(self, data: Mapping[str, Any], source: str) -> None:
        """A decision ``take`` gave for recording whose record the store refused (its record
        budget, below the reserve line): counted only, for a ``counted_only`` gap of
        ``source``. Its count stays; the recorded totals go back by one, so they stay the
        chain's."""
        if data["relay"] and data["decision"] == "allow":
            self.relay_recorded -= 1
        else:
            self.recorded -= 1
        self._counted_only(source)

    def counted_only_gaps(self) -> list:
        """One ``counted_only`` gap per source for the decisions counted only since the last
        call (``take``'s relay cap and ``unrecord``), and those counts reset."""
        gaps = [
            Gap(
                source,
                "counted_only",
                count,
                f"{count} decisions counted beyond a record budget",
            ).data()
            for source, count in sorted(self.counted_only.items())
            if count
        ]
        self.counted_only = {}
        return gaps

    def summary_counts(self) -> list:
        entries = [
            {
                "binary": binary,
                "count": count,
                "decision": decision,
                "enforcement": enforcement,
                "host": host,
                "method": method,
            }
            for (
                binary,
                host,
                method,
                decision,
                enforcement,
            ), count in self.counts.items()
        ]
        if len(entries) > ss.MAX_SUMMARY_COUNTS:
            # Past the bound, the least frequent keys fold into their (decision, enforcement)
            # bucket with no binary, host or method: the totals stay exact.
            entries.sort(key=lambda entry: -entry["count"])
            keep, fold = (
                entries[: ss.MAX_SUMMARY_COUNTS - 16],
                entries[ss.MAX_SUMMARY_COUNTS - 16 :],
            )
            buckets: dict = {}
            for entry in fold:
                bucket = (entry["decision"], entry["enforcement"])
                buckets[bucket] = buckets.get(bucket, 0) + entry["count"]
            merged: dict = {}
            for entry in keep:
                merged[ss.summary_count_key(entry)] = entry
            for (decision, enforcement), count in buckets.items():
                entry = {
                    "binary": None,
                    "count": count,
                    "decision": decision,
                    "enforcement": enforcement,
                    "host": None,
                    "method": None,
                }
                key = ss.summary_count_key(entry)
                if key in merged:
                    merged[key]["count"] += count
                else:
                    merged[key] = entry
            entries = list(merged.values())
        return sorted(entries, key=ss.summary_count_key)

    def summary(
        self,
        ocsf_files: Sequence[Mapping[str, Any]],
        otlp_files: Sequence[Mapping[str, Any]],
    ) -> dict:
        return {
            "beyond_cap": self.beyond_cap,
            "counts": self.summary_counts(),
            "ocsf_files": sorted(
                (dict(entry) for entry in ocsf_files), key=lambda e: e["source"]
            ),
            "otlp_files": sorted(
                (dict(entry) for entry in otlp_files), key=lambda e: e["name"]
            ),
            "recorded": self.recorded,
            "relay_recorded": self.relay_recorded,
        }


def policy_load(event: Mapping[str, Any]) -> dict | None:
    """A supervisor policy-load event (class 5019): ``{time_ms, policy_hash, version}`` (either
    may be None), or None for any other event."""
    if not isinstance(event, Mapping) or event.get("class_uid") != 5019:
        return None
    text = event.get("message")
    message: str = text if isinstance(text, str) else ""
    extra = event.get("unmapped")
    unmapped: Mapping[str, Any] = extra if isinstance(extra, Mapping) else {}
    policy_hash = unmapped.get("policy_hash")
    if not (
        isinstance(policy_hash, str) and re.fullmatch(r"[0-9a-f]{64}", policy_hash)
    ):
        match = _RELOADED.search(message)
        policy_hash = match.group(1) if match else None
    version = unmapped.get("version")
    if type(version) is not int:
        match = _VERSION.search(message)
        version = int(match.group(1)) if match else None
    moment = event.get("time")
    if type(moment) is not int:
        return None
    if "loaded" not in message.lower() and policy_hash is None:
        return None
    return {"time_ms": moment, "policy_hash": policy_hash, "version": version}


def _gap_pairs() -> tuple:
    """Every ``(source, kind)`` a gap record may name (the shared module's gap rule)."""
    pairs = []
    for source in ss.LOG_GAP_SOURCES:
        for kind in ss.LOG_GAP_KINDS:
            probe = {"count": 1, "detail": None, "kind": kind, "source": source}
            try:
                ss._openshell_log_gap_ok(probe, "gap")
            except ss.SessionError:
                continue
            pairs.append((source, kind))
    return tuple(pairs)


GAP_PAIRS = _gap_pairs()
MAX_GAP_DETAIL = 512


class GapBudget:
    """At most ``ss.LOG_GAP_CAP`` gap records per chain. While fewer than the cap less
    one record per ``(source, kind)`` pair (``GAP_PAIRS``) went out, each gap is a record of its
    own (``admits``); after that, and for any gap whose record the store refused, its count is
    kept (``defer``) and ``flush`` gives one aggregated record per pair, before the summary. So
    the chain never holds more than the cap and no gap is hidden."""

    def __init__(self, cap: int = ss.LOG_GAP_CAP):
        self.individual = cap - len(GAP_PAIRS)
        self.recorded = 0
        self.deferred: dict = {}

    def admits(self) -> bool:
        return self.recorded < self.individual

    def recorded_one(self) -> None:
        self.recorded += 1

    def defer(self, gap: Mapping[str, Any]) -> None:
        key = (gap["source"], gap["kind"])
        count, detail, parts = self.deferred.get(key, (0, None, 0))
        self.deferred[key] = (count + gap["count"], gap["detail"], parts + 1)

    def flush(self) -> list:
        """The deferred gaps, one record per ``(source, kind)`` (in ``GAP_PAIRS`` order), and
        the deferral reset. A pair that deferred one gap keeps its detail."""
        out = []
        for key in GAP_PAIRS:
            if key not in self.deferred:
                continue
            count, detail, parts = self.deferred[key]
            if parts > 1:
                detail = f"{parts} gap records aggregated ({count} in all)"
            out.append(Gap(key[0], key[1], count, detail).data())
        self.deferred = {}
        return out


def _endpoint(host: Any, port: Any) -> tuple | None:
    if not isinstance(host, str) or not host or type(port) is not int:
        return None
    return host.rstrip(".").lower(), port


class BrokerMatch:
    """``unmatched_broker``: a broker ``egress_accept`` (originating from
    the supervisor, the only process of the variant's egress netns that dials out) with no
    supervisor Open event (an allowed or audited connection decision, ``protocol`` ``tcp``) for
    the same host and port within ``WINDOW_MS``. Times are wall milliseconds on the TD's one
    clock: the broker admission's as sandboxd recorded it, the Open event's ``time``. An
    admission still unmatched once ``LAG_MS`` past its window (the capture may lag the log) is
    counted (``unmatched``); ``finish`` counts every one left (the pair is stopped and its logs
    read by then). Each Open event matches one admission at most. Bounded: past ``MAX_HELD``
    held admissions (or Open events) the oldest is counted unmatched (or forgotten)."""

    WINDOW_MS = 5000
    LAG_MS = 10000
    MAX_HELD = 65536

    def __init__(self):
        self.accepts: deque = deque()  # (time_ms, endpoint), in arrival order
        self.opens: deque = deque()
        self.unmatched = 0

    @staticmethod
    def _take(held: deque, endpoint: tuple, time_ms: int, window: int) -> bool:
        for index, (when, where) in enumerate(held):
            if where == endpoint and abs(when - time_ms) <= window:
                del held[index]
                return True
        return False

    def accept(self, host: Any, port: Any, time_ms: int) -> None:
        endpoint = _endpoint(host, port)
        if endpoint is None:
            return
        if self._take(self.opens, endpoint, time_ms, self.WINDOW_MS):
            return
        self.accepts.append((time_ms, endpoint))
        if len(self.accepts) > self.MAX_HELD:
            self.accepts.popleft()
            self.unmatched += 1

    def open(self, host: Any, port: Any, time_ms: Any) -> None:
        endpoint = _endpoint(host, port)
        if endpoint is None or type(time_ms) is not int:
            return
        if self._take(self.accepts, endpoint, time_ms, self.WINDOW_MS):
            return
        self.opens.append((time_ms, endpoint))
        if len(self.opens) > self.MAX_HELD:
            self.opens.popleft()

    def expire(self, now_ms: int) -> None:
        """Count the admissions past their window and the lag; forget Open events as old."""
        horizon = now_ms - self.WINDOW_MS - self.LAG_MS
        kept = deque(item for item in self.accepts if item[0] >= horizon)
        self.unmatched += len(self.accepts) - len(kept)
        self.accepts = kept
        self.opens = deque(item for item in self.opens if item[0] >= horizon)

    def take_unmatched(self) -> int:
        """The admissions counted unmatched so far, and the count reset."""
        count, self.unmatched = self.unmatched, 0
        return count

    def finish(self) -> int:
        """Every admission left counts unmatched; returns the untaken count."""
        self.unmatched += len(self.accepts)
        self.accepts.clear()
        self.opens.clear()
        return self.take_unmatched()


class Capture:
    """Both sources of one sandbox: ``poll()`` returns the records to append (decision and gap
    data, in source order) and reports policy loads to ``on_load``."""

    def __init__(
        self,
        capture_dir: Path,
        recorder: Recorder,
        *,
        supervisor_log: Callable[[], Path | None],
        gateway_log: Callable[[], Path | None],
        on_load: Callable[[Mapping[str, Any]], None] = lambda load: None,
    ):
        self.recorder = recorder
        self.on_load = on_load
        self.files = {
            "gateway": CaptureFile(
                capture_dir / ss.OCSF_CAPTURE_NAMES["gateway"], "gateway"
            ),
            "supervisor": CaptureFile(
                capture_dir / ss.OCSF_CAPTURE_NAMES["supervisor"], "supervisor"
            ),
        }
        self.tails = {
            "gateway": LogTail("gateway", gateway_log, k8s_file=False),
            "supervisor": LogTail("supervisor", supervisor_log, k8s_file=True),
        }
        self.capped_reported: set = set()
        self.broker = BrokerMatch()

    def lines(self, source: str, lines: Iterable[bytes]) -> list:
        """``[("openshell_decision" | "openshell_log_gap", data)]`` for lines of ``source``.

        A line longer than the shared line bound (``ss.CAPTURE_LINE_MAX_BYTES`` with its LF) is
        a ``parse_error`` gap: never stored, mapped or counted (the module docstring, "The line
        bound"). A line its capture file no longer stores (the file reached its export cap: one
        ``capped`` gap, then every later line of that source) is still read for policy loads
        and parse gaps, but its decision is counted only (``Recorder.count_only``): a decision
        record must be backed by a line of the exported file. A supervisor connection
        decision that allowed the connection is an Open event for ``broker``."""
        out: list = []
        file = self.files[source]
        for line in lines:
            if len(line) + 1 > ss.CAPTURE_LINE_MAX_BYTES:
                # The one store point holds both sources to the shared bound.
                out.append(
                    (
                        "openshell_log_gap",
                        Gap(
                            source,
                            "parse_error",
                            1,
                            f"a line over {MAX_STORED_LINE} bytes, not stored",
                        ).data(),
                    )
                )
                continue
            stored = file.append(line)
            if not stored and source not in self.capped_reported:
                self.capped_reported.add(source)
                out.append(
                    (
                        "openshell_log_gap",
                        Gap(source, "capped", 1, "the 32 MiB capture cap").data(),
                    )
                )
            try:
                event = ss.openshell_capture_event(source, line)
            except ss.SessionError as exc:
                out.append(
                    (
                        "openshell_log_gap",
                        Gap(source, "parse_error", 1, str(exc)).data(),
                    )
                )
                continue
            if event is None:
                continue
            load = policy_load(event) if source == "supervisor" else None
            if load is not None:
                self.on_load(load)
                continue
            try:
                fields = ss.openshell_decision_fields(event)
            except ss.SessionError as exc:
                out.append(
                    (
                        "openshell_log_gap",
                        Gap(source, "parse_error", 1, str(exc)).data(),
                    )
                )
                continue
            if fields is None:
                continue
            fields = {**fields, "source_line_sha256": hashlib.sha256(line).hexdigest()}
            if (
                source == "supervisor"
                and fields.get("protocol") == "tcp"
                and fields.get("decision") in ("allow", "audit")
            ):
                self.broker.open(
                    fields.get("host"), fields.get("port"), fields.get("ocsf_time_ms")
                )
            if not stored:
                self.recorder.count_only(fields)
                continue
            data = self.recorder.take(fields, source)
            if data is not None:
                out.append(("openshell_decision", data))
        return out

    def poll_sources(self) -> list:
        """``[(source, op, data)]``: ``poll``'s records with the source each came from."""
        out: list = []
        for source in ("gateway", "supervisor"):
            lines, gaps = self.tails[source].poll()
            out.extend((source, "openshell_log_gap", gap.data()) for gap in gaps)
            out.extend((source, op, data) for op, data in self.lines(source, lines))
        return out

    def poll(self) -> list:
        return [(op, data) for _source, op, data in self.poll_sources()]

    def entries(self) -> list:
        return [self.files[source].entry() for source in ("gateway", "supervisor")]

    def close(self) -> None:
        for file in self.files.values():
            file.close()


def k8s_log_path(graphroot: Path, container_id: str) -> Path:
    """The k8s-file log Podman keeps for a container in the service's store."""
    return graphroot / "overlay-containers" / container_id / "userdata" / "ctr.log"


def ocsf_source_list() -> list:
    """``openshell_ready.ocsf_sources`` (sorted: gateway, supervisor)."""
    return [
        {"path_kind": "gateway-ocsf-file", "source": "gateway"},
        {"path_kind": "supervisor-k8s-file", "source": "supervisor"},
    ]


def decisions_from_file(
    path: Path, source: str, recorder: Recorder
) -> list:  # pragma: no cover
    """Map a whole capture file (tests and the verifier's mirror)."""
    out = []
    for line in path.read_bytes().split(b"\n"):
        if not line:
            continue
        mapped = ss.openshell_line_decision(source, line)
        if mapped is not None:
            data = recorder.take(mapped)
            if data is not None:
                out.append(data)
    return out


def json_line(event: Mapping[str, Any]) -> bytes:  # pragma: no cover - test helper
    return json.dumps(event, separators=(",", ":")).encode("utf-8")
