"""The egress service's policy state.

It starts **fenced** (phase ``bootstrap``) and takes phases only from sandboxd's ``apply``. The
name table binds each allowed name to one synthetic address in ``198.18.0.0/15`` for the
sandbox's life, at most 4096 names. Denials are counted per phase: the first 256 distinct
``{reason, dest, port}`` with their counts, and the total; DNS refusals carry ``port: null``,
with the reason chosen in this order: ``platform_endpoint`` (under any plan),
``not_allowed``, ``limit``. A denial is counted only as the summary's rule for one
allows it (``ss.check_denial``: ``dest`` cut to 253 characters, empty for the root name, and a
port of at least 1, or null); a connection to port 0, which no record can name, is reset
uncounted.

With a ``reporter`` (the service's link to sandboxd, ``SandboxdLink``), each
denial is reported to sandboxd before it is counted here, and the caller makes it take effect
(the refusal sent, the connection reset) only once the report is in the kernel (``flushed``). So
sandboxd holds every denial the container saw, per policy revision, and when this service dies or
is restarted (sandboxd never takes a second link), sandboxd's own summary carries them. A denial
that cannot be reported (the link is gone) is not counted and takes no effect: ``deny`` returns
False, a DNS query then gets no answer (``dns`` returns ``("drop", None)``) and a connection is
reset as every connection is once the link is lost. sandboxd takes a report by the same rule
``deny`` counts by, so no denial this service counts can break the link.

A hosted agent sandbox of the OpenShell variant has a plan v2 (sandboxd's ``init`` says so with
``allow_v2``): in the agent phase its relay name is bound like an allowed name,
before the platform check (the relay sits under a platform suffix), and in no other phase.
"""

from __future__ import annotations

import ipaddress
from collections import OrderedDict
from typing import Any, Mapping, Protocol

from chutes_sandbox_common import sandbox_egress_plan as plans
from chutes_sandbox_common import sandbox_session as ss

SYNTHETIC_RANGE = ipaddress.ip_network("198.18.0.0/15")
NAME_TABLE_MAX = 4096
MAX_DENIED = 256


class DenialReporter(Protocol):
    """Where denials are reported first (``SandboxdLink``)."""

    def report_denial(
        self, revision: int, reason: str, dest: str, port: int | None
    ) -> bool: ...

    def backlog(self) -> int: ...

    async def flushed(self) -> bool: ...


class Policy:
    def __init__(self, platform: Mapping[str, Any]):
        self.platform = platform
        self.plan: Mapping[str, Any] | None = None
        self.phase = "bootstrap"
        self.revision = 0
        self.fenced = True
        self.names: dict[str, str] = {}
        self.addresses: dict[str, str] = {}
        self._next = 1
        self.accepted = 0
        self.denied_total = 0
        self.denied: OrderedDict[tuple, int] = OrderedDict()
        self.dot_failures = 0
        # Where each denial is reported before it counts (the sandboxd link), or None.
        self.reporter: DenialReporter | None = None

    def load_plan(self, plan: Any, *, allow_v2: bool = False) -> bool:
        """Validate sandboxd's plan against the measured platform endpoints; a refused plan
        leaves the service fenced for life. ``allow_v2``: sandboxd's ``init`` says the session
        is a hosted agent sandbox of the OpenShell variant, whose plan is v2 (the model relay);
        without it a v2 plan is refused."""
        try:
            plans.validate_plan(plan, self.platform, allow_v2=allow_v2)
        except (plans.EgressPlanError, ValueError):
            self.plan = None
            return False
        self.plan = plan
        return True

    def relay_name(self, name: str | None) -> bool:
        """Whether ``name`` (normalised) is a plan v2's relay name while the agent phase is in
        force: the one name admitted before the platform check (the relay sits under a platform
        suffix, ``model-relay.sandbox.chutes.internal``), never through a rule."""
        if name is None or self.plan is None or self.fenced or self.phase != "agent":
            return False
        relay = plans.relay_of(self.plan)
        return relay is not None and relay["name"] == name

    def apply(self, phase: str, revision: int) -> None:
        self.phase = phase
        self.revision = revision
        self.fenced = self.plan is None or phase in ("bootstrap", "closed")

    def fence(self) -> None:
        self.fenced = True
        self.phase = "closed" if self.phase != "bootstrap" else "bootstrap"

    # names ------------------------------------------------------------------------------------

    def _bind(self, name: str) -> str | None:
        if name in self.names:
            return self.names[name]
        if len(self.names) >= NAME_TABLE_MAX:
            return None
        address = str(SYNTHETIC_RANGE.network_address + self._next)
        self._next += 1
        self.names[name] = address
        self.addresses[address] = name
        return address

    def dns(self, raw_name: str, qtype: int) -> tuple[str, Any]:
        """``("a", address)``, ``("empty", None)`` or ``("refused", reason)``; a refusal is
        counted once per query with ``port: null``."""
        normalised = plans.normalise_query_name(raw_name)
        name = normalised or raw_name
        reason: str | None
        if self.relay_name(normalised):
            # Plan v2's relay in the agent phase: bound like any allowed
            # name; the broker sends it only to the relay's address (``relay_route``).
            reason = None
        elif normalised is not None and plans.is_platform_name(
            normalised, self.platform
        ):
            reason = "platform_endpoint"
        elif self.plan is None or self.fenced:
            reason = "not_allowed"
        else:
            reason = plans.dns_decision(self.plan, self.phase, raw_name, self.platform)
        if reason is not None:
            if not self.deny(reason, name, None):
                return "drop", None
            return "refused", reason
        if qtype != 1:
            return "empty", None
        address = self._bind(normalised)
        if address is None:
            if not self.deny("limit", name, None):
                return "drop", None
            return "refused", "limit"
        return "a", address

    def name_for(self, address: str) -> str | None:
        return self.addresses.get(address)

    # counters ---------------------------------------------------------------------------------

    def deny(self, reason: str, dest: str, port: int | None) -> bool:
        """Count one denial, reported first when there is a reporter; False (nothing counted or
        reported) when it cannot be reported, or when the summary's rule for a denial
        (``ss.check_denial``) cannot name it: a connection to port 0. The caller resets such a
        connection all the same."""
        key = (reason, dest[: ss.MAX_DENIAL_DEST], port)
        if not ss.denial_ok(*key):
            return False
        if self.reporter is not None and not self.reporter.report_denial(
            self.revision, *key
        ):
            return False
        self.denied_total += 1
        if key in self.denied:
            self.denied[key] += 1
        elif len(self.denied) < MAX_DENIED:
            self.denied[key] = 1
        return True

    def backlog(self) -> int:
        """Bytes of reports the kernel has not taken (0 without a reporter)."""
        return self.reporter.backlog() if self.reporter is not None else 0

    async def flushed(self) -> bool:
        """Wait until every report is in the kernel: True, or False when the link was lost
        first (always True without a reporter)."""
        if self.reporter is None:
            return True
        return await self.reporter.flushed()

    def summary(self) -> dict:
        return {
            "phase": self.phase,
            "accepted": self.accepted,
            "denied_total": self.denied_total,
            "denied": [
                {"reason": reason, "dest": dest, "port": port, "count": count}
                for (reason, dest, port), count in self.denied.items()
            ],
        }

    def reset_counters(self) -> None:
        self.accepted = 0
        self.denied_total = 0
        self.denied = OrderedDict()
