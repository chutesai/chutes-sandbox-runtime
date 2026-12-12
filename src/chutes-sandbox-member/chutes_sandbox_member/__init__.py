"""memberd: the measured service of a shared VM that keeps its member
ledger, ``chutes.sandbox-member-record.v1`` signed by the ledger key L the attested member session
binds. It appends ``member_open`` at its start and every other record at the agent's request
(compare-and-append), serves the ledger to sandbox-api over TLS on port 8001 with the pinned
client certificate, and its head to the agent and each slot's sandboxd on a root-only socket.
Imported only on a sandbox-class image, by ``chutes-sandbox-member.service``."""

MEMBERD_VERSION = "memberd-v1"
