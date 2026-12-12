"""The sandbox-class agent side: the ``start_sandbox`` command, single use, and the
container, resources, storage and network namespace of the one sandbox a TD runs.

Imported only on a sandbox-class image (``CHUTES_SANDBOX_NODE=1``, the agent drop-in), lazily
from ``chutes_agent.service``; an ordinary image never imports it."""

SANDBOX_AGENT_VERSION = "sandbox-agent-v1"
