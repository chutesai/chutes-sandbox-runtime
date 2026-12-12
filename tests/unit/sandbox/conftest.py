"""Sandbox tests: put the four sandbox source roots on ``sys.path``.

The shared ``tests/unit/conftest.py`` is not edited; this directory adds ``src/chutes-sandbox``,
``src/chutes-sandbox-common``, ``src/chutes-sandboxd``, ``src/chutes-sandbox-egress`` and
``src/chutes-sandbox-member`` (plus the pin-set tool directory) for its own tests.
"""

from __future__ import annotations

import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
SANDBOX_ROOTS = (
    REPO / "src" / "chutes-sandbox",
    REPO / "src" / "chutes-sandbox-common",
    REPO / "src" / "chutes-sandboxd",
    REPO / "src" / "chutes-sandbox-egress",
    REPO / "src" / "chutes-sandbox-member",
    REPO / "src" / "chutes-sandbox" / "tools",
)
for _root in SANDBOX_ROOTS:
    if str(_root) not in sys.path:
        sys.path.insert(0, str(_root))
