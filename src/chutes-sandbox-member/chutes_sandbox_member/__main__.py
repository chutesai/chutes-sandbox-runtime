"""``python -m chutes_sandbox_member`` (``chutes-sandbox-member.service``, one per shared VM).

Self-check (sandboxd's), KSM off, load and cross-check the credentials systemd staged, append
``member_open`` (seq 0), serve the root-only local socket and HTTPS on the member's address, port
8001, then signal ``READY=1``: the agent's ``claim_member`` acks only after that. On SIGTERM
memberd seals its ledger with ``member_close {reason: "sigterm"}`` (with the egress slice's OOM
counters, ``slices.egress_slice_oom``) unless the agent already closed it (``release_member``,
or an agent restart's ``agent_restart``), then exits. memberd never powers the VM off and never
reads the boot key (its unit hides it).
"""

from __future__ import annotations

import asyncio
import logging
import os
import signal
import sys
from pathlib import Path

from aiohttp import web
from chutes_sandboxd.__main__ import sd_notify
from chutes_sandboxd.config import LaunchError, self_check
from chutes_sandboxd.member_link import MEMBER_SOCKET
from chutes_sandboxd.tls import server_context

from .app import build_app
from .config import cpu_siblings, ksm_state, load_member_launch, open_data
from .ledger import Ledger, LedgerError
from .local import LocalServer
from .slices import egress_slice_oom

logger = logging.getLogger("chutes_sandbox_member")


async def serve() -> int:
    isolation = self_check()
    ksm = ksm_state()
    launch = load_member_launch(Path(os.environ["CREDENTIALS_DIRECTORY"]))
    session = launch.session
    ledger = Ledger(session, launch.session_signature, launch.ledger_key)
    launch.ledger_key = None  # type: ignore[assignment]
    try:
        ledger.open(
            open_data(
                session,
                isolation,
                ksm=ksm,
                siblings=cpu_siblings(session["platform"]["vcpus"]),
                lower_layers=launch.lower_layers,
            )
        )
    except LedgerError as exc:
        raise LaunchError(f"member_open was refused: {exc}") from exc
    local = LocalServer(ledger, MEMBER_SOCKET)
    await local.serve()
    context = server_context(
        launch.serving_cert_pem,
        launch.serving_key_pem,
        launch.issuer_cert_pem,
        launch.client_cert_pem,
    )
    del launch.serving_key_pem
    app = build_app(
        ledger,
        serving_cert_pem=launch.serving_cert_pem.decode("ascii"),
        client_spki_sha256=session["keys"]["client_spki_sha256"],
    )
    runner = web.AppRunner(app, access_log=None)
    await runner.setup()
    site = web.TCPSite(
        runner, launch.listen_host, launch.listen_port, ssl_context=context
    )
    await site.start()
    stopping = asyncio.Event()
    loop = asyncio.get_running_loop()

    def on_sigterm() -> None:
        if not ledger.sealed:
            try:
                ledger.close("sigterm", egress_slice_oom=egress_slice_oom())
            except LedgerError as exc:
                logger.error("memberd could not seal its ledger: %s", exc)
        stopping.set()

    loop.add_signal_handler(signal.SIGTERM, on_sigterm)
    sd_notify("READY=1")
    await stopping.wait()
    await local.close()
    await runner.cleanup()
    return 0


def main(argv: list[str]) -> int:
    logging.basicConfig(level=logging.INFO, stream=sys.stderr)
    if argv:
        print("usage: python -m chutes_sandbox_member", file=sys.stderr)
        return 2
    try:
        return asyncio.run(serve())
    except LaunchError as exc:
        logger.error("memberd refused to start: %s", exc)
        return 78


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
