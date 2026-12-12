"""memberd's HTTPS service for sandbox-api: ``https://<member address>:8001``.

TLS 1.3 with memberd's serving leaf (a P-256 ``serverAuth`` leaf signed by the boot key, carrying
``{member_id, claim_request_sha256, issuer_spki_sha256}`` under ``SANDBOX_MEMBER_LEAF_OID``) and
the pinned sandbox-api client certificate, as sandboxd's (``chutes_sandboxd.tls``): the caller
checks the leaf with ``verify_member_leaf`` before it writes a request byte, and a peer without
the pinned certificate is refused before its request is read. Nothing here appends to the ledger.

* ``GET /member/session``: ``{session, signature, issuer_cert_pem, serving_cert_pem}``;
* ``GET /member/ledger?from_seq=&limit=`` (``limit`` 1..1000): ``{records: [{record, signature}],
  head}``;
* ``GET /member/head``: ``{head, live, state}``;
* ``POST /slots/start``: a warm ``start_sandbox``, relayed byte for
  byte to the agent's start socket and its answer back (``chutes_sandbox.slot_relay``; memberd
  parses neither). Its own errors use this app's error body.
"""

from __future__ import annotations

from pathlib import Path

from aiohttp import web
from chutes_sandbox import slot_relay
from chutes_sandboxd.tls import peer_allowed

from .ledger import Ledger


def _error(status: int, code: str, message: str) -> web.Response:
    return web.json_response({"error_code": code, "message": message}, status=status)


def build_app(
    ledger: Ledger,
    *,
    serving_cert_pem: str,
    client_spki_sha256: str | None,
    agent_socket: Path = slot_relay.AGENT_START_SOCKET,
    relay_timeout: float = slot_relay.RELAY_TIMEOUT_SECONDS,
) -> web.Application:
    """memberd's app (the module docstring): ``agent_socket`` and ``relay_timeout`` are the warm
    start relay's (the agent's start socket and its answer bound)."""

    @web.middleware
    async def guard(request: web.Request, handler):
        if client_spki_sha256 is not None and not peer_allowed(
            request.transport.get_extra_info("ssl_object"), client_spki_sha256
        ):
            request.transport.close()
            raise web.HTTPForbidden()
        return await handler(request)

    app = web.Application(middlewares=[guard], client_max_size=1024)

    async def get_session(request):
        return web.json_response(
            {
                "session": ledger.session,
                "signature": ledger.session_signature,
                "issuer_cert_pem": ledger.session["keys"]["issuer_cert_pem"],
                "serving_cert_pem": serving_cert_pem,
            }
        )

    async def get_ledger(request):
        try:
            start = int(request.query.get("from_seq", "0"))
            limit = int(request.query.get("limit", "1000"))
        except ValueError:
            return _error(400, "invalid_request", "from_seq and limit are integers")
        if start < 0 or not 1 <= limit <= 1000:
            return _error(
                400, "invalid_request", "from_seq >= 0 and 1 <= limit <= 1000"
            )
        return web.json_response(ledger.records(start, limit))

    async def get_head(request):
        return web.json_response(ledger.view())

    app.router.add_get("/member/session", get_session)
    app.router.add_get("/member/ledger", get_ledger)
    app.router.add_get("/member/head", get_head)
    slot_relay.add_routes(app, socket_path=agent_socket, timeout=relay_timeout)
    return app
