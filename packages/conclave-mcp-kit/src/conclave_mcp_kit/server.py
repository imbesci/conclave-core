from __future__ import annotations

import contextvars
import logging
import os
import threading
from collections.abc import Callable
from contextlib import asynccontextmanager
from typing import Any

import uvicorn
from conclave_telemetry import instrument_asgi_app, setup_telemetry
from mcp.server.auth.settings import AuthSettings
from mcp.server.mcpserver import MCPServer
from starlette.concurrency import run_in_threadpool
from starlette.requests import Request
from starlette.responses import JSONResponse

from .auth import TaskTokenVerifier
from .core_client import close_clients
from .stores import close_pools

log = logging.getLogger("conclave.mcp")

# Captures the exact raw MCP JSON-RPC `arguments` dict for the active `tools/call` so Guard.check() can
# verify promoted-tool tokens bound to `claims.args_digest` without Python default-argument drift.
CURRENT_MCP_TOOL_ARGS: contextvars.ContextVar[dict[str, Any] | None] = contextvars.ContextVar(
    "conclave_mcp_tool_args", default=None
)


class _ConclaveMCPServer(MCPServer):
    """MCPServer subclass that binds raw incoming tool arguments into CURRENT_MCP_TOOL_ARGS for Guard verification."""

    async def call_tool(self, name: str, arguments: dict[str, Any], context=None):
        raw = dict(arguments) if isinstance(arguments, dict) else {}
        tok = CURRENT_MCP_TOOL_ARGS.set(raw)
        try:
            return await super().call_tool(name, arguments, context)
        finally:
            CURRENT_MCP_TOOL_ARGS.reset(tok)


def audience_for(server: str) -> str:
    base = os.environ.get("CONCLAVE_MCP_AUDIENCE_BASE", "https://mcp.conclave.internal/")
    return f"{base.rstrip('/')}/{server}"


def build_server(
    name: str, instructions: str, *, jwks: dict | None = None, ready: Callable[[], object] | None = None
) -> MCPServer:
    """An MCP server that accepts only task tokens the broker minted for it.

    ``ready`` raises while the server can't reach what it needs. ``/readyz`` asks it until it succeeds once."""
    service_name = os.environ.get("OTEL_SERVICE_NAME") or f"conclave-mcp-{name}"
    setup_telemetry(service_name)
    audience = audience_for(name)
    issuer = os.environ.get("CONCLAVE_BROKER_ISSUER", "https://broker.conclave.internal")
    jwks_url = None if jwks else os.environ.get("CONCLAVE_BROKER_JWKS_URL", "http://localhost:8103/.well-known/jwks.json")
    verifier = TaskTokenVerifier(audience=audience, issuer=issuer, jwks_url=jwks_url, jwks=jwks)
    server = _ConclaveMCPServer(
        name=f"conclave-{name}",
        instructions=instructions,
        auth=AuthSettings(issuer_url=issuer, resource_server_url=audience, validate_token_resource=True),
        token_verifier=verifier,
    )

    @server.custom_route("/healthz", methods=["GET"])
    async def healthz(_request: Request) -> JSONResponse:
        return JSONResponse({"ok": True, "server": name})

    started = threading.Event()

    @server.custom_route("/readyz", methods=["GET"])
    async def readyz(_request: Request) -> JSONResponse:
        if ready is not None and not started.is_set():
            try:
                await run_in_threadpool(ready)
            except Exception as exc:  # noqa: BLE001 - any failure means not ready
                log.warning("%s is not ready: %s", name, type(exc).__name__)
                return JSONResponse({"ok": False, "server": name}, status_code=503)
            started.set()
        return JSONResponse({"ok": True, "server": name})

    return server


def http_app(server: MCPServer):
    """Stateless JSON over Streamable HTTP: any replica can answer any call, so the servers scale horizontally."""
    base = server.name.removeprefix("conclave-")
    default_svc = f"conclave-mcp-{base}" if not base.startswith("mcp-") else f"conclave-{base}"
    service_name = os.environ.get("OTEL_SERVICE_NAME") or default_svc
    setup_telemetry(service_name)
    app = server.streamable_http_app(
        streamable_http_path="/mcp", stateless_http=True, json_response=True, host="0.0.0.0"
    )
    inner_lifespan = app.router.lifespan_context

    @asynccontextmanager
    async def _lifespan(starlette_app):
        async with inner_lifespan(starlette_app) as state:
            try:
                yield state
            finally:
                await close_clients()
                await close_pools()

    app.router.lifespan_context = _lifespan
    return instrument_asgi_app(app, service_name=service_name)


def serve(server: MCPServer, port: int) -> None:
    uvicorn.run(
        http_app(server),
        host=os.environ.get("HOST", "127.0.0.1"),
        port=int(os.environ.get("PORT", port)),
        log_config=None,
    )
