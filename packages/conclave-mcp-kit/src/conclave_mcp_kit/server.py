from __future__ import annotations

import os

import uvicorn
from mcp.server.auth.settings import AuthSettings
from mcp.server.mcpserver import MCPServer
from starlette.requests import Request
from starlette.responses import JSONResponse

from .auth import TaskTokenVerifier


def audience_for(server: str) -> str:
    base = os.environ.get("CONCLAVE_MCP_AUDIENCE_BASE", "https://mcp.conclave.internal/")
    return f"{base.rstrip('/')}/{server}"


def build_server(name: str, instructions: str, *, jwks: dict | None = None) -> MCPServer:
    """An MCP server that accepts only task tokens the broker minted for it."""
    audience = audience_for(name)
    issuer = os.environ.get("CONCLAVE_BROKER_ISSUER", "https://broker.conclave.internal")
    jwks_url = None if jwks else os.environ.get("CONCLAVE_BROKER_JWKS_URL", "http://localhost:8103/.well-known/jwks.json")
    verifier = TaskTokenVerifier(audience=audience, issuer=issuer, jwks_url=jwks_url, jwks=jwks)
    server = MCPServer(
        name=f"conclave-{name}",
        instructions=instructions,
        auth=AuthSettings(issuer_url=issuer, resource_server_url=audience, validate_token_resource=True),
        token_verifier=verifier,
    )

    @server.custom_route("/healthz", methods=["GET"])
    async def healthz(_request: Request) -> JSONResponse:
        return JSONResponse({"ok": True, "server": name})

    return server


def http_app(server: MCPServer):
    """Stateless JSON over Streamable HTTP: any replica can answer any call, so the servers scale horizontally."""
    return server.streamable_http_app(streamable_http_path="/mcp", stateless_http=True, json_response=True, host="0.0.0.0")


def serve(server: MCPServer, port: int) -> None:
    uvicorn.run(http_app(server), host="0.0.0.0", port=int(os.environ.get("PORT", port)))
