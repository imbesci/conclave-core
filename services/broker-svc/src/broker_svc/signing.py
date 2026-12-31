from __future__ import annotations

import os

from broker_svc.signer import make_signer

signer = make_signer()


ISSUER = os.environ.get("CONCLAVE_BROKER_ISSUER", "https://broker.conclave.internal")


AUDIENCE_BASE = os.environ.get("CONCLAVE_MCP_AUDIENCE_BASE", "https://mcp.conclave.internal/")


TTL_SECONDS = int(os.environ.get("CONCLAVE_TASK_TOKEN_TTL", "300"))


def audience_for(server: str) -> str:
    return f"{AUDIENCE_BASE.rstrip('/')}/{server}"
