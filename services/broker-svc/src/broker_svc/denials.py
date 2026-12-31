from __future__ import annotations

from conclave_contracts import TaskTokenRequest


class Denied(Exception):
    """Why no token is given for this call; it is logged and sent back as the reason."""


def record_denial(conn, jti: str, request: TaskTokenRequest, audience: str, reason: str) -> None:
    conn.execute(
        "insert into token_mint_log (jti, task_id, audience, tool, decision, reason) values (%s, %s, %s, %s, 'denied', %s)",
        (jti, request.task_id, audience, request.tool, reason),
    )
