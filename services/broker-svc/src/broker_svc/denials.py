from __future__ import annotations

from conclave_contracts import TaskTokenRequest


def _deny(conn, jti: str, req: TaskTokenRequest, audience: str, reason: str) -> None:
    conn.execute(
        "insert into token_mint_log (jti, task_id, audience, tool, decision, reason) values (%s, %s, %s, %s, 'denied', %s)",
        (jti, req.task_id, audience, req.tool, reason),
    )
