from __future__ import annotations

from session_svc.tasks.supervised import supervise


def _open_promotions(conn) -> list[dict]:
    return conn.execute(
        """select request_id as id, status || ':' || current_stage as rev from calculator_promotion_request
           where status in ('pending', 'approved') order by created_at"""
    ).fetchall()


supervise("calculator", open=_open_promotions)
