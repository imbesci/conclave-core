from __future__ import annotations

from session_svc.automation.jobs import periodic
from session_svc.features.evaluation import is_feature_enabled
from session_svc.questions.publishing import _close_if_over
from session_svc.questions.schemas import FEATURE


@periodic("agent-questions", seconds=5)
def close_overdue_questions(conn) -> int:
    """Questions nobody answered in time, or whose feature was turned off meanwhile."""
    n = 0
    allowed: dict[tuple[str, str], bool] = {}
    for r in conn.execute(
        """select q.question_id, q.task_id, q.space_id, t.requested_by, q.expires_at <= now() as due
           from agent_question q join task t using (task_id) where q.status = 'pending' order by q.expires_at limit 500"""
    ).fetchall():
        if not r["due"]:
            who = (r["requested_by"], r["space_id"])
            if who not in allowed:
                allowed[who] = is_feature_enabled(conn, FEATURE, who[0], space_id=who[1])
            if allowed[who]:
                continue
        task = conn.execute(
            "select * from task where task_id = %s for share skip locked", (r["task_id"],)
        ).fetchone()
        q = (
            task
            and conn.execute(
                "select * from agent_question where question_id = %s for update skip locked",
                (r["question_id"],),
            ).fetchone()
        )
        if q and q["status"] == "pending":
            n += _close_if_over(conn, task, q)["status"] != "pending"
    return n
