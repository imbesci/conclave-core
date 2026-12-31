from __future__ import annotations

LEFT_BY_UNFINISHED_CHILD = "(t.parent_task_id is not null and t.status in ('failed', 'cancelled'))"


def _close_children(conn, root_task_id: str) -> None:
    """A run is over: stop the subagents it left behind, and withdraw what they were still asking approval for."""
    conn.execute(
        """update task set status = 'cancelled', ended_at = now()
           where root_task_id = %s and task_id <> %s and status = 'running'""",
        (root_task_id, root_task_id),
    )
    conn.execute(
        """update approval set status = 'cancelled', decided_at = now()
           where status = 'pending' and task_id in (select task_id from task where root_task_id = %s and task_id <> %s)""",
        (root_task_id, root_task_id),
    )
