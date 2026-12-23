"""Epoch lifecycle: a space's scope is fixed for the life of an epoch.

* Private and personal spaces: any membership or entitlement change ends the epoch and starts a new one.
* Division spaces: scope is declared, so joins and leaves change nothing; a member who stops meeting the
  admission policy is removed. A new epoch starts only when the admission policy itself changes.
"""

from __future__ import annotations

import json

import psycopg
from conclave_policy import compute_scope

from .live import hub


def members(conn: psycopg.Connection, space_id: str) -> list[str]:
    rows = conn.execute("select principal_id from space_member where space_id = %s order by principal_id", (space_id,))
    return [r["principal_id"] for r in rows.fetchall()]


def start_new_epoch(conn: psycopg.Connection, space: dict, end_reason: str | None) -> dict:
    """End the current epoch (if any) and start the next one, computed from who is in the space now."""
    space_id = space["space_id"]
    current = space["current_epoch"]
    if current:
        conn.execute(
            "update epoch set ended_at = now(), end_reason = %s where space_id = %s and epoch = %s and ended_at is null",
            (end_reason or "membership_changed", space_id, current),
        )
        if end_reason == "revocation":
            # Someone lost access: work pinned to the old epoch may hold data they can no longer see.
            cancelled = conn.execute(
                """update task set status = 'cancelled', ended_at = now()
                   where space_id = %s and epoch = %s and status = 'running'
                   returning task_id, root_task_id""",
                (space_id, current),
            ).fetchall()
            if cancelled:
                conn.execute(
                    "update approval set status = 'cancelled', decided_at = now() where task_id = any(%s) and status = 'pending'",
                    ([r["task_id"] for r in cancelled],),
                )
                for root_tid in {r["root_task_id"] for r in cancelled}:
                    hub.clear_task(space_id, root_tid, current, terminal=True, conn=conn)
    participants = members(conn, space_id)
    scope = compute_scope(conn, space, participants)
    nxt = current + 1
    conn.execute(
        """
        insert into epoch (space_id, epoch, participants, audience, permitted_label_ids, plabels_hash)
        values (%s, %s, %s, %s, %s, %s)
        """,
        (space_id, nxt, scope.participants, json.dumps(scope.audience), scope.permitted_label_ids, scope.plabels_hash),
    )
    conn.execute("update space set current_epoch = %s where space_id = %s", (nxt, space_id))
    space["current_epoch"] = nxt
    hub.publish_space_event(space_id, "epoch", epoch=nxt, conn=conn)
    return epoch_info(conn, space_id, nxt)


def epoch_info(conn: psycopg.Connection, space_id: str, epoch: int) -> dict:
    row = conn.execute(
        """
        select e.space_id, e.epoch, s.kind, e.participants, e.permitted_label_ids, e.plabels_hash,
               e.ended_at is not null as ended, e.end_reason, s.division_id
        from epoch e join space s using (space_id)
        where e.space_id = %s and e.epoch = %s
        """,
        (space_id, epoch),
    ).fetchone()
    return row
