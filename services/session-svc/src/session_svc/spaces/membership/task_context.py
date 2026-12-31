from __future__ import annotations

import json
from typing import Any

from conclave_service import new_id
from fastapi import HTTPException

from session_svc.live.hub.live_hub import hub


def _event(conn, space_id: str, epoch: int, text: str, **extra: Any) -> None:
    conn.execute(
        "insert into message (message_id, space_id, epoch, author, kind, body) values (%s, %s, %s, 'system', 'event', %s)",
        (new_id("msg"), space_id, epoch, json.dumps({"text": text, **extra})),
    )
    hub.publish_space_event(space_id, "message", epoch=epoch, conn=conn)


def _covers(a: str, b: str) -> bool:
    """Pattern ``a`` allows everything pattern ``b`` allows."""
    return a == b or a == "*" or (a.endswith(".*") and b.startswith(a[:-1]))


def intersect_scope(child: list[str], parent: list[str]) -> list[str]:
    """A child's scope can only narrow its parent's. A child wildcard narrows to whatever the parent allows."""
    out: set[str] = set()
    for c in child:
        for p in parent:
            if _covers(p, c):
                out.add(c)
            elif _covers(c, p):
                out.add(p)
    return sorted(out)


def _task(conn, task_id: str) -> dict:
    row = conn.execute("select * from task where task_id = %s", (task_id,)).fetchone()
    if not row:
        raise HTTPException(404, "unknown task")
    return row


def _context_label_set(conn, task: dict) -> list[int]:
    """Every label any task in this tree has read so far."""
    rows = conn.execute(
        "select distinct label_id from read_log where root_task_id = %s order by label_id",
        (task["root_task_id"],),
    ).fetchall()
    return [r["label_id"] for r in rows]


def first_time(conn, scope: str, key: str, *, keep_seconds: int) -> bool:
    """Whether ``key`` is new within ``scope``, remembering it for ``keep_seconds``. A second caller with the same key
    gets False: a replayed webhook callback, or a chat event delivered twice. What was remembered longer ago than that
    counts as new again.

    Scopes: ``bridge:<binding_id>`` for signed callbacks of a room's channel, ``chat:<provider>`` for Teams
    events. ``prune`` in ``notifications.delivery.rendering`` clears what has run out.
    """
    return bool(
        conn.execute(
            """insert into replay_guard (scope, key, expires_at) values (%s, %s, now() + make_interval(secs => %s))
               on conflict (scope, key) do update set seen_at = now(), expires_at = excluded.expires_at
                 where replay_guard.expires_at < now()
               returning 1""",
            (scope, key, keep_seconds),
        ).fetchone()
    )
