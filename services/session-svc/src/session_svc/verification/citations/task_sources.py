from __future__ import annotations

from typing import Any

MAX_TASK_SOURCES = 300


def _task_sources(conn, root_task_id: str) -> list[dict]:
    """Deduplicated source citations read by a task tree (real evidence ranked ahead of pins; never label IDs)."""
    rows = conn.execute(
        """
        select server, object_ref, evidence
        from (
          select distinct on (server, object_ref)
                 server, object_ref, evidence
          from read_log
          where root_task_id = %s
            and object_ref is not null
            and object_ref <> ''
            and object_ref <> 'derived'
            and server not in ('skills', 'history', 'prompt', 'steer')
            and (evidence ->> 'private_to_owner') is null
            and not (server = 'memory' and coalesce(evidence ->> 'scope', '') in ('personal', 'session', 'shared'))
          order by server, object_ref, (evidence <> '{}'::jsonb) desc, id desc
        ) dedup
        order by (server = 'memory') asc, server asc, object_ref asc
        limit %s
        """,
        (root_task_id, MAX_TASK_SOURCES),
    ).fetchall()
    out: list[dict] = []
    for r in rows:
        ev = r.get("evidence") if isinstance(r.get("evidence"), dict) else {}
        item: dict[str, Any] = {"server": r["server"], "object_ref": r["object_ref"]}
        if ev.get("kind"):
            item["kind"] = str(ev["kind"])
        if ev.get("title"):
            item["title"] = str(ev["title"])[:140]
        if r["server"] == "store1" and isinstance(ev.get("query"), dict):
            item["widget"] = True
        out.append(item)
    return out
