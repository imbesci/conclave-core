from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from typing import Any

from conclave_labels import label_set_readable
from conclave_policy import viewer_permitted
from fastapi import HTTPException

from session_svc.widgets.spec import (
    FORCE_SECONDS,
    MAX_STORED_BYTES,
    MAX_STORED_ROWS,
    MAX_WIDGETS,
    READING_SECONDS,
    RETRY_SECONDS,
)


def _current_epoch(conn, owner: str) -> int | None:
    row = conn.execute(
        "select current_epoch from space where space_id = %s", (f"personal_{owner}",)
    ).fetchone()
    return int(row["current_epoch"]) if row else None


def _due(w: dict, epoch: int | None, now: datetime, *, force: bool = False) -> bool:
    if w["spec"]["type"] != "data":
        return False
    if w["reading_at"] and w["reading_at"] > now - timedelta(seconds=READING_SECONDS):
        return False
    if force:
        return not w["tried_at"] or w["tried_at"] < now - timedelta(seconds=FORCE_SECONDS)
    if w["error"] and w["tried_at"] and w["tried_at"] > now - timedelta(seconds=RETRY_SECONDS):
        return False
    return (
        not w["fetched_at"]
        or bool(w["error"])
        or w["epoch"] != epoch
        or w["fetched_at"] < now - timedelta(minutes=w["refresh_minutes"])
    )


_WIDGETS = """
select w.*, r.rows, coalesce(r.label_ids, '{}') as answer_labels, r.epoch, r.fetched_at, r.tried_at, r.reading_at, r.error
from widget w left join widget_result r using (widget_id)
where w.owner_id = %s and w.share_id is not distinct from %s order by w.position, w.created_at, w.widget_id
"""


def widgets_of(conn, owner: str, mine: set[int], share_id: str | None = None) -> list[dict[str, Any]]:
    """The widgets on their own Home, or their copies of those on a team board, without those an agent wrote from something they may no longer read."""
    return [
        w
        for w in conn.execute(_WIDGETS, (owner, share_id)).fetchall()
        if label_set_readable(w["label_ids"], mine)
    ]


def _board(conn, viewer: str, share_id: str | None = None) -> dict[str, Any]:
    now, epoch = datetime.now(UTC), _current_epoch(conn, viewer)
    mine = viewer_permitted(conn, viewer)
    out = []
    for w in widgets_of(conn, viewer, mine, share_id):
        readable = label_set_readable(w["answer_labels"], mine)
        out.append(
            {
                **{
                    k: w[k]
                    for k in (
                        "widget_id",
                        "title",
                        "spec",
                        "size",
                        "refresh_minutes",
                        "created_at",
                        "updated_at",
                    )
                },
                "rows": w["rows"] if readable else None,
                "fetched_at": w["fetched_at"] if readable else None,
                "error": w["error"],
                "due": _due(w, epoch, now) or not readable,
            }
        )
    return {"widgets": out, "max_widgets": MAX_WIDGETS}


def _own(conn, widget_id: str, actor: str) -> dict[str, Any]:
    """One on their own Home. A copy from a team board is for reading only."""
    row = conn.execute(
        "select * from widget where widget_id = %s and owner_id = %s and share_id is null for update",
        (widget_id, actor),
    ).fetchone()
    if not row:
        raise HTTPException(404, "widget not found")
    return row


def _stored_rows(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Flat values only, and no more than a card can show."""
    flat = [
        {
            str(k)[:60]: (v[:500] if isinstance(v, str) else v)
            for k, v in r.items()
            if v is None or isinstance(v, bool | int | float | str)
        }
        for r in rows[:MAX_STORED_ROWS]
    ]
    while flat and len(json.dumps(flat)) > MAX_STORED_BYTES:
        flat = flat[: len(flat) // 2]
    return flat
