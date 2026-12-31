from __future__ import annotations

import hashlib
import json
from typing import Any

from conclave_labels import label_set_readable
from conclave_policy import viewer_permitted
from fastapi import HTTPException

from session_svc.approvals.stage_approval import can_decide_staged_request
from session_svc.memory.sharing_barriers import member_divisions, share_barriers_compatible
from session_svc.pages.access import viewer_targets
from session_svc.widgets.sharing.schemas import OWN
from session_svc.widgets.spec import WidgetSpec


def layout_of(spec: WidgetSpec, size: str, refresh_minutes: int) -> dict[str, Any]:
    """How a widget looks, without a word of what it shows: no records, fields, conditions, column names or title."""
    q = spec.query
    assert q and spec.block
    return {
        "block": spec.block,
        "size": size,
        "refresh_minutes": refresh_minutes,
        "figures": len(spec.columns()),
        "groups": len(q.group_by),
        "limit": q.limit,
        "series_by": q.series_by,
        "last_days": q.last_days,
        "compare_days": q.compare_days,
    }


def check_targets(conn, owner: str, targets: list[str], labels: list[int]) -> None:
    allowed = set(viewer_targets(conn, owner))
    for t in targets:
        who, _sep, tid = t.partition(":")
        if who == "user":
            known = conn.execute(
                "select 1 from principal where principal_id = %s and active and not is_service", (tid,)
            ).fetchone()
            if (
                not known
                or tid == owner
                or not _opens(conn, {"requested_by": owner, "label_ids": labels}, tid)
            ):
                raise HTTPException(422, "this can't be shared with everyone you picked")
        elif t not in allowed:
            raise HTTPException(422, "you can only share with teams you belong to, or with the whole firm")


def _digest(title: str, content: dict[str, Any]) -> str:
    return hashlib.sha256(json.dumps([title, content], sort_keys=True).encode()).hexdigest()


def _opens(conn, share: dict[str, Any], viewer: str) -> bool:
    return share_barriers_compatible(conn, share["requested_by"], viewer) and label_set_readable(
        share["label_ids"], viewer_permitted(conn, viewer)
    )


def _shared_with(conn, viewer: str, share_id: str | None = None) -> list[dict[str, Any]]:
    rows = conn.execute(
        """select * from widget_share where status = 'approved' and kind <> 'board' and requested_by <> %s and targets && %s::text[]
             and (%s::text is null or share_id = %s) order by created_at desc limit 100""",
        (viewer, viewer_targets(conn, viewer), share_id, share_id),
    ).fetchall()
    return [dict(r) for r in rows if _opens(conn, r, viewer)]


def can_decide_widget_share(conn, share: dict[str, Any], person: str) -> tuple[bool, str | None]:
    """A second person who holds `widgets.approve` for one of the owner's divisions, or for the whole firm."""
    if person == share["requested_by"]:
        return False, OWN
    why: str | None = None
    for division in [*sorted(member_divisions(conn, share["requested_by"])), None]:
        ok, why = can_decide_staged_request(conn, share, person, division_id=division, self_deny_msg=OWN)
        if ok:
            break
    else:
        return False, why
    return (True, None) if _opens(conn, share, person) else (False, "you can't read what this was made from")
