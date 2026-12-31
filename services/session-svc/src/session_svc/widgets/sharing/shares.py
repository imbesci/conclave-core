from __future__ import annotations

from typing import Any

from conclave_labels import label_set_readable
from conclave_policy import viewer_permitted
from fastapi import HTTPException

from session_svc.features.evaluation import is_feature_enabled
from session_svc.notifications.event_notices.common import principal_name
from session_svc.notifications.event_notices.settling import settle_widget_share
from session_svc.notifications.notify import notify
from session_svc.pages.sharing import _target_names
from session_svc.widgets.sharing.notices import _words
from session_svc.widgets.sharing.rules import can_decide_widget_share
from session_svc.widgets.spec import FEATURE


def _out(conn, share: dict[str, Any], *, content: bool = False) -> dict[str, Any]:
    keep = (
        "share_id", "widget_id", "board_id", "kind", "title", "content_sha256", "reason", "requested_by", "status", "decision_reason",
        "decided_by", "decided_at", "created_at",
    )  # fmt: skip
    out = {k: share[k] for k in keep}
    out["targets"] = _target_names(conn, share["targets"])
    out["requested_by_name"] = principal_name(conn, share["requested_by"])
    out["decided_by_name"] = principal_name(conn, share["decided_by"]) if share["decided_by"] else ""
    if content:
        out["content"] = share["content"]
    return out


def _lock(conn, share_id: str) -> dict[str, Any]:
    peek = conn.execute("select board_id from widget_share where share_id = %s", (share_id,)).fetchone()
    if peek and peek["board_id"]:
        conn.execute(
            "select pg_advisory_xact_lock(hashtextextended('team_board:' || %s, 0))", (peek["board_id"],)
        )
    row = conn.execute("select * from widget_share where share_id = %s for update", (share_id,)).fetchone()
    if not row:
        raise HTTPException(404, "request not found")
    return dict(row)


def _end(conn, share: dict[str, Any], status: str, why: str, *, by: str | None = None) -> dict[str, Any]:
    row = conn.execute(
        """update widget_share set status = %s, decision_reason = %s, ended_by = %s, updated_at = now()
           where share_id = %s returning *""",
        (status, why, by, share["share_id"]),
    ).fetchone()
    conn.execute("delete from widget where share_id = %s", (share["share_id"],))
    settle_widget_share(conn, share["share_id"], why)
    return dict(row)


def _expire(conn, share: dict[str, Any]) -> None:
    _end(conn, share, "expired", "Nobody decided in time")
    _tell_owner(
        conn,
        share,
        f"Nobody checked your {_words(share)[0]} in time",
        "It was not shared. You can ask again.",
    )


def _tell_owner(conn, share: dict[str, Any], what: str, body: str) -> None:
    kind, where = _words(share)
    if share["board_id"] and not _live(conn, share["board_id"]):
        where = "/board"
    notify(
        conn,
        [share["requested_by"]],
        kind="approval.decided",
        title=f"{what}: {share['title']}",
        safe_title=f"Your request to share a {kind} is over",
        body=body,
        link=where,
        dedupe_key=f"widget_share_dec:{share['share_id']}",
        label_ids=share["label_ids"],
        source={"widget_share_id": share["share_id"]},
    )


def end_for_widget(conn, widget_id: str, by: str) -> None:
    """Its owner takes the widget off their Home. The rows go with it, so what waits for a decision is settled first."""
    for s in conn.execute(
        "select * from widget_share where widget_id = %s and status in ('pending', 'approved') for update",
        (widget_id,),
    ).fetchall():
        _end(
            conn,
            dict(s),
            "revoked" if s["status"] == "approved" else "cancelled",
            "The widget was removed",
            by=by,
        )


def pending_for(conn, viewer: str) -> list[dict[str, Any]]:
    """The requests this person can decide now, with what they have to check, for the inbox."""
    if not is_feature_enabled(conn, FEATURE, viewer):
        return []
    rows = conn.execute(
        """select * from widget_share where status = 'pending' and requested_by <> %s
             and exists (select 1 from principal_permission where principal_id = %s and permission = 'widgets.approve')
           order by created_at desc limit 200""",
        (viewer, viewer),
    ).fetchall()
    return [
        _out(conn, dict(r), content=True)
        | ({"replaces": _live(conn, r["board_id"], viewer)} if r["board_id"] else {})
        for r in rows
        if can_decide_widget_share(conn, dict(r), viewer)[0]
    ]


def _live(conn, board_id: str, viewer: str | None = None) -> dict[str, Any] | None:
    """What people see of a board now, to compare a new version with. A widget `viewer` may not read is only counted."""
    row = conn.execute(
        "select * from widget_share where board_id = %s and status = 'approved'", (board_id,)
    ).fetchone()
    if not row:
        return None
    mine = viewer_permitted(conn, viewer) if viewer else set()
    widgets = [w for w in row["content"]["widgets"] if not viewer or label_set_readable(w["label_ids"], mine)]
    return {
        "title": row["title"],
        "content": {"widgets": widgets},
        "hidden": len(row["content"]["widgets"]) - len(widgets),
        "targets": _target_names(conn, row["targets"]),
    }
