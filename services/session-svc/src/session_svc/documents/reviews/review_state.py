from __future__ import annotations

import json
from typing import Any

from session_svc.documents.artifacts.render_modes import effective_render_mode
from session_svc.live.hub.live_hub import hub
from session_svc.notifications.notify import notify


def _mode(art: dict) -> str:
    return effective_render_mode(art.get("render_mode"), art["kind"], art["name"])


def _signal(conn, review: dict, *, epoch: int | None = None) -> None:
    ev_epoch = int(review["epoch"]) if epoch is None else min(int(review["epoch"]), int(epoch))
    hub.publish_space_event(
        review["space_id"],
        "review",
        epoch=ev_epoch,
        vis_epoch=ev_epoch,
        vis_labels=list(review.get("label_ids") or []),
        conn=conn,
    )


def _set(conn, review: dict, status: str, **values: Any) -> dict:
    cols = {"status": status, **values}
    names = ", ".join(f"{k} = %s" for k in cols)
    conn.execute("select set_config('conclave.actor', %s, true)", (review["requested_by"],))
    row = conn.execute(
        f"update artifact_review set {names}, updated_at = now() where review_id = %s returning *",
        (
            *[json.dumps(v, default=str) if k in ("proposal", "changes") else v for k, v in cols.items()],
            review["review_id"],
        ),
    ).fetchone()
    _signal(conn, row)
    return row


def _tell_requester(
    conn, review: dict, title: str, body: str, artifact_id: str, *, epoch: int | None = None
) -> None:
    ev_epoch = int(review["epoch"]) if epoch is None else min(int(review["epoch"]), int(epoch))
    notify(
        conn,
        [review["requested_by"]],
        kind="review",
        title=title,
        safe_title=title,
        body=body,
        link=f"/spaces/{review['space_id']}/artifacts/{artifact_id}?review={review['review_id']}",
        space_id=review["space_id"],
        epoch=ev_epoch,
        label_ids=review["label_ids"],
        source={"feature": "review", "ref": review["review_id"], "artifact_id": artifact_id},
        dedupe_key=f"review:{review['review_id']}:{review['status']}:{review['attempts']}",
        group_key=f"review:{review['series_id']}",
        group_title="{n} review updates on a document",
    )


def _fail(conn, review: dict, error: str, status: str = "failed") -> dict:
    row = _set(conn, review, status, error=error[:600], lease_until=None)
    if status == "failed":
        _tell_requester(conn, row, "Your comments couldn't be applied", error, row["artifact_id"])
    return row
