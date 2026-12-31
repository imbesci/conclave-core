from __future__ import annotations

import json
import logging
from typing import Any

from fastapi import HTTPException

from session_svc.documents.artifacts.content_scan import _scan_inline_dlp
from session_svc.documents.artifacts.content_validation import _reject_nul, _sanitize_content
from session_svc.documents.artifacts.versions import latest_version, viewer_artifact
from session_svc.documents.reviews.review_state import _fail, _mode, _set, _tell_requester
from session_svc.documents.reviews.schemas import ACTIVE, LEASE_SECONDS, MAX_ATTEMPTS, PURPOSE
from session_svc.documents.text_edits import apply_chart_edits, apply_text_edits
from session_svc.files.stored_files import StoredFile, save_artifact
from session_svc.live.hub.live_hub import hub
from session_svc.tasks.launches.outcomes import Outcome, on_result
from session_svc.tasks.launches.queueing import cancel_runs

log = logging.getLogger("conclave.reviews")


def _edits(review: dict) -> list[dict]:
    """The agent's edits, each with the comment it settles."""
    ids = review["comment_ids"]
    return [
        {"comment_id": ids[item["comment"] - 1], **edit}
        for item in (review["proposal"] or {}).get("comments", [])
        if 1 <= item["comment"] <= len(ids)
        for edit in item["edits"]
    ]


def _ready_to_save(conn, review: dict) -> tuple[dict, dict, dict, dict, set[int]]:
    """``(space, membership, base version, latest version, labels)``, or an HTTPException saying why nothing may be saved."""
    space, mem, art, mine = viewer_artifact(
        conn, review["space_id"], review["artifact_id"], review["requested_by"]
    )
    if space["current_epoch"] != review["epoch"]:
        raise HTTPException(
            409, "The people in this room changed while this was running. Apply the comments again."
        )
    if space.get("archived_at") is not None:
        raise HTTPException(409, "This session is archived.")
    conn.execute("select artifact_id from artifact where series_id = %s for update", (art["series_id"],))
    return space, mem, art, latest_version(conn, space, mem, art["series_id"], mine), mine


def _report_and_settle(
    conn, review: dict, changes: list[dict], file: StoredFile | None, content: str | None, space, art
) -> dict:
    applied = [c for c in changes if c["status"] == "applied"]
    refused = {c["comment_id"] for c in changes if c["status"] == "refused"}
    settled = [
        i for i in review["comment_ids"] if i in {c["comment_id"] for c in applied} and i not in refused
    ]
    if not applied:
        row = _set(conn, review, "unchanged", changes=changes, lease_until=None, error=None)
        _tell_requester(
            conn,
            row,
            "Your comments didn't lead to any changes",
            art.get("title") or art["name"],
            art["artifact_id"],
        )
        return row
    mode = _mode(art)
    count = len({c["comment_id"] for c in applied})
    said = f"Applied {count} comment{'s' if count != 1 else ''} to {art.get('title') or art['name']}"
    meta: dict[str, Any] = {}
    if content is not None:
        content, sha = _sanitize_content(conn, mode, content, art.get("title") or "")
        meta = {"raw_sha256": sha, "interactive": True}
        file = StoredFile(
            uri="inline://",
            name=art["name"],
            kind=art["kind"],
            size_bytes=len(content.encode("utf-8")),
            meta=meta,
        )
    elif file is not None:
        doc_texts = [str(ch.get("text") or "") for ch in file.chunks if isinstance(ch, dict)]
        headings = [str(ch.get("heading") or "") for ch in file.chunks if isinstance(ch, dict)]
        joined = "\n".join(doc_texts)
        afters = [str(c.get("after") or "") for c in applied if c.get("after")]
        _reject_nul(joined, file.name, art.get("title") or "", *headings, *afters)
        if mode == "chart" and doc_texts:
            _sanitize_content(conn, mode, "".join(doc_texts), art.get("title") or "")
        blocked = _scan_inline_dlp(conn, joined, file.name, art.get("title") or "", *headings, *afters)
        if blocked:
            raise HTTPException(403, blocked)
    if file is None:
        raise HTTPException(400, "the changed file is missing")
    saved = save_artifact(
        conn,
        file,
        space=space,
        saved_by=review["requested_by"],
        label_ids=review["label_ids"],
        revises=art,
        note=said,
        source={"feature": "review", "ref": review["review_id"]},
        message=f"{said} (version {{version}})",
        inline_content=content,
    )
    conn.execute(
        """update artifact_comment set status = 'resolved', resolved_by = %s, resolved_at = now(), settled_by_artifact_id = %s
           where comment_id = any(%s) and space_id = %s and status = 'open' and deleted_at is null""",
        (review["requested_by"], saved["artifact_id"], settled, review["space_id"]),
    )
    ev_epoch = min(int(review["epoch"]), int(saved["epoch"]))
    row = _set(
        conn,
        review,
        "done",
        changes=changes,
        new_artifact_id=saved["artifact_id"],
        lease_until=None,
        error=None,
    )
    left = len(review["comment_ids"]) - len(settled)
    _tell_requester(
        conn,
        row,
        "Your comments were applied",
        f"{art.get('title') or art['name']}, version {saved['version']}"
        + (f". {left} still open." if left else "."),
        saved["artifact_id"],
        epoch=ev_epoch,
    )
    hub.publish_space_event(
        review["space_id"],
        "comment",
        epoch=ev_epoch,
        vis_epoch=ev_epoch,
        vis_labels=saved["label_ids"],
        conn=conn,
    )
    return row


def _finish(
    conn, review: dict, changes: list[dict], *, file: StoredFile | None = None, content: str | None = None
) -> dict:
    """Save what was applied as the next version and settle its comments. Raises HTTPException if it may not be saved."""
    space, _mem, art, latest, _mine = _ready_to_save(conn, review)
    if latest["artifact_id"] != art["artifact_id"]:
        row = _set(conn, review, "stale", lease_until=None, error=None)
        _tell_requester(
            conn,
            row,
            "A newer version was saved before your comments were applied",
            f"{art.get('title') or art['name']} is now at version {latest['version']}. You can apply the comments to that version.",
            latest["artifact_id"],
        )
        return row
    return _report_and_settle(conn, review, changes, file, content, space, art)


def _screen(conn, edits: list[dict]) -> tuple[list[dict], list[dict]]:
    """``(edits that may go in, refusals)``: what an agent writes into a file meets the same rules as what it exports."""
    ok, refused = [], []
    for e in edits:
        if _scan_inline_dlp(conn, e["new"]):
            refused.append(
                {
                    "comment_id": e["comment_id"],
                    "status": "refused",
                    "place": "",
                    "before": e["old"],
                    "after": "",
                    "reason": "The firm's data rules don't allow this text in a document.",
                }
            )
        else:
            ok.append(e)
    return ok, refused


def _apply_text(conn, review: dict, mode: str, content: str) -> tuple[str, list[dict]]:
    edits, refused = _screen(conn, _edits(review))
    if mode == "chart":
        content, outcomes = apply_chart_edits(content, edits)
    else:
        content, outcomes = apply_text_edits(content, edits, paragraphs=mode in ("markdown", "text"))
    return content, [
        {"comment_id": e["comment_id"], **o} for e, o in zip(edits, outcomes, strict=True)
    ] + refused


def _go(conn, review: dict) -> dict:
    """Apply what the agent returned: here for text, through the edge for files. Failures end the request, never the caller."""
    try:
        with conn.transaction():
            art = conn.execute(
                "select * from artifact where artifact_id = %s", (review["artifact_id"],)
            ).fetchone()
            if art["inline_content"] is None:
                return _set(conn, review, "ready", error=None)
            content, changes = _apply_text(conn, review, _mode(art), art["inline_content"])
            return _finish(conn, review, changes, content=content)
    except HTTPException as exc:
        return _fail(conn, review, str(exc.detail))
    except ValueError as exc:
        return _fail(conn, review, str(exc))


@on_result(PURPOSE)
def _run_finished(conn, o: Outcome) -> None:
    review = conn.execute(
        "select * from artifact_review where review_id = %s for update", (o.purpose_ref,)
    ).fetchone()
    if not review or review["status"] != "running":
        return
    if o.status == "cancelled":
        _fail(conn, review, "Stopped before it finished.", "cancelled")
    elif o.status == "failed":
        log.info("review %s: the run failed: %s", review["review_id"], o.error)
        _fail(conn, review, "The agent couldn't work out the edits. Try again, or pick another agent.")
    else:
        labels = sorted({*review["label_ids"], *o.label_ids})
        _go(conn, _set(conn, review, "running", proposal=o.result, label_ids=labels))


def _shown(conn, r: dict) -> dict:
    reasons = {
        r["comment_ids"][item["comment"] - 1]: item.get("reason") or ""
        for item in (r["proposal"] or {}).get("comments", [])
        if 1 <= item["comment"] <= len(r["comment_ids"])
    }
    name = conn.execute(
        "select display_name from principal where principal_id = %s", (r["requested_by"],)
    ).fetchone()
    versions = {
        v["artifact_id"]: v["version"]
        for v in conn.execute(
            "select artifact_id, version from artifact where artifact_id = any(%s)",
            ([i for i in (r["artifact_id"], r["new_artifact_id"]) if i],),
        ).fetchall()
    }
    ended = r["status"] in ("done", "unchanged")
    return {
        **{
            k: r[k]
            for k in (
                "review_id",
                "space_id",
                "series_id",
                "artifact_id",
                "requested_by",
                "role",
                "instruction",
                "comment_ids",
                "status",
                "changes",
                "new_artifact_id",
                "error",
                "created_at",
                "updated_at",
            )
        },
        "requested_by_name": name["display_name"] if name else r["requested_by"],
        "version": versions.get(r["artifact_id"]),
        "new_version": versions.get(r["new_artifact_id"]),
        "not_done": [
            {"comment_id": cid, "reason": reasons.get(cid) or "The agent gave no reason."}
            for cid in (r["comment_ids"] if ended else [])
            if not any(c["comment_id"] == cid for c in r["changes"])
        ],
    }


def _reap_dead_reviews(conn, space_id: str, series_id: str) -> list[dict]:
    """Fail active reviews whose worker died so they never block the document forever; return those still alive."""
    active = conn.execute(
        """select r.*,
                      (r.lease_until is not null and r.lease_until < now()) as lease_expired,
                      (r.lease_until is not null and r.lease_until < now() - make_interval(secs => %s)) as lease_abandoned,
                      (r.updated_at < now() - make_interval(secs => %s)) as ready_abandoned,
                      (r.updated_at < now() - make_interval(secs => %s)) as run_abandoned
               from artifact_review r
               where r.space_id = %s and r.series_id = %s and r.status = any(%s)
               for update""",
        (LEASE_SECONDS, LEASE_SECONDS * MAX_ATTEMPTS, 1800, space_id, series_id, list(ACTIVE)),
    ).fetchall()
    alive: list[dict] = []
    for b in active:
        status = b["status"]
        dead = False
        if status == "applying":
            dead = (
                (b["attempts"] >= MAX_ATTEMPTS and b["lease_expired"])
                or b["lease_abandoned"]
                or (b["lease_until"] is None and b["ready_abandoned"])
            )
        elif status == "ready":
            dead = b["attempts"] >= MAX_ATTEMPTS or b["ready_abandoned"]
        elif status == "running":
            if b["run_abandoned"]:
                dead = True
            else:
                launches = conn.execute(
                    """select l.status as launch_status,
                                  (l.status = 'claimed' and l.claimed_at < now() - make_interval(secs => %s)) as claim_abandoned,
                                  t.status as task_status
                           from agent_launch l
                           left join task t on t.task_id = l.task_id
                           where l.purpose = %s and l.purpose_ref = %s""",
                    (LEASE_SECONDS * MAX_ATTEMPTS, PURPOSE, b["review_id"]),
                ).fetchall()
                if launches and all(
                    row["launch_status"] in ("failed", "cancelled")
                    or row["claim_abandoned"]
                    or (row["task_status"] is not None and row["task_status"] != "running")
                    for row in launches
                ):
                    dead = True
        if dead:
            if status == "running":
                cancel_runs(conn, purpose_ref=b["review_id"])
            _fail(
                conn,
                b,
                "This review stopped responding before it finished. Try applying the comments again.",
            )
        else:
            alive.append(b)
    return alive


def _pretty(chart: str) -> str:
    try:
        return json.dumps(json.loads(chart), indent=2, ensure_ascii=False)
    except ValueError:
        return chart
