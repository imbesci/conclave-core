from __future__ import annotations

from conclave_db import Database
from conclave_labels import label_set_readable
from conclave_service import EdgeOrCoreCaller
from fastapi import APIRouter, HTTPException

from session_svc.documents.artifacts.versions import latest_version, viewer_artifact
from session_svc.documents.comments_router import load_comments
from session_svc.documents.reviews.applying import _go, _reap_dead_reviews, _shown
from session_svc.documents.reviews.review_state import _fail, _set
from session_svc.documents.reviews.schemas import ACTIVE, ActorIn
from session_svc.files.uploads.room_files import _room_file_min_epoch
from session_svc.spaces.epochs import epoch_info
from session_svc.tasks.launches.queueing import cancel_runs


def add_reading_routes(router: APIRouter, db: Database) -> None:
    def _visible(
        conn, space_id: str, review_id: str, viewer: str, *, lock: bool = False
    ) -> tuple[dict, dict, dict, set[int]]:
        r = conn.execute(
            "select * from artifact_review where review_id = %s and space_id = %s"
            + (" for update" if lock else ""),
            (review_id, space_id),
        ).fetchone()
        if not r:
            raise HTTPException(404, "unknown review")
        space, mem, _art, mine = viewer_artifact(conn, space_id, r["artifact_id"], viewer)
        if (space["kind"] == "private" and r["epoch"] < mem["joined_epoch"]) or not label_set_readable(
            r["label_ids"], mine
        ):
            raise HTTPException(404, "unknown review")
        return r, space, mem, mine

    @router.get("/v1/spaces/{space_id}/artifacts/{artifact_id}/reviews")
    def list_reviews(space_id: str, artifact_id: str, viewer: str, _=EdgeOrCoreCaller) -> list[dict]:
        """The latest requests to apply comments to this document, newest first."""
        with db.tx() as conn:
            space, mem, art, mine = viewer_artifact(conn, space_id, artifact_id, viewer)
            since = mem["joined_epoch"] if space["kind"] == "private" else 0
            rows = conn.execute(
                """select r.* from artifact_review r join artifact a on a.artifact_id = r.artifact_id
                   where r.space_id = %s and r.series_id = %s and r.epoch >= %s and a.epoch >= %s
                   order by r.created_at desc limit 60""",
                (space_id, art["series_id"], since, since),
            ).fetchall()
            return [_shown(conn, r) for r in rows if label_set_readable(r["label_ids"], mine)][:20]

    @router.get("/v1/spaces/{space_id}/reviews/{review_id}")
    def get_review(space_id: str, review_id: str, viewer: str, _=EdgeOrCoreCaller) -> dict:
        with db.tx() as conn:
            return _shown(conn, _visible(conn, space_id, review_id, viewer)[0])

    @router.post("/v1/spaces/{space_id}/reviews/{review_id}/cancel")
    def cancel_review(space_id: str, review_id: str, body: ActorIn, _=EdgeOrCoreCaller) -> dict:
        with db.tx() as conn:
            preview, *_ = _visible(conn, space_id, review_id, body.actor, lock=False)
            if preview["requested_by"] != body.actor:
                raise HTTPException(403, "only the person who asked can stop this")
            if preview["status"] == "running":
                launches = conn.execute(
                    "select launch_id, task_id from agent_launch where purpose_ref = %s order by launch_id for update",
                    (review_id,),
                ).fetchall()
                task_ids = [row["task_id"] for row in launches if row["task_id"]]
                if task_ids:
                    conn.execute(
                        "select task_id from task where root_task_id = any(%s) order by task_id for update",
                        (task_ids,),
                    )
            r, *_rest = _visible(conn, space_id, review_id, body.actor, lock=True)
            was = r["status"]
            if was in ACTIVE:
                if was == "running":
                    cancel_runs(conn, purpose_ref=review_id)
                r = _fail(conn, r, "Stopped before it finished.", "cancelled")
                return {
                    **_shown(conn, r),
                    "cancelled": True,
                    "outcome": "Stopped before a new version was saved.",
                }
            shown = _shown(conn, r)
            if was == "done":
                ver = f" (version {shown['new_version']})" if shown.get("new_version") else ""
                outcome = f"The new version{ver} had already been saved."
            elif was == "cancelled":
                outcome = "Already stopped."
            elif was == "unchanged":
                outcome = "Already finished — no changes were saved."
            elif was == "stale":
                outcome = "Already finished — a newer version had been saved first."
            else:
                outcome = "Already finished without saving changes."
            return {**shown, "cancelled": was == "cancelled", "outcome": outcome}

    @router.post("/v1/spaces/{space_id}/reviews/{review_id}/reapply")
    def reapply(space_id: str, review_id: str, body: ActorIn, _=EdgeOrCoreCaller) -> dict:
        """Put the same edits into the newest version, after somebody else saved one first. Edits that no longer fit are refused."""
        from psycopg.errors import UniqueViolation

        with db.tx() as conn:
            preview, *_ = _visible(conn, space_id, review_id, body.actor, lock=False)
            conn.execute(
                "select artifact_id from artifact where series_id = %s for update", (preview["series_id"],)
            )
            r, space, mem, mine = _visible(conn, space_id, review_id, body.actor, lock=True)
            if space.get("archived_at") is not None:
                raise HTTPException(409, "this session is archived; unarchive it to apply comments")
            if r["status"] != "stale":
                raise HTTPException(409, "There is nothing to apply again.")
            if space["current_epoch"] != r["epoch"]:
                raise HTTPException(
                    409,
                    "The people in this room changed since these edits were prepared. Apply the comments again.",
                )
            if _reap_dead_reviews(conn, space_id, r["series_id"]):
                raise HTTPException(
                    409, "Comments are already being applied to this document. Wait for that to finish."
                )
            top = latest_version(conn, space, mem, r["series_id"], mine)
            permitted = set(epoch_info(conn, space_id, int(space["current_epoch"]))["permitted_label_ids"])
            since = _room_file_min_epoch(conn, space)
            if (space["kind"] == "private" and top["epoch"] < since) or not label_set_readable(
                top["label_ids"], permitted
            ):
                raise HTTPException(403, "The newest version can't be changed by the agent in this room.")
            c_series = [
                row["series_id"]
                for row in conn.execute(
                    "select distinct series_id from artifact_comment where space_id = %s and comment_id = any(%s)",
                    (space_id, r["comment_ids"]),
                ).fetchall()
            ]
            found = (
                {
                    c["comment_id"]: c
                    for c in load_comments(
                        conn,
                        space_id,
                        c_series,
                        min_epoch=since,
                        readers=[mine, permitted],
                        open_only=True,
                        limit=1000,
                    )
                }
                if c_series
                else {}
            )
            still_open = [cid for cid in r["comment_ids"] if cid in found]
            if not still_open:
                raise HTTPException(
                    409, "All of these comments have already been resolved, deleted, or can't be applied now."
                )
            proposal = r["proposal"]
            if len(still_open) < len(r["comment_ids"]) and isinstance(proposal, dict):
                new_index = {cid: idx for idx, cid in enumerate(still_open, start=1)}
                kept = []
                for item in proposal.get("comments", []):
                    old_idx = item.get("comment")
                    if isinstance(old_idx, int) and 1 <= old_idx <= len(r["comment_ids"]):
                        cid = r["comment_ids"][old_idx - 1]
                        if cid in new_index:
                            kept.append({**item, "comment": new_index[cid]})
                proposal = {**proposal, "comments": kept}
            try:
                with conn.transaction():
                    r = _set(
                        conn,
                        {**r, "requested_by": body.actor},
                        "running",
                        artifact_id=top["artifact_id"],
                        requested_by=body.actor,
                        comment_ids=still_open,
                        proposal=proposal,
                        changes=[],
                        error=None,
                        lease_until=None,
                        label_ids=sorted({*r["label_ids"], *(top["label_ids"] or [])}),
                        attempts=0,
                    )
            except UniqueViolation as exc:
                raise HTTPException(
                    409, "Comments are already being applied to this document. Wait for that to finish."
                ) from exc
            return _shown(conn, _go(conn, r))
