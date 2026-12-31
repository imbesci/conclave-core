"""Side-by-side & unified diff endpoints for uploaded document versions and playbook runs.

Security invariants:
* Document diff enforces active membership, private-room ``joined_epoch``, AND ``viewer_permitted`` on BOTH files
  (missing or unauthorized looks identical: 404).
* Playbook run diff enforces ``active=true``, ``can_view_playbook``, ``space_member``, private-room ``joined_epoch``,
  delivered-message visibility, AND ``viewer_permitted`` on BOTH runs (404 otherwise).
* Bounded line counts, hunk counts, and chunk sizes protect CPU against pathological diffs, while full-text
  SHA-256 hashes and explicit ``truncated`` / ``no_text`` flags guarantee differing or scanned documents are
  never misreported as identical.
"""

from __future__ import annotations

import json

from conclave_labels import label_set_readable
from conclave_policy import viewer_permitted
from conclave_service import EdgeOrCoreCaller
from fastapi import APIRouter, HTTPException

from session_svc.automation.scheduler.metrics import extract_metrics
from session_svc.automation.scheduler.run_diff import compute_run_diff
from session_svc.config.playbook_access import can_view_playbook
from session_svc.documents.diffs.hunks import (
    MAX_DIFF_CHARS,
    _build_hunks,
    _chunk_lines,
    _full_chunk_text,
    _sha256_text,
    _text_lines,
)
from session_svc.governance.compliance.wall_crossings import expire_wall_crossings


def _load_visible_run(conn, run_id: str, viewer: str, mine: frozenset[int]) -> dict:
    row = conn.execute(
        """
        select r.*,
               s.kind as space_kind,
               s.name as space_name,
               sm.joined_epoch as joined_epoch,
               t.epoch as task_epoch,
               m.message_id as msg_exists,
               m.epoch as msg_epoch,
               m.label_ids as message_label_ids,
               m.body as message_body
        from playbook_run r
        join space s on s.space_id = r.space_id
        join space_member sm on sm.space_id = r.space_id and sm.principal_id = %s
        left join task t on t.task_id = r.task_id
        left join message m on m.message_id = r.delivered_message_id
        where r.run_id = %s
        """,
        (viewer, run_id),
    ).fetchone()
    if not row:
        raise HTTPException(404, "unknown playbook run")
    pb = conn.execute("select * from playbook where playbook_id = %s", (row["playbook_id"],)).fetchone()
    if not pb or not can_view_playbook(conn, pb, viewer):
        raise HTTPException(404, "unknown playbook run")
    eff_epoch = row["msg_epoch"] if row["msg_epoch"] is not None else (row["epoch"] or row["task_epoch"] or 0)
    if row["space_kind"] == "private" and eff_epoch < row["joined_epoch"]:
        raise HTTPException(404, "unknown playbook run")
    if row["delivered_message_id"]:
        if not row["msg_exists"]:
            raise HTTPException(404, "unknown playbook run")
        if not label_set_readable(row["message_label_ids"] or [], mine):
            raise HTTPException(404, "unknown playbook run")
    elif row["triggered_by"] != viewer:
        raise HTTPException(404, "unknown playbook run")
    return row


def build_diffs_router(db, _space_fn) -> APIRouter:
    router = APIRouter()

    @router.get("/v1/spaces/{space_id}/diff/files")
    @router.get("/v1/spaces/{space_id}/diff/artifacts")
    def diff_space_files(space_id: str, left_id: str, right_id: str, viewer: str, _=EdgeOrCoreCaller) -> dict:
        """Compare two uploaded files in a room with numeric metric deltas & page-linked diff hunks."""
        with db.tx() as conn:
            from session_svc.access.viewer_access.messages import visible_artifact
            from session_svc.access.viewer_access.rooms import room_scope

            room_scope(conn, space_id, viewer, not_member_status=404, not_member_detail="unknown artifact")

            def _load_art(aid: str) -> tuple[dict, list[dict]]:
                art, _sp, _mine = visible_artifact(conn, aid, viewer, space_id=space_id)
                chunks = conn.execute(
                    """
                    select chunk_id, page, ord, heading, text
                    from space_file_chunk
                    where artifact_id = %s
                    order by ord
                    """,
                    (aid,),
                ).fetchall()
                if not chunks and art.get("inline_content"):
                    raw_inline = str(art["inline_content"])
                    if art.get("render_mode") == "chart":
                        try:
                            raw_inline = json.dumps(json.loads(raw_inline), indent=2, sort_keys=True)
                        except (json.JSONDecodeError, ValueError):
                            pass
                    chunks = [
                        {
                            "chunk_id": f"{aid}#inline",
                            "page": None,
                            "ord": 0,
                            "heading": art.get("title") or art["name"],
                            "text": raw_inline,
                        }
                    ]
                return art, chunks

            left_art, left_chunks = _load_art(left_id)
            right_art, right_chunks = _load_art(right_id)

            left_meta = left_art.get("meta") if isinstance(left_art.get("meta"), dict) else {}
            right_meta = right_art.get("meta") if isinstance(right_art.get("meta"), dict) else {}
            left_full = _full_chunk_text(left_chunks)
            right_full = _full_chunk_text(right_chunks)
            left_sha = _sha256_text(left_full)
            right_sha = _sha256_text(right_full)
            left_raw_sha = left_meta.get("raw_sha256") or left_art.get("content_sha256")
            right_raw_sha = right_meta.get("raw_sha256") or right_art.get("content_sha256")
            left_no_text = not left_full.strip()
            right_no_text = not right_full.strip()
            no_text = left_no_text or right_no_text

            l_lines, l_trunc = _chunk_lines(left_chunks)
            r_lines, r_trunc = _chunk_lines(right_chunks)
            hunks, stats, hunks_trunc = _build_hunks(l_lines, r_lines)
            upload_truncated = (
                bool(left_meta.get("truncated"))
                or bool(right_meta.get("truncated"))
                or bool(left_meta.get("empty_pages"))
                or bool(right_meta.get("empty_pages"))
            )
            truncated = l_trunc or r_trunc or hunks_trunc or upload_truncated

            left_m = extract_metrics(left_full, max_chars=MAX_DIFF_CHARS)
            right_m = extract_metrics(right_full, max_chars=MAX_DIFF_CHARS)
            metric_diff = compute_run_diff(left_m, right_m, threshold_pct=0.0)
            if left_raw_sha and right_raw_sha:
                identical = (not no_text) and (left_raw_sha == right_raw_sha) and (left_sha == right_sha)
            else:
                identical = (not no_text) and (not truncated) and (left_sha == right_sha)

            return {
                "kind": "files",
                "space_id": space_id,
                "left": {
                    "artifact_id": left_art["artifact_id"],
                    "name": left_art["name"],
                    "kind": left_art["kind"],
                    "page_count": left_art.get("page_count"),
                    "created_at": left_art["created_at"],
                    "sha256": left_sha,
                    "no_text": left_no_text,
                },
                "right": {
                    "artifact_id": right_art["artifact_id"],
                    "name": right_art["name"],
                    "kind": right_art["kind"],
                    "page_count": right_art.get("page_count"),
                    "created_at": right_art["created_at"],
                    "sha256": right_sha,
                    "no_text": right_no_text,
                },
                "identical": identical,
                "truncated": truncated,
                "hunks_truncated": hunks_trunc,
                "no_text": no_text,
                "stats": stats,
                "metric_diff": metric_diff,
                "hunks": hunks,
            }

    @router.get("/v1/playbooks/{playbook_id}/diff")
    def diff_playbook_runs(
        playbook_id: str,
        left_run_id: str,
        right_run_id: str,
        viewer: str,
        _=EdgeOrCoreCaller,
    ) -> dict:
        """Compare two playbook runs side-by-side with numeric deltas, added/removed sources, and line diff."""
        with db.tx() as conn:
            from session_svc.access.viewer_access.rooms import require_active_principal

            require_active_principal(conn, viewer)
            expire_wall_crossings(conn, principal_id=viewer)
            pb = conn.execute("select * from playbook where playbook_id = %s", (playbook_id,)).fetchone()
            if not pb or not can_view_playbook(conn, pb, viewer):
                raise HTTPException(404, "unknown playbook")
            mine = viewer_permitted(conn, viewer)
            left = _load_visible_run(conn, left_run_id, viewer, mine)
            right = _load_visible_run(conn, right_run_id, viewer, mine)
            if (
                left["playbook_slug"] != pb["slug"]
                or right["playbook_slug"] != pb["slug"]
                or (left["division_id"] or "") != (pb["division_id"] or "")
                or (right["division_id"] or "") != (pb["division_id"] or "")
            ):
                raise HTTPException(404, "unknown playbook run")

            l_text = str(left.get("summary_text") or (left.get("message_body") or {}).get("text") or "")
            r_text = str(right.get("summary_text") or (right.get("message_body") or {}).get("text") or "")
            l_sha = _sha256_text(l_text)
            r_sha = _sha256_text(r_text)
            l_no_text = not l_text.strip()
            r_no_text = not r_text.strip()
            no_text = l_no_text or r_no_text

            l_lines, l_trunc = _text_lines(l_text)
            r_lines, r_trunc = _text_lines(r_text)
            hunks, stats, hunks_trunc = _build_hunks(l_lines, r_lines)
            truncated = l_trunc or r_trunc or hunks_trunc

            l_sources = list((left.get("message_body") or {}).get("sources") or [])
            r_sources = list((right.get("message_body") or {}).get("sources") or [])
            l_metrics = left.get("extracted_metrics") or extract_metrics(l_text, l_sources)
            r_metrics = right.get("extracted_metrics") or extract_metrics(r_text, r_sources)
            raw_thresh = pb.get("diff_threshold_pct")
            threshold = 5.0 if raw_thresh is None else float(raw_thresh)
            metric_diff = compute_run_diff(l_metrics, r_metrics, threshold_pct=threshold)
            identical = (not no_text) and (l_sha == r_sha)

            return {
                "kind": "playbook_runs",
                "playbook_id": pb["playbook_id"],
                "playbook_name": pb["name"],
                "playbook_slug": pb["slug"],
                "left": {
                    "run_id": left["run_id"],
                    "task_id": left["task_id"],
                    "space_id": left["space_id"],
                    "space_name": left["space_name"],
                    "message_id": left["delivered_message_id"],
                    "status": left["status"],
                    "trigger_kind": left["trigger_kind"],
                    "completed_at": left["completed_at"] or left["started_at"],
                    "sources": l_sources,
                    "sha256": l_sha,
                    "no_text": l_no_text,
                },
                "right": {
                    "run_id": right["run_id"],
                    "task_id": right["task_id"],
                    "space_id": right["space_id"],
                    "space_name": right["space_name"],
                    "message_id": right["delivered_message_id"],
                    "status": right["status"],
                    "trigger_kind": right["trigger_kind"],
                    "completed_at": right["completed_at"] or right["started_at"],
                    "sources": r_sources,
                    "sha256": r_sha,
                    "no_text": r_no_text,
                },
                "identical": identical,
                "truncated": truncated,
                "hunks_truncated": hunks_trunc,
                "no_text": no_text,
                "stats": stats,
                "metric_diff": metric_diff,
                "hunks": hunks,
            }

    return router
