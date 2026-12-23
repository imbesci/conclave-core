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

import difflib
import hashlib
import json
from typing import Any

from conclave_labels import label_set_readable
from conclave_policy import viewer_permitted
from conclave_service import EdgeOrCoreCaller
from fastapi import APIRouter, HTTPException

from .compliance import expire_wall_crossings
from .config_api import can_view_playbook
from .scheduler import compute_run_diff, extract_metrics

MAX_DIFF_LINES = 1_500
MAX_DIFF_CHARS = 160_000
MAX_DIFF_CHUNKS = 200
MAX_DIFF_HUNKS = 120
CONTEXT_LINES = 2


def _full_chunk_text(chunks: list[dict[str, Any]]) -> str:
    return "\n".join(line.rstrip() for ch in chunks for line in (ch.get("text") or "").splitlines())


def _sha256_text(text: str) -> str:
    return "sha256:" + hashlib.sha256(text.encode("utf-8")).hexdigest()


def _chunk_lines(chunks: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], bool]:
    """Expand space_file_chunk rows into line records carrying page & chunk_id for Click-to-Verify jumps."""
    out: list[dict[str, Any]] = []
    total_chars = 0
    truncated = len(chunks) > MAX_DIFF_CHUNKS
    for ch in chunks[:MAX_DIFF_CHUNKS]:
        page = ch.get("page")
        cid = ch.get("chunk_id")
        heading = ch.get("heading") or ""
        for raw_line in (ch.get("text") or "").splitlines():
            line = raw_line.rstrip()
            total_chars += len(line) + 1
            if total_chars > MAX_DIFF_CHARS or len(out) >= MAX_DIFF_LINES:
                return out, True
            out.append({"text": line, "page": page, "chunk_id": cid, "heading": heading})
    return out, truncated


def _text_lines(text: str) -> tuple[list[dict[str, Any]], bool]:
    out: list[dict[str, Any]] = []
    total = 0
    truncated = False
    for raw_line in (text or "").splitlines():
        line = raw_line.rstrip()
        total += len(line) + 1
        if total > MAX_DIFF_CHARS or len(out) >= MAX_DIFF_LINES:
            truncated = True
            break
        out.append({"text": line, "page": None, "chunk_id": None, "heading": ""})
    return out, truncated


def _build_hunks(
    left_lines: list[dict[str, Any]], right_lines: list[dict[str, Any]]
) -> tuple[list[dict[str, Any]], dict[str, int], bool]:
    """Build compact side-by-side / unified diff hunks with accurate full counts across all opcodes."""
    a = [x["text"] for x in left_lines]
    b = [x["text"] for x in right_lines]
    sm = difflib.SequenceMatcher(None, a, b, autojunk=True)
    hunks: list[dict[str, Any]] = []
    added = 0
    removed = 0
    changed = 0
    total_hunks = 0
    hunks_truncated = False

    for group in sm.get_grouped_opcodes(n=CONTEXT_LINES):
        total_hunks += 1
        emit = len(hunks) < MAX_DIFF_HUNKS
        if not emit:
            hunks_truncated = True
        rows: list[dict[str, Any]] = []
        first_l = group[0][1] + 1
        first_r = group[0][3] + 1
        for tag, i1, i2, j1, j2 in group:
            if tag == "equal":
                if emit:
                    for li, ri in zip(range(i1, i2), range(j1, j2), strict=False):
                        lrec, rrec = left_lines[li], right_lines[ri]
                        rows.append(
                            {
                                "kind": "equal",
                                "left_line": li + 1,
                                "right_line": ri + 1,
                                "left_text": lrec["text"],
                                "right_text": rrec["text"],
                                "left_page": lrec["page"],
                                "right_page": rrec["page"],
                                "left_chunk_id": lrec["chunk_id"],
                                "right_chunk_id": rrec["chunk_id"],
                            }
                        )
            elif tag == "replace":
                span = max(i2 - i1, j2 - j1)
                for k in range(span):
                    li = i1 + k if i1 + k < i2 else None
                    ri = j1 + k if j1 + k < j2 else None
                    lrec = left_lines[li] if li is not None else None
                    rrec = right_lines[ri] if ri is not None else None
                    if lrec and rrec:
                        changed += 1
                    elif lrec:
                        removed += 1
                    elif rrec:
                        added += 1
                    if emit:
                        rows.append(
                            {
                                "kind": "replace" if (lrec and rrec) else ("delete" if lrec else "insert"),
                                "left_line": (li + 1) if li is not None else None,
                                "right_line": (ri + 1) if ri is not None else None,
                                "left_text": lrec["text"] if lrec else "",
                                "right_text": rrec["text"] if rrec else "",
                                "left_page": lrec["page"] if lrec else None,
                                "right_page": rrec["page"] if rrec else None,
                                "left_chunk_id": lrec["chunk_id"] if lrec else None,
                                "right_chunk_id": rrec["chunk_id"] if rrec else None,
                            }
                        )
            elif tag == "delete":
                removed += i2 - i1
                if emit:
                    for li in range(i1, i2):
                        lrec = left_lines[li]
                        rows.append(
                            {
                                "kind": "delete",
                                "left_line": li + 1,
                                "right_line": None,
                                "left_text": lrec["text"],
                                "right_text": "",
                                "left_page": lrec["page"],
                                "right_page": None,
                                "left_chunk_id": lrec["chunk_id"],
                                "right_chunk_id": None,
                            }
                        )
            elif tag == "insert":
                added += j2 - j1
                if emit:
                    for ri in range(j1, j2):
                        rrec = right_lines[ri]
                        rows.append(
                            {
                                "kind": "insert",
                                "left_line": None,
                                "right_line": ri + 1,
                                "left_text": "",
                                "right_text": rrec["text"],
                                "left_page": None,
                                "right_page": rrec["page"],
                                "left_chunk_id": None,
                                "right_chunk_id": rrec["chunk_id"],
                            }
                        )
        if emit:
            hunks.append(
                {
                    "left_start": first_l,
                    "right_start": first_r,
                    "left_page": left_lines[group[0][1]]["page"] if group[0][1] < len(left_lines) else None,
                    "right_page": right_lines[group[0][3]]["page"] if group[0][3] < len(right_lines) else None,
                    "rows": rows,
                }
            )

    return (
        hunks,
        {"added": added, "removed": removed, "changed": changed, "total_hunks": total_hunks},
        hunks_truncated,
    )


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
    def diff_space_files(
        space_id: str, left_id: str, right_id: str, viewer: str, _=EdgeOrCoreCaller
    ) -> dict:
        """Compare two uploaded files in a room with numeric metric deltas & page-linked diff hunks."""
        with db.tx() as conn:
            p = conn.execute("select active from principal where principal_id = %s", (viewer,)).fetchone()
            if not p or not p.get("active", True):
                raise HTTPException(403, "account is inactive")
            expire_wall_crossings(conn, space_id=space_id)
            space = _space_fn(conn, space_id, for_update=False)
            mem = conn.execute(
                "select joined_epoch from space_member where space_id = %s and principal_id = %s",
                (space_id, viewer),
            ).fetchone()
            if not mem:
                raise HTTPException(404, "unknown artifact")
            mine = viewer_permitted(conn, viewer)

            def _load_art(aid: str) -> tuple[dict, list[dict]]:
                art = conn.execute(
                    "select * from artifact where artifact_id = %s and space_id = %s",
                    (aid, space_id),
                ).fetchone()
                if not art:
                    raise HTTPException(404, "unknown artifact")
                if space["kind"] == "private" and art["epoch"] < mem["joined_epoch"]:
                    raise HTTPException(404, "unknown artifact")
                if not label_set_readable(art["label_ids"], mine):
                    raise HTTPException(404, "unknown artifact")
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
            p = conn.execute("select active from principal where principal_id = %s", (viewer,)).fetchone()
            if not p or not p.get("active", True):
                raise HTTPException(403, "account is inactive")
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
