from __future__ import annotations

from conclave_db import Database
from fastapi import APIRouter, HTTPException

from session_svc.documents.diffs.hunks import _build_hunks, _chunk_lines, _text_lines
from session_svc.files.room_files import AgentsOrCoreCaller, log_reads
from session_svc.platform_tools.reading.common import _require_task_tool
from session_svc.platform_tools.reading.schemas import CompareFilesIn


def add_comparing_routes(router: APIRouter, db: Database) -> None:
    @router.get("/v1/tasks/{task_id}/room-memories")
    def list_all_room_memories_for_task(task_id: str, limit: int = 50, _=AgentsOrCoreCaller) -> dict:
        cap = max(1, min(limit, 100))
        with db.tx() as conn:
            task, space, min_ep, permitted = _require_task_tool(conn, task_id, "memory.list")
            rows = conn.execute(
                """select m.memory_id, m.title, m.body, m.label_ids, m.created_by, m.created_at,
                          coalesce(p.display_name, m.created_by) as created_by_name
                   from memory m left join principal p on p.principal_id = m.created_by
                   where m.space_id = %s and m.pinned = true and m.epoch >= %s and m.epoch <= %s
                     and m.label_ids <@ %s::int[]
                   order by m.created_at desc limit %s""",
                (space["space_id"], min_ep, task["epoch"], sorted(permitted), cap),
            ).fetchall()
            seen_labels: set[int] = set()
            reads = []
            items = []
            for r in rows:
                lids = sorted(set(r["label_ids"] or []))
                seen_labels.update(lids)
                reads.append(
                    (
                        r["memory_id"],
                        lids,
                        {
                            "kind": "passage",
                            "title": r["title"] or "Pinned note",
                            "text": r["body"][:2000],
                            "untrusted": True,
                        },
                    )
                )
                items.append(
                    {
                        "memory_id": r["memory_id"],
                        "title": r["title"] or "Pinned note",
                        "body": r["body"],
                        "created_by": r["created_by_name"],
                        "created_at": r["created_at"],
                    }
                )
            log_reads(conn, task, "memory", reads)
            return {"memories": items, "count": len(items), "label_ids": sorted(seen_labels)}

    @router.post("/v1/tasks/{task_id}/diffs/files")
    def compare_files_for_task(task_id: str, body: CompareFilesIn, _=AgentsOrCoreCaller) -> dict:
        with db.tx() as conn:
            task, space, min_ep, permitted = _require_task_tool(conn, task_id, "diffs.compare_files")
            arts = conn.execute(
                """select * from artifact
                   where artifact_id = any(%s) and space_id = %s and deleted_at is null
                     and classification_state = 'ready' and epoch >= %s and epoch <= %s
                     and label_ids <@ %s::int[]""",
                (
                    [body.left_artifact_id, body.right_artifact_id],
                    space["space_id"],
                    min_ep,
                    task["epoch"],
                    sorted(permitted),
                ),
            ).fetchall()
            by_id = {a["artifact_id"]: a for a in arts}
            left, right = by_id.get(body.left_artifact_id), by_id.get(body.right_artifact_id)
            if not left or not right:
                raise HTTPException(404, "one or both files are not available in this room")
            lc = conn.execute(
                "select chunk_id, page, ord, heading, text from space_file_chunk where artifact_id = %s order by ord",
                (left["artifact_id"],),
            ).fetchall()
            rc = conn.execute(
                "select chunk_id, page, ord, heading, text from space_file_chunk where artifact_id = %s order by ord",
                (right["artifact_id"],),
            ).fetchall()
            ll, lt = _chunk_lines(lc)
            rl, rt = _chunk_lines(rc)
            hunks, counts, htrunc = _build_hunks(ll, rl)
            labels = sorted(set(left["label_ids"] or []) | set(right["label_ids"] or []))
            log_reads(
                conn,
                task,
                "diffs",
                [
                    (
                        f"{left['artifact_id']}:{right['artifact_id']}",
                        labels,
                        {
                            "kind": "passage",
                            "title": f"Diff {left['name']} vs {right['name']}",
                            "untrusted": True,
                        },
                    )
                ],
            )
            return {
                "left": {
                    "artifact_id": left["artifact_id"],
                    "name": left["name"],
                    "version": left["version"],
                },
                "right": {
                    "artifact_id": right["artifact_id"],
                    "name": right["name"],
                    "version": right["version"],
                },
                "counts": counts,
                "hunks": hunks[:40],
                "truncated": lt or rt or htrunc or len(hunks) > 40,
                "label_ids": labels,
            }

    @router.post("/v1/tasks/{task_id}/diffs/artifacts")
    def compare_artifacts_for_task(task_id: str, body: CompareFilesIn, _=AgentsOrCoreCaller) -> dict:
        with db.tx() as conn:
            task, space, min_ep, permitted = _require_task_tool(conn, task_id, "diffs.compare_artifacts")
            arts = conn.execute(
                """select * from artifact
                   where artifact_id = any(%s) and space_id = %s and deleted_at is null
                     and classification_state = 'ready' and epoch >= %s and epoch <= %s
                     and label_ids <@ %s::int[]""",
                (
                    [body.left_artifact_id, body.right_artifact_id],
                    space["space_id"],
                    min_ep,
                    task["epoch"],
                    sorted(permitted),
                ),
            ).fetchall()
            by_id = {a["artifact_id"]: a for a in arts}
            left, right = by_id.get(body.left_artifact_id), by_id.get(body.right_artifact_id)
            if not left or not right:
                raise HTTPException(404, "one or both artifacts are not available in this room")

            def _lines_for(a: dict):
                if a.get("inline_content") is not None:
                    return _text_lines(str(a["inline_content"]))
                ch = conn.execute(
                    "select chunk_id, page, ord, heading, text from space_file_chunk where artifact_id = %s order by ord",
                    (a["artifact_id"],),
                ).fetchall()
                return _chunk_lines(ch)

            ll, lt = _lines_for(left)
            rl, rt = _lines_for(right)
            hunks, counts, htrunc = _build_hunks(ll, rl)
            labels = sorted(set(left["label_ids"] or []) | set(right["label_ids"] or []))
            log_reads(
                conn,
                task,
                "diffs",
                [
                    (
                        f"{left['artifact_id']}:{right['artifact_id']}",
                        labels,
                        {
                            "kind": "artifact",
                            "title": f"Diff {left.get('title') or left['name']} vs {right.get('title') or right['name']}",
                            "untrusted": True,
                        },
                    )
                ],
            )
            return {
                "left": {
                    "artifact_id": left["artifact_id"],
                    "title": left.get("title") or left["name"],
                    "version": left["version"],
                },
                "right": {
                    "artifact_id": right["artifact_id"],
                    "title": right.get("title") or right["name"],
                    "version": right["version"],
                },
                "counts": counts,
                "hunks": hunks[:40],
                "truncated": lt or rt or htrunc or len(hunks) > 40,
                "label_ids": labels,
            }
