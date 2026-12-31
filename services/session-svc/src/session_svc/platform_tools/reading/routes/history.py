from __future__ import annotations

import json

from conclave_db import Database
from conclave_labels import label_set_readable
from conclave_policy import viewer_permitted
from conclave_service import new_id
from fastapi import APIRouter, HTTPException

from session_svc.calculators.house.delivery import text_with_notes
from session_svc.documents.artifacts.content_scan import _scan_inline_dlp
from session_svc.files.room_files import AgentsOrCoreCaller, log_reads
from session_svc.governance.content_guard.checking import classify_text_to_label_ids
from session_svc.grids.questions.starter_sets import STARTER_SETS
from session_svc.grids.reading import MAX_ROWS, VISIBLE_ROWS, Reader, can_read, columns_of, read_rows
from session_svc.platform_tools.reading.common import _call_edge, _require_task_tool
from session_svc.platform_tools.reading.schemas import HistoryReadIn, QuestionSetSaveIn
from session_svc.platform_tools.task_access import check_person, is_alone
from session_svc.spaces.membership.task_context import _context_label_set


def add_history_routes(router: APIRouter, db: Database) -> None:
    @router.post("/v1/tasks/{task_id}/history/read")
    def read_history_for_task(task_id: str, body: HistoryReadIn, _=AgentsOrCoreCaller) -> dict:
        with db.tx() as conn:
            task, space, min_ep, permitted = _require_task_tool(conn, task_id, "history.read")
            before_ts = None
            before_id = None
            if body.before_message_id:
                anchor = conn.execute(
                    "select created_at, message_id from message where message_id = %s and space_id = %s",
                    (body.before_message_id, space["space_id"]),
                ).fetchone()
                if anchor:
                    before_ts, before_id = anchor["created_at"], anchor["message_id"]
            thread_root = task.get("thread_root_id")
            rows = conn.execute(
                """select m.message_id, m.kind, m.author, m.body, m.label_ids, m.created_at,
                          coalesce(p.display_name, m.author) as author_name
                   from message m left join principal p on p.principal_id = m.author
                   where m.space_id = %s and m.epoch >= %s and m.epoch <= %s
                     and m.kind in ('chat', 'task', 'agent', 'question')
                     and m.thread_root_id is not distinct from %s
                     and m.label_ids <@ %s::int[]
                     and (%s::timestamptz is null or (m.created_at, m.message_id) < (%s, %s))
                   order by m.created_at desc, m.message_id desc
                   limit %s""",
                (
                    space["space_id"],
                    min_ep,
                    task["epoch"],
                    thread_root,
                    sorted(permitted),
                    before_ts,
                    before_ts,
                    before_id,
                    body.limit * 3,
                ),
            ).fetchall()
            q = body.query.strip().lower()
            out_msgs = []
            seen_labels: set[int] = set()
            reads = []
            for r in rows:
                mb = r["body"] if isinstance(r["body"], dict) else {}
                if mb.get("released") or mb.get("no_reshare"):
                    continue
                txt = str(mb.get("prompt") or "") if r["kind"] == "task" else text_with_notes(mb)
                if not txt.strip():
                    continue
                if q and q not in txt.lower():
                    continue
                lids = sorted(set(r["label_ids"] or []))
                seen_labels.update(lids)
                reads.append(
                    (
                        r["message_id"],
                        lids,
                        {"kind": "history", "message_id": r["message_id"], "untrusted": True},
                    )
                )
                out_msgs.append(
                    {
                        "message_id": r["message_id"],
                        "role": "assistant" if r["kind"] in ("agent", "question") else "user",
                        "author": r["author_name"],
                        "text": txt[:2400],
                        "created_at": r["created_at"],
                    }
                )
                if len(out_msgs) >= body.limit:
                    break
            log_reads(conn, task, "history", reads)
            out_msgs.reverse()
            return {
                "messages": out_msgs,
                "count": len(out_msgs),
                "next_before_message_id": out_msgs[0]["message_id"] if len(out_msgs) == body.limit else None,
                "label_ids": sorted(seen_labels),
            }

    @router.post("/v1/tasks/{task_id}/grids/{grid_id}/export-excel")
    def export_grid_excel_for_task(task_id: str, grid_id: str, _=AgentsOrCoreCaller) -> dict:
        with db.tx() as conn:
            task, space, min_ep, permitted = _require_task_tool(conn, task_id, "grids.export_excel")
            reader = Reader(
                min_ep, sorted(permitted), ceiling=int(task["epoch"]), principal_id=task["requested_by"]
            )
            grid = conn.execute(
                "select * from grid where grid_id = %s and space_id = %s", (grid_id, space["space_id"])
            ).fetchone()
            if not grid or not can_read(reader, grid):
                raise HTTPException(404, "no such grid in this space")
            columns = columns_of(conn, grid_id, reader)
            rows = read_rows(conn, grid_id, reader, limit=MAX_ROWS)
            row_label_rows = conn.execute(
                f"select r.label_ids as r_lids, a.label_ids as a_lids {VISIBLE_ROWS}",
                reader.args(grid_id),
            ).fetchall()
            labels = sorted(
                {
                    *(int(x) for x in (grid["label_ids"] or [])),
                    *(int(lid) for c in columns for lid in (c["label_ids"] or [])),
                    *(
                        int(lid)
                        for rr in row_label_rows
                        for lid in (*(rr.get("r_lids") or []), *(rr.get("a_lids") or []))
                    ),
                }
            )
            export_id = new_id("gex")
            conn.execute(
                """insert into grid_export (export_id, grid_id, space_id, epoch, label_ids, exported_by)
                   values (%s, %s, %s, %s, %s, %s)""",
                (export_id, grid_id, space["space_id"], int(grid["epoch"]), labels, task["requested_by"]),
            )
            log_reads(
                conn,
                task,
                "grids",
                [(f"{grid_id}:export:{export_id}", labels, {"kind": "passage", "title": grid["title"]})],
            )
        edge_res = _call_edge(
            "POST",
            f"/internal/agent-ops/grids/{grid_id}/export-excel",
            payload={"viewer": task["requested_by"]},
        )
        if edge_res:
            return {**edge_res, "grid_id": grid_id, "export_id": export_id, "label_ids": labels}
        return {
            "grid_id": grid_id,
            "export_id": export_id,
            "title": grid["title"],
            "rows": len(rows),
            "columns": len(columns),
            "download_url": f"/api/grids/{grid_id}/export",
            "link": f"/grids/{grid_id}",
            "label_ids": labels,
        }

    @router.get("/v1/tasks/{task_id}/question-sets")
    def list_question_sets_for_task(task_id: str, query: str = "", _=AgentsOrCoreCaller) -> dict:
        with db.tx() as conn:
            task, space, min_ep, permitted = _require_task_tool(conn, task_id, "question_sets.list")
            viewer = task["requested_by"]
            alone = is_alone(conn, space)
            rows = conn.execute(
                """select q.set_id, q.name, q.description, q.questions, q.space_id, q.label_ids, q.owner_id
                   from question_set q
                   where ((q.space_id is null and q.owner_id = %s and %s)
                          or (q.space_id = %s and q.epoch >= %s))
                     and q.label_ids <@ %s::int[]
                   order by q.updated_at desc limit 100""",
                (viewer, alone, space["space_id"], min_ep, sorted(permitted)),
            ).fetchall()
            q = query.strip().lower()
            items = []
            seen_labels: set[int] = set()
            for r in rows:
                if q and q not in r["name"].lower() and q not in (r["description"] or "").lower():
                    continue
                seen_labels.update(int(x) for x in (r["label_ids"] or []))
                items.append(
                    {
                        "set_id": r["set_id"],
                        "name": r["name"],
                        "description": r["description"],
                        "starter": False,
                        "questions": r["questions"],
                    }
                )
            for s in STARTER_SETS:
                if q and q not in s["name"].lower() and q not in s["description"].lower():
                    continue
                items.append(
                    {
                        "set_id": s["set_id"],
                        "name": s["name"],
                        "description": s["description"],
                        "starter": True,
                        "questions": s["questions"],
                    }
                )
            if seen_labels:
                log_reads(
                    conn,
                    task,
                    "question_sets",
                    [("list", sorted(seen_labels), {"kind": "passage", "title": "Question sets"})],
                )
            return {"items": items, "count": len(items), "label_ids": sorted(seen_labels)}

    @router.post("/v1/tasks/{task_id}/question-sets", status_code=201)
    def save_question_set_for_task(task_id: str, body: QuestionSetSaveIn, _=AgentsOrCoreCaller) -> dict:
        with db.tx() as conn:
            task, space, _min_ep, _permitted = _require_task_tool(conn, task_id, "question_sets.save")
            who = check_person(conn, task, space, "question_sets.save")
            actor = who.principal_id
            q_texts = [
                body.name,
                body.description,
                *(t for q in body.questions for t in (q.title, q.question, q.guidance, *(q.options or []))),
            ]
            if hit := _scan_inline_dlp(conn, "\n".join(q_texts)):
                raise HTTPException(400, f"text blocked by data loss prevention policy ({hit})")
            labels = sorted(
                set(_context_label_set(conn, task)) | set(classify_text_to_label_ids(conn, q_texts))
            )
            if labels and not label_set_readable(labels, viewer_permitted(conn, actor)):
                raise HTTPException(
                    403, "This content is restricted and cannot be saved in a personal question set."
                )
            set_id = new_id("qst")
            conn.execute("select set_config('conclave.actor', %s, true)", (actor,))
            row = conn.execute(
                """insert into question_set (set_id, owner_id, space_id, epoch, label_ids, name, description, questions, updated_by)
                   values (%s, %s, null, null, %s, %s, %s, %s, %s) returning set_id, name, description""",
                (
                    set_id,
                    actor,
                    labels,
                    body.name.strip(),
                    body.description.strip(),
                    json.dumps([q.model_dump() for q in body.questions]),
                    actor,
                ),
            ).fetchone()
            return {
                "set_id": row["set_id"],
                "name": row["name"],
                "description": row["description"],
                "question_count": len(body.questions),
                "scope": "personal",
            }
