from __future__ import annotations

import json

from conclave_db import Database
from fastapi import APIRouter, HTTPException

from session_svc.calculators.house.delivery import text_with_notes
from session_svc.files.room_files import AgentsOrCoreCaller, log_reads
from session_svc.grids.reading import VISIBLE_ROWS, Reader, columns_of, read_rows
from session_svc.platform_tools.reading.common import MAX_READ_ITEM_CHARS
from session_svc.platform_tools.reading.schemas import ReadItemIn
from session_svc.platform_tools.task_access import acting_for_task


def add_items_routes(router: APIRouter, db: Database) -> None:
    @router.post("/v1/tasks/{task_id}/conclave/read-item")
    def read_item_for_task(task_id: str, body: ReadItemIn, _=AgentsOrCoreCaller) -> dict:
        """Full IFC-logged read of an item from any room in the acting person's permitted reach."""
        with db.tx() as conn:
            task, acting = acting_for_task(conn, task_id, "conclave.read_item")
            kind = body.kind
            _kind_to_gate = {
                "message": "message",
                "answer": "answer",
                "note": "note",
                "memory": "note",
                "file": "file",
                "artifact": "file",
                "scenario": "scenario",
                "calculator": "scenario",
                "diagram": "diagram",
                "grid": "grid",
            }
            if _kind_to_gate.get(kind) not in acting.kinds:
                raise HTTPException(403, f"reading {kind} items is disabled for this run")
            item_id = body.item_id.strip()
            if kind in ("message", "answer"):
                msg = conn.execute(
                    """select m.*, coalesce(p.display_name, m.author) as author_name
                       from message m left join principal p on p.principal_id = m.author
                       where m.message_id = %s""",
                    (item_id,),
                ).fetchone()
                if not msg or not acting.reach.can_read(msg["space_id"], msg["epoch"], msg["label_ids"]):
                    raise HTTPException(404, "item not found or outside permitted scope")
                if msg.get("thread_root_id"):
                    root = conn.execute(
                        "select epoch, label_ids from message where message_id = %s and space_id = %s",
                        (msg["thread_root_id"], msg["space_id"]),
                    ).fetchone()
                    if not root or not acting.reach.can_read(
                        msg["space_id"], root["epoch"], root["label_ids"]
                    ):
                        raise HTTPException(404, "item not found or outside permitted scope")
                mb = msg["body"] if isinstance(msg["body"], dict) else {}
                if mb.get("released") or mb.get("no_reshare"):
                    raise HTTPException(
                        403, "compliance-released no-reshare messages cannot be read across rooms"
                    )
                text = str(mb.get("prompt") or "") if msg["kind"] == "task" else text_with_notes(mb)
                labels = sorted(set(msg["label_ids"] or []))
                log_reads(
                    conn,
                    task,
                    "conclave",
                    [
                        (
                            msg["message_id"],
                            labels,
                            {
                                "kind": "passage",
                                "title": f"Message in {acting.reach.rooms[msg['space_id']].name}",
                                "text": text[:4000],
                                "from_space": msg["space_id"],
                                "untrusted": True,
                            },
                        )
                    ],
                )
                return {
                    "kind": "answer" if msg["kind"] == "agent" else "message",
                    "id": msg["message_id"],
                    "item_id": msg["message_id"],
                    "message_id": msg["message_id"],
                    "room": acting.reach.rooms[msg["space_id"]].name,
                    "space_id": msg["space_id"],
                    "author": msg["author_name"],
                    "created_at": msg["created_at"],
                    "text": text[:MAX_READ_ITEM_CHARS],
                    "truncated": len(text) > MAX_READ_ITEM_CHARS,
                    "link": f"/spaces/{msg['space_id']}/messages/{msg['message_id']}",
                    "label_ids": labels,
                }
            if kind in ("note", "memory"):
                mem = conn.execute(
                    """select m.*, coalesce(p.display_name, m.created_by) as author_name
                       from memory m left join principal p on p.principal_id = m.created_by
                       where m.memory_id = %s""",
                    (item_id,),
                ).fetchone()
                if not mem or not acting.reach.can_read(mem["space_id"], mem["epoch"], mem["label_ids"]):
                    raise HTTPException(404, "note not found or outside permitted scope")
                labels = sorted(set(mem["label_ids"] or []))
                log_reads(
                    conn,
                    task,
                    "conclave",
                    [
                        (
                            mem["memory_id"],
                            labels,
                            {
                                "kind": "passage",
                                "title": mem["title"] or "Pinned note",
                                "text": mem["body"][:4000],
                                "from_space": mem["space_id"],
                                "untrusted": True,
                            },
                        )
                    ],
                )
                return {
                    "kind": "note",
                    "id": mem["memory_id"],
                    "item_id": mem["memory_id"],
                    "memory_id": mem["memory_id"],
                    "room": acting.reach.rooms[mem["space_id"]].name,
                    "space_id": mem["space_id"],
                    "title": mem["title"] or "Pinned note",
                    "body": mem["body"],
                    "author": mem["author_name"],
                    "created_at": mem["created_at"],
                    "link": f"/spaces/{mem['space_id']}/notes/{mem['memory_id']}",
                    "label_ids": labels,
                }
            if kind in ("file", "artifact", "scenario", "calculator", "diagram"):
                art = conn.execute(
                    "select * from artifact where artifact_id = %s and deleted_at is null and classification_state = 'ready'",
                    (item_id,),
                ).fetchone()
                if not art or not acting.reach.can_read(art["space_id"], art["epoch"], art["label_ids"]):
                    raise HTTPException(404, "artifact not found or outside permitted scope")
                labels = sorted(set(art["label_ids"] or []))
                if art.get("inline_content") is not None:
                    content = str(art["inline_content"])
                    log_reads(
                        conn,
                        task,
                        "conclave",
                        [
                            (
                                art["artifact_id"],
                                labels,
                                {
                                    "kind": "artifact",
                                    "title": art.get("title") or art["name"],
                                    "text": content[:4000],
                                    "from_space": art["space_id"],
                                    "untrusted": True,
                                },
                            )
                        ],
                    )
                    return {
                        "kind": art["kind"],
                        "id": art["artifact_id"],
                        "item_id": art["artifact_id"],
                        "artifact_id": art["artifact_id"],
                        "room": acting.reach.rooms[art["space_id"]].name,
                        "space_id": art["space_id"],
                        "title": art.get("title") or art["name"],
                        "name": art["name"],
                        "version": art["version"],
                        "content": content[:MAX_READ_ITEM_CHARS],
                        "truncated": len(content) > MAX_READ_ITEM_CHARS,
                        "link": f"/spaces/{art['space_id']}/artifacts/{art['artifact_id']}",
                        "label_ids": labels,
                    }
                chunks = conn.execute(
                    """select chunk_id, page, ord, heading, text from space_file_chunk
                       where artifact_id = %s and ord >= %s order by ord limit 26""",
                    (art["artifact_id"], body.from_section),
                ).fetchall()
                more = len(chunks) > 25
                chunks = chunks[:25]
                combined = "\n\n".join(c["text"] for c in chunks)
                log_reads(
                    conn,
                    task,
                    "conclave",
                    [
                        (
                            art["artifact_id"],
                            labels,
                            {
                                "kind": "passage",
                                "title": art["name"],
                                "text": combined[:4000],
                                "from_space": art["space_id"],
                                "untrusted": True,
                            },
                        )
                    ],
                )
                return {
                    "kind": art["kind"],
                    "id": art["artifact_id"],
                    "item_id": art["artifact_id"],
                    "artifact_id": art["artifact_id"],
                    "room": acting.reach.rooms[art["space_id"]].name,
                    "space_id": art["space_id"],
                    "title": art.get("title") or art["name"],
                    "name": art["name"],
                    "chunks": [
                        {
                            "id": c["chunk_id"],
                            "page": c["page"],
                            "ord": c["ord"],
                            "heading": c["heading"],
                            "text": c["text"],
                        }
                        for c in chunks
                    ],
                    "next_section": chunks[-1]["ord"] + 1 if more else None,
                    "link": f"/spaces/{art['space_id']}/artifacts/{art['artifact_id']}",
                    "label_ids": labels,
                }
            grid = conn.execute("select * from grid where grid_id = %s", (item_id,)).fetchone()
            if not grid or not acting.reach.can_read(grid["space_id"], grid["epoch"], grid["label_ids"]):
                raise HTTPException(404, "grid not found or outside permitted scope")
            room = acting.reach.rooms[grid["space_id"]]
            reader = Reader(room.since, sorted(acting.reach.labels), ceiling=1_000_000_000)
            cols = columns_of(conn, grid["grid_id"], reader)
            rows = read_rows(conn, grid["grid_id"], reader, limit=40)
            label_set: set[int] = {*grid["label_ids"], *(lid for c in cols for lid in c["label_ids"])}
            for r_lbl in conn.execute(
                f"select r.label_ids || a.label_ids as label_ids {VISIBLE_ROWS}",
                reader.args(grid["grid_id"]),
            ).fetchall():
                label_set |= set(r_lbl["label_ids"] or [])
            labels = sorted(label_set)
            items = [
                {
                    "row_id": r["row_id"],
                    "artifact_id": r["artifact_id"],
                    "file": r["name"],
                    "answers": [
                        {
                            "column_id": c["column_id"],
                            "question": c["title"],
                            "answer": (r["cells"].get(c["column_id"]) or {}).get("text", ""),
                        }
                        for c in cols
                    ],
                }
                for r in rows
            ]
            log_reads(
                conn,
                task,
                "conclave",
                [
                    (
                        grid["grid_id"],
                        labels,
                        {
                            "kind": "passage",
                            "title": grid["title"],
                            "text": json.dumps(items)[:4000],
                            "from_space": grid["space_id"],
                            "untrusted": True,
                        },
                    )
                ],
            )
            return {
                "kind": "grid",
                "id": grid["grid_id"],
                "item_id": grid["grid_id"],
                "grid_id": grid["grid_id"],
                "room": room.name,
                "space_id": grid["space_id"],
                "title": grid["title"],
                "questions": [c["title"] for c in cols],
                "columns": [{"column_id": c["column_id"], "title": c["title"]} for c in cols],
                "items": items,
                "link": f"/grids/{grid['grid_id']}",
                "label_ids": labels,
            }
