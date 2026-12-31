from __future__ import annotations

from conclave_db import Database
from conclave_labels import label_set_readable
from fastapi import APIRouter, HTTPException

from session_svc.config.tool_policy import check_tool_policy_allowed
from session_svc.files.uploads.room_files import _room_file_min_epoch
from session_svc.messages.history.taint import _active_task_for_context, _record_memory_taint
from session_svc.spaces.membership.barriers import _AgentsOrCoreCaller


def add_task_memories_routes(router: APIRouter, db: Database) -> None:
    @router.get("/v1/tasks/{task_id}/memories")
    def list_task_memories(task_id: str, limit: int = 10, _=_AgentsOrCoreCaller) -> dict:
        """Return pinned room memories safe for an active task's current epoch, tainting ONLY those returned."""
        cap = max(1, min(limit, 15))
        with db.tx() as conn:
            task, space, info = _active_task_for_context(conn, task_id)
            is_chat = (task.get("purpose") or "chat") == "chat"
            if (
                check_tool_policy_allowed(
                    conn, task, space, "memory.read", check_scope=not is_chat, enforce_promoted_approval=False
                )
                is not None
            ):
                return {"memories": [], "total_count": 0, "truncated": False}
            permitted = set(info["permitted_label_ids"]) if info else set()
            min_epoch = _room_file_min_epoch(conn, space)
            rows = conn.execute(
                """
                select m.memory_id, m.title, m.body, m.label_ids, m.epoch, m.created_by, m.created_at,
                       m.untrusted, m.truncated, m.scope, m.kind, m.authority, m.owner_id, m.space_id,
                       coalesce(p.display_name, m.created_by) as created_by_name
                from memory m
                left join principal p on p.principal_id = m.created_by
                where m.space_id = %s
                  and m.scope = 'space'
                  and m.status = 'active'
                  and m.pinned = true
                  and m.epoch >= %s
                  and m.epoch <= %s
                order by m.created_at desc
                limit 50
                """,
                (space["space_id"], min_epoch, task["epoch"]),
            ).fetchall()
            visible = [r for r in rows if label_set_readable(r["label_ids"], permitted)]
            selected = visible[:cap]
            for r in selected:
                _record_memory_taint(conn, task, r)
            return {
                "memories": [
                    {
                        "memory_id": r["memory_id"],
                        "title": r["title"],
                        "body": r["body"],
                        "created_by": r["created_by"],
                        "created_by_name": r["created_by_name"],
                        "created_at": r["created_at"],
                        "truncated": bool(r.get("truncated", False)),
                    }
                    for r in selected
                ],
                "total_count": len(visible),
                "truncated": len(visible) > len(selected) or any(bool(r.get("truncated")) for r in selected),
            }

    @router.get("/v1/tasks/{task_id}/memories/{memory_id}")
    def read_task_memory(task_id: str, memory_id: str, _=_AgentsOrCoreCaller) -> dict:
        """Read the full unclipped text of any eligible memory (session, personal, shared, space, or division)
        visible to an active task, recording IFC taint and usage only on read."""
        from session_svc.memory.eligibility import eligible_memories_for_context
        from session_svc.memory.reads import record_memory_read

        with db.tx() as conn:
            task, space, info = _active_task_for_context(conn, task_id)
            is_chat = (task.get("purpose") or "chat") == "chat"
            blocked = check_tool_policy_allowed(conn, task, space, "memory.read", check_scope=not is_chat)
            if blocked is not None:
                raise HTTPException(403, blocked)
            permitted = set(info["permitted_label_ids"]) if info else set()
            eligible, _ = eligible_memories_for_context(
                conn,
                space=space,
                acting_user=task["requested_by"],
                epoch_num=int(task["epoch"]),
                permitted_label_ids=permitted,
                thread_root_id=task.get("thread_root_id"),
            )
            match = next((m for m in eligible if m["memory_id"] == memory_id), None)
            if not match:
                raise HTTPException(404, "unknown memory")
            record_memory_read(conn, task, space, match)
            return {
                "memory_id": match["memory_id"],
                "scope": match.get("effective_scope") or match.get("scope") or "space",
                "kind": match.get("kind") or "reference",
                "authority": match.get("authority") or "data",
                "subject_key": match.get("subject_key") or "",
                "title": match["title"],
                "body": match["body"],
                "created_by": match["created_by"],
                "created_by_name": match.get("created_by_name") or match["created_by"],
                "created_at": match["created_at"],
                "truncated": bool(match.get("truncated", False)),
                "untrusted": bool(match.get("untrusted", False)),
            }
