from __future__ import annotations

from typing import Any

from conclave_db import Database
from fastapi import APIRouter, HTTPException

from session_svc.features.evaluation import is_feature_enabled
from session_svc.files.uploads.room_files import _room_file_min_epoch
from session_svc.memory.eligibility import eligible_memories_for_context
from session_svc.memory.lanes import _mem_recency_key
from session_svc.memory.memory_rules import MAX_STANDING_CORRECTIONS
from session_svc.memory.quote_verification import space_baseline_labels, verify_requester_quote
from session_svc.memory.reading_rights import _personal_min_non_revoked_epoch
from session_svc.memory.reinforcement.creating import create_or_reinforce_autonomous_memory
from session_svc.memory.route_helpers import _claim_tool_call, _finish_tool_call, _lock_root_task
from session_svc.memory.schemas import ExtractedMemoryItem, ExtractMemoriesIn
from session_svc.messages.history.taint import _active_task_for_context
from session_svc.spaces.membership.barriers import _AgentsOrCoreCaller
from session_svc.spaces.membership.lookups import _space
from session_svc.spaces.membership.task_context import _context_label_set


def add_extraction_routes(router: APIRouter, db: Database) -> None:
    @router.get("/v1/tasks/{task_id}/memories/extract-context")
    def task_memory_extract_context(task_id: str, _=_AgentsOrCoreCaller) -> dict[str, Any]:
        """Return the requester's own non-bridged, non-agent prompt & steers for memory extraction (H3, H6, M16)."""
        with db.tx() as conn:
            task = conn.execute("select * from task where task_id = %s", (task_id,)).fetchone()
            if not task:
                raise HTTPException(404, "unknown task")
            if (task.get("purpose") or "chat") != "chat" or str(task.get("requested_by") or "").startswith(
                "svc:"
            ):
                return {"eligible": False, "prompt": "", "steers": []}
            if not is_feature_enabled(conn, "memory", task["requested_by"], space_id=task["space_id"]):
                return {"eligible": False, "prompt": "", "steers": []}
            prompt_row = conn.execute(
                """select message_id, body from message
                   where task_id = %s and kind = 'task' and author = %s
                     and coalesce(nullif(trim(body->>'via_bridge'), ''), '') = ''
                     and coalesce(body->>'by_agent', 'false') <> 'true'
                     and coalesce(body->>'untrusted', 'false') <> 'true'
                   order by created_at asc limit 1""",
                (task["root_task_id"], task["requested_by"]),
            ).fetchone()
            steer_rows = conn.execute(
                """select message_id, body from message
                   where task_id = %s and kind = 'steer' and author = %s
                     and coalesce(nullif(trim(body->>'via_bridge'), ''), '') = ''
                     and coalesce(body->>'by_agent', 'false') <> 'true'
                     and coalesce(body->>'untrusted', 'false') <> 'true'
                   order by created_at asc limit 12""",
                (task["root_task_id"], task["requested_by"]),
            ).fetchall()
            prompt_body = (
                prompt_row["body"] if (prompt_row and isinstance(prompt_row.get("body"), dict)) else {}
            )
            prompt_text = str(prompt_body.get("prompt") or prompt_body.get("text") or "").strip()
            steers = [
                {
                    "message_id": r["message_id"],
                    "steer_id": (r["body"] or {}).get("steer_id"),
                    "text": str((r["body"] or {}).get("text") or "").strip(),
                }
                for r in steer_rows
                if isinstance(r.get("body"), dict) and str(r["body"].get("text") or "").strip()
            ]
            return {
                "eligible": bool(prompt_text or steers),
                "message_id": prompt_row["message_id"] if prompt_row else None,
                "prompt": prompt_text,
                "steers": steers,
            }

    @router.post("/v1/tasks/{task_id}/memories/extract")
    def task_memory_extract_ingest(
        task_id: str, body: ExtractMemoriesIn, _=_AgentsOrCoreCaller
    ) -> dict[str, Any]:
        """Ingest items produced by the fast extractor workflow through core's verifier & salience engine (M10 idempotent)."""
        with db.tx() as conn:
            task = conn.execute("select * from task where task_id = %s", (task_id,)).fetchone()
            if not task:
                raise HTTPException(404, "unknown task")
            space = _space(conn, task["space_id"], for_update=False)
            if space.get("closed_by"):
                return {"saved": [], "skipped": len(body.items)}
            if not is_feature_enabled(conn, "memory", task["requested_by"], space_id=space["space_id"]):
                return {"saved": [], "skipped": len(body.items)}
            extract_call_id = f"extract:{body.extract_key}" if body.extract_key else None
            if extract_call_id:
                claimed, cached = _claim_tool_call(
                    conn, task_id, task["root_task_id"], extract_call_id, "memory.extract"
                )
                if not claimed:
                    return cached or {"saved": [], "skipped": 0}
            else:
                _lock_root_task(conn, task["root_task_id"])

            is_finish_pass = bool(body.extract_key and body.extract_key.startswith("finish:"))
            prior_extract_calls: set[str] = set()
            prompt_already_extracted = False
            if is_finish_pass:
                prior_extract_calls = {
                    r["call_id"]
                    for r in conn.execute(
                        """
                        select call_id from memory_tool_call
                        where task_id in (%s, %s)
                          and tool = 'memory.extract'
                          and (
                            call_id in (%s, %s)
                            or call_id like 'extract:steer:%%'
                          )
                        """,
                        (
                            task_id,
                            task["root_task_id"],
                            f"extract:prompt:{task_id}",
                            f"extract:prompt:{task['root_task_id']}",
                        ),
                    ).fetchall()
                }
                prompt_already_extracted = (
                    f"extract:prompt:{task_id}" in prior_extract_calls
                    or f"extract:prompt:{task['root_task_id']}" in prior_extract_calls
                )

            def _item_already_extracted(item: ExtractedMemoryItem) -> bool:
                if not is_finish_pass or not prior_extract_calls:
                    return False
                if item.source_steer_id:
                    return f"extract:steer:{item.source_steer_id}" in prior_extract_calls
                if item.source_message_id:
                    msg_row = conn.execute(
                        "select kind, body->>'steer_id' as steer_id from message where message_id = %s and space_id = %s",
                        (item.source_message_id, space["space_id"]),
                    ).fetchone()
                    if msg_row:
                        if msg_row["kind"] == "steer" and msg_row.get("steer_id"):
                            return f"extract:steer:{msg_row['steer_id']}" in prior_extract_calls
                        if msg_row["kind"] == "task":
                            return prompt_already_extracted
                if item.quote.strip():
                    q_min = (
                        _personal_min_non_revoked_epoch(conn, space["space_id"], int(task["epoch"]))
                        if space["kind"] == "personal"
                        else _room_file_min_epoch(conn, space)
                    )
                    matched = verify_requester_quote(
                        conn,
                        space_id=space["space_id"],
                        requester_id=task["requested_by"],
                        quote=item.quote,
                        root_task_id=task["root_task_id"],
                        min_epoch=q_min,
                        max_epoch=int(task["epoch"]),
                    )
                    if matched:
                        m_body = matched.get("body") if isinstance(matched.get("body"), dict) else {}
                        if matched["kind"] == "steer" and m_body.get("steer_id"):
                            return f"extract:steer:{m_body['steer_id']}" in prior_extract_calls
                        if matched["kind"] == "task":
                            return prompt_already_extracted
                return prompt_already_extracted

            saved: list[dict[str, Any]] = []
            skipped = 0
            for item in body.items:
                if _item_already_extracted(item):
                    skipped += 1
                    continue
                try:
                    res = create_or_reinforce_autonomous_memory(
                        conn,
                        task=dict(task),
                        space=space,
                        scope=item.scope,
                        kind=item.kind,
                        title=item.title,
                        body=item.body,
                        subject_key=item.subject_key,
                        keywords=item.keywords,
                        quote=item.quote,
                        source_message_id=item.source_message_id,
                        source_steer_id=item.source_steer_id,
                        explicit_permanent=item.explicit_permanent,
                        origin="extractor",
                    )
                    saved.append(
                        {
                            "memory_id": res["memory_id"],
                            "scope": res["scope"],
                            "authority": res["authority"],
                            "status": res["status"],
                            "action": res["action"],
                            "quote_verified": res["quote_verified"],
                            "graduation_ready": res["graduation_ready"],
                        }
                    )
                except HTTPException:
                    skipped += 1
            out = {"saved": saved, "skipped": skipped}
            if extract_call_id:
                _finish_tool_call(conn, task_id, extract_call_id, out)
            return out

    @router.get("/v1/tasks/{task_id}/memories/corrections")
    def task_standing_corrections(task_id: str, _=_AgentsOrCoreCaller) -> dict[str, Any]:
        """Return active standing corrections safe within current baseline labels for pre-delivery check (M3, M5)."""
        with db.tx() as conn:
            task, space, info = _active_task_for_context(conn, task_id)
            if not is_feature_enabled(conn, "memory", task["requested_by"], space_id=space["space_id"]):
                return {"corrections": []}
            permitted = set(info["permitted_label_ids"]) if info else set()
            eligible, _ = eligible_memories_for_context(
                conn,
                space=space,
                acting_user=task["requested_by"],
                epoch_num=int(task["epoch"]),
                permitted_label_ids=permitted,
                thread_root_id=task.get("thread_root_id"),
            )
            baseline_labels = set(_context_label_set(conn, task)) | space_baseline_labels(conn, space)
            logged_ids = {
                r["object_ref"]
                for r in conn.execute(
                    "select distinct object_ref from read_log where root_task_id = %s and server = 'memory' and object_ref is not null",
                    (task["root_task_id"],),
                ).fetchall()
            }
            cands = [
                m
                for m in eligible
                if (m.get("effective_scope") or m["scope"]) == "session"
                and m["authority"] == "directive"
                and not m.get("untrusted")
                and (set(m.get("label_ids") or []) <= baseline_labels or m["memory_id"] in logged_ids)
            ]
            cands.sort(key=lambda m: (-_mem_recency_key(m), m["memory_id"]))
            top = sorted(
                cands[:MAX_STANDING_CORRECTIONS], key=lambda m: (_mem_recency_key(m), m["memory_id"])
            )
            corrections = [
                {
                    "memory_id": m["memory_id"],
                    "title": m["title"],
                    "body": m["body"],
                    "subject_key": m.get("subject_key") or "",
                }
                for m in top
            ]
            return {"corrections": corrections}
