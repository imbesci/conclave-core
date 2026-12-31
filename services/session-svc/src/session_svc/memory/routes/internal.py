from __future__ import annotations

from typing import Any

from conclave_db import Database
from fastapi import APIRouter, HTTPException

from session_svc.approvals.stage_approval import NotifyReminderIn
from session_svc.memory.applying.applying import apply_memory_change_in_tx
from session_svc.memory.change_decisions import notify_memory_change_stage
from session_svc.memory.closing_changes import expire_memory_change_in_tx
from session_svc.memory.embeddings.backfill import embed_pending_memories_with_db
from session_svc.memory.embeddings.queries import upsert_memory_embedding
from session_svc.memory.schemas import EmbeddingBatchIn
from session_svc.spaces.membership.barriers import _AgentsOrCoreCaller


def add_internal_routes(router: APIRouter, db: Database) -> None:
    @router.get("/v1/internal/memory-change-requests/{request_id}")
    def internal_get_memory_change(request_id: str, _=_AgentsOrCoreCaller) -> dict[str, Any]:
        """L9: Return workflow orchestration metadata ONLY (no snapshot plaintext or rationale in Temporal history)."""
        with db.tx() as conn:
            row = conn.execute(
                """
                select request_id, request_kind, source_scope, target_scope,
                       target_space_id, target_division_id, target_authority,
                       snapshot_sha256, snapshot_version, untrusted_source,
                       status, current_stage, stages, reminder_hours, ttl_hours,
                       created_at, updated_at
                from memory_change_request
                where request_id = %s
                """,
                (request_id,),
            ).fetchone()
            if not row:
                raise HTTPException(404, "unknown memory change request")
            out = dict(row)
            out["stages"] = [
                {"stage": s.get("stage"), "kind": s.get("kind"), "status": s.get("status")}
                for s in (out.get("stages") or [])
                if isinstance(s, dict)
            ]
            return out

    @router.post("/v1/internal/memory-change-requests/{request_id}/notify")
    def internal_notify_memory_change(
        request_id: str, body: NotifyReminderIn, _=_AgentsOrCoreCaller
    ) -> dict[str, Any]:
        with db.tx() as conn:
            row = conn.execute(
                "select * from memory_change_request where request_id = %s", (request_id,)
            ).fetchone()
            if not row:
                raise HTTPException(404, "unknown memory change request")
            notified = notify_memory_change_stage(conn, dict(row), reminder=body.reminder)
            return {"notified": notified}

    @router.post("/v1/internal/memory-change-requests/{request_id}/apply")
    def internal_apply_memory_change(request_id: str, _=_AgentsOrCoreCaller) -> dict[str, Any]:
        with db.tx() as conn:
            res = apply_memory_change_in_tx(conn, request_id, actor="system")
            return {
                "request_id": res["request_id"],
                "status": res["status"],
                "applied_memory_id": res.get("applied_memory_id"),
            }

    @router.post("/v1/internal/memory-change-requests/{request_id}/expire")
    def internal_expire_memory_change(request_id: str, _=_AgentsOrCoreCaller) -> dict[str, Any]:
        with db.tx() as conn:
            res = expire_memory_change_in_tx(conn, request_id)
            return {"request_id": res["request_id"], "status": res["status"]}

    @router.post("/v1/internal/memories/embeddings")
    def internal_upsert_embeddings(body: EmbeddingBatchIn, _=_AgentsOrCoreCaller) -> dict[str, Any]:
        saved = 0
        if body.items:
            with db.tx() as conn:
                for item in body.items:
                    exists = conn.execute(
                        "select 1 from memory where memory_id = %s", (item.memory_id,)
                    ).fetchone()
                    if not exists:
                        continue
                    try:
                        upsert_memory_embedding(
                            conn,
                            item.memory_id,
                            model_id=item.model_id,
                            content_sha256=item.content_sha256,
                            vector=item.vector,
                        )
                        saved += 1
                    except ValueError as exc:
                        raise HTTPException(400, str(exc)) from exc
        backfilled = embed_pending_memories_with_db(db, batch_size=32) if body.run_backfill else 0
        return {"saved": saved, "backfilled": backfilled}
