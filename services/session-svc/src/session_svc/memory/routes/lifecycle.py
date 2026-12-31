from __future__ import annotations

from typing import Any

from conclave_db import Database
from conclave_service import EdgeOrCoreCaller
from fastapi import APIRouter, HTTPException

from session_svc.access.permissions import can
from session_svc.access.viewer_access.rooms import require_active_principal
from session_svc.governance.compliance.wall_crossings import expire_wall_crossings
from session_svc.live.hub.live_hub import hub
from session_svc.memory.reading_rights import can_viewer_read_memory
from session_svc.memory.route_helpers import (
    _can_edit_memory,
    _division_barrier_ok,
    _enrich_memory_row,
    _require_memory_enabled,
)
from session_svc.memory.schemas import ActorActionIn
from session_svc.memory.versions import _record_version, add_memory_evidence
from session_svc.spaces.membership.acting_for import act_as


def add_lifecycle_routes(router: APIRouter, db: Database) -> None:
    @router.post("/v1/memories/{memory_id}/confirm")
    def confirm_candidate_memory(memory_id: str, body: ActorActionIn, _=EdgeOrCoreCaller) -> dict[str, Any]:
        """1-click 'Save across sessions?' confirmation graduating a personal/session candidate to active (H1, M14)."""
        with db.tx() as conn:
            require_active_principal(conn, body.actor)
            _require_memory_enabled(conn, body.actor)
            row = conn.execute(
                "select * from memory where memory_id = %s for update", (memory_id,)
            ).fetchone()
            if not row or not can_viewer_read_memory(conn, dict(row), body.actor):
                raise HTTPException(404, "unknown memory")
            mem = dict(row)
            if mem["scope"] not in ("personal", "session"):
                raise HTTPException(
                    400,
                    "Only personal or session candidate memories can be confirmed here. Use /publish for room or division promotions.",
                )
            if mem["status"] != "candidate":
                raise HTTPException(409, f"memory is already {mem['status']}, not a candidate")
            if mem.get("owner_id") != body.actor:
                raise HTTPException(403, "only the memory owner can confirm this candidate")

            new_auth = body.authority or (
                "directive" if mem["kind"] in ("correction", "preference", "procedure") else mem["authority"]
            )
            if mem.get("untrusted") and new_auth == "directive" and not body.confirm_untrusted:
                raise HTTPException(
                    409,
                    "This candidate originated from untrusted external data. Review its text carefully and explicitly confirm untrusted activation (confirm_untrusted=true), or edit it first.",
                )
            new_untrusted = False if body.confirm_untrusted else bool(mem.get("untrusted", False))

            act_as(conn, body.actor)
            superseded_id: str | None = None
            if mem.get("subject_key"):
                if mem["scope"] == "personal":
                    prior = conn.execute(
                        "select memory_id from memory where scope = 'personal' and owner_id = %s and subject_key = %s and status = 'active' for update",
                        (body.actor, mem["subject_key"]),
                    ).fetchone()
                else:
                    prior = conn.execute(
                        """select memory_id from memory where scope = 'session' and owner_id = %s and space_id = %s
                           and coalesce(thread_root_id, '') = coalesce(%s, '') and subject_key = %s and status = 'active' for update""",
                        (body.actor, mem["space_id"], mem.get("thread_root_id"), mem["subject_key"]),
                    ).fetchone()
                if prior:
                    superseded_id = prior["memory_id"]
                    conn.execute(
                        "update memory set status = 'superseded', updated_at = now(), updated_by = %s where memory_id = %s",
                        (body.actor, superseded_id),
                    )
                    conn.execute("delete from memory_embedding where memory_id = %s", (superseded_id,))

            updated = conn.execute(
                """
                update memory
                set status = 'active',
                    authority = %s,
                    untrusted = %s,
                    origin = 'human',
                    supersedes_id = coalesce(%s, supersedes_id),
                    version = version + 1,
                    updated_at = now(),
                    updated_by = %s
                where memory_id = %s
                returning *
                """,
                (new_auth, new_untrusted, superseded_id, body.actor, memory_id),
            ).fetchone()
            um = dict(updated)
            _record_version(conn, um, edited_by=body.actor, change_note="Confirmed across sessions")
            add_memory_evidence(
                conn,
                memory_id=memory_id,
                kind="edit",
                speaker_id=body.actor,
                quote="Confirmed by user",
                label_ids=list(um.get("label_ids") or []),
            )
            return _enrich_memory_row(conn, um, body.actor)

    @router.post("/v1/memories/{memory_id}/undo")
    def undo_memory(memory_id: str, body: ActorActionIn, _=EdgeOrCoreCaller) -> dict[str, Any]:
        """1-click Undo: removes a newly saved memory and restores any prior memory it superseded."""
        with db.tx() as conn:
            person = require_active_principal(conn, body.actor)
            _require_memory_enabled(conn, body.actor)
            row = conn.execute(
                "select * from memory where memory_id = %s for update", (memory_id,)
            ).fetchone()
            can_div_mgr = bool(
                row
                and row["scope"] == "division"
                and can(conn, body.actor, "memory.manage", division_id=row.get("division_id"))
                and _division_barrier_ok(conn, body.actor, str(row.get("division_id") or ""), person)
            )
            if not row or not (can_viewer_read_memory(conn, dict(row), body.actor) or can_div_mgr):
                raise HTTPException(404, "unknown memory")
            mem = dict(row)
            if not _can_edit_memory(conn, mem, body.actor):
                raise HTTPException(403, "not authorized to undo this memory")
            act_as(conn, body.actor)
            conn.execute(
                "update memory set status = 'removed', updated_at = now(), updated_by = %s where memory_id = %s",
                (body.actor, memory_id),
            )
            conn.execute("delete from memory_embedding where memory_id = %s", (memory_id,))
            restored_id: str | None = None
            restore_skipped_conflict = False
            if mem.get("supersedes_id"):
                old = conn.execute(
                    """select memory_id, status, scope, owner_id, space_id, thread_root_id, subject_key
                       from memory where memory_id = %s for update""",
                    (mem["supersedes_id"],),
                ).fetchone()
                if old and old["status"] == "superseded":
                    slot_taken = False
                    if old.get("subject_key"):
                        if old["scope"] == "personal":
                            slot_taken = (
                                conn.execute(
                                    """select 1 from memory
                                       where scope = 'personal' and owner_id = %s
                                         and subject_key = %s and status = 'active' and memory_id <> %s
                                       limit 1""",
                                    (old["owner_id"], old["subject_key"], old["memory_id"]),
                                ).fetchone()
                                is not None
                            )
                        elif old["scope"] == "session":
                            slot_taken = (
                                conn.execute(
                                    """select 1 from memory
                                       where scope = 'session' and owner_id = %s and space_id = %s
                                         and coalesce(thread_root_id, '') = coalesce(%s, '')
                                         and subject_key = %s and status = 'active' and memory_id <> %s
                                       limit 1""",
                                    (
                                        old["owner_id"],
                                        old["space_id"],
                                        old.get("thread_root_id"),
                                        old["subject_key"],
                                        old["memory_id"],
                                    ),
                                ).fetchone()
                                is not None
                            )
                    if slot_taken:
                        restore_skipped_conflict = True
                    else:
                        conn.execute(
                            "update memory set status = 'active', updated_at = now(), updated_by = %s where memory_id = %s",
                            (body.actor, old["memory_id"]),
                        )
                        restored_id = old["memory_id"]
            if mem["scope"] == "space" and mem.get("space_id"):
                hub.publish_space_event(
                    mem["space_id"],
                    "memory",
                    epoch=int(mem.get("epoch") or 1),
                    vis_epoch=int(mem.get("epoch") or 1),
                    vis_labels=list(mem.get("label_ids") or []),
                    conn=conn,
                )
            return {
                "undone": True,
                "memory_id": memory_id,
                "restored_memory_id": restored_id,
                **({"restore_skipped_conflict": True} if restore_skipped_conflict else {}),
            }

    @router.delete("/v1/memories/{memory_id}")
    def delete_user_memory(memory_id: str, actor: str, _=EdgeOrCoreCaller) -> dict[str, Any]:
        """User deletes any memory they own/manage immediately (personal/session audit logs metadata+SHA-256 only)."""
        with db.tx() as conn:
            person = require_active_principal(conn, actor)
            _require_memory_enabled(conn, actor)
            expire_wall_crossings(conn, principal_id=actor)
            row = conn.execute(
                "select * from memory where memory_id = %s for update", (memory_id,)
            ).fetchone()
            can_div_mgr = bool(
                row
                and row["scope"] == "division"
                and can(conn, actor, "memory.manage", division_id=row.get("division_id"))
                and _division_barrier_ok(conn, actor, str(row.get("division_id") or ""), person)
            )
            if not row or not (can_viewer_read_memory(conn, dict(row), actor) or can_div_mgr):
                raise HTTPException(404, "unknown memory")
            mem = dict(row)
            if not _can_edit_memory(conn, mem, actor):
                raise HTTPException(403, "not authorized to delete this memory")
            act_as(conn, actor)
            conn.execute(
                """update memory_change_request
                   set status = 'cancelled',
                       decision_reason = case
                         when source_scope in ('personal', 'session') or request_kind = 'remove_active' then ''
                         else 'memory deleted by user'
                       end,
                       snapshot_title = '', snapshot_body = '', snapshot_keywords = '{}',
                       snapshot_subject_key = '', rationale = '',
                       stages = case
                         when source_scope in ('personal', 'session') or request_kind = 'remove_active' then coalesce(
                           (select jsonb_agg(elem - 'reason') from jsonb_array_elements(coalesce(stages, '[]'::jsonb)) as elem),
                           '[]'::jsonb
                         )
                         else stages
                       end,
                       updated_at = now()
                   where source_memory_id = %s and status = 'pending'""",
                (memory_id,),
            )
            conn.execute("delete from memory where memory_id = %s", (memory_id,))
            if mem["scope"] == "space" and mem.get("space_id"):
                hub.publish_space_event(
                    mem["space_id"],
                    "memory",
                    epoch=int(mem.get("epoch") or 1),
                    vis_epoch=int(mem.get("epoch") or 1),
                    vis_labels=list(mem.get("label_ids") or []),
                    conn=conn,
                )
            return {"deleted": True, "memory_id": memory_id}
