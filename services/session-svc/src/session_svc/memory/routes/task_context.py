from __future__ import annotations

from typing import Any

from conclave_db import Database
from conclave_labels import label_set_readable
from conclave_service import EdgeOrCoreCaller
from fastapi import APIRouter, HTTPException

from session_svc.access.viewer_access.messages import visible_task
from session_svc.config.tool_policy import check_tool_policy_allowed
from session_svc.features.evaluation import is_feature_enabled
from session_svc.memory.eligibility import eligible_memories_for_context
from session_svc.memory.embeddings.queries import embed_query_outside_tx
from session_svc.memory.lanes import build_task_memory_context
from session_svc.memory.ranking import rank_memories_hybrid
from session_svc.memory.reading_rights import can_viewer_read_memory
from session_svc.memory.reads import record_memory_read
from session_svc.memory.reinforcement.creating import create_or_reinforce_autonomous_memory
from session_svc.memory.route_helpers import (
    _check_memory_task_policy,
    _claim_tool_call,
    _finish_tool_call,
    _has_restricted_labels,
)
from session_svc.memory.schemas import AgentRememberIn, MemoryContextIn, MemorySearchIn
from session_svc.memory.sharing_barriers import member_divisions
from session_svc.messages.history.taint import _active_task_for_context
from session_svc.spaces.membership.barriers import _AgentsOrCoreCaller
from session_svc.spaces.membership.task_context import _context_label_set


def add_task_context_routes(router: APIRouter, db: Database) -> None:
    @router.get("/v1/tasks/{task_id}/memories/sourced")
    def task_sourced_memories(task_id: str, viewer: str, _=EdgeOrCoreCaller) -> dict[str, Any]:
        """Post-run transparency: exact memories actually read by this task (M1, C3 — zero unauthorized/deleted leak)."""
        with db.tx() as conn:
            task, space, min_ep, mine = visible_task(conn, task_id, viewer, not_member_status=403)
            rows = conn.execute(
                """
                select rl.object_ref as memory_id,
                       array_agg(distinct rl.label_id) as logged_labels,
                       max(rl.read_at) as read_at,
                       (
                         select rl2.evidence from read_log rl2
                         where rl2.root_task_id = %s and rl2.server = 'memory' and rl2.object_ref = rl.object_ref
                         order by (rl2.evidence <> '{}'::jsonb) desc, rl2.id desc
                         limit 1
                       ) as evidence
                from read_log rl
                where rl.root_task_id = %s and rl.server = 'memory' and rl.object_ref is not null
                group by rl.object_ref
                order by max(rl.read_at) desc
                """,
                (task["root_task_id"], task["root_task_id"]),
            ).fetchall()
            sourced: list[dict[str, Any]] = []
            for r in rows:
                ev = r.get("evidence") if isinstance(r.get("evidence"), dict) else {}
                priv_owner = ev.get("private_to_owner")
                if priv_owner and priv_owner != viewer:
                    continue
                ev_scope = ev.get("scope") or "space"
                if (
                    ev_scope in ("personal", "session", "shared")
                    and ev.get("owner_id")
                    and ev["owner_id"] != viewer
                ):
                    continue
                logged_labels = [int(x) for x in (r.get("logged_labels") or []) if x is not None]
                if logged_labels and not label_set_readable(logged_labels, mine):
                    continue
                mem_row = conn.execute(
                    "select * from memory where memory_id = %s", (r["memory_id"],)
                ).fetchone()
                if mem_row:
                    if not can_viewer_read_memory(
                        conn, dict(mem_row), viewer, space=space, min_epoch=min_ep, mine=mine
                    ):
                        continue
                    is_deleted = mem_row["status"] in ("removed", "expired")
                    if ev_scope == "shared" and mem_row.get("owner_id") != viewer:
                        sh_row = conn.execute(
                            """select accepted_title, accepted_body, accepted_authority
                               from memory_share
                               where memory_id = %s and recipient_id = %s
                                 and status in ('accepted', 'muted')
                                 and accepted_body is not null
                               limit 1""",
                            (mem_row["memory_id"], viewer),
                        ).fetchone()
                        title = (
                            sh_row["accepted_title"]
                            if sh_row and sh_row.get("accepted_title")
                            else mem_row["title"]
                        ) or "Memory"
                        snippet = (
                            (
                                sh_row["accepted_body"]
                                if sh_row and sh_row.get("accepted_body") is not None
                                else mem_row["body"]
                            )
                            or ""
                        )[:240]
                        scope_out = "shared"
                        auth_out = (
                            sh_row["accepted_authority"]
                            if sh_row and sh_row.get("accepted_authority")
                            else mem_row["authority"]
                        ) or "data"
                    else:
                        title = mem_row["title"] or "Memory"
                        snippet = (mem_row["body"] or "")[:240]
                        scope_out = mem_row["scope"]
                        auth_out = mem_row["authority"]
                    kind_out = mem_row["kind"]
                else:
                    if ev_scope in ("personal", "session", "shared"):
                        if ev.get("owner_id") != viewer and task["requested_by"] != viewer:
                            continue
                        title = (
                            "Deleted personal memory" if ev_scope == "personal" else "Deleted session memory"
                        )
                        snippet = ""
                    elif ev_scope == "division":
                        ev_div = ev.get("division_id")
                        if not ev_div or ev_div not in member_divisions(conn, viewer):
                            continue
                        title = ev.get("title") or "Deleted division memory"
                        snippet = (ev.get("text") or "")[:240]
                    else:
                        title = ev.get("title") or "Deleted memory"
                        snippet = (ev.get("text") or "")[:240]
                    is_deleted = True
                    scope_out = ev_scope
                    auth_out = ev.get("authority") or "data"
                    kind_out = ev.get("memory_kind") or "reference"
                sourced.append(
                    {
                        "memory_id": r["memory_id"],
                        "title": title,
                        "scope": scope_out,
                        "authority": auth_out,
                        "kind": kind_out,
                        "snippet": snippet,
                        "deleted": is_deleted,
                        "read_at": r["read_at"],
                    }
                )
            return {"task_id": task_id, "sourced": sourced}

    @router.post("/v1/tasks/{task_id}/memories/context")
    def task_memory_context(task_id: str, body: MemoryContextIn, _=_AgentsOrCoreCaller) -> dict[str, Any]:
        """Build the 4-lane cache-friendly memory context pack for an active task (M7: embed OUTSIDE DB tx)."""
        with db.tx() as conn:
            task, space, _info = _active_task_for_context(conn, task_id)
            is_chat = (task.get("purpose") or "chat") == "chat"
            if (
                check_tool_policy_allowed(conn, task, space, "memory.read", check_scope=not is_chat)
                is not None
            ):
                return {
                    "standing_corrections": [],
                    "active_directives": [],
                    "pinned_room_notes": [],
                    "directory": [],
                    "recalled": [],
                    "eligible_count": 0,
                    "has_restricted_discoverable": False,
                    "autonomous_memory_enabled": False,
                }
            auto_on = is_feature_enabled(conn, "memory", task["requested_by"], space_id=space["space_id"])
            baseline_lids = set(_context_label_set(conn, task))
            allow_egress = (
                auto_on
                and not _has_restricted_labels(conn, baseline_lids)
                and not (space.get("admission") or [])
            )

        q_vec, q_model_id = (
            embed_query_outside_tx(db, body.prompt.strip(), allow_external_egress=allow_egress)
            if (auto_on and body.prompt.strip())
            else (None, None)
        )
        with db.tx() as conn:
            task, space, info = _active_task_for_context(conn, task_id)
            auto_on = is_feature_enabled(conn, "memory", task["requested_by"], space_id=space["space_id"])
            return build_task_memory_context(
                conn,
                task=task,
                space=space,
                epoch_row=info,
                prompt=body.prompt,
                autonomous_enabled=auto_on,
                query_embedding=q_vec,
                embedding_model_id=q_model_id,
            )

    @router.post("/v1/tasks/{task_id}/memories/search")
    def task_memory_search(task_id: str, body: MemorySearchIn, _=_AgentsOrCoreCaller) -> dict[str, Any]:
        """On-demand pull tool (`memory__search`): hybrid RRF search across ALL eligible memories
        (including label-raising / untrusted ones); logs read_log taint ONLY for returned matches (M7)."""
        with db.tx() as conn:
            task, space, _info = _active_task_for_context(conn, task_id)
            _check_memory_task_policy(conn, task, space, "memory.read")
            _check_memory_task_policy(conn, task, space, "memory.search")
            baseline_lids = set(_context_label_set(conn, task))
            allow_egress = not _has_restricted_labels(conn, baseline_lids) and not (
                space.get("admission") or []
            )

        q_vec, q_model_id = (
            embed_query_outside_tx(db, body.query.strip(), allow_external_egress=allow_egress)
            if body.query.strip()
            else (None, None)
        )
        with db.tx() as conn:
            task, space, info = _active_task_for_context(conn, task_id)
            _check_memory_task_policy(conn, task, space, "memory.read")
            _check_memory_task_policy(conn, task, space, "memory.search")
            permitted = set(info["permitted_label_ids"]) if info else set()
            eligible, _ = eligible_memories_for_context(
                conn,
                space=space,
                acting_user=task["requested_by"],
                epoch_num=int(task["epoch"]),
                permitted_label_ids=permitted,
                thread_root_id=task.get("thread_root_id"),
            )
            if body.scope:
                eligible = [m for m in eligible if (m.get("effective_scope") or m["scope"]) == body.scope]
            if body.kind:
                eligible = [m for m in eligible if m["kind"] == body.kind]
            hits = rank_memories_hybrid(
                conn,
                eligible,
                body.query,
                query_embedding=q_vec,
                embedding_model_id=q_model_id,
                limit=body.limit,
                min_score=0.0,
                strict_recall=False,
            )
            for h in hits:
                record_memory_read(conn, task, space, h)
            return {
                "memories": [
                    {
                        "memory_id": h["memory_id"],
                        "scope": h.get("effective_scope") or h["scope"],
                        "kind": h["kind"],
                        "authority": h["authority"],
                        "subject_key": h.get("subject_key") or "",
                        "title": h["title"],
                        "body": h["body"][:600] + ("…" if len(h["body"]) > 600 else ""),
                        "truncated": len(h["body"]) > 600,
                        "untrusted": bool(h.get("untrusted", False)),
                        "score": h.get("score", 0.0),
                    }
                    for h in hits
                ],
                "total_eligible": len(eligible),
            }

    @router.post("/v1/tasks/{task_id}/memories/remember")
    def task_memory_remember(task_id: str, body: AgentRememberIn, _=_AgentsOrCoreCaller) -> dict[str, Any]:
        """Idempotent agent tool `memory__remember` (M10: root task lock + claim-first, L10 validation)."""
        with db.tx() as conn:
            task, space, _info = _active_task_for_context(conn, task_id)
            _check_memory_task_policy(conn, task, space, "memory.remember")
            claimed, cached = _claim_tool_call(
                conn, task_id, task["root_task_id"], body.call_id, "memory.remember"
            )
            if not claimed:
                return cached or {}
            if body.source_message_id:
                valid_msg = conn.execute(
                    "select 1 from message where message_id = %s and space_id = %s",
                    (body.source_message_id, space["space_id"]),
                ).fetchone()
                if not valid_msg:
                    raise HTTPException(400, "unknown source_message_id for this space")
            res = create_or_reinforce_autonomous_memory(
                conn,
                task=task,
                space=space,
                scope=body.scope,
                kind=body.kind,
                title=body.title,
                body=body.body,
                subject_key=body.subject_key,
                keywords=body.keywords,
                quote=body.quote,
                source_message_id=body.source_message_id,
                source_steer_id=body.source_steer_id,
                explicit_permanent=body.explicit_permanent,
                origin="agent",
            )
            out = {
                "memory_id": res["memory_id"],
                "scope": res["scope"],
                "kind": res["kind"],
                "authority": res["authority"],
                "status": res["status"],
                "action": res["action"],
                "quote_verified": res["quote_verified"],
                "distinct_sessions": res["distinct_sessions"],
                "graduation_ready": res["graduation_ready"],
                "superseded_memory_id": res.get("superseded_memory_id"),
            }
            _finish_tool_call(conn, task_id, body.call_id, out)
            return out
