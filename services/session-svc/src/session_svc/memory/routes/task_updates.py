from __future__ import annotations

from typing import Any

from conclave_db import Database
from conclave_labels import label_set_readable
from conclave_policy import viewer_permitted
from conclave_service import new_id
from fastapi import APIRouter, HTTPException

from session_svc.features.evaluation import is_feature_enabled
from session_svc.files.uploads.room_files import _room_file_min_epoch
from session_svc.governance.content_guard.checking import classify_and_check_room_content
from session_svc.memory.change_requests.removal import create_agent_removal_request
from session_svc.memory.eligibility import eligible_memories_for_context
from session_svc.memory.quote_verification import (
    _task_has_shared_or_teammate_exposure,
    verify_requester_quote,
)
from session_svc.memory.reading_rights import _personal_min_non_revoked_epoch
from session_svc.memory.removal_commands import is_memory_removal_command
from session_svc.memory.route_helpers import _check_memory_task_policy, _claim_tool_call, _finish_tool_call
from session_svc.memory.schemas import AgentRemoveRequestIn, AgentUpdateIn
from session_svc.memory.text_safety import (
    _norm_quote,
    assert_no_secrets,
    clean_keywords,
    clean_memory_body,
    clean_memory_title,
)
from session_svc.memory.versions import _record_version, add_memory_evidence
from session_svc.messages.history.taint import _active_task_for_context
from session_svc.notifications.notify import notify
from session_svc.spaces.membership.acting_for import act_as
from session_svc.spaces.membership.barriers import _AgentsOrCoreCaller
from session_svc.spaces.membership.task_context import _context_label_set
from session_svc.spaces.membership.untrusted_reads import task_has_untrusted_reads


def add_task_updates_routes(router: APIRouter, db: Database) -> None:
    @router.post("/v1/tasks/{task_id}/memories/{memory_id}/update")
    def task_memory_update(
        task_id: str, memory_id: str, body: AgentUpdateIn, _=_AgentsOrCoreCaller
    ) -> dict[str, Any]:
        """Idempotent agent tool `memory__update` (C2 hardened):
        - Target memory MUST be in the task's eligible set (no cross-space/thread/label edits).
        - Updating an `active` memory requires a fresh verbatim quote from the current task's requester
          strictly newer than the memory in a clean (non-untrusted) run, and executes as a **supersede**
          (preserving 1-click Undo and notifying the owner on personal scope).
        - Unquoted or untrusted edits of `active` memories are REFUSED (closes Decision #3 removal bypass!).
        - Candidate edits inherit full task read_log labels & untrusted flag unless verbatim from requester.
        """
        with db.tx() as conn:
            task, space, info = _active_task_for_context(conn, task_id)
            _check_memory_task_policy(conn, task, space, "memory.update")
            if not is_feature_enabled(conn, "memory", task["requested_by"], space_id=space["space_id"]):
                raise HTTPException(403, "Autonomous memory is disabled by feature flag policy.")
            claimed, cached = _claim_tool_call(
                conn, task_id, task["root_task_id"], body.call_id, "memory.update"
            )
            if not claimed:
                return cached or {}

            requester = task["requested_by"]
            if str(requester).startswith("svc:"):
                raise HTTPException(403, "service tasks cannot modify personal or session memories")
            if body.source_message_id:
                valid_msg = conn.execute(
                    "select 1 from message where message_id = %s and space_id = %s",
                    (body.source_message_id, space["space_id"]),
                ).fetchone()
                if not valid_msg:
                    raise HTTPException(400, "unknown source_message_id for this space")

            row = conn.execute(
                "select * from memory where memory_id = %s for update", (memory_id,)
            ).fetchone()
            if not row or row["scope"] not in ("session", "personal") or row.get("owner_id") != requester:
                raise HTTPException(404, "unknown or non-editable memory")
            if row["status"] not in ("active", "candidate"):
                raise HTTPException(409, f"cannot update memory in status {row['status']}")

            permitted = set(info["permitted_label_ids"]) if info else set()
            if row["status"] == "active":
                eligible, _ = eligible_memories_for_context(
                    conn,
                    space=space,
                    acting_user=requester,
                    epoch_num=int(task["epoch"]),
                    permitted_label_ids=permitted,
                    thread_root_id=task.get("thread_root_id"),
                )
                if not any(m["memory_id"] == memory_id for m in eligible):
                    raise HTTPException(404, "memory is not eligible in this task context")
            else:
                if not label_set_readable(
                    row.get("label_ids") or [], permitted & set(viewer_permitted(conn, requester))
                ):
                    raise HTTPException(404, "memory is not eligible in this task context")

            clean_title = clean_memory_title(body.title) if body.title is not None else row["title"]
            clean_body = clean_memory_body(body.body)
            if not clean_body:
                raise HTTPException(400, "memory body cannot be empty")
            new_kws = (
                clean_keywords(body.keywords)
                if body.keywords is not None
                else list(row.get("keywords") or [])
            )
            assert_no_secrets(clean_title, clean_body, body.quote, *new_kws)

            q_min = (
                _personal_min_non_revoked_epoch(conn, space["space_id"], int(task["epoch"]))
                if space["kind"] == "personal"
                else _room_file_min_epoch(conn, space)
            )
            verified_msg = (
                verify_requester_quote(
                    conn,
                    space_id=space["space_id"],
                    requester_id=requester,
                    quote=body.quote,
                    root_task_id=task["root_task_id"],
                    source_message_id=body.source_message_id,
                    min_epoch=q_min,
                    max_epoch=int(task["epoch"]),
                )
                if body.quote.strip()
                else None
            )
            task_untrusted = task_has_untrusted_reads(conn, task["root_task_id"], exempt_history=True)
            teammate_exposed = _task_has_shared_or_teammate_exposure(conn, task, space, requester)
            agent_tainted = task_untrusted or teammate_exposed
            matched_verbatim = clean_memory_body(verified_msg["matched_quote"]) if verified_msg else ""

            if row["status"] == "active":
                matched_clauses = (verified_msg.get("matched_clauses") or []) if verified_msg else []
                if (
                    is_memory_removal_command(body.quote)
                    or is_memory_removal_command(matched_verbatim)
                    or is_memory_removal_command(clean_body)
                    or any(is_memory_removal_command(c) for c in matched_clauses)
                ):
                    raise HTTPException(
                        400,
                        "Memory removal requests must use memory__request_removal (approval-gated) instead of updating an active memory.",
                    )
                if (
                    agent_tainted
                    or verified_msg is None
                    or not matched_verbatim
                    or verified_msg["created_at"] <= row["created_at"]
                ):
                    raise HTTPException(
                        403,
                        "Updating an active memory requires a newer verbatim quote from the requester in a clean run. To retire an active memory, use memory__request_removal.",
                    )
                final_body = matched_verbatim
                final_title = clean_memory_title(matched_verbatim)[:90] or "Saved memory"
                new_labels = classify_and_check_room_content(
                    conn,
                    space=space,
                    actor=requester,
                    texts=[final_title, final_body, *new_kws],
                    existing_label_ids=sorted(
                        set(row.get("label_ids") or []) | set(verified_msg.get("label_ids") or [])
                    ),
                    epoch=int(task["epoch"]),
                    enforce_actor=True,
                    enforce_epoch=True,
                    enforce_epoch_on_existing=False,
                    include_space_admission=(row["scope"] == "session"),
                )
                act_as(conn, requester)
                conn.execute(
                    "update memory set status = 'superseded', updated_at = now(), updated_by = %s where memory_id = %s",
                    (requester, memory_id),
                )
                conn.execute("delete from memory_embedding where memory_id = %s", (memory_id,))
                new_mid = new_id("mem")
                inserted = conn.execute(
                    """
                    insert into memory (
                      memory_id, space_id, epoch, task_id, source_message_id, label_ids,
                      title, body, created_by, pinned, untrusted, truncated,
                      scope, owner_id, division_id, thread_root_id, kind, authority, status,
                      subject_key, keywords, version, supersedes_id, shared_room_opt_in,
                      origin, updated_by
                    )
                    values (
                      %s, %s, %s, %s, %s, %s,
                      %s, %s, %s, false, %s, false,
                      %s, %s, null, %s, %s, %s, 'active',
                      %s, %s, %s, %s, %s,
                      'agent', %s
                    )
                    returning *
                    """,
                    (
                        new_mid,
                        row["space_id"],
                        int(task["epoch"]) if row["scope"] == "session" else None,
                        task["task_id"],
                        verified_msg["message_id"],
                        new_labels,
                        final_title,
                        final_body,
                        requester,
                        bool(row.get("untrusted", False)),
                        row["scope"],
                        requester,
                        row.get("thread_root_id"),
                        row["kind"],
                        row["authority"],
                        row.get("subject_key") or "",
                        new_kws,
                        int(row.get("version") or 1) + 1,
                        memory_id,
                        bool(row.get("shared_room_opt_in", False))
                        and not new_labels
                        and not bool(row.get("untrusted", False)),
                        requester,
                    ),
                ).fetchone()
                um = dict(inserted)
                _record_version(
                    conn, um, edited_by=requester, change_note=body.rationale or f"Superseded {memory_id}"
                )
                add_memory_evidence(
                    conn,
                    memory_id=new_mid,
                    kind="supersede",
                    space_id=space["space_id"],
                    message_id=verified_msg["message_id"],
                    task_id=task["task_id"],
                    speaker_id=requester,
                    quote=matched_verbatim,
                    label_ids=new_labels,
                )
                notif_title = (
                    "Personal memory updated" if um["scope"] == "personal" else "Session memory updated"
                )
                notify(
                    conn,
                    [requester],
                    kind="memory_saved",
                    title=notif_title,
                    safe_title=notif_title,
                    body=f'Updated "{final_title}". Open Memories to review or click Undo.',
                    severity="info",
                    space_id=None,
                    label_ids=new_labels,
                    source={"kind": "memory", "id": new_mid},
                    dedupe_key=f"mem_upd:{new_mid}",
                    link=f"/memories/{new_mid}",
                )
                out = {
                    "memory_id": um["memory_id"],
                    "superseded_memory_id": memory_id,
                    "version": um["version"],
                    "authority": um["authority"],
                    "status": um["status"],
                    "quote_verified": True,
                }
                _finish_tool_call(conn, task_id, body.call_id, out)
                return out

            body_is_verbatim = bool(
                verified_msg is not None
                and not agent_tainted
                and matched_verbatim
                and _norm_quote(clean_body) == _norm_quote(matched_verbatim)
            )
            if body_is_verbatim:
                cand_title = clean_memory_title(matched_verbatim)[:90] or "Saved memory"
                base_labels = sorted(
                    set(row.get("label_ids") or []) | set(verified_msg.get("label_ids") or [])
                )
                cand_untrusted = bool(row.get("untrusted", False))
            else:
                cand_title = clean_title
                base_labels = sorted(set(row.get("label_ids") or []) | set(_context_label_set(conn, task)))
                cand_untrusted = bool(row.get("untrusted", False) or agent_tainted)
            new_labels = classify_and_check_room_content(
                conn,
                space=space,
                actor=requester,
                texts=[cand_title, clean_body, *new_kws],
                existing_label_ids=base_labels,
                epoch=int(task["epoch"]),
                enforce_actor=True,
                enforce_epoch=True,
                enforce_epoch_on_existing=False,
                include_space_admission=(row["scope"] == "session"),
            )
            act_as(conn, requester)
            updated = conn.execute(
                """
                update memory
                set title = %s, body = %s, keywords = %s, label_ids = %s,
                    untrusted = %s, version = version + 1, updated_at = now(), updated_by = %s
                where memory_id = %s
                returning *
                """,
                (cand_title, clean_body, new_kws, new_labels, cand_untrusted, requester, memory_id),
            ).fetchone()
            um = dict(updated)
            _record_version(
                conn, um, edited_by=requester, change_note=body.rationale or "Agent candidate update"
            )
            add_memory_evidence(
                conn,
                memory_id=memory_id,
                kind="quote" if body_is_verbatim else "agent_note",
                space_id=space["space_id"],
                message_id=verified_msg["message_id"] if verified_msg else body.source_message_id,
                task_id=task["task_id"],
                speaker_id=requester if verified_msg else None,
                quote=matched_verbatim if verified_msg else "",
                label_ids=new_labels,
            )
            out = {
                "memory_id": um["memory_id"],
                "version": um["version"],
                "authority": um["authority"],
                "status": um["status"],
                "quote_verified": verified_msg is not None,
            }
            _finish_tool_call(conn, task_id, body.call_id, out)
            return out

    @router.post("/v1/tasks/{task_id}/memories/{memory_id}/request-removal")
    def task_memory_request_removal(
        task_id: str, memory_id: str, body: AgentRemoveRequestIn, _=_AgentsOrCoreCaller
    ) -> dict[str, Any]:
        """Idempotent agent tool `memory__request_removal` (Locked Decision #3, M10 lock + claim-first)."""
        with db.tx() as conn:
            task, space, _info = _active_task_for_context(conn, task_id)
            _check_memory_task_policy(conn, task, space, "memory.request_removal")
            claimed, cached = _claim_tool_call(
                conn, task_id, task["root_task_id"], body.call_id, "memory.request_removal"
            )
            if not claimed:
                return cached or {}
            res = create_agent_removal_request(
                conn, task=task, space=space, memory_id=memory_id, rationale=body.rationale
            )
            out = (
                {"removed_directly": True, "memory_id": memory_id, "status": "removed"}
                if res["removed_directly"]
                else {
                    "removed_directly": False,
                    "request_id": res["request"]["request_id"],
                    "status": res["request"]["status"],
                    "untrusted_source": bool(res["request"].get("untrusted_source", False)),
                    "message": "Removal request queued in user Inbox; memory stays active until approved.",
                }
            )
            _finish_tool_call(conn, task_id, body.call_id, out)
            return out
