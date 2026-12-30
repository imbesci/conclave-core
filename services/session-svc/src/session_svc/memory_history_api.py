"""Pinned room context (labeled memory) and IFC-safe multi-turn conversation history."""

from __future__ import annotations

import json
import re
from typing import Any

from conclave_db import Database
from conclave_labels import Label, label_set_readable
from conclave_policy import intern_label, viewer_permitted
from conclave_service import EdgeOrCoreCaller, new_id, require_caller_roles
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from .compliance import expire_wall_crossings
from .config_api import check_tool_policy_allowed
from .content_guard import classify_and_check_room_content, space_admission_labels
from .epochs import epoch_info
from .helpers import (
    _AgentsOrCoreCaller,
    _context_label_set,
    _principal,
    _space,
    _task,
    rooms_behind,
    task_has_untrusted_reads,
)
from .house_calculators import text_with_notes
from .live import hub
from .permissions import can
from .questions import question_turn
from .room_files import log_reads
from .uploads import _room_file_min_epoch
from .viewer_access import message_visible_in_scope, room_scope, thread_root_visible


class MemoryIn(BaseModel):
    task_id: str | None = None
    source_message_id: str | None = None
    label_ids: list[int] = Field(default_factory=list)
    title: str = Field(default="", max_length=160)
    body: str = Field(default="", max_length=4000)
    created_by: str = Field(min_length=1, max_length=120)
    pinned: bool = True


_MemoryWriteCaller = require_caller_roles(
    "edge:conclave-edge-api", "core:conclave-core", "agents:conclave-agents-worker", "agents:conclave-agents-api"
)


def _clean_memory_title(raw: str) -> str:
    cleaned = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", "", raw or "")
    cleaned = re.sub(r"[\r\n\t]+", " ", cleaned)
    return re.sub(r" {2,}", " ", cleaned).strip()[:160]


def _record_memory_taint(conn, task: dict, mem_row: dict) -> None:
    from conclave_labels import Label

    lids = list(mem_row["label_ids"] or [])
    if not lids:
        lids = [int(intern_label(conn, Label.of([], [])))]
    ev = {
        "kind": "passage",
        "title": mem_row["title"] or "Pinned room context",
        "text": mem_row["body"][:2000],
        "created_by": mem_row["created_by_name"],
        "untrusted": bool(mem_row.get("untrusted", False)),
    }
    for idx, lid in enumerate(lids):
        exists = conn.execute(
            """
            select 1 from read_log
            where task_id = %s and label_id = %s and server = 'memory' and object_ref = %s
            limit 1
            """,
            (task["task_id"], int(lid), mem_row["memory_id"]),
        ).fetchone()
        if not exists:
            conn.execute(
                """
                insert into read_log (task_id, root_task_id, label_id, server, object_ref, evidence)
                values (%s, %s, %s, 'memory', %s, %s)
                """,
                (
                    task["task_id"],
                    task["root_task_id"],
                    int(lid),
                    mem_row["memory_id"],
                    json.dumps(ev) if idx == 0 else "{}",
                ),
            )


def _record_history_taint(
    conn,
    task: dict,
    msg_row: dict,
    *,
    untrusted: bool,
    extra_label_ids: list[int] | None = None,
) -> None:
    """Stamp every label (and untrusted integrity flag) from a prior chat turn into read_log for IFC soundness."""
    lids = sorted({int(x) for x in (msg_row.get("label_ids") or [])} | {int(x) for x in (extra_label_ids or [])})
    if not lids and not untrusted:
        return
    if not lids:
        lids = [int(intern_label(conn, Label.of([], [])))]
    ev = {
        "kind": "history",
        "message_id": msg_row["message_id"],
        "untrusted": bool(untrusted),
    }
    for idx, lid in enumerate(lids):
        exists = conn.execute(
            """
            select 1 from read_log
            where task_id = %s and label_id = %s and server = 'history' and object_ref = %s
            limit 1
            """,
            (task["task_id"], lid, msg_row["message_id"]),
        ).fetchone()
        if not exists:
            conn.execute(
                """
                insert into read_log (task_id, root_task_id, label_id, server, object_ref, evidence)
                values (%s, %s, %s, 'history', %s, %s)
                """,
                (
                    task["task_id"],
                    task["root_task_id"],
                    lid,
                    msg_row["message_id"],
                    json.dumps(ev) if idx == 0 else "{}",
                ),
            )


def _active_task_for_context(conn, task_id: str) -> tuple[dict, dict, dict | None]:
    task = conn.execute("select * from task where task_id = %s", (task_id,)).fetchone()
    if not task:
        raise HTTPException(404, "unknown task")
    if expire_wall_crossings(conn, space_id=task["space_id"]):
        task = conn.execute("select * from task where task_id = %s", (task_id,)).fetchone()
    space = _space(conn, task["space_id"], for_update=False)
    info = epoch_info(conn, space["space_id"], task["epoch"])
    if (
        task["status"] != "running"
        or task["epoch"] != space["current_epoch"]
        or (info and info["end_reason"] == "revocation")
    ):
        raise HTTPException(409, "task is no longer active in the current epoch")
    return task, space, info


def build_memory_history_router(db: Database) -> APIRouter:
    router = APIRouter()

    @router.post("/v1/spaces/{space_id}/memories")
    def create_memory(space_id: str, body: MemoryIn, _=_MemoryWriteCaller) -> dict:
        with db.tx() as conn:
            expire_wall_crossings(conn, space_id=space_id)
            space = _space(conn, space_id, for_update=False)
            creator = _principal(conn, body.created_by)
            if not creator.get("active", True):
                raise HTTPException(403, "account is inactive")
            from .features import is_feature_enabled

            if not is_feature_enabled(conn, "memory", body.created_by, space_id=space_id):
                raise HTTPException(403, "Memory is disabled by feature flag policy.")
            mem = conn.execute(
                "select joined_epoch from space_member where space_id = %s and principal_id = %s",
                (space_id, body.created_by),
            ).fetchone()
            if not mem and not creator.get("is_service"):
                raise HTTPException(403, "not a member")
            mine = viewer_permitted(conn, body.created_by)
            labels = list(body.label_ids)
            task_id = body.task_id
            source_msg_id = body.source_message_id
            text_body = body.body.strip()
            title = _clean_memory_title(body.title)
            pin_untrusted = False
            pin_truncated = False

            if source_msg_id:
                src_msg = conn.execute(
                    "select * from message where message_id = %s and space_id = %s",
                    (source_msg_id, space_id),
                ).fetchone()
                min_ep = int(mem["joined_epoch"]) if (mem and space["kind"] == "private") else 0
                if not message_visible_in_scope(conn, space, min_ep, set(mine), src_msg):
                    raise HTTPException(404, "unknown message")
                src_body = src_msg.get("body") or {}
                # M12: Do not allow pinning compliance-released no-reshare messages (their empty labels would strip the restriction).
                if src_body.get("released") or src_body.get("no_reshare"):
                    raise HTTPException(
                        403,
                        "Compliance-released items marked no-reshare cannot be pinned into room context.",
                    )
                # M13: Always copy canonical body & task_id from source message so pin authorship cannot be spoofed.
                if task_id and src_msg.get("task_id") and task_id != src_msg["task_id"]:
                    raise HTTPException(400, "task_id does not match source_message_id")
                from .viewer_access import effective_thread_visibility

                epoch, labels, _rid = effective_thread_visibility(
                    conn, space, epoch=int(src_msg["epoch"]), label_ids=labels, source_message=src_msg
                )
                task_id = src_msg.get("task_id")
                raw_text = text_with_notes(src_body).strip()
                # Pass2-#15: Explicitly mark when a long answer was truncated at the 4,000-char memory cap.
                pin_truncated = len(raw_text) > 4000
                text_body = raw_text[:4000]
                if not title:
                    said = str(src_body.get("text") or "").strip()
                    first_line = (said.splitlines()[0] if said else "Pinned answer").lstrip("#*•- ").strip()
                    title = _clean_memory_title(first_line)[:90] or "Pinned insight"
                # Pass2-#11: Preserve untrusted data taint when pinning an agent answer or tainted task output!
                if task_id:
                    st = conn.execute("select root_task_id from task where task_id = %s", (task_id,)).fetchone()
                    if st:
                        pin_untrusted = task_has_untrusted_reads(conn, st["root_task_id"], exempt_history=True)
                elif src_msg["kind"] == "agent":
                    pin_untrusted = True
            elif task_id:
                task = _task(conn, task_id)
                if task["space_id"] != space_id:
                    raise HTTPException(403, "task does not belong to this space")
                min_ep = int(mem["joined_epoch"]) if (mem and space["kind"] == "private") else 0
                if (mem and task["epoch"] < min_ep) or (
                    mem and not thread_root_visible(conn, space, min_ep, set(mine), task.get("thread_root_id"))
                ):
                    raise HTTPException(404, "unknown task")
                from .viewer_access import effective_thread_visibility

                prompt_lids: set[int] = set()
                for pm in conn.execute(
                    "select label_ids from message where task_id = %s and kind = 'task'",
                    (task["root_task_id"],),
                ).fetchall():
                    prompt_lids |= {int(x) for x in (pm.get("label_ids") or [])}
                epoch, labels, _rid = effective_thread_visibility(
                    conn,
                    space,
                    epoch=int(task["epoch"]),
                    label_ids=set(labels) | set(_context_label_set(conn, task)) | prompt_lids,
                    task=task,
                )
                pin_untrusted = task_has_untrusted_reads(conn, task["root_task_id"], exempt_history=True)
            else:
                epoch = int(space["current_epoch"])

            # Always attach declared admission labels (division spaces and deal-bound private rooms)
            # and classify memory title/body against group DLP rules (for both manual AND agent/pinned memories — P1-C3).
            labels = classify_and_check_room_content(
                conn,
                space=space,
                actor=None if creator.get("is_service") else body.created_by,
                texts=[title, text_body],
                existing_label_ids=labels,
                epoch=epoch,
                enforce_actor=not creator.get("is_service"),
                enforce_epoch=True,
                enforce_epoch_on_existing=False,
                include_space_admission=True,
            )

            if not text_body:
                raise HTTPException(400, "memory body cannot be empty")
            from .memory_engine import _record_version, add_memory_evidence, assert_no_secrets

            assert_no_secrets(title, text_body)
            if labels and not label_set_readable(labels, mine):
                raise HTTPException(403, "creator lacks required label entitlements")
            ep = epoch_info(conn, space_id, epoch)
            if not ep or not label_set_readable(labels, set(ep["permitted_label_ids"])):
                raise HTTPException(403, "memory labels exceed epoch scope")
            # Also verify the space's CURRENT epoch permits the labels if pinning a message from an earlier non-revoked epoch.
            cur_ep = epoch_info(conn, space_id, int(space["current_epoch"]))
            if cur_ep and not label_set_readable(labels, set(cur_ep["permitted_label_ids"])):
                raise HTTPException(403, "memory labels exceed current room scope")

            memory_id = new_id("mem")
            conn.execute("select set_config('conclave.actor', %s, true)", (body.created_by,))
            row = conn.execute(
                """
                insert into memory (
                  memory_id, space_id, epoch, task_id, source_message_id, label_ids,
                  title, body, created_by, pinned, untrusted, truncated,
                  scope, kind, authority, status, origin, updated_by
                )
                values (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, 'space', 'reference', 'data', 'active', 'human', %s)
                returning *
                """,
                (
                    memory_id,
                    space_id,
                    epoch,
                    task_id,
                    source_msg_id,
                    labels,
                    title,
                    text_body,
                    body.created_by,
                    body.pinned,
                    pin_untrusted,
                    pin_truncated,
                    body.created_by,
                ),
            ).fetchone()
            _record_version(conn, dict(row), edited_by=body.created_by, change_note="Pinned to room")
            add_memory_evidence(
                conn,
                memory_id=memory_id,
                kind="pin",
                space_id=space_id,
                message_id=source_msg_id,
                task_id=task_id,
                speaker_id=body.created_by,
                quote=text_body[:400],
                label_ids=labels,
            )
            hub.publish_space_event(
                space_id, "memory", epoch=epoch, vis_epoch=epoch, vis_labels=labels, conn=conn
            )
        out = {k: v for k, v in dict(row).items() if k != "tsv"}
        return {**out, "created_by_name": creator["display_name"]}


    @router.get("/v1/spaces/{space_id}/memories")
    def list_memories(
        space_id: str, viewer: str | None = None, epoch: int | None = None, limit: int = 50, _=EdgeOrCoreCaller
    ) -> list[dict]:
        """Return only space memories whose label set is readable by the epoch (and active viewer if provided)."""
        with db.tx() as conn:
            if viewer:
                space, min_epoch, mine = room_scope(
                    conn, space_id, viewer, not_member_status=403, not_member_detail="not a member"
                )
                from .features import is_feature_enabled

                if not is_feature_enabled(conn, "memory", viewer, space_id=space_id):
                    raise HTTPException(403, "Memory is disabled by feature flag policy.")
            else:
                expire_wall_crossings(conn, space_id=space_id)
                space = _space(conn, space_id, for_update=False)
                min_epoch = 0
                mine = None
            ep = epoch_info(conn, space_id, epoch if epoch is not None else space["current_epoch"])
            if not ep:
                raise HTTPException(404, "unknown epoch")
            permitted = set(ep["permitted_label_ids"])
            if mine is not None:
                permitted &= mine
            agent_min_epoch = _room_file_min_epoch(conn, space)
            # Filter label_ids in SQL BEFORE applying LIMIT so restricted rows never starve readable results.
            rows = conn.execute(
                """
                select m.*, coalesce(p.display_name, m.created_by) as created_by_name
                from memory m
                left join principal p on p.principal_id = m.created_by
                where m.space_id = %s
                  and m.scope = 'space'
                  and m.status = 'active'
                  and m.epoch >= %s
                  and m.label_ids <@ %s::int[]
                order by m.created_at desc
                limit %s
                """,
                (space_id, min_epoch, sorted(permitted), max(1, min(limit, 200))),
            ).fetchall()
            return [
                {
                    **{k: v for k, v in dict(r).items() if k != "tsv"},
                    "agent_visible": (space["kind"] != "private" or int(r["epoch"]) >= agent_min_epoch),
                }
                for r in rows
                if label_set_readable(r["label_ids"], permitted)
            ]


    @router.delete("/v1/spaces/{space_id}/memories/{memory_id}")
    def delete_memory(space_id: str, memory_id: str, actor: str, _=EdgeOrCoreCaller) -> dict:
        with db.tx() as conn:
            space, min_epoch, mine = room_scope(
                conn, space_id, actor, not_member_status=404, not_member_detail="unknown memory"
            )
            from .features import is_feature_enabled

            if not is_feature_enabled(conn, "memory", actor, space_id=space_id):
                raise HTTPException(403, "Memory is disabled by feature flag policy.")
            row = conn.execute(
                "select * from memory where memory_id = %s and space_id = %s and scope = 'space' and status = 'active'",
                (memory_id, space_id),
            ).fetchone()
            if not row or row["epoch"] < min_epoch or not label_set_readable(row["label_ids"], mine):
                raise HTTPException(404, "unknown memory")
            if space["kind"] == "division":
                div_id = space.get("division_id")
                can_unpin = (
                    row["created_by"] == actor
                    or can(conn, actor, "content.moderate", div_id)
                )
                if not can_unpin:
                    raise HTTPException(403, "only the author or a division admin can unpin this item")
            elif space["kind"] == "private" and row["created_by"] != actor:
                raise HTTPException(403, "only the author of this pin can unpin it in a private room")
            conn.execute("select set_config('conclave.actor', %s, true)", (actor,))
            conn.execute("delete from memory where memory_id = %s", (memory_id,))
            hub.publish_space_event(
                space_id,
                "memory",
                epoch=int(row["epoch"]),
                vis_epoch=int(row["epoch"]),
                vis_labels=list(row["label_ids"] or []),
                conn=conn,
            )
        return {"deleted": True, "memory_id": memory_id}

    @router.get("/v1/tasks/{task_id}/memories")
    def list_task_memories(task_id: str, limit: int = 10, _=_AgentsOrCoreCaller) -> dict:
        """Return pinned room memories safe for an active task's current epoch, tainting ONLY those returned."""
        cap = max(1, min(limit, 15))
        with db.tx() as conn:
            task, space, info = _active_task_for_context(conn, task_id)
            is_chat = (task.get("purpose") or "chat") == "chat"
            # Chat tasks read pinned room context unless disabled by policy; background runs (purpose != "chat")
            # only receive memories when `memory.read` is explicitly in their scope (H4).
            if check_tool_policy_allowed(conn, task, space, "memory.read", check_scope=not is_chat, enforce_promoted_approval=False) is not None:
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
        from .memory_engine import eligible_memories_for_context, record_memory_read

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

    @router.get("/v1/tasks/{task_id}/history")
    def list_task_history(task_id: str, limit: int = 24, _=_AgentsOrCoreCaller) -> dict:
        """Return recent conversation turns for multi-turn chat, propagating IFC labels and FIDES taint.

        Phase 0 guarantees:
        - Includes persisted mid-run ``steer`` messages alongside ``chat``, ``task``, ``agent``, and ``question``.
        - Reserves a protected character budget for the requester's own non-bridged turns so verbose assistant
          replies cannot evict corrections.
        - Carries personal-session history across non-revocation epoch rotations (still enforcing current labels).
        - Marks verified non-bridged requester turns with ``trusted_requester: True``.
        """
        cap = max(1, min(limit, 32))
        max_turn_chars = 2_400
        max_requester_chars = 6_000
        max_other_chars = 8_000
        with db.tx() as conn:
            task, space, info = _active_task_for_context(conn, task_id)
            # Background runs (grids, monitors, verification, playbooks, scheduled briefs) get only their prompt
            # and scoped tools, never arbitrary room chat history (H4).
            if (task.get("purpose") or "chat") != "chat":
                return {"turns": [], "truncated": False}
            if str(task.get("requested_by") or "").startswith("svc:"):
                return {"turns": [], "truncated": False}
            if conn.execute(
                "select 1 from playbook_run where task_id in (%s, %s) limit 1",
                (task["task_id"], task["root_task_id"]),
            ).fetchone():
                return {"turns": [], "truncated": False}
            # LOW: Respect platform/connector kill-switches on history reads (`history.read` / `history.*`).
            if check_tool_policy_allowed(conn, task, space, "history.read", check_scope=False, enforce_promoted_approval=False) is not None:
                return {"turns": [], "truncated": False}

            permitted = set(info["permitted_label_ids"]) if info else set()
            # HIGH-2: Division spaces and deal-bound private rooms carry their declared admission label.
            div_labels = space_admission_labels(conn, space)
            if div_labels:
                # HIGH-5: Interning may have just extended this epoch; re-read permitted labels before checking.
                # In strict-mode multi-alternative division spaces, the disjunctive admission label is not permitted
                # by the epoch intersection, so fail closed with empty history instead of tainting a doomed delivery.
                info = epoch_info(conn, space["space_id"], task["epoch"])
                permitted = set(info["permitted_label_ids"]) if info else set()
                if not label_set_readable(div_labels, permitted):
                    return {"turns": [], "truncated": False}

            # In personal spaces, carry conversation history across non-revocation epoch rotations
            # (labels are still strictly filtered by `permitted`). Shared rooms preserve exact epoch isolation.
            if space["kind"] == "personal":
                rev_row = conn.execute(
                    """select max(epoch) as rev_ep from epoch
                       where space_id = %s and epoch < %s and end_reason = 'revocation'""",
                    (space["space_id"], int(task["epoch"])),
                ).fetchone()
                min_hist_epoch = (int(rev_row["rev_ep"]) + 1) if (rev_row and rev_row["rev_ep"] is not None) else 1
                epoch_clause = "m.epoch >= %s and m.epoch <= %s"
                epoch_params: tuple[Any, ...] = (min_hist_epoch, int(task["epoch"]))
            else:
                min_hist_epoch = int(task["epoch"])
                epoch_clause = "m.epoch = %s"
                epoch_params = (int(task["epoch"]),)

            thread_root = task.get("thread_root_id")
            earlier_hidden = False
            if thread_root:
                root_meta = conn.execute(
                    f"""
                    select message_id, created_at, label_ids
                    from message m
                    where m.message_id = %s
                      and m.space_id = %s
                      and {epoch_clause}
                      and m.created_at <= %s
                    """,
                    (thread_root, space["space_id"], *epoch_params, task["created_at"]),
                ).fetchone()
                if root_meta is None:
                    # Strictly boolean: tell the agent earlier thread messages exist that it cannot read,
                    # without revealing who joined, when, how many messages, or what they are about.
                    hidden_row = conn.execute(
                        """
                        select exists (
                          select 1
                          from message
                          where space_id = %s
                            and (message_id = %s or thread_root_id = %s)
                            and created_at <= %s
                            and epoch < %s
                        ) as hidden
                        """,
                        (space["space_id"], thread_root, thread_root, task["created_at"], min_hist_epoch),
                    ).fetchone()
                    earlier_hidden = bool(hidden_row and hidden_row["hidden"])
                elif not label_set_readable(root_meta["label_ids"], permitted):
                    earlier_hidden = True
                if root_meta:
                    # Include thread replies AND prior top-level session turns up to (and including) the root message,
                    # excluding any main-feed turns posted after the root message. Prioritize thread replies first,
                    # then the root message and earlier session turns so `chosen.reverse()` yields chronological order.
                    rows = conn.execute(
                        f"""
                        select m.message_id, m.kind, m.author, m.body, m.label_ids, m.task_id, m.created_at,
                               coalesce(p.display_name, m.author) as author_name,
                               ht.status as msg_task_status
                        from message m
                        left join principal p on p.principal_id = m.author
                        left join task ht on ht.task_id = m.task_id
                        where m.space_id = %s
                          and {epoch_clause}
                          and m.kind in ('chat', 'task', 'agent', 'question', 'steer')
                          and (
                            m.thread_root_id = %s
                            or (
                              m.thread_root_id is null
                              and (
                                m.created_at < %s
                                or (m.created_at = %s and m.message_id <= %s)
                              )
                            )
                          )
                          and coalesce(m.task_id, '') not in (%s, %s)
                          and m.created_at <= %s
                        order by coalesce(m.thread_root_id = %s, false) desc, m.created_at desc, m.message_id desc
                        limit 96
                        """,
                        (
                            space["space_id"],
                            *epoch_params,
                            thread_root,
                            root_meta["created_at"],
                            root_meta["created_at"],
                            root_meta["message_id"],
                            task["task_id"],
                            task["root_task_id"],
                            task["created_at"],
                            thread_root,
                        ),
                    ).fetchall()
                else:
                    rows = conn.execute(
                        f"""
                        select m.message_id, m.kind, m.author, m.body, m.label_ids, m.task_id, m.created_at,
                               coalesce(p.display_name, m.author) as author_name,
                               ht.status as msg_task_status
                        from message m
                        left join principal p on p.principal_id = m.author
                        left join task ht on ht.task_id = m.task_id
                        where m.space_id = %s
                          and {epoch_clause}
                          and m.kind in ('chat', 'task', 'agent', 'question', 'steer')
                          and (m.message_id = %s or m.thread_root_id = %s)
                          and coalesce(m.task_id, '') not in (%s, %s)
                          and m.created_at <= %s
                        order by m.created_at desc
                        limit 80
                        """,
                        (
                            space["space_id"],
                            *epoch_params,
                            thread_root,
                            thread_root,
                            task["task_id"],
                            task["root_task_id"],
                            task["created_at"],
                        ),
                    ).fetchall()
            else:
                rows = conn.execute(
                    f"""
                    select m.message_id, m.kind, m.author, m.body, m.label_ids, m.task_id, m.created_at,
                           coalesce(p.display_name, m.author) as author_name,
                           ht.status as msg_task_status
                    from message m
                    left join principal p on p.principal_id = m.author
                    left join task ht on ht.task_id = m.task_id
                    where m.space_id = %s
                      and {epoch_clause}
                      and m.kind in ('chat', 'task', 'agent', 'question', 'steer')
                      and m.thread_root_id is null
                      and coalesce(m.task_id, '') not in (%s, %s)
                      and m.created_at <= %s
                    order by m.created_at desc
                    limit 80
                    """,
                    (
                        space["space_id"],
                        *epoch_params,
                        task["task_id"],
                        task["root_task_id"],
                        task["created_at"],
                    ),
                ).fetchall()

            scenario_att_ids = {
                str(att["artifact_id"])
                for r in rows
                if r["kind"] == "chat" and isinstance(r.get("body"), dict)
                for att in (r["body"].get("attachments") or [])
                if isinstance(att, dict) and att.get("kind") == "scenario" and att.get("artifact_id")
            }
            removed_scenario_ids: set[str] = (
                {
                    row["artifact_id"]
                    for row in conn.execute(
                        "select artifact_id from artifact where space_id = %s and artifact_id = any(%s) and deleted_at is not null",
                        (space["space_id"], sorted(scenario_att_ids)),
                    ).fetchall()
                }
                if scenario_att_ids
                else set()
            )

            def _extract_turn(r: dict) -> str | None:
                if not label_set_readable(r["label_ids"], permitted):
                    return None
                body = r["body"] if isinstance(r["body"], dict) else {}
                # HIGH-1: Never pull compliance-released or no_reshare messages into history (prevents re-share/pin laundering).
                if body.get("released") or body.get("no_reshare"):
                    return None
                # LOW: Skip failed assistant fallback notices so error boilerplate isn't replayed as chat history.
                if r["kind"] == "agent" and r.get("msg_task_status") == "failed":
                    return None
                # L5: Omit auto-posted calculator card messages whose linked calculator has been removed from the room.
                if r["kind"] == "chat":
                    if body.get("removed_scenario_card"):
                        return None
                    if removed_scenario_ids:
                        atts = [a for a in (body.get("attachments") or []) if isinstance(a, dict)]
                        if atts and all(
                            a.get("kind") == "scenario" and str(a.get("artifact_id") or "") in removed_scenario_ids
                            for a in atts
                        ):
                            return None
                if r["kind"] == "task":
                    raw_text = str(body.get("prompt") or "").strip()
                elif r["kind"] == "question":
                    raw_text = question_turn(body)
                elif r["kind"] == "steer":
                    raw_text = str(body.get("text") or "").strip()
                else:
                    raw_text = text_with_notes(body).strip()
                return raw_text or None

            def _is_trusted_requester_turn(r: dict) -> bool:
                body = r["body"] if isinstance(r["body"], dict) else {}
                if body.get("via_bridge") or body.get("shared_from") or body.get("untrusted") or body.get("by_agent"):
                    return False
                if r["author"] != task["requested_by"]:
                    return False
                if r["kind"] in ("task", "steer"):
                    return True
                return r["kind"] == "chat" and space["kind"] == "personal"

            # Select the most recent permitted turns within separate protected requester vs other character budgets
            # so verbose assistant outputs never evict a user's earlier correction.
            chosen: list[tuple[dict, str]] = []
            requester_chars = 0
            other_chars = 0
            truncated = False
            for r in rows:
                raw_text = _extract_turn(r)
                if not raw_text:
                    continue
                if len(chosen) >= cap:
                    truncated = True
                    break
                clipped = raw_text[:max_turn_chars] + ("…" if len(raw_text) > max_turn_chars else "")
                if _is_trusted_requester_turn(r):
                    if requester_chars + len(clipped) > max_requester_chars and any(_is_trusted_requester_turn(x) for x, _ in chosen):
                        truncated = True
                        continue
                    requester_chars += len(clipped)
                else:
                    if other_chars + len(clipped) > max_other_chars and chosen:
                        truncated = True
                        continue
                    other_chars += len(clipped)
                chosen.append((r, clipped))

            # LOW: Preserve the thread root topic on long threads (> cap replies) so context isn't lost.
            if thread_root and not any(r["message_id"] == thread_root for r, _ in chosen):
                root_row = conn.execute(
                    f"""
                    select m.message_id, m.kind, m.author, m.body, m.label_ids, m.task_id, m.created_at,
                           coalesce(p.display_name, m.author) as author_name,
                           ht.status as msg_task_status
                    from message m
                    left join principal p on p.principal_id = m.author
                    left join task ht on ht.task_id = m.task_id
                    where m.message_id = %s
                      and m.space_id = %s
                      and {epoch_clause}
                      and m.kind in ('chat', 'task', 'agent', 'question', 'steer')
                      and m.created_at <= %s
                    """,
                    (thread_root, space["space_id"], *epoch_params, task["created_at"]),
                ).fetchone()
                if root_row:
                    root_text = _extract_turn(root_row)
                    if root_text:
                        root_clipped = root_text[:1200] + ("…" if len(root_text) > 1200 else "")
                        chosen.append((root_row, root_clipped))

            chosen.reverse()
            # The rules of a room go with what came out of it. Noted now, since these messages may be deleted later.
            rooms = set(rooms_behind(conn, things=[r["message_id"] for r, _ in chosen])) - {space["space_id"]}
            log_reads(conn, task, "history", [(f"room:{x}", [], {"kind": "history", "from_space": x}) for x in sorted(rooms)])
            turns: list[dict[str, Any]] = []
            for r, clipped in chosen:
                body = r["body"] if isinstance(r["body"], dict) else {}
                is_untrusted = False
                # MEDIUM-1: Bridged messages, messages written by other room members, and taskless/shared agent messages
                # are treated as untrusted for FIDES approval-gate enforcement.
                if body.get("via_bridge"):
                    is_untrusted = True
                elif r["kind"] not in ("agent", "question"):
                    if r["author"] != task["requested_by"]:
                        is_untrusted = True
                else:
                    # A settled question also holds the words of whoever answered it.
                    answered_by = body.get("answered_by") if r["kind"] == "question" else None
                    from_another = bool(answered_by) and answered_by != task["requested_by"]
                    if body.get("untrusted") or body.get("shared_from") or not r.get("task_id") or from_another:
                        is_untrusted = True
                    else:
                        ht_row = conn.execute(
                            "select root_task_id from task where task_id = %s",
                            (r["task_id"],),
                        ).fetchone()
                        is_untrusted = bool(
                            ht_row and task_has_untrusted_reads(conn, ht_row["root_task_id"], exempt_history=True)
                        )
                _record_history_taint(conn, task, r, untrusted=is_untrusted, extra_label_ids=div_labels)
                trusted_req = _is_trusted_requester_turn(r)
                turns.append(
                    {
                        "message_id": r["message_id"],
                        "role": "assistant" if r["kind"] in ("agent", "question") else "user",
                        "author": r["author"],
                        "author_name": r["author_name"],
                        "text": clipped,
                        "created_at": r["created_at"],
                        **({"trusted_requester": True} if trusted_req else {}),
                        **({"is_steer": True} if r["kind"] == "steer" else {}),
                        # Said to the people in the room, not to the agent, which should know it but not answer it.
                        **({"to_people": True} if r["kind"] == "chat" and space["kind"] != "personal" else {}),
                    }
                )
            out: dict[str, Any] = {"turns": turns, "truncated": truncated}
            if earlier_hidden:
                out["earlier_messages_hidden"] = True
            return out

    return router
