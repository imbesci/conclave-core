"""Autonomous Memory HTTP API router: Governance Hub CRUD, Pre-Flight Inspector,
Post-Run Transparency, Runtime Agent Tools, Live Sharing, and Governed Publications."""

from __future__ import annotations

import json
from datetime import datetime
from typing import Any, Literal

from conclave_db import Database
from conclave_labels import label_set_readable
from conclave_policy import viewer_permitted
from conclave_service import EdgeOrCoreCaller, new_id
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from .compliance import expire_wall_crossings
from .config_common import check_tool_policy_allowed
from .content_guard import classify_and_check_room_content
from .epochs import epoch_info
from .features import is_feature_enabled
from .helpers import _AgentsOrCoreCaller, _principal, _space, act_as
from .live import hub
from .memory_embedder import embed_pending_memories, upsert_memory_embedding
from .memory_engine import (
    REPETITION_GRADUATION_SESSIONS,
    VALID_AUTHORITIES,
    VALID_KINDS,
    VALID_SCOPES,
    _record_version,
    add_memory_evidence,
    apply_memory_change_in_tx,
    assert_no_secrets,
    build_task_memory_context,
    can_decide_memory_change_stage,
    can_viewer_read_memory,
    cancel_memory_change_in_tx,
    clean_keywords,
    clean_memory_body,
    clean_memory_title,
    count_distinct_evidence_sessions,
    create_agent_removal_request,
    create_or_reinforce_autonomous_memory,
    create_publish_or_upgrade_request,
    decide_memory_change_in_tx,
    eligible_memories_for_context,
    expire_memory_change_in_tx,
    member_divisions,
    normalize_subject_key,
    notify_memory_change_stage,
    rank_memories_hybrid,
    record_memory_read,
)
from .memory_history_api import _active_task_for_context
from .notify import notify
from .permissions import can, permission_scopes
from .stage_approval import CancelRequestIn, NotifyReminderIn
from .viewer_access import require_active_principal, room_scope, visible_task

# ---------------------------------------------------------------- Request Schemas


class UserMemoryCreateIn(BaseModel):
    actor: str = Field(min_length=1, max_length=120)
    scope: Literal["personal", "session", "space", "division"] = "personal"
    space_id: str | None = Field(default=None, max_length=120)
    division_id: str | None = Field(default=None, max_length=120)
    thread_root_id: str | None = Field(default=None, max_length=120)
    kind: Literal["correction", "preference", "procedure", "decision", "fact", "reference"] = "preference"
    authority: Literal["directive", "data"] = "directive"
    title: str = Field(default="", max_length=160)
    body: str = Field(min_length=1, max_length=4000)
    subject_key: str = Field(default="", max_length=96)
    keywords: list[str] = Field(default_factory=list, max_length=16)
    shared_room_opt_in: bool = False
    pinned: bool = False
    valid_until: datetime | None = None


class UserMemoryPatchIn(BaseModel):
    actor: str = Field(min_length=1, max_length=120)
    title: str | None = Field(default=None, max_length=160)
    body: str | None = Field(default=None, min_length=1, max_length=4000)
    kind: Literal["correction", "preference", "procedure", "decision", "fact", "reference"] | None = None
    authority: Literal["directive", "data"] | None = None
    subject_key: str | None = Field(default=None, max_length=96)
    keywords: list[str] | None = Field(default=None, max_length=16)
    shared_room_opt_in: bool | None = None
    valid_until: datetime | None = None
    clear_valid_until: bool = False
    status: Literal["active", "candidate", "removed"] | None = None
    change_note: str = Field(default="", max_length=240)


class ActorActionIn(BaseModel):
    actor: str = Field(min_length=1, max_length=120)
    authority: Literal["directive", "data"] | None = None


class MemoryContextIn(BaseModel):
    prompt: str = Field(default="", max_length=20_000)


class MemorySearchIn(BaseModel):
    query: str = Field(default="", max_length=1000)
    scope: Literal["session", "personal", "shared", "space", "division"] | None = None
    kind: Literal["correction", "preference", "procedure", "decision", "fact", "reference"] | None = None
    limit: int = Field(default=8, ge=1, le=20)


class AgentRememberIn(BaseModel):
    call_id: str = Field(min_length=1, max_length=160)
    scope: Literal["session", "personal"] = "session"
    kind: Literal["correction", "preference", "procedure", "decision", "fact", "reference"] = "correction"
    title: str = Field(default="", max_length=160)
    body: str = Field(min_length=1, max_length=4000)
    subject_key: str = Field(default="", max_length=96)
    keywords: list[str] = Field(default_factory=list, max_length=16)
    quote: str = Field(default="", max_length=1000)
    source_message_id: str | None = Field(default=None, max_length=120)
    source_steer_id: str | None = Field(default=None, max_length=120)
    explicit_permanent: bool = False


class AgentUpdateIn(BaseModel):
    call_id: str = Field(min_length=1, max_length=160)
    title: str | None = Field(default=None, max_length=160)
    body: str = Field(min_length=1, max_length=4000)
    keywords: list[str] | None = Field(default=None, max_length=16)
    quote: str = Field(default="", max_length=1000)
    source_message_id: str | None = Field(default=None, max_length=120)
    rationale: str = Field(default="", max_length=240)


class AgentRemoveRequestIn(BaseModel):
    call_id: str = Field(min_length=1, max_length=160)
    rationale: str = Field(default="", max_length=500)


class ExtractedMemoryItem(BaseModel):
    scope: Literal["session", "personal"] = "session"
    kind: Literal["correction", "preference", "procedure", "decision", "fact", "reference"] = "correction"
    title: str = Field(default="", max_length=160)
    body: str = Field(min_length=1, max_length=4000)
    subject_key: str = Field(default="", max_length=96)
    keywords: list[str] = Field(default_factory=list, max_length=16)
    quote: str = Field(default="", max_length=1000)
    source_message_id: str | None = Field(default=None, max_length=120)
    source_steer_id: str | None = Field(default=None, max_length=120)
    explicit_permanent: bool = False


class ExtractMemoriesIn(BaseModel):
    items: list[ExtractedMemoryItem] = Field(default_factory=list, max_length=8)


class ShareCreateIn(BaseModel):
    actor: str = Field(min_length=1, max_length=120)
    recipient_ids: list[str] = Field(min_length=1, max_length=25)
    note: str = Field(default="", max_length=400)


class ShareRespondIn(BaseModel):
    actor: str = Field(min_length=1, max_length=120)
    action: Literal["accept", "reaccept", "decline", "mute"]


class PublishMemoryIn(BaseModel):
    actor: str = Field(min_length=1, max_length=120)
    request_kind: Literal["upgrade_room_directive", "publish_space", "publish_division"]
    target_space_id: str | None = Field(default=None, max_length=120)
    target_division_id: str | None = Field(default=None, max_length=120)
    target_authority: Literal["directive", "data"] = "data"
    rationale: str = Field(default="", max_length=500)


class DecideMemoryChangeIn(BaseModel):
    actor: str = Field(min_length=1, max_length=120)
    allow: bool
    reason: str = Field(default="", max_length=500)
    reviewed_sha256: str | None = Field(default=None, max_length=128)


class EmbeddingUpsertItem(BaseModel):
    memory_id: str = Field(min_length=1, max_length=120)
    model_id: str = Field(min_length=1, max_length=160)
    content_sha256: str = Field(min_length=1, max_length=128)
    vector: list[float] = Field(min_length=32, max_length=4096)


class EmbeddingBatchIn(BaseModel):
    items: list[EmbeddingUpsertItem] = Field(default_factory=list, max_length=64)
    run_backfill: bool = False


# ---------------------------------------------------------------- Helpers


def _can_edit_memory(conn, mem: dict[str, Any], actor: str) -> bool:
    scope = mem["scope"]
    if scope in ("personal", "session"):
        return mem.get("owner_id") == actor
    if scope == "space":
        sp = conn.execute("select kind, division_id, closed_by from space where space_id = %s", (mem["space_id"],)).fetchone()
        if not sp or sp.get("closed_by"):
            return False
        if mem["created_by"] == actor:
            return True
        return sp["kind"] == "division" and can(conn, actor, "content.moderate", sp.get("division_id"))
    if scope == "division":
        return can(conn, actor, "memory.manage", mem.get("division_id"))
    return False


def _enrich_memory_row(
    conn,
    row: dict[str, Any],
    viewer: str,
    *,
    distinct_sessions_map: dict[str, int] | None = None,
    evidence_count_map: dict[str, int] | None = None,
    pending_req_map: dict[str, str] | None = None,
) -> dict[str, Any]:
    mid = row["memory_id"]
    dist_sess = (
        distinct_sessions_map.get(mid, 0)
        if distinct_sessions_map is not None
        else count_distinct_evidence_sessions(conn, mid)
    )
    ev_cnt = evidence_count_map.get(mid, 0) if evidence_count_map is not None else 0
    out = {k: v for k, v in row.items() if k != "tsv"}
    out["distinct_sessions"] = dist_sess
    out["graduation_ready"] = bool(
        out.get("status") == "candidate" and dist_sess >= REPETITION_GRADUATION_SESSIONS
    )
    out["evidence_count"] = ev_cnt
    out["hit_count"] = int(out.get("hit_count") or 0)
    out["pending_request_id"] = pending_req_map.get(mid) if pending_req_map is not None else None
    out["can_edit"] = _can_edit_memory(conn, out, viewer)
    out["can_delete"] = out["can_edit"]
    return out


def _idempotent_tool_call(conn, task_id: str, call_id: str) -> dict[str, Any] | None:
    row = conn.execute(
        "select response from memory_tool_call where task_id = %s and call_id = %s",
        (task_id, call_id),
    ).fetchone()
    return dict(row["response"]) if row else None


def _save_tool_call(conn, task_id: str, call_id: str, tool: str, response: dict[str, Any]) -> None:
    conn.execute(
        """
        insert into memory_tool_call (task_id, call_id, tool, response)
        values (%s, %s, %s, %s::jsonb)
        on conflict (task_id, call_id) do nothing
        """,
        (task_id, call_id, tool, json.dumps(response, default=str)),
    )


def _check_memory_task_policy(conn, task: dict, space: dict, tool: str) -> None:
    is_chat = (task.get("purpose") or "chat") == "chat"
    blocked = check_tool_policy_allowed(conn, task, space, tool, check_scope=not is_chat)
    if blocked is not None:
        raise HTTPException(403, blocked)


def build_memory_router(db: Database) -> APIRouter:
    router = APIRouter()

    # ================================================================ 1. Governance Hub CRUD

    @router.get("/v1/memories")
    def list_governed_memories(
        viewer: str,
        scope: str | None = None,
        status: str | None = None,
        space_id: str | None = None,
        q: str | None = None,
        limit: int = 120,
        _=EdgeOrCoreCaller,
    ) -> dict[str, Any]:
        """List all memories visible to ``viewer`` across personal, shared, session, space, and division scopes."""
        cap = max(1, min(limit, 300))
        with db.tx() as conn:
            require_active_principal(conn, viewer)
            expire_wall_crossings(conn, principal_id=viewer)
            mine = set(viewer_permitted(conn, viewer))
            v_divs = member_divisions(conn, viewer)
            # Include divisions where viewer holds memory.manage even if not in group.
            managed_divs = permission_scopes(conn, viewer, "memory.manage")
            if "*" in managed_divs:
                all_divs = {r["division_id"] for r in conn.execute("select division_id from division").fetchall()}
                v_divs |= all_divs
            else:
                v_divs |= managed_divs

            memberships = {
                r["space_id"]: (r["kind"], int(r["joined_epoch"]), r["name"])
                for r in conn.execute(
                    """select sm.space_id, sm.joined_epoch, s.kind, s.name
                       from space_member sm join space s on s.space_id = sm.space_id
                       where sm.principal_id = %s""",
                    (viewer,),
                ).fetchall()
            }

            allowed_statuses = [status] if status else ["active", "candidate"]
            items: list[dict[str, Any]] = []
            seen_ids: set[str] = set()

            def _fetch(sql: str, params: tuple[Any, ...], eff_scope_override: str | None = None) -> None:
                rows = conn.execute(sql, params).fetchall()
                for r in rows:
                    rd = dict(r)
                    if rd["memory_id"] in seen_ids:
                        continue
                    if not label_set_readable(rd.get("label_ids") or [], mine):
                        continue
                    if eff_scope_override:
                        rd["effective_scope"] = eff_scope_override
                    else:
                        rd["effective_scope"] = rd["scope"]
                    if rd.get("space_id") and rd["space_id"] in memberships:
                        rd["space_name"] = memberships[rd["space_id"]][2]
                    items.append(rd)
                    seen_ids.add(rd["memory_id"])

            want_scope = scope.strip().lower() if scope else None

            if want_scope in (None, "personal"):
                _fetch(
                    """
                    select m.*, coalesce(p.display_name, m.created_by) as created_by_name,
                           coalesce(u.hit_count, 0) as hit_count, u.last_used_at
                    from memory m
                    left join principal p on p.principal_id = m.created_by
                    left join memory_usage u on u.memory_id = m.memory_id
                    where m.scope = 'personal' and m.owner_id = %s and m.status = any(%s)
                    order by m.updated_at desc limit %s
                    """,
                    (viewer, allowed_statuses, cap),
                )

            if want_scope in (None, "session"):
                if space_id:
                    _fetch(
                        """
                        select m.*, coalesce(p.display_name, m.created_by) as created_by_name,
                               coalesce(u.hit_count, 0) as hit_count, u.last_used_at
                        from memory m
                        left join principal p on p.principal_id = m.created_by
                        left join memory_usage u on u.memory_id = m.memory_id
                        where m.scope = 'session' and m.owner_id = %s and m.space_id = %s and m.status = any(%s)
                        order by m.updated_at desc limit %s
                        """,
                        (viewer, space_id, allowed_statuses, cap),
                    )
                else:
                    _fetch(
                        """
                        select m.*, coalesce(p.display_name, m.created_by) as created_by_name,
                               coalesce(u.hit_count, 0) as hit_count, u.last_used_at
                        from memory m
                        left join principal p on p.principal_id = m.created_by
                        left join memory_usage u on u.memory_id = m.memory_id
                        where m.scope = 'session' and m.owner_id = %s and m.status = any(%s)
                        order by m.updated_at desc limit %s
                        """,
                        (viewer, allowed_statuses, cap),
                    )

            if want_scope in (None, "space") and memberships:
                target_spaces = [space_id] if (space_id and space_id in memberships) else list(memberships.keys())
                if target_spaces:
                    rows = conn.execute(
                        """
                        select m.*, coalesce(p.display_name, m.created_by) as created_by_name,
                               coalesce(u.hit_count, 0) as hit_count, u.last_used_at
                        from memory m
                        left join principal p on p.principal_id = m.created_by
                        left join memory_usage u on u.memory_id = m.memory_id
                        where m.scope = 'space' and m.space_id = any(%s) and m.status = any(%s)
                        order by m.updated_at desc limit %s
                        """,
                        (target_spaces, allowed_statuses, cap),
                    ).fetchall()
                    for r in rows:
                        rd = dict(r)
                        sp_kind, joined_ep, sp_name = memberships[rd["space_id"]]
                        if sp_kind == "private" and int(rd.get("epoch") or 0) < joined_ep:
                            continue
                        if rd["memory_id"] in seen_ids or not label_set_readable(rd.get("label_ids") or [], mine):
                            continue
                        rd["effective_scope"] = "space"
                        rd["space_name"] = sp_name
                        items.append(rd)
                        seen_ids.add(rd["memory_id"])

            if want_scope in (None, "division") and v_divs:
                _fetch(
                    """
                    select m.*, d.display_name as division_name,
                           coalesce(p.display_name, m.created_by) as created_by_name,
                           coalesce(u.hit_count, 0) as hit_count, u.last_used_at
                    from memory m
                    left join division d on d.division_id = m.division_id
                    left join principal p on p.principal_id = m.created_by
                    left join memory_usage u on u.memory_id = m.memory_id
                    where m.scope = 'division' and m.division_id = any(%s) and m.status = any(%s)
                    order by m.updated_at desc limit %s
                    """,
                    (sorted(v_divs), allowed_statuses, cap),
                )

            if want_scope in (None, "shared"):
                sh_rows = conn.execute(
                    """
                    select m.*, sh.share_id, sh.status as share_status, sh.owner_id as share_owner_id,
                           sh.accepted_version, sh.accepted_sha256, sh.accepted_title, sh.accepted_body,
                           sh.accepted_authority, sh.note as share_note,
                           coalesce(p.display_name, sh.owner_id) as share_owner_name,
                           coalesce(p2.display_name, m.created_by) as created_by_name,
                           coalesce(u.hit_count, 0) as hit_count, u.last_used_at
                    from memory_share sh
                    join memory m on m.memory_id = sh.memory_id
                    left join principal p on p.principal_id = sh.owner_id
                    left join principal p2 on p2.principal_id = m.created_by
                    left join memory_usage u on u.memory_id = m.memory_id
                    where sh.recipient_id = %s
                      and sh.status in ('offered', 'accepted', 'muted')
                      and m.status = 'active'
                    order by sh.updated_at desc limit %s
                    """,
                    (viewer, cap),
                ).fetchall()
                for r in sh_rows:
                    rd = dict(r)
                    if not label_set_readable(rd.get("label_ids") or [], mine):
                        continue
                    rd["effective_scope"] = "shared"
                    rd["needs_reacceptance"] = bool(
                        rd["share_status"] == "accepted"
                        and rd.get("accepted_version") is not None
                        and int(rd["version"]) > int(rd["accepted_version"])
                    )
                    if rd["memory_id"] not in seen_ids:
                        items.append(rd)
                        seen_ids.add(rd["memory_id"])

            if q and q.strip():
                ranked = rank_memories_hybrid(conn, items, q.strip(), limit=cap, min_score=0.0)
                items = ranked
            else:
                items.sort(key=lambda m: (m.get("updated_at") or m.get("created_at")), reverse=True)
                items = items[:cap]

            mids = [m["memory_id"] for m in items]
            ev_map: dict[str, int] = {}
            sess_map: dict[str, int] = {}
            pending_map: dict[str, str] = {}
            if mids:
                for r in conn.execute(
                    """select memory_id, count(*)::int as cnt, count(distinct space_id)::int as sess
                       from memory_evidence where memory_id = any(%s) group by memory_id""",
                    (mids,),
                ).fetchall():
                    ev_map[r["memory_id"]] = int(r["cnt"])
                    sess_map[r["memory_id"]] = int(r["sess"])
                for r in conn.execute(
                    """select source_memory_id, request_id from memory_change_request
                       where source_memory_id = any(%s) and status = 'pending'""",
                    (mids,),
                ).fetchall():
                    pending_map[r["source_memory_id"]] = r["request_id"]

            enriched = [
                _enrich_memory_row(
                    conn, m, viewer, distinct_sessions_map=sess_map, evidence_count_map=ev_map, pending_req_map=pending_map
                )
                for m in items
            ]
            return {
                "memories": enriched,
                "autonomous_memory_enabled": is_feature_enabled(conn, "autonomous_memory", viewer),
            }

    @router.post("/v1/memories", status_code=201)
    def create_user_memory(body: UserMemoryCreateIn, _=EdgeOrCoreCaller) -> dict[str, Any]:
        """Human directly creates a personal, session, space, or division memory."""
        with db.tx() as conn:
            actor = require_active_principal(conn, body.actor)
            clean_title = clean_memory_title(body.title)
            clean_body = clean_memory_body(body.body)
            if not clean_body:
                raise HTTPException(400, "memory body cannot be empty")
            if not clean_title:
                clean_title = clean_memory_title(clean_body.splitlines()[0])[:90] or "Memory"
            assert_no_secrets(clean_title, clean_body)
            subj = normalize_subject_key(body.subject_key)
            kws = clean_keywords(body.keywords)

            scope = body.scope
            authority = body.authority
            space_id: str | None = None
            epoch_num: int | None = None
            owner_id: str | None = None
            division_id: str | None = None
            labels: list[int] = []
            shared_opt_in = False
            pinned = bool(body.pinned)

            if scope == "personal":
                owner_id = body.actor
                # Screen text against firm DLP rules (actor-checked, no space admission).
                labels = classify_and_check_room_content(
                    conn,
                    space={"space_id": f"personal_{body.actor}", "kind": "personal", "admission": []},
                    actor=body.actor,
                    texts=[clean_title, clean_body, *kws],
                    existing_label_ids=[],
                    epoch=0,
                    enforce_actor=True,
                    enforce_epoch=False,
                    enforce_epoch_on_existing=False,
                    include_space_admission=False,
                )
                if body.shared_room_opt_in:
                    if authority != "directive" or labels:
                        raise HTTPException(
                            400,
                            "Only unlabelled personal directives may opt into shared rooms.",
                        )
                    shared_opt_in = True
                pinned = False
            elif scope == "session":
                if not body.space_id:
                    raise HTTPException(400, "space_id is required for session memory")
                sp, _min_ep, _mine = room_scope(conn, body.space_id, body.actor, not_member_status=403)
                if sp.get("closed_by"):
                    raise HTTPException(409, "this room is closed")
                space_id = sp["space_id"]
                epoch_num = int(sp["current_epoch"])
                owner_id = body.actor
                labels = classify_and_check_room_content(
                    conn,
                    space=sp,
                    actor=body.actor,
                    texts=[clean_title, clean_body, *kws],
                    existing_label_ids=[],
                    epoch=epoch_num,
                    enforce_actor=True,
                    enforce_epoch=True,
                    enforce_epoch_on_existing=False,
                    include_space_admission=True,
                )
                pinned = False
            elif scope == "space":
                if not body.space_id:
                    raise HTTPException(400, "space_id is required for space memory")
                sp, _min_ep, _mine = room_scope(conn, body.space_id, body.actor, not_member_status=403)
                if sp.get("closed_by"):
                    raise HTTPException(409, "this room is closed")
                space_id = sp["space_id"]
                epoch_num = int(sp["current_epoch"])
                # Locked Decision #8: Multi-member shared rooms require 4-eyes confirmation for team directives;
                # plain room pins stay `data` on creation and can be upgraded via publish/upgrade request.
                if authority == "directive" and sp["kind"] != "personal":
                    peer_cnt = conn.execute(
                        """select count(*)::int as n from space_member sm
                           join principal p on p.principal_id = sm.principal_id
                           where sm.space_id = %s and p.active and not p.is_service and sm.principal_id <> %s""",
                        (space_id, body.actor),
                    ).fetchone()["n"]
                    if peer_cnt > 0:
                        raise HTTPException(
                            409,
                            "Creating a team-wide directive in a shared room requires a second member's confirmation. Save as a room note first, then request an upgrade to directive.",
                        )
                labels = classify_and_check_room_content(
                    conn,
                    space=sp,
                    actor=body.actor,
                    texts=[clean_title, clean_body, *kws],
                    existing_label_ids=[],
                    epoch=epoch_num,
                    enforce_actor=True,
                    enforce_epoch=True,
                    enforce_epoch_on_existing=False,
                    include_space_admission=True,
                )
                pinned = True
            elif scope == "division":
                if not body.division_id:
                    raise HTTPException(400, "division_id is required for division memory")
                div = conn.execute("select * from division where division_id = %s", (body.division_id,)).fetchone()
                if not div:
                    raise HTTPException(404, "unknown division")
                if not can(conn, body.actor, "memory.manage", body.division_id):
                    raise HTTPException(
                        403,
                        "Only division memory managers can create division memories directly; submit a division publication request instead.",
                    )
                dlp = classify_and_check_room_content(
                    conn,
                    space={"space_id": f"div_check_{body.division_id}", "kind": "division", "division_id": body.division_id, "admission": []},
                    actor=body.actor,
                    texts=[clean_title, clean_body, *kws],
                    existing_label_ids=[],
                    epoch=0,
                    enforce_actor=True,
                    enforce_epoch=False,
                    enforce_epoch_on_existing=False,
                    include_space_admission=False,
                )
                if dlp:
                    raise HTTPException(403, "Labelled/DLP-classified content cannot be saved as a division memory.")
                division_id = body.division_id
                pinned = False

            mid = new_id("mem")
            act_as(conn, body.actor)
            row = conn.execute(
                """
                insert into memory (
                  memory_id, space_id, epoch, label_ids, title, body, created_by, pinned, untrusted,
                  scope, owner_id, division_id, thread_root_id, kind, authority, status,
                  subject_key, keywords, version, shared_room_opt_in, origin, valid_until, updated_by
                )
                values (
                  %s, %s, %s, %s, %s, %s, %s, %s, false,
                  %s, %s, %s, %s, %s, %s, 'active',
                  %s, %s, 1, %s, 'human', %s, %s
                )
                returning *
                """,
                (
                    mid,
                    space_id,
                    epoch_num,
                    labels,
                    clean_title,
                    clean_body,
                    body.actor,
                    pinned,
                    scope,
                    owner_id,
                    division_id,
                    body.thread_root_id if scope == "session" else None,
                    body.kind,
                    authority,
                    subj,
                    kws,
                    shared_opt_in,
                    body.valid_until,
                    body.actor,
                ),
            ).fetchone()
            mem = dict(row)
            _record_version(conn, mem, edited_by=body.actor, change_note="Created")
            add_memory_evidence(
                conn,
                memory_id=mid,
                kind="edit",
                space_id=space_id,
                speaker_id=body.actor,
                quote=clean_body[:400],
                label_ids=labels,
            )
            if space_id:
                hub.publish_space_event(
                    space_id, "memory", epoch=int(epoch_num or 1), vis_epoch=int(epoch_num or 1), vis_labels=labels, conn=conn
                )
            return {**_enrich_memory_row(conn, mem, body.actor), "created_by_name": actor["display_name"]}

    @router.get("/v1/memories/{memory_id}")
    def get_memory_detail(memory_id: str, viewer: str, _=EdgeOrCoreCaller) -> dict[str, Any]:
        """Full memory record with provenance evidence ('Why Conclave saved this'), version history, shares, and usage."""
        with db.tx() as conn:
            require_active_principal(conn, viewer)
            expire_wall_crossings(conn, principal_id=viewer)
            row = conn.execute(
                """
                select m.*, coalesce(p.display_name, m.created_by) as created_by_name,
                       d.display_name as division_name, s.name as space_name,
                       coalesce(u.hit_count, 0) as hit_count, u.last_used_at
                from memory m
                left join principal p on p.principal_id = m.created_by
                left join division d on d.division_id = m.division_id
                left join space s on s.space_id = m.space_id
                left join memory_usage u on u.memory_id = m.memory_id
                where m.memory_id = %s
                """,
                (memory_id,),
            ).fetchone()
            if not row or not (
                can_viewer_read_memory(conn, dict(row), viewer)
                or (row["scope"] == "division" and can(conn, viewer, "memory.manage", division_id=row.get("division_id")))
            ):
                raise HTTPException(404, "unknown memory")
            mem = dict(row)
            evidence = [
                dict(e)
                for e in conn.execute(
                    """select e.*, s.name as space_name, coalesce(p.display_name, e.speaker_id) as speaker_name
                       from memory_evidence e
                       left join space s on s.space_id = e.space_id
                       left join principal p on p.principal_id = e.speaker_id
                       where e.memory_id = %s
                       order by e.created_at desc limit 50""",
                    (memory_id,),
                ).fetchall()
            ]
            versions = [
                dict(v)
                for v in conn.execute(
                    """select v.*, coalesce(p.display_name, v.edited_by) as edited_by_name
                       from memory_version v
                       left join principal p on p.principal_id = v.edited_by
                       where v.memory_id = %s
                       order by v.version desc limit 20""",
                    (memory_id,),
                ).fetchall()
            ]
            shares = []
            if mem.get("owner_id") == viewer:
                shares = [
                    dict(sh)
                    for sh in conn.execute(
                        """select sh.*, coalesce(p.display_name, sh.recipient_id) as recipient_name
                           from memory_share sh
                           left join principal p on p.principal_id = sh.recipient_id
                           where sh.memory_id = %s and sh.status <> 'revoked'
                           order by sh.updated_at desc""",
                        (memory_id,),
                    ).fetchall()
                ]
            pending_reqs = [
                dict(r)
                for r in conn.execute(
                    """select request_id, request_kind, status, target_scope, target_division_id, target_space_id,
                              untrusted_source, rationale, created_at
                       from memory_change_request
                       where source_memory_id = %s and status = 'pending'
                       order by created_at desc""",
                    (memory_id,),
                ).fetchall()
            ]
            out = _enrich_memory_row(conn, mem, viewer)
            out["evidence"] = evidence
            out["versions"] = versions
            out["shares"] = shares
            out["pending_requests"] = pending_reqs
            return out

    @router.patch("/v1/memories/{memory_id}")
    def patch_user_memory(memory_id: str, body: UserMemoryPatchIn, _=EdgeOrCoreCaller) -> dict[str, Any]:
        """Update a memory in place (with versioning, DLP, secret checks, and 4-eyes shared-room directive guard)."""
        with db.tx() as conn:
            require_active_principal(conn, body.actor)
            expire_wall_crossings(conn, principal_id=body.actor)
            row = conn.execute("select * from memory where memory_id = %s for update", (memory_id,)).fetchone()
            if not row or not (
                can_viewer_read_memory(conn, dict(row), body.actor)
                or (row["scope"] == "division" and can(conn, body.actor, "memory.manage", division_id=row.get("division_id")))
            ):
                raise HTTPException(404, "unknown memory")
            mem = dict(row)
            if not _can_edit_memory(conn, mem, body.actor):
                raise HTTPException(403, "not authorized to edit this memory")

            new_title = clean_memory_title(body.title) if body.title is not None else mem["title"]
            new_body = clean_memory_body(body.body) if body.body is not None else mem["body"]
            if not new_body:
                raise HTTPException(400, "memory body cannot be empty")
            assert_no_secrets(new_title, new_body)
            new_kind = body.kind or mem["kind"]
            new_authority = body.authority or mem["authority"]
            new_subj = normalize_subject_key(body.subject_key) if body.subject_key is not None else mem["subject_key"]
            new_kws = clean_keywords(body.keywords) if body.keywords is not None else list(mem.get("keywords") or [])
            new_status = body.status or mem["status"]
            new_opt_in = mem["shared_room_opt_in"] if body.shared_room_opt_in is None else bool(body.shared_room_opt_in)
            new_valid_until = None if body.clear_valid_until else (body.valid_until if body.valid_until is not None else mem.get("valid_until"))

            # Locked Decision #8: Upgrading a shared-room note to team-wide directive requires 4-eyes confirmation.
            if (
                mem["scope"] == "space"
                and new_authority == "directive"
                and mem["authority"] != "directive"
                and mem.get("space_id")
            ):
                sp = _space(conn, mem["space_id"], for_update=False)
                if sp["kind"] != "personal":
                    peer_cnt = conn.execute(
                        """select count(*)::int as n from space_member sm
                           join principal p on p.principal_id = sm.principal_id
                           where sm.space_id = %s and p.active and not p.is_service and sm.principal_id <> %s""",
                        (sp["space_id"], body.actor),
                    ).fetchone()["n"]
                    if peer_cnt > 0:
                        raise HTTPException(
                            409,
                            "Upgrading a shared-room note to a team-wide directive requires a second member's confirmation via /publish.",
                        )

            # Re-run DLP classification on edited text.
            new_labels = list(mem.get("label_ids") or [])
            if mem["scope"] == "division":
                dlp = classify_and_check_room_content(
                    conn,
                    space={"space_id": f"div_check_{mem['division_id']}", "kind": "division", "division_id": mem["division_id"], "admission": []},
                    actor=body.actor,
                    texts=[new_title, new_body, *new_kws],
                    existing_label_ids=[],
                    epoch=0,
                    enforce_actor=True,
                    enforce_epoch=False,
                    enforce_epoch_on_existing=False,
                    include_space_admission=False,
                )
                if dlp:
                    raise HTTPException(403, "DLP classified restricted content; division memories must stay unlabelled.")
                new_labels = []
            elif mem.get("space_id"):
                sp = _space(conn, mem["space_id"], for_update=False)
                new_labels = classify_and_check_room_content(
                    conn,
                    space=sp,
                    actor=body.actor,
                    texts=[new_title, new_body, *new_kws],
                    existing_label_ids=new_labels,
                    epoch=int(mem.get("epoch") or sp["current_epoch"]),
                    enforce_actor=True,
                    enforce_epoch=True,
                    enforce_epoch_on_existing=False,
                    include_space_admission=True,
                )
            else:
                new_labels = classify_and_check_room_content(
                    conn,
                    space={"space_id": f"personal_{body.actor}", "kind": "personal", "admission": []},
                    actor=body.actor,
                    texts=[new_title, new_body, *new_kws],
                    existing_label_ids=new_labels,
                    epoch=0,
                    enforce_actor=True,
                    enforce_epoch=False,
                    enforce_epoch_on_existing=False,
                    include_space_admission=False,
                )

            # Locked Decision #2: shared_room_opt_in allowed ONLY for unlabelled non-untrusted personal directives!
            if new_opt_in:
                if mem["scope"] != "personal" or new_authority != "directive" or new_labels or mem.get("untrusted"):
                    if body.shared_room_opt_in is True:
                        raise HTTPException(
                            400,
                            "Only unlabelled personal style directives may opt into shared rooms.",
                        )
                    new_opt_in = False

            # Editing a memory by the human owner clears untrusted flag if they explicitly rewrote it?
            # Only if the body itself changed by the human; keep conservative if unchanged.
            new_untrusted = False if (body.body is not None and mem["scope"] in ("personal", "session", "division")) else bool(mem.get("untrusted", False))

            act_as(conn, body.actor)
            updated = conn.execute(
                """
                update memory
                set title = %s,
                    body = %s,
                    kind = %s,
                    authority = %s,
                    subject_key = %s,
                    keywords = %s,
                    label_ids = %s,
                    shared_room_opt_in = %s,
                    valid_until = %s,
                    status = %s,
                    untrusted = %s,
                    version = version + 1,
                    updated_at = now(),
                    updated_by = %s
                where memory_id = %s
                returning *
                """,
                (
                    new_title,
                    new_body,
                    new_kind,
                    new_authority,
                    new_subj,
                    new_kws,
                    new_labels,
                    new_opt_in,
                    new_valid_until,
                    new_status,
                    new_untrusted,
                    body.actor,
                    memory_id,
                ),
            ).fetchone()
            um = dict(updated)
            _record_version(conn, um, edited_by=body.actor, change_note=body.change_note or "Edited")
            add_memory_evidence(
                conn,
                memory_id=memory_id,
                kind="edit",
                space_id=um.get("space_id"),
                speaker_id=body.actor,
                quote=body.change_note or "User edited memory",
                label_ids=new_labels,
            )
            if um.get("space_id"):
                hub.publish_space_event(
                    um["space_id"],
                    "memory",
                    epoch=int(um.get("epoch") or 1),
                    vis_epoch=int(um.get("epoch") or 1),
                    vis_labels=new_labels,
                    conn=conn,
                )
            return _enrich_memory_row(conn, um, body.actor)

    @router.post("/v1/memories/{memory_id}/confirm")
    def confirm_candidate_memory(memory_id: str, body: ActorActionIn, _=EdgeOrCoreCaller) -> dict[str, Any]:
        """1-click 'Save across sessions?' confirmation graduating a candidate to active."""
        with db.tx() as conn:
            require_active_principal(conn, body.actor)
            row = conn.execute("select * from memory where memory_id = %s for update", (memory_id,)).fetchone()
            if not row or not (
                can_viewer_read_memory(conn, dict(row), body.actor)
                or (row["scope"] == "division" and can(conn, body.actor, "memory.manage", division_id=row.get("division_id")))
            ):
                raise HTTPException(404, "unknown memory")
            mem = dict(row)
            if not _can_edit_memory(conn, mem, body.actor):
                raise HTTPException(403, "only the memory owner can confirm this candidate")
            new_auth = body.authority or (
                "directive" if mem["kind"] in ("correction", "preference", "procedure") else mem["authority"]
            )
            act_as(conn, body.actor)
            updated = conn.execute(
                """
                update memory
                set status = 'active',
                    authority = %s,
                    untrusted = false,
                    origin = 'human',
                    version = version + 1,
                    updated_at = now(),
                    updated_by = %s
                where memory_id = %s
                returning *
                """,
                (new_auth, body.actor, memory_id),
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
            require_active_principal(conn, body.actor)
            row = conn.execute("select * from memory where memory_id = %s for update", (memory_id,)).fetchone()
            if not row or not (
                can_viewer_read_memory(conn, dict(row), body.actor)
                or (row["scope"] == "division" and can(conn, body.actor, "memory.manage", division_id=row.get("division_id")))
            ):
                raise HTTPException(404, "unknown memory")
            mem = dict(row)
            if not _can_edit_memory(conn, mem, body.actor):
                raise HTTPException(403, "not authorized to undo this memory")
            act_as(conn, body.actor)
            conn.execute(
                "update memory set status = 'removed', updated_at = now(), updated_by = %s where memory_id = %s",
                (body.actor, memory_id),
            )
            restored_id: str | None = None
            if mem.get("supersedes_id"):
                old = conn.execute(
                    "select memory_id, status from memory where memory_id = %s for update",
                    (mem["supersedes_id"],),
                ).fetchone()
                if old and old["status"] == "superseded":
                    conn.execute(
                        "update memory set status = 'active', updated_at = now(), updated_by = %s where memory_id = %s",
                        (body.actor, old["memory_id"]),
                    )
                    restored_id = old["memory_id"]
            if mem.get("space_id"):
                hub.publish_space_event(
                    mem["space_id"],
                    "memory",
                    epoch=int(mem.get("epoch") or 1),
                    vis_epoch=int(mem.get("epoch") or 1),
                    vis_labels=list(mem.get("label_ids") or []),
                    conn=conn,
                )
            return {"undone": True, "memory_id": memory_id, "restored_memory_id": restored_id}

    @router.delete("/v1/memories/{memory_id}")
    def delete_user_memory(memory_id: str, actor: str, _=EdgeOrCoreCaller) -> dict[str, Any]:
        """User deletes any memory they own/manage immediately (personal/session audit logs metadata+SHA-256 only)."""
        with db.tx() as conn:
            require_active_principal(conn, actor)
            expire_wall_crossings(conn, principal_id=actor)
            row = conn.execute("select * from memory where memory_id = %s for update", (memory_id,)).fetchone()
            if not row or not (
                can_viewer_read_memory(conn, dict(row), actor)
                or (row["scope"] == "division" and can(conn, actor, "memory.manage", division_id=row.get("division_id")))
            ):
                raise HTTPException(404, "unknown memory")
            mem = dict(row)
            if not _can_edit_memory(conn, mem, actor):
                raise HTTPException(403, "not authorized to delete this memory")
            act_as(conn, actor)
            # Cancel any pending change requests targeting this deleted memory.
            conn.execute(
                """update memory_change_request
                   set status = 'cancelled', decision_reason = 'memory deleted by user',
                       snapshot_title = '', snapshot_body = '', snapshot_keywords = '{}', updated_at = now()
                   where source_memory_id = %s and status = 'pending'""",
                (memory_id,),
            )
            conn.execute("delete from memory where memory_id = %s", (memory_id,))
            if mem.get("space_id"):
                hub.publish_space_event(
                    mem["space_id"],
                    "memory",
                    epoch=int(mem.get("epoch") or 1),
                    vis_epoch=int(mem.get("epoch") or 1),
                    vis_labels=list(mem.get("label_ids") or []),
                    conn=conn,
                )
            return {"deleted": True, "memory_id": memory_id}

    # ================================================================ 2. Pre-Flight Inspector & Post-Run Transparency

    @router.get("/v1/spaces/{space_id}/memories/eligible")
    def preflight_eligible_memories(
        space_id: str,
        viewer: str,
        thread_root_id: str | None = None,
        prompt: str = "",
        _=EdgeOrCoreCaller,
    ) -> dict[str, Any]:
        """Dry-run Pre-Flight Inspector ('What could this task source?').

        Uses the EXACT same eligibility query as runtime recall, writes ZERO read_log rows,
        and reports exclusions ONLY for memories owned/created by ``viewer`` (zero teammate leak).
        """
        with db.tx() as conn:
            space, _min_ep, _mine = room_scope(
                conn, space_id, viewer, not_member_status=403, not_member_detail="not a member"
            )
            ep = epoch_info(conn, space_id, int(space["current_epoch"]))
            if not ep:
                raise HTTPException(404, "unknown epoch")
            permitted = set(ep["permitted_label_ids"])
            eligible, exclusions = eligible_memories_for_context(
                conn,
                space=space,
                acting_user=viewer,
                epoch_num=int(space["current_epoch"]),
                permitted_label_ids=permitted,
                thread_root_id=thread_root_id,
                include_exclusions_for_viewer=viewer,
            )
            has_teams = (
                conn.execute(
                    "select 1 from channel_binding where space_id = %s and provider = 'teams' and enabled and deleted_at is null limit 1",
                    (space_id,),
                ).fetchone()
                is not None
            )

            always_active: list[dict[str, Any]] = []
            available_to_recall: list[dict[str, Any]] = []
            for m in eligible:
                sc = m.get("effective_scope") or m["scope"]
                clean = {
                    "memory_id": m["memory_id"],
                    "scope": sc,
                    "kind": m["kind"],
                    "authority": m["authority"],
                    "subject_key": m.get("subject_key") or "",
                    "title": m["title"] or m["body"][:80],
                    "body": m["body"],
                    "pinned": bool(m.get("pinned", False)),
                    "untrusted": bool(m.get("untrusted", False)),
                    "has_labels": bool(m.get("label_ids")),
                    "shared_room_opt_in": bool(m.get("shared_room_opt_in", False)),
                    "needs_reacceptance": bool(m.get("needs_reacceptance", False)),
                    "created_by": m["created_by"],
                    "created_by_name": m.get("created_by_name") or m["created_by"],
                    "division_name": m.get("division_name"),
                    "hit_count": int(m.get("hit_count") or 0),
                    "updated_at": m.get("updated_at") or m.get("created_at"),
                }
                is_always = (
                    (sc == "session" and m["authority"] == "directive" and not m.get("untrusted") and not m.get("label_ids"))
                    or (m["authority"] == "directive" and not m.get("untrusted") and not m.get("label_ids"))
                    or (sc == "space" and bool(m.get("pinned")))
                )
                if is_always:
                    always_active.append(clean)
                else:
                    available_to_recall.append(clean)

            predicted_push_ids: set[str] = set()
            if prompt.strip() and available_to_recall:
                safe_pool = [
                    m for m in eligible
                    if m["memory_id"] in {x["memory_id"] for x in available_to_recall}
                    and not m.get("untrusted")
                    and not m.get("label_ids")
                ]
                ranked = rank_memories_hybrid(conn, safe_pool, prompt.strip(), limit=6, min_score=0.008)
                predicted_push_ids = {r["memory_id"] for r in ranked}
                for item in available_to_recall:
                    item["predicted_push"] = item["memory_id"] in predicted_push_ids

            return {
                "space_id": space_id,
                "space_kind": space["kind"],
                "teams_bridged": has_teams,
                "autonomous_memory_enabled": is_feature_enabled(conn, "autonomous_memory", viewer, space_id=space_id),
                "always_active": always_active,
                "available_to_recall": available_to_recall,
                "exclusions": exclusions,
                "total_eligible": len(eligible),
            }

    @router.get("/v1/tasks/{task_id}/memories/sourced")
    def task_sourced_memories(task_id: str, viewer: str, _=EdgeOrCoreCaller) -> dict[str, Any]:
        """Post-run transparency: exact memories actually read by this task vs eligible count (zero teammate leak)."""
        with db.tx() as conn:
            task, space, min_ep, mine = visible_task(conn, task_id, viewer, not_member_status=403)
            rows = conn.execute(
                """
                select distinct on (rl.object_ref)
                       rl.object_ref as memory_id, rl.evidence, rl.read_at
                from read_log rl
                where rl.root_task_id = %s and rl.server = 'memory' and rl.object_ref is not null
                order by rl.object_ref, (rl.evidence <> '{}'::jsonb) desc, rl.id desc
                """,
                (task["root_task_id"],),
            ).fetchall()
            sourced: list[dict[str, Any]] = []
            for r in rows:
                ev = r.get("evidence") if isinstance(r.get("evidence"), dict) else {}
                priv_owner = ev.get("private_to_owner")
                if priv_owner and priv_owner != viewer:
                    continue
                mem_row = conn.execute("select * from memory where memory_id = %s", (r["memory_id"],)).fetchone()
                if mem_row and not can_viewer_read_memory(conn, dict(mem_row), viewer, space=space, min_epoch=min_ep, mine=mine):
                    continue
                sourced.append({
                    "memory_id": r["memory_id"],
                    "title": (mem_row["title"] if mem_row else ev.get("title")) or "Memory",
                    "scope": ev.get("scope") or (mem_row["scope"] if mem_row else "space"),
                    "authority": ev.get("authority") or (mem_row["authority"] if mem_row else "data"),
                    "kind": ev.get("memory_kind") or (mem_row["kind"] if mem_row else "reference"),
                    "snippet": ((mem_row["body"] if mem_row else ev.get("text")) or "")[:240],
                    "deleted": mem_row is None or mem_row["status"] in ("removed", "expired"),
                    "read_at": r["read_at"],
                })
            return {"task_id": task_id, "sourced": sourced}

    # ================================================================ 3. Runtime Agent Endpoints

    @router.post("/v1/tasks/{task_id}/memories/context")
    def task_memory_context(task_id: str, body: MemoryContextIn, _=_AgentsOrCoreCaller) -> dict[str, Any]:
        """Build the 4-lane cache-friendly memory context pack for an active task."""
        with db.tx() as conn:
            task, space, info = _active_task_for_context(conn, task_id)
            is_chat = (task.get("purpose") or "chat") == "chat"
            if check_tool_policy_allowed(conn, task, space, "memory.read", check_scope=not is_chat) is not None:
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
            # Respect autonomous_memory kill switch: if disabled, return/log only manual pinned_room_notes!
            auto_on = is_feature_enabled(conn, "autonomous_memory", task["requested_by"], space_id=space["space_id"])
            return build_task_memory_context(
                conn,
                task=task,
                space=space,
                epoch_row=info,
                prompt=body.prompt,
                autonomous_enabled=auto_on,
            )

    @router.post("/v1/tasks/{task_id}/memories/search")
    def task_memory_search(task_id: str, body: MemorySearchIn, _=_AgentsOrCoreCaller) -> dict[str, Any]:
        """On-demand pull tool (`memory__search`): hybrid RRF search across ALL eligible memories
        (including label-raising / untrusted ones); logs read_log taint ONLY for returned matches."""
        with db.tx() as conn:
            task, space, info = _active_task_for_context(conn, task_id)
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
            hits = rank_memories_hybrid(conn, eligible, body.query, limit=body.limit, min_score=0.0)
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
        """Idempotent agent tool `memory__remember` (enforces quote proof, DLP, secrets, and N=2 salience)."""
        with db.tx() as conn:
            task, space, _info = _active_task_for_context(conn, task_id)
            _check_memory_task_policy(conn, task, space, "memory.remember")
            cached = _idempotent_tool_call(conn, task_id, body.call_id)
            if cached is not None:
                return cached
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
            _save_tool_call(conn, task_id, body.call_id, "memory.remember", out)
            return out

    @router.post("/v1/tasks/{task_id}/memories/{memory_id}/update")
    def task_memory_update(task_id: str, memory_id: str, body: AgentUpdateIn, _=_AgentsOrCoreCaller) -> dict[str, Any]:
        """Idempotent agent tool `memory__update` (owner-scoped, quote-verified for directives)."""
        with db.tx() as conn:
            task, space, _info = _active_task_for_context(conn, task_id)
            _check_memory_task_policy(conn, task, space, "memory.update")
            cached = _idempotent_tool_call(conn, task_id, body.call_id)
            if cached is not None:
                return cached
            requester = task["requested_by"]
            row = conn.execute("select * from memory where memory_id = %s for update", (memory_id,)).fetchone()
            if not row or row["scope"] not in ("session", "personal") or row.get("owner_id") != requester:
                raise HTTPException(404, "unknown or non-editable memory")
            if row["status"] not in ("active", "candidate"):
                raise HTTPException(409, f"cannot update memory in status {row['status']}")

            clean_title = clean_memory_title(body.title) if body.title is not None else row["title"]
            clean_body = clean_memory_body(body.body)
            if not clean_body:
                raise HTTPException(400, "memory body cannot be empty")
            assert_no_secrets(clean_title, clean_body, body.quote)

            from .memory_engine import _personal_min_non_revoked_epoch, verify_requester_quote
            from .uploads import _room_file_min_epoch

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
                    source_message_id=body.source_message_id,
                    min_epoch=q_min,
                    max_epoch=int(task["epoch"]),
                )
                if body.quote.strip()
                else None
            )
            # Updating an active directive requires a fresh verified user quote — otherwise refuse to prevent poisoning!
            if row["authority"] == "directive" and row["status"] == "active" and verified_msg is None:
                raise HTTPException(
                    403,
                    "Updating an active directive requires a verbatim quote from the requester's non-bridged message or steer.",
                )
            new_kws = clean_keywords(body.keywords) if body.keywords is not None else list(row.get("keywords") or [])
            new_labels = classify_and_check_room_content(
                conn,
                space=space,
                actor=requester,
                texts=[clean_title, clean_body, *new_kws],
                existing_label_ids=list(row.get("label_ids") or []) + (list(verified_msg.get("label_ids") or []) if verified_msg else []),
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
                    version = version + 1, updated_at = now(), updated_by = %s
                where memory_id = %s
                returning *
                """,
                (clean_title, clean_body, new_kws, new_labels, requester, memory_id),
            ).fetchone()
            um = dict(updated)
            _record_version(conn, um, edited_by=requester, change_note=body.rationale or "Agent update")
            add_memory_evidence(
                conn,
                memory_id=memory_id,
                kind="quote" if verified_msg else "agent_note",
                space_id=space["space_id"],
                message_id=verified_msg["message_id"] if verified_msg else body.source_message_id,
                task_id=task["task_id"],
                speaker_id=requester if verified_msg else None,
                quote=body.quote.strip() if verified_msg else "",
                label_ids=new_labels,
            )
            out = {
                "memory_id": um["memory_id"],
                "version": um["version"],
                "authority": um["authority"],
                "status": um["status"],
                "quote_verified": verified_msg is not None,
            }
            _save_tool_call(conn, task_id, body.call_id, "memory.update", out)
            return out

    @router.post("/v1/tasks/{task_id}/memories/{memory_id}/request-removal")
    def task_memory_request_removal(
        task_id: str, memory_id: str, body: AgentRemoveRequestIn, _=_AgentsOrCoreCaller
    ) -> dict[str, Any]:
        """Idempotent agent tool `memory__request_removal` (Locked Decision #3)."""
        with db.tx() as conn:
            task, space, _info = _active_task_for_context(conn, task_id)
            _check_memory_task_policy(conn, task, space, "memory.request_removal")
            cached = _idempotent_tool_call(conn, task_id, body.call_id)
            if cached is not None:
                return cached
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
            _save_tool_call(conn, task_id, body.call_id, "memory.request_removal", out)
            return out

    @router.get("/v1/tasks/{task_id}/memories/extract-context")
    def task_memory_extract_context(task_id: str, _=_AgentsOrCoreCaller) -> dict[str, Any]:
        """Return the requester's own non-bridged prompt & steers for post-turn memory extraction (works after delivery)."""
        with db.tx() as conn:
            task = conn.execute("select * from task where task_id = %s", (task_id,)).fetchone()
            if not task:
                raise HTTPException(404, "unknown task")
            if (task.get("purpose") or "chat") != "chat" or str(task.get("requested_by") or "").startswith("svc:"):
                return {"eligible": False, "prompt": "", "steers": []}
            if not is_feature_enabled(conn, "autonomous_memory", task["requested_by"], space_id=task["space_id"]):
                return {"eligible": False, "prompt": "", "steers": []}
            prompt_row = conn.execute(
                """select message_id, body from message
                   where task_id = %s and kind = 'task' and author = %s
                     and coalesce((body->>'via_bridge')::boolean, false) = false
                   order by created_at asc limit 1""",
                (task["root_task_id"], task["requested_by"]),
            ).fetchone()
            steer_rows = conn.execute(
                """select message_id, body from message
                   where task_id = %s and kind = 'steer' and author = %s
                     and coalesce((body->>'via_bridge')::boolean, false) = false
                   order by created_at asc limit 12""",
                (task["root_task_id"], task["requested_by"]),
            ).fetchall()
            prompt_body = prompt_row["body"] if (prompt_row and isinstance(prompt_row.get("body"), dict)) else {}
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
    def task_memory_extract_ingest(task_id: str, body: ExtractMemoriesIn, _=_AgentsOrCoreCaller) -> dict[str, Any]:
        """Ingest items produced by the fast post-turn extractor workflow through core's verifier & salience engine."""
        with db.tx() as conn:
            task = conn.execute("select * from task where task_id = %s", (task_id,)).fetchone()
            if not task:
                raise HTTPException(404, "unknown task")
            space = _space(conn, task["space_id"], for_update=False)
            if space.get("closed_by"):
                return {"saved": [], "skipped": len(body.items)}
            if not is_feature_enabled(conn, "autonomous_memory", task["requested_by"], space_id=space["space_id"]):
                return {"saved": [], "skipped": len(body.items)}
            saved: list[dict[str, Any]] = []
            skipped = 0
            for item in body.items:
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
                    saved.append({
                        "memory_id": res["memory_id"],
                        "scope": res["scope"],
                        "authority": res["authority"],
                        "status": res["status"],
                        "action": res["action"],
                        "quote_verified": res["quote_verified"],
                        "graduation_ready": res["graduation_ready"],
                    })
                except HTTPException:
                    skipped += 1
            return {"saved": saved, "skipped": skipped}

    @router.get("/v1/tasks/{task_id}/memories/corrections")
    def task_standing_corrections(task_id: str, _=_AgentsOrCoreCaller) -> dict[str, Any]:
        """Return active standing corrections for pre-delivery verification (Locked Decision #10)."""
        with db.tx() as conn:
            task, space, info = _active_task_for_context(conn, task_id)
            if not is_feature_enabled(conn, "autonomous_memory", task["requested_by"], space_id=space["space_id"]):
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
            corrections = [
                {
                    "memory_id": m["memory_id"],
                    "title": m["title"],
                    "body": m["body"],
                    "subject_key": m.get("subject_key") or "",
                }
                for m in eligible
                if (m.get("effective_scope") or m["scope"]) == "session"
                and m["authority"] == "directive"
                and not m.get("untrusted")
            ][:12]
            return {"corrections": corrections}

    # ================================================================ 4. Live Sharing (`memory_share`)

    @router.post("/v1/memories/{memory_id}/shares", status_code=201)
    def share_memory(memory_id: str, body: ShareCreateIn, _=EdgeOrCoreCaller) -> dict[str, Any]:
        """Share a personal memory with named colleagues (live link with version-pinned re-acceptance)."""
        with db.tx() as conn:
            actor = require_active_principal(conn, body.actor)
            mem = conn.execute("select * from memory where memory_id = %s", (memory_id,)).fetchone()
            if not mem or mem["scope"] != "personal" or mem.get("owner_id") != body.actor or mem["status"] != "active":
                raise HTTPException(404, "unknown shareable personal memory")
            m_labels = list(mem.get("label_ids") or [])
            created: list[dict[str, Any]] = []
            act_as(conn, body.actor)
            for rid in dict.fromkeys(body.recipient_ids):
                if rid == body.actor:
                    continue
                rec = conn.execute(
                    "select principal_id, display_name, active, is_service from principal where principal_id = %s",
                    (rid,),
                ).fetchone()
                if not rec or not rec["active"] or rec["is_service"]:
                    raise HTTPException(404, f"unknown recipient {rid}")
                if m_labels and not label_set_readable(m_labels, set(viewer_permitted(conn, rid))):
                    raise HTTPException(403, f"recipient {rid} does not hold the required entitlements for this memory")
                share_id = new_id("msh")
                row = conn.execute(
                    """
                    insert into memory_share (share_id, memory_id, owner_id, recipient_id, status, note)
                    values (%s, %s, %s, %s, 'offered', %s)
                    on conflict (memory_id, recipient_id) do update
                      set status = case when memory_share.status in ('declined', 'revoked') then 'offered' else memory_share.status end,
                          note = excluded.note,
                          updated_at = now()
                    returning *
                    """,
                    (share_id, memory_id, body.actor, rid, body.note.strip()[:400]),
                ).fetchone()
                created.append({**dict(row), "recipient_name": rec["display_name"]})
                notify(
                    conn,
                    [rid],
                    kind="memory_share_offer",
                    title=f"{actor['display_name']} shared a memory with you",
                    body=f"Review and accept \"{mem['title']}\" in Memories to inherit it.",
                    severity="action",
                    label_ids=m_labels,
                    source={"kind": "memory_share", "id": row["share_id"]},
                    dedupe_key=f"mem_share:{row['share_id']}",
                    link="/memories?tab=shared",
                )
            return {"shares": created}

    @router.get("/v1/memory-shares")
    def list_memory_shares(viewer: str, _=EdgeOrCoreCaller) -> dict[str, Any]:
        with db.tx() as conn:
            require_active_principal(conn, viewer)
            mine = set(viewer_permitted(conn, viewer))
            incoming_rows = conn.execute(
                """
                select sh.*, m.title, m.body, m.kind, m.authority, m.version, m.body_sha256,
                       m.label_ids, m.status as memory_status,
                       coalesce(p.display_name, sh.owner_id) as owner_name
                from memory_share sh
                join memory m on m.memory_id = sh.memory_id
                left join principal p on p.principal_id = sh.owner_id
                where sh.recipient_id = %s and sh.status <> 'revoked' and m.status = 'active'
                order by sh.updated_at desc limit 100
                """,
                (viewer,),
            ).fetchall()
            incoming = []
            for r in incoming_rows:
                rd = dict(r)
                if not label_set_readable(rd.get("label_ids") or [], mine):
                    continue
                rd["needs_reacceptance"] = bool(
                    rd["status"] == "accepted"
                    and rd.get("accepted_version") is not None
                    and int(rd["version"]) > int(rd["accepted_version"])
                )
                incoming.append(rd)
            outgoing = [
                dict(r)
                for r in conn.execute(
                    """
                    select sh.*, m.title, m.version, coalesce(p.display_name, sh.recipient_id) as recipient_name
                    from memory_share sh
                    join memory m on m.memory_id = sh.memory_id
                    left join principal p on p.principal_id = sh.recipient_id
                    where sh.owner_id = %s and sh.status <> 'revoked'
                    order by sh.updated_at desc limit 100
                    """,
                    (viewer,),
                ).fetchall()
            ]
            return {"incoming": incoming, "outgoing": outgoing}

    @router.post("/v1/memory-shares/{share_id}/respond")
    def respond_memory_share(share_id: str, body: ShareRespondIn, _=EdgeOrCoreCaller) -> dict[str, Any]:
        with db.tx() as conn:
            require_active_principal(conn, body.actor)
            row = conn.execute(
                """select sh.*, m.title, m.body, m.authority, m.version, m.body_sha256, m.label_ids, m.status as mem_status
                   from memory_share sh join memory m on m.memory_id = sh.memory_id
                   where sh.share_id = %s for update""",
                (share_id,),
            ).fetchone()
            if not row or row["recipient_id"] != body.actor or row["status"] == "revoked" or row["mem_status"] != "active":
                raise HTTPException(404, "unknown memory share")
            if not label_set_readable(row.get("label_ids") or [], set(viewer_permitted(conn, body.actor))):
                raise HTTPException(403, "you lack required entitlements for this shared memory")
            act_as(conn, body.actor)
            if body.action in ("accept", "reaccept"):
                updated = conn.execute(
                    """
                    update memory_share
                    set status = 'accepted',
                        accepted_version = %s,
                        accepted_sha256 = %s,
                        accepted_title = %s,
                        accepted_body = %s,
                        accepted_authority = %s,
                        updated_at = now()
                    where share_id = %s
                    returning *
                    """,
                    (row["version"], row["body_sha256"], row["title"], row["body"], row["authority"], share_id),
                ).fetchone()
            elif body.action == "decline":
                updated = conn.execute(
                    "update memory_share set status = 'declined', updated_at = now() where share_id = %s returning *",
                    (share_id,),
                ).fetchone()
            else:
                updated = conn.execute(
                    "update memory_share set status = 'muted', updated_at = now() where share_id = %s returning *",
                    (share_id,),
                ).fetchone()
            return dict(updated)

    @router.delete("/v1/memory-shares/{share_id}")
    def revoke_memory_share(share_id: str, actor: str, _=EdgeOrCoreCaller) -> dict[str, Any]:
        with db.tx() as conn:
            require_active_principal(conn, actor)
            row = conn.execute("select * from memory_share where share_id = %s for update", (share_id,)).fetchone()
            if not row or actor not in (row["owner_id"], row["recipient_id"]):
                raise HTTPException(404, "unknown memory share")
            act_as(conn, actor)
            conn.execute(
                "update memory_share set status = 'revoked', updated_at = now() where share_id = %s",
                (share_id,),
            )
            return {"revoked": True, "share_id": share_id}

    # ================================================================ 5. Governed Change Requests & Publications

    @router.post("/v1/memories/{memory_id}/publish", status_code=201)
    def publish_or_upgrade_memory(memory_id: str, body: PublishMemoryIn, _=EdgeOrCoreCaller) -> dict[str, Any]:
        with db.tx() as conn:
            require_active_principal(conn, body.actor)
            return create_publish_or_upgrade_request(
                conn,
                actor=body.actor,
                memory_id=memory_id,
                request_kind=body.request_kind,
                target_space_id=body.target_space_id,
                target_division_id=body.target_division_id,
                target_authority=body.target_authority,
                rationale=body.rationale,
            )

    @router.get("/v1/memory-change-requests")
    def list_memory_change_requests(
        viewer: str,
        status: str | None = None,
        _=EdgeOrCoreCaller,
    ) -> list[dict[str, Any]]:
        with db.tx() as conn:
            require_active_principal(conn, viewer)
            params: list[Any] = []
            where = ""
            if status:
                where = "where r.status = %s"
                params.append(status)
            rows = conn.execute(
                f"""
                select r.*, coalesce(p.display_name, r.requested_by) as requested_by_name,
                       d.display_name as target_division_name, s.name as target_space_name
                from memory_change_request r
                left join principal p on p.principal_id = r.requested_by
                left join division d on d.division_id = r.target_division_id
                left join space s on s.space_id = r.target_space_id
                {where}
                order by r.created_at desc
                limit 100
                """,
                tuple(params),
            ).fetchall()
            out: list[dict[str, Any]] = []
            for r in rows:
                rd = dict(r)
                can_dec, _ = can_decide_memory_change_stage(conn, rd, viewer)
                if rd["requested_by"] == viewer or can_dec:
                    rd["can_decide"] = can_dec
                    out.append(rd)
            return out

    @router.get("/v1/memory-change-requests/{request_id}")
    def get_memory_change_request(request_id: str, viewer: str, _=EdgeOrCoreCaller) -> dict[str, Any]:
        with db.tx() as conn:
            require_active_principal(conn, viewer)
            row = conn.execute(
                """
                select r.*, coalesce(p.display_name, r.requested_by) as requested_by_name,
                       d.display_name as target_division_name, s.name as target_space_name
                from memory_change_request r
                left join principal p on p.principal_id = r.requested_by
                left join division d on d.division_id = r.target_division_id
                left join space s on s.space_id = r.target_space_id
                where r.request_id = %s
                """,
                (request_id,),
            ).fetchone()
            if not row:
                raise HTTPException(404, "unknown memory change request")
            rd = dict(row)
            can_dec, _ = can_decide_memory_change_stage(conn, rd, viewer)
            if rd["requested_by"] != viewer and not can_dec:
                raise HTTPException(404, "unknown memory change request")
            rd["can_decide"] = can_dec
            return rd

    @router.post("/v1/memory-change-requests/{request_id}/decide")
    def decide_memory_change(request_id: str, body: DecideMemoryChangeIn, _=EdgeOrCoreCaller) -> dict[str, Any]:
        with db.tx() as conn:
            return decide_memory_change_in_tx(
                conn,
                request_id,
                actor=body.actor,
                allow=body.allow,
                reason=body.reason,
                reviewed_sha256=body.reviewed_sha256,
            )

    @router.post("/v1/memory-change-requests/{request_id}/cancel")
    def cancel_memory_change(request_id: str, body: CancelRequestIn, _=EdgeOrCoreCaller) -> dict[str, Any]:
        with db.tx() as conn:
            require_active_principal(conn, body.actor)
            return cancel_memory_change_in_tx(conn, request_id, actor=body.actor, reason=body.reason)

    # ================================================================ 6. Internal Temporal & Embeddings Routes

    @router.get("/v1/internal/memory-change-requests/{request_id}")
    def internal_get_memory_change(request_id: str, _=_AgentsOrCoreCaller) -> dict[str, Any]:
        with db.tx() as conn:
            row = conn.execute("select * from memory_change_request where request_id = %s", (request_id,)).fetchone()
            if not row:
                raise HTTPException(404, "unknown memory change request")
            return dict(row)

    @router.post("/v1/internal/memory-change-requests/{request_id}/notify")
    def internal_notify_memory_change(request_id: str, body: NotifyReminderIn, _=_AgentsOrCoreCaller) -> dict[str, Any]:
        with db.tx() as conn:
            row = conn.execute("select * from memory_change_request where request_id = %s", (request_id,)).fetchone()
            if not row:
                raise HTTPException(404, "unknown memory change request")
            notified = notify_memory_change_stage(conn, dict(row), reminder=body.reminder)
            return {"notified": notified}

    @router.post("/v1/internal/memory-change-requests/{request_id}/apply")
    def internal_apply_memory_change(request_id: str, _=_AgentsOrCoreCaller) -> dict[str, Any]:
        with db.tx() as conn:
            return apply_memory_change_in_tx(conn, request_id, actor="system")

    @router.post("/v1/internal/memory-change-requests/{request_id}/expire")
    def internal_expire_memory_change(request_id: str, _=_AgentsOrCoreCaller) -> dict[str, Any]:
        with db.tx() as conn:
            return expire_memory_change_in_tx(conn, request_id)

    @router.post("/v1/internal/memories/embeddings")
    def internal_upsert_embeddings(body: EmbeddingBatchIn, _=_AgentsOrCoreCaller) -> dict[str, Any]:
        with db.tx() as conn:
            saved = 0
            for item in body.items:
                exists = conn.execute("select 1 from memory where memory_id = %s", (item.memory_id,)).fetchone()
                if not exists:
                    continue
                upsert_memory_embedding(
                    conn,
                    item.memory_id,
                    model_id=item.model_id,
                    content_sha256=item.content_sha256,
                    vector=item.vector,
                )
                saved += 1
            backfilled = embed_pending_memories(conn, batch_size=32) if body.run_backfill else 0
            return {"saved": saved, "backfilled": backfilled}

    return router
