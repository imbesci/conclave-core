"""Autonomous Memory HTTP API router: Governance Hub CRUD, Pre-Flight Inspector,
Post-Run Transparency, Runtime Agent Tools, Live Sharing, and Governed Publications."""

from __future__ import annotations

import json
from datetime import datetime
from typing import Any, Literal

from conclave_db import Database
from conclave_labels import Label, label_set_readable
from conclave_policy import (
    authorize_join,
    barrier_conflicts,
    barriers_of,
    intern_label,
    space_member_barriers,
    viewer_permitted,
)
from conclave_service import EdgeOrCoreCaller, new_id
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from .compliance import expire_wall_crossings
from .config_common import check_tool_policy_allowed
from .content_guard import classify_and_check_room_content
from .epochs import epoch_info
from .features import is_feature_enabled
from .helpers import (
    _AgentsOrCoreCaller,
    _context_label_set,
    _space,
    act_as,
    task_has_untrusted_reads,
)
from .live import hub
from .memory_embedder import (
    embed_pending_memories_with_db,
    embed_query_outside_tx,
    upsert_memory_embedding,
)
from .memory_engine import (
    MAX_STANDING_CORRECTIONS,
    REPETITION_GRADUATION_SESSIONS,
    _is_bridged_space,
    _mem_recency_key,
    _norm_quote,
    _personal_min_non_revoked_epoch,
    _record_version,
    _task_has_shared_or_teammate_exposure,
    add_memory_evidence,
    apply_memory_change_in_tx,
    assert_no_secrets,
    build_task_memory_context,
    can_decide_memory_change_stage,
    can_viewer_read_memory,
    cancel_memory_change_in_tx,
    classify_memory_lanes,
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
    is_memory_removal_command,
    member_divisions,
    normalize_subject_key,
    notify_memory_change_stage,
    rank_memories_hybrid,
    record_memory_read,
    share_barriers_compatible,
    space_baseline_labels,
    verify_requester_quote,
)
from .memory_history_api import _active_task_for_context
from .notify import notify
from .permissions import can, permission_scopes
from .stage_approval import CancelRequestIn, NotifyReminderIn
from .uploads import _room_file_min_epoch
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
    confirm_untrusted: bool = False


class PreflightEligibleIn(BaseModel):
    viewer: str = Field(min_length=1, max_length=120)
    thread_root_id: str | None = Field(default=None, max_length=120)
    prompt: str = Field(default="", max_length=20_000)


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
    extract_key: str | None = Field(default=None, max_length=160)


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


def _lock_root_task(conn, root_task_id: str) -> None:
    """Serialize concurrent memory writes for the same root task (M10)."""
    conn.execute("select task_id from task where task_id = %s for update", (root_task_id,))


def _claim_tool_call(conn, task_id: str, root_task_id: str, call_id: str, tool: str) -> tuple[bool, dict[str, Any] | None]:
    """Atomically claim a tool call idempotency slot BEFORE running mutations (M10).

    Returns ``(True, None)`` if claimed by this transaction, or ``(False, cached_response)`` if already run.
    """
    _lock_root_task(conn, root_task_id)
    inserted = conn.execute(
        """
        insert into memory_tool_call (task_id, call_id, tool, response)
        values (%s, %s, %s, '{}'::jsonb)
        on conflict (task_id, call_id) do nothing
        returning task_id
        """,
        (task_id, call_id, tool),
    ).fetchone()
    if inserted is None:
        row = conn.execute(
            "select response from memory_tool_call where task_id = %s and call_id = %s",
            (task_id, call_id),
        ).fetchone()
        return False, (dict(row["response"]) if row and isinstance(row.get("response"), dict) else {})
    return True, None


def _finish_tool_call(conn, task_id: str, call_id: str, response: dict[str, Any]) -> None:
    conn.execute(
        "update memory_tool_call set response = %s::jsonb where task_id = %s and call_id = %s",
        (json.dumps(response, default=str), task_id, call_id),
    )


def _division_barrier_ok(conn, viewer: str, division_id: str, person: dict[str, Any]) -> bool:
    """Check whether ``viewer`` has no ethical-wall conflict with ``division_id``'s division spaces (M13)."""
    div_spaces = conn.execute(
        "select * from space where kind = 'division' and division_id = %s",
        (division_id,),
    ).fetchall()
    if not div_spaces:
        return True
    conflicts = barrier_conflicts(conn)
    person_b = {**dict(person), "barriers": barriers_of(conn, viewer)}
    return any(
        authorize_join(
            person_b,
            dict(sp),
            space_member_barriers(conn, sp["space_id"]),
            True,
            has_wall_crossing=False,
            conflict_pairs=conflicts,
        ).allowed
        for sp in div_spaces
    )


def _has_restricted_labels(conn, label_ids: set[int]) -> bool:
    if not label_ids:
        return False
    unlabelled_id = int(intern_label(conn, Label.of([], [])))
    return any(lid != unlabelled_id for lid in label_ids)


def _check_memory_task_policy(conn, task: dict, space: dict, tool: str) -> None:
    is_chat = (task.get("purpose") or "chat") == "chat"
    blocked = check_tool_policy_allowed(conn, task, space, tool, check_scope=not is_chat)
    if blocked is not None:
        raise HTTPException(403, blocked)
    from .tool_approvals import require_promoted_tool_approval

    require_promoted_tool_approval(conn, task, tool)


def _maybe_redact_inaccessible_requester_view(conn, rd: dict[str, Any], viewer: str, can_dec: bool) -> dict[str, Any]:
    """Low-4: If a non-approver requester lost read access to the source memory, blank frozen snapshot fields."""
    if can_dec or rd.get("requested_by") != viewer:
        return rd
    src_mid = rd.get("source_memory_id")
    if not src_mid:
        return rd
    src_mem = conn.execute("select * from memory where memory_id = %s", (src_mid,)).fetchone()
    if src_mem is None or not can_viewer_read_memory(conn, dict(src_mem), viewer):
        return {
            **rd,
            "snapshot_title": "",
            "snapshot_body": "",
            "snapshot_keywords": [],
            "snapshot_subject_key": "",
            "rationale": "",
        }
    return rd


def _require_memory_enabled(conn, principal_id: str, space_id: str | None = None) -> None:
    if not is_feature_enabled(conn, "memory", principal_id, space_id=space_id):
        raise HTTPException(403, "Memory is disabled by feature flag policy.")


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
        # M7: Embed Governance Hub search query OUTSIDE DB tx (local ONNX only to avoid leaking search terms externally).
        q_vec, q_model_id = (
            embed_query_outside_tx(db, q.strip(), allow_external_egress=False)
            if (q and q.strip())
            else (None, None)
        )
        with db.tx() as conn:
            person = require_active_principal(conn, viewer)
            _require_memory_enabled(conn, viewer, space_id=space_id)
            expire_wall_crossings(conn, principal_id=viewer)
            mine = set(viewer_permitted(conn, viewer))
            v_divs = member_divisions(conn, viewer, person=person)
            # M13: Even for memory.manage admins, enforce ethical-wall barrier checks on every division!
            managed_divs = permission_scopes(conn, viewer, "memory.manage")
            cand_managed = (
                {r["division_id"] for r in conn.execute("select division_id from division").fetchall()}
                if "*" in managed_divs
                else set(managed_divs)
            )
            for did in cand_managed:
                if did not in v_divs and _division_barrier_ok(conn, viewer, did, person):
                    v_divs.add(did)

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
            non_standard_status = any(st not in ("active", "candidate") for st in allowed_statuses)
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
                    # M2: Non-editors can NEVER view removed/expired/superseded memories!
                    if non_standard_status and rd["status"] not in ("active", "candidate") and not _can_edit_memory(conn, rd, viewer):
                        continue
                    rd["effective_scope"] = eff_scope_override or rd["scope"]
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
                    # M9: Push private-room joined_epoch check directly into SQL BEFORE limit!
                    rows = conn.execute(
                        """
                        select m.*, coalesce(p.display_name, m.created_by) as created_by_name,
                               s.name as space_name,
                               coalesce(u.hit_count, 0) as hit_count, u.last_used_at
                        from memory m
                        join space s on s.space_id = m.space_id
                        join space_member sm on sm.space_id = m.space_id and sm.principal_id = %s
                        left join principal p on p.principal_id = m.created_by
                        left join memory_usage u on u.memory_id = m.memory_id
                        where m.scope = 'space'
                          and m.space_id = any(%s)
                          and m.status = any(%s)
                          and (s.kind <> 'private' or coalesce(m.epoch, 0) >= sm.joined_epoch)
                        order by m.updated_at desc limit %s
                        """,
                        (viewer, target_spaces, allowed_statuses, cap),
                    ).fetchall()
                    for r in rows:
                        rd = dict(r)
                        if rd["memory_id"] in seen_ids or not label_set_readable(rd.get("label_ids") or [], mine):
                            continue
                        if non_standard_status and rd["status"] not in ("active", "candidate") and not _can_edit_memory(conn, rd, viewer):
                            continue
                        rd["effective_scope"] = "space"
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
                # M4: Enforce active non-service owner AND barrier compatibility on shared memories!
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
                    join principal p on p.principal_id = sh.owner_id
                    left join principal p2 on p2.principal_id = m.created_by
                    left join memory_usage u on u.memory_id = m.memory_id
                    where sh.recipient_id = %s
                      and p.active
                      and not p.is_service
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
                    if not share_barriers_compatible(conn, rd["share_owner_id"], viewer):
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
                ranked = rank_memories_hybrid(
                    conn,
                    items,
                    q.strip(),
                    query_embedding=q_vec,
                    embedding_model_id=q_model_id,
                    limit=cap,
                    min_score=0.0,
                    strict_recall=False,
                )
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
                "autonomous_memory_enabled": is_feature_enabled(conn, "memory", viewer),
            }

    @router.post("/v1/memories", status_code=201)
    def create_user_memory(body: UserMemoryCreateIn, _=EdgeOrCoreCaller) -> dict[str, Any]:
        """Human directly creates a personal, session, space, or division memory."""
        with db.tx() as conn:
            actor = require_active_principal(conn, body.actor)
            _require_memory_enabled(conn, body.actor, space_id=body.space_id)
            clean_title = clean_memory_title(body.title)
            clean_body = clean_memory_body(body.body)
            if not clean_body:
                raise HTTPException(400, "memory body cannot be empty")
            if not clean_title:
                clean_title = clean_memory_title(clean_body.splitlines()[0])[:90] or "Memory"
            subj = normalize_subject_key(body.subject_key)
            kws = clean_keywords(body.keywords)
            assert_no_secrets(clean_title, clean_body, *kws)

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
                if subj:
                    dup = conn.execute(
                        "select 1 from memory where scope = 'personal' and owner_id = %s and subject_key = %s and status = 'active'",
                        (body.actor, subj),
                    ).fetchone()
                    if dup:
                        raise HTTPException(409, "An active personal memory with this subject_key already exists.")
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
                # L10: Validate thread_root_id cleanly instead of FK 500.
                if body.thread_root_id:
                    valid_tr = conn.execute(
                        "select 1 from message where message_id = %s and space_id = %s",
                        (body.thread_root_id, sp["space_id"]),
                    ).fetchone()
                    if not valid_tr:
                        raise HTTPException(400, "unknown thread_root_id for this space")
                if subj:
                    dup = conn.execute(
                        """select 1 from memory
                           where scope = 'session' and owner_id = %s and space_id = %s
                             and coalesce(thread_root_id, '') = coalesce(%s, '')
                             and subject_key = %s and status = 'active'""",
                        (body.actor, sp["space_id"], body.thread_root_id, subj),
                    ).fetchone()
                    if dup:
                        raise HTTPException(409, "An active session memory with this subject_key already exists.")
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
                # H2: Division directives ALWAYS require governed publish_division (separation of duties + SHA-256 attestation)!
                if authority == "directive":
                    raise HTTPException(
                        409,
                        "Division directives require governed publication with separation of duties and SHA-256 attestation. Create a personal or room memory and submit a division publication request.",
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
            if scope == "space" and space_id:
                hub.publish_space_event(
                    space_id, "memory", epoch=int(epoch_num or 1), vis_epoch=int(epoch_num or 1), vis_labels=labels, conn=conn
                )
            return {**_enrich_memory_row(conn, mem, body.actor), "created_by_name": actor["display_name"]}

    @router.get("/v1/memories/{memory_id}")
    def get_memory_detail(memory_id: str, viewer: str, _=EdgeOrCoreCaller) -> dict[str, Any]:
        """Full memory record with provenance evidence ('Why Conclave saved this'), version history, shares, and usage."""
        with db.tx() as conn:
            person = require_active_principal(conn, viewer)
            _require_memory_enabled(conn, viewer)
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
            can_div_mgr = bool(
                row
                and row["scope"] == "division"
                and can(conn, viewer, "memory.manage", division_id=row.get("division_id"))
                and _division_barrier_ok(conn, viewer, str(row.get("division_id") or ""), person)
            )
            if not row or not (can_viewer_read_memory(conn, dict(row), viewer) or can_div_mgr):
                raise HTTPException(404, "unknown memory")
            mem = dict(row)
            is_editor = _can_edit_memory(conn, mem, viewer)
            # M2: Non-editors cannot read removed/expired/superseded room notes or other memories.
            if mem["status"] not in ("active", "candidate") and not is_editor:
                raise HTTPException(404, "unknown memory")
            # M2: Evidence (private room names, quotes, task/message ids) and version history are strictly
            # owner/editor-only (never exposed to share recipients or passive room/division viewers!).
            show_provenance = is_editor or (mem.get("owner_id") == viewer)
            evidence = (
                [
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
                if show_provenance
                else []
            )
            versions = (
                [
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
                if show_provenance
                else []
            )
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
            pending_reqs = (
                [
                    dict(r)
                    for r in conn.execute(
                        """select request_id, request_kind, status, target_scope, target_division_id, target_space_id,
                                  target_authority, untrusted_source, rationale, created_at
                           from memory_change_request
                           where source_memory_id = %s and status = 'pending'
                           order by created_at desc""",
                        (memory_id,),
                    ).fetchall()
                ]
                if show_provenance
                else []
            )
            out = _enrich_memory_row(conn, mem, viewer)
            out["evidence"] = evidence
            out["versions"] = versions
            out["shares"] = shares
            out["pending_requests"] = pending_reqs
            return out

    @router.patch("/v1/memories/{memory_id}")
    def patch_user_memory(memory_id: str, body: UserMemoryPatchIn, _=EdgeOrCoreCaller) -> dict[str, Any]:
        """Update a memory in place (with versioning, DLP, secret checks, and 4-eyes / SoD directive guards)."""
        with db.tx() as conn:
            person = require_active_principal(conn, body.actor)
            _require_memory_enabled(conn, body.actor)
            expire_wall_crossings(conn, principal_id=body.actor)
            row = conn.execute("select * from memory where memory_id = %s for update", (memory_id,)).fetchone()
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
                raise HTTPException(403, "not authorized to edit this memory")

            new_title = clean_memory_title(body.title) if body.title is not None else mem["title"]
            new_body = clean_memory_body(body.body) if body.body is not None else mem["body"]
            if not new_body:
                raise HTTPException(400, "memory body cannot be empty")
            new_kind = body.kind or mem["kind"]
            new_authority = body.authority or mem["authority"]
            new_subj = normalize_subject_key(body.subject_key) if body.subject_key is not None else mem["subject_key"]
            new_kws = clean_keywords(body.keywords) if body.keywords is not None else list(mem.get("keywords") or [])
            assert_no_secrets(new_title, new_body, *new_kws)
            new_status = body.status or mem["status"]
            new_opt_in = mem["shared_room_opt_in"] if body.shared_room_opt_in is None else bool(body.shared_room_opt_in)
            new_valid_until = None if body.clear_valid_until else (body.valid_until if body.valid_until is not None else mem.get("valid_until"))

            content_changed = (
                (new_title != mem["title"])
                or (new_body != mem["body"])
                or (new_kind != mem["kind"])
                or (new_subj != mem["subject_key"])
                or (new_kws != list(mem.get("keywords") or []))
            )
            body_changed = (body.body is not None) and (new_body != mem["body"])

            # H2: Division directives cannot be unilaterally edited or promoted in place (requires SoD + SHA attestation).
            if (
                mem["scope"] == "division"
                and new_authority == "directive"
                and (mem["authority"] != "directive" or content_changed)
            ):
                raise HTTPException(
                    409,
                    "Division directives cannot be created or rewritten unilaterally. Submit an updated division publication request for peer approval.",
                )

            # Locked Decision #8 & H2: Multi-member shared rooms require 4-eyes confirmation for team-wide directives!
            if mem["scope"] == "space" and mem.get("space_id"):
                sp = _space(conn, mem["space_id"], for_update=False)
                if sp["kind"] != "personal":
                    peer_cnt = conn.execute(
                        """select count(*)::int as n from space_member sm
                           join principal p on p.principal_id = sm.principal_id
                           where sm.space_id = %s and p.active and not p.is_service and sm.principal_id <> %s""",
                        (sp["space_id"], body.actor),
                    ).fetchone()["n"]
                    if peer_cnt > 0:
                        if new_authority == "directive" and mem["authority"] != "directive":
                            raise HTTPException(
                                409,
                                "Upgrading a shared-room note to a team-wide directive requires a second member's confirmation via /publish.",
                            )
                        # H2: Any title/body/kind edit to an approved shared-room directive demotes it back to `data`
                        # so a second member must re-confirm the new text!
                        if mem["authority"] == "directive" and content_changed:
                            new_authority = "data"

            # Check duplicate active subject_key cleanly before UPDATE.
            if new_status == "active" and new_subj and mem["scope"] in ("personal", "session"):
                if mem["scope"] == "personal":
                    dup = conn.execute(
                        "select 1 from memory where scope = 'personal' and owner_id = %s and subject_key = %s and status = 'active' and memory_id <> %s",
                        (mem["owner_id"], new_subj, memory_id),
                    ).fetchone()
                else:
                    dup = conn.execute(
                        """select 1 from memory where scope = 'session' and owner_id = %s and space_id = %s
                           and coalesce(thread_root_id, '') = coalesce(%s, '') and subject_key = %s
                           and status = 'active' and memory_id <> %s""",
                        (mem["owner_id"], mem["space_id"], mem.get("thread_root_id"), new_subj, memory_id),
                    ).fetchone()
                if dup:
                    raise HTTPException(409, "Another active memory already uses this subject_key.")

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

            # M14: Clear `untrusted` ONLY when the human actually rewrote the body text (not on no-op form submits!).
            new_untrusted = (
                False
                if (body_changed and mem["scope"] in ("personal", "session", "space", "division"))
                else bool(mem.get("untrusted", False))
            )

            # Locked Decision #2: shared_room_opt_in allowed ONLY for unlabelled non-untrusted personal directives!
            if new_opt_in and (
                mem["scope"] != "personal" or new_authority != "directive" or new_labels or new_untrusted
            ):
                if body.shared_room_opt_in is True:
                    raise HTTPException(
                        400,
                        "Only unlabelled, trusted personal style directives may opt into shared rooms.",
                    )
                new_opt_in = False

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
            if new_status not in ("active", "candidate"):
                conn.execute("delete from memory_embedding where memory_id = %s", (memory_id,))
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
            if um["scope"] == "space" and um.get("space_id"):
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
        """1-click 'Save across sessions?' confirmation graduating a personal/session candidate to active (H1, M14)."""
        with db.tx() as conn:
            require_active_principal(conn, body.actor)
            _require_memory_enabled(conn, body.actor)
            row = conn.execute("select * from memory where memory_id = %s for update", (memory_id,)).fetchone()
            if not row or not can_viewer_read_memory(conn, dict(row), body.actor):
                raise HTTPException(404, "unknown memory")
            mem = dict(row)
            # H1: Strictly restrict /confirm to personal/session candidates owned by actor (never bypasses room 4-eyes!).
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
            # M14: Never silently launder an untrusted candidate into a trusted directive!
            if mem.get("untrusted") and new_auth == "directive" and not body.confirm_untrusted:
                raise HTTPException(
                    409,
                    "This candidate originated from untrusted external data. Review its text carefully and explicitly confirm untrusted activation (confirm_untrusted=true), or edit it first.",
                )
            new_untrusted = False if body.confirm_untrusted else bool(mem.get("untrusted", False))

            act_as(conn, body.actor)
            # If another active memory already holds the same subject_key, supersede it cleanly for 1-click Undo.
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
            row = conn.execute("select * from memory where memory_id = %s for update", (memory_id,)).fetchone()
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
                    # R6-L4: Check whether another active row already holds old's subject_key slot
                    # (e.g., undoing the middle of a supersede chain) instead of raising a 500 UniqueViolation.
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
            row = conn.execute("select * from memory where memory_id = %s for update", (memory_id,)).fetchone()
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

    # ================================================================ 2. Pre-Flight Inspector & Post-Run Transparency

    @router.post("/v1/spaces/{space_id}/memories/eligible")
    def preflight_eligible_memories(
        space_id: str,
        body: PreflightEligibleIn,
        _=EdgeOrCoreCaller,
    ) -> dict[str, Any]:
        """Dry-run Pre-Flight Inspector ('What could this task source?') via POST body (M8).

        - Draft prompt travels in POST JSON body (never logged in URLs/query strings).
        - Uses the EXACT same eligibility query AND ``classify_memory_lanes`` helper as runtime recall,
          respecting tool policy, kill switch, caps, and zero-taint baseline rules.
        - Writes ZERO read_log rows, and reports exclusions ONLY for memories owned/created by ``viewer``.
        """
        viewer = body.viewer
        prompt = body.prompt or ""
        # Check space membership & egress safety in a short tx BEFORE any optional embedding HTTP call (M7).
        with db.tx() as conn:
            space, _min_ep, _mine = room_scope(
                conn, space_id, viewer, not_member_status=403, not_member_detail="not a member"
            )
            allow_egress = space["kind"] == "personal" and not (space.get("admission") or [])
        q_vec, q_model_id = (
            embed_query_outside_tx(db, prompt.strip(), allow_external_egress=allow_egress)
            if prompt.strip()
            else (None, None)
        )
        with db.tx() as conn:
            space, _min_ep, _mine = room_scope(
                conn, space_id, viewer, not_member_status=403, not_member_detail="not a member"
            )
            ep = epoch_info(conn, space_id, int(space["current_epoch"]))
            if not ep:
                raise HTTPException(404, "unknown epoch")
            permitted = set(ep["permitted_label_ids"])
            has_bridge = _is_bridged_space(conn, space_id)
            auto_on = is_feature_enabled(conn, "memory", viewer, space_id=space_id)

            # Respect tool policy (same gate as task_memory_context — M8).
            fake_task = {
                "task_id": "",
                "root_task_id": "",
                "space_id": space_id,
                "epoch": int(space["current_epoch"]),
                "requested_by": viewer,
                "purpose": "chat",
            }
            policy_blocked = check_tool_policy_allowed(conn, fake_task, space, "memory.read", check_scope=False) is not None
            if policy_blocked:
                return {
                    "space_id": space_id,
                    "space_kind": space["kind"],
                    "teams_bridged": has_bridge,
                    "bridged": has_bridge,
                    "autonomous_memory_enabled": False,
                    "always_active": [],
                    "available_to_recall": [],
                    "exclusions": [],
                    "total_eligible": 0,
                }

            eligible, exclusions = eligible_memories_for_context(
                conn,
                space=space,
                acting_user=viewer,
                epoch_num=int(space["current_epoch"]),
                permitted_label_ids=permitted,
                thread_root_id=body.thread_root_id,
                include_exclusions_for_viewer=viewer,
            )

            # Runtime Turn-0 baseline includes unlabelled + room admission labels (N-M1 & M8 exact parity).
            lanes = classify_memory_lanes(
                conn,
                eligible,
                baseline_labels=space_baseline_labels(conn, space),
                prompt=prompt,
                autonomous_enabled=auto_on,
                query_embedding=q_vec,
                embedding_model_id=q_model_id,
            )

            def _fmt_preflight(m: dict[str, Any], *, predicted_push: bool = False) -> dict[str, Any]:
                sc = m.get("effective_scope") or m["scope"]
                return {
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
                    "predicted_push": predicted_push,
                }

            always_raw = [*lanes["standing_raw"], *lanes["directives_raw"], *lanes["pinned_raw"]]
            predicted_push_ids = {r["memory_id"] for r in lanes["recalled_raw"]}
            always_active = [_fmt_preflight(m, predicted_push=True) for m in always_raw]
            available_to_recall = [
                _fmt_preflight(m, predicted_push=(m["memory_id"] in predicted_push_ids))
                for m in lanes["remaining_discoverable"]
            ]

            return {
                "space_id": space_id,
                "space_kind": space["kind"],
                "teams_bridged": has_bridge,
                "bridged": has_bridge,
                "autonomous_memory_enabled": auto_on,
                "always_active": always_active,
                "available_to_recall": available_to_recall,
                "exclusions": exclusions,
                "total_eligible": len(eligible) if auto_on else len(always_active),
            }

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
                if ev_scope in ("personal", "session", "shared") and ev.get("owner_id") and ev["owner_id"] != viewer:
                    continue
                logged_labels = [int(x) for x in (r.get("logged_labels") or []) if x is not None]
                # M1: Always check logged read_log labels before exposing any row, especially deleted ones!
                if logged_labels and not label_set_readable(logged_labels, mine):
                    continue
                mem_row = conn.execute("select * from memory where memory_id = %s", (r["memory_id"],)).fetchone()
                if mem_row:
                    if not can_viewer_read_memory(conn, dict(mem_row), viewer, space=space, min_epoch=min_ep, mine=mine):
                        continue
                    is_deleted = mem_row["status"] in ("removed", "expired")
                    # Accepted/muted shared memories: show the recipient's accepted version (matching what runtime actually served!)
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
                        title = (sh_row["accepted_title"] if sh_row and sh_row.get("accepted_title") else mem_row["title"]) or "Memory"
                        snippet = ((sh_row["accepted_body"] if sh_row and sh_row.get("accepted_body") is not None else mem_row["body"]) or "")[:240]
                        scope_out = "shared"
                        auth_out = (sh_row["accepted_authority"] if sh_row and sh_row.get("accepted_authority") else mem_row["authority"]) or "data"
                    else:
                        title = mem_row["title"] or "Memory"
                        snippet = (mem_row["body"] or "")[:240]
                        scope_out = mem_row["scope"]
                        auth_out = mem_row["authority"]
                    kind_out = mem_row["kind"]
                else:
                    # Deleted memory: personal/session/shared rows have NO plaintext in read_log (C3);
                    # division deleted rows require active division membership (Low-2);
                    # space deleted rows are visible only if viewer passed room+label checks above.
                    if ev_scope in ("personal", "session", "shared"):
                        if ev.get("owner_id") != viewer and task["requested_by"] != viewer:
                            continue
                        title = "Deleted personal memory" if ev_scope == "personal" else "Deleted session memory"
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
                sourced.append({
                    "memory_id": r["memory_id"],
                    "title": title,
                    "scope": scope_out,
                    "authority": auth_out,
                    "kind": kind_out,
                    "snippet": snippet,
                    "deleted": is_deleted,
                    "read_at": r["read_at"],
                })
            return {"task_id": task_id, "sourced": sourced}

    # ================================================================ 3. Runtime Agent Endpoints

    @router.post("/v1/tasks/{task_id}/memories/context")
    def task_memory_context(task_id: str, body: MemoryContextIn, _=_AgentsOrCoreCaller) -> dict[str, Any]:
        """Build the 4-lane cache-friendly memory context pack for an active task (M7: embed OUTSIDE DB tx)."""
        with db.tx() as conn:
            task, space, _info = _active_task_for_context(conn, task_id)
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
            auto_on = is_feature_enabled(conn, "memory", task["requested_by"], space_id=space["space_id"])
            baseline_lids = set(_context_label_set(conn, task))
            allow_egress = auto_on and not _has_restricted_labels(conn, baseline_lids) and not (space.get("admission") or [])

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
            allow_egress = not _has_restricted_labels(conn, baseline_lids) and not (space.get("admission") or [])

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
            claimed, cached = _claim_tool_call(conn, task_id, task["root_task_id"], body.call_id, "memory.remember")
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

    @router.post("/v1/tasks/{task_id}/memories/{memory_id}/update")
    def task_memory_update(task_id: str, memory_id: str, body: AgentUpdateIn, _=_AgentsOrCoreCaller) -> dict[str, Any]:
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
            claimed, cached = _claim_tool_call(conn, task_id, task["root_task_id"], body.call_id, "memory.update")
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

            row = conn.execute("select * from memory where memory_id = %s for update", (memory_id,)).fetchone()
            if not row or row["scope"] not in ("session", "personal") or row.get("owner_id") != requester:
                raise HTTPException(404, "unknown or non-editable memory")
            if row["status"] not in ("active", "candidate"):
                raise HTTPException(409, f"cannot update memory in status {row['status']}")

            # C2: Target active memory MUST be in this task's eligible context set (same space/thread/labels!).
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
                if not label_set_readable(row.get("label_ids") or [], permitted & set(viewer_permitted(conn, requester))):
                    raise HTTPException(404, "memory is not eligible in this task context")

            clean_title = clean_memory_title(body.title) if body.title is not None else row["title"]
            clean_body = clean_memory_body(body.body)
            if not clean_body:
                raise HTTPException(400, "memory body cannot be empty")
            new_kws = clean_keywords(body.keywords) if body.keywords is not None else list(row.get("keywords") or [])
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
                # C2, M15 & N-H1: Active memory edits require a fresh verbatim quote strictly NEWER than the existing row
                # in a clean run (zero untrusted reads or teammate room notes), and bind BOTH title and body to the quote!
                if agent_tainted or verified_msg is None or not matched_verbatim or verified_msg["created_at"] <= row["created_at"]:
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
                    existing_label_ids=sorted(set(row.get("label_ids") or []) | set(verified_msg.get("label_ids") or [])),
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
                        bool(row.get("shared_room_opt_in", False)) and not new_labels and not bool(row.get("untrusted", False)),
                        requester,
                    ),
                ).fetchone()
                um = dict(inserted)
                _record_version(conn, um, edited_by=requester, change_note=body.rationale or f"Superseded {memory_id}")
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
                notif_title = "Personal memory updated" if um["scope"] == "personal" else "Session memory updated"
                notify(
                    conn,
                    [requester],
                    kind="memory_saved",
                    title=notif_title,
                    safe_title=notif_title,
                    body=f"Updated \"{final_title}\". Open Memories to review or click Undo.",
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

            # Candidate edit: union full run labels & propagate untrusted unless body is verbatim from requester quote (C2, N-H1).
            body_is_verbatim = bool(
                verified_msg is not None
                and not agent_tainted
                and matched_verbatim
                and _norm_quote(clean_body) == _norm_quote(matched_verbatim)
            )
            if body_is_verbatim:
                cand_title = clean_memory_title(matched_verbatim)[:90] or "Saved memory"
                base_labels = sorted(set(row.get("label_ids") or []) | set(verified_msg.get("label_ids") or []))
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
            _record_version(conn, um, edited_by=requester, change_note=body.rationale or "Agent candidate update")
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
            claimed, cached = _claim_tool_call(conn, task_id, task["root_task_id"], body.call_id, "memory.request_removal")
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

    @router.get("/v1/tasks/{task_id}/memories/extract-context")
    def task_memory_extract_context(task_id: str, _=_AgentsOrCoreCaller) -> dict[str, Any]:
        """Return the requester's own non-bridged, non-agent prompt & steers for memory extraction (H3, H6, M16)."""
        with db.tx() as conn:
            task = conn.execute("select * from task where task_id = %s", (task_id,)).fetchone()
            if not task:
                raise HTTPException(404, "unknown task")
            if (task.get("purpose") or "chat") != "chat" or str(task.get("requested_by") or "").startswith("svc:"):
                return {"eligible": False, "prompt": "", "steers": []}
            if not is_feature_enabled(conn, "memory", task["requested_by"], space_id=task["space_id"]):
                return {"eligible": False, "prompt": "", "steers": []}
            # H3 & H6: Exclude body.by_agent='true' AND check via_bridge safely as text (not ::boolean!).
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
                claimed, cached = _claim_tool_call(conn, task_id, task["root_task_id"], extract_call_id, "memory.extract")
                if not claimed:
                    return cached or {"saved": [], "skipped": 0}
            else:
                _lock_root_task(conn, task["root_task_id"])

            # R6-M1: When the finish-time extraction pass runs, NEVER re-ingest items whose prompt or steer
            # was already extracted earlier in this task (`extract:prompt:<task>` or `extract:steer:<steer_id>`),
            # so mid-run user Undos, Deletes, and steer supersedes are never reversed on delivery!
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
            # M3 & N-M1: Include room admission labels in Turn-0 floor; never return other label-raising corrections!
            baseline_labels = set(_context_label_set(conn, task)) | space_baseline_labels(conn, space)
            logged_ids = {
                r["object_ref"]
                for r in conn.execute(
                    "select distinct object_ref from read_log where root_task_id = %s and server = 'memory' and object_ref is not null",
                    (task["root_task_id"],),
                ).fetchall()
            }
            cands = [
                m for m in eligible
                if (m.get("effective_scope") or m["scope"]) == "session"
                and m["authority"] == "directive"
                and not m.get("untrusted")
                and (set(m.get("label_ids") or []) <= baseline_labels or m["memory_id"] in logged_ids)
            ]
            # M5: Newest 12 standing corrections win.
            cands.sort(key=lambda m: (-_mem_recency_key(m), m["memory_id"]))
            top = sorted(cands[:MAX_STANDING_CORRECTIONS], key=lambda m: (_mem_recency_key(m), m["memory_id"]))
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

    # ================================================================ 4. Live Sharing (`memory_share`)

    @router.post("/v1/memories/{memory_id}/shares", status_code=201)
    def share_memory(memory_id: str, body: ShareCreateIn, _=EdgeOrCoreCaller) -> dict[str, Any]:
        """Share a personal memory with named colleagues (M4: barrier checks + neutral error to prevent entitlement probing)."""
        with db.tx() as conn:
            actor = require_active_principal(conn, body.actor)
            _require_memory_enabled(conn, body.actor)
            mem = conn.execute("select * from memory where memory_id = %s", (memory_id,)).fetchone()
            if not mem or mem["scope"] != "personal" or mem.get("owner_id") != body.actor or mem["status"] != "active":
                raise HTTPException(404, "unknown shareable personal memory")
            m_labels = list(mem.get("label_ids") or [])
            # Validate ALL recipients first using a single neutral error so callers cannot probe barriers or labels (M4).
            recipients: list[dict[str, Any]] = []
            for rid in dict.fromkeys(body.recipient_ids):
                if rid == body.actor:
                    continue
                rec = conn.execute(
                    "select principal_id, display_name, active, is_service from principal where principal_id = %s",
                    (rid,),
                ).fetchone()
                if (
                    not rec
                    or not rec["active"]
                    or rec["is_service"]
                    or not share_barriers_compatible(conn, body.actor, rid)
                    or (m_labels and not label_set_readable(m_labels, set(viewer_permitted(conn, rid))))
                ):
                    raise HTTPException(
                        400,
                        "Unable to share this memory with one or more selected recipients.",
                    )
                recipients.append(dict(rec))

            created: list[dict[str, Any]] = []
            act_as(conn, body.actor)
            for rec in recipients:
                rid = rec["principal_id"]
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
                    safe_title=f"{actor['display_name']} shared a memory with you",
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
            _require_memory_enabled(conn, viewer)
            mine = set(viewer_permitted(conn, viewer))
            # M4: Filter active non-service owners, barrier compatibility, and blank body on declined shares!
            incoming_rows = conn.execute(
                """
                select sh.*, m.title, m.body, m.kind, m.authority, m.version, m.body_sha256,
                       m.label_ids, m.status as memory_status,
                       coalesce(p.display_name, sh.owner_id) as owner_name
                from memory_share sh
                join memory m on m.memory_id = sh.memory_id
                join principal p on p.principal_id = sh.owner_id
                where sh.recipient_id = %s
                  and p.active
                  and not p.is_service
                  and sh.status <> 'revoked'
                  and m.status = 'active'
                order by sh.updated_at desc limit 100
                """,
                (viewer,),
            ).fetchall()
            incoming = []
            for r in incoming_rows:
                rd = dict(r)
                if not label_set_readable(rd.get("label_ids") or [], mine):
                    continue
                if not share_barriers_compatible(conn, rd["owner_id"], viewer):
                    continue
                if rd["status"] == "declined":
                    rd["body"] = ""
                    rd["accepted_body"] = None
                    rd["accepted_title"] = None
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
            _require_memory_enabled(conn, body.actor)
            row = conn.execute(
                """select sh.*, m.title, m.body, m.authority, m.version, m.body_sha256, m.label_ids, m.status as mem_status,
                          p.active as owner_active, p.is_service as owner_is_service
                   from memory_share sh
                   join memory m on m.memory_id = sh.memory_id
                   join principal p on p.principal_id = sh.owner_id
                   where sh.share_id = %s for update""",
                (share_id,),
            ).fetchone()
            if (
                not row
                or row["recipient_id"] != body.actor
                or row["status"] == "revoked"
                or row["mem_status"] != "active"
                or not row["owner_active"]
                or row["owner_is_service"]
            ):
                raise HTTPException(404, "unknown memory share")
            if not share_barriers_compatible(conn, row["owner_id"], body.actor):
                raise HTTPException(403, "ethical wall conflict prevents inheriting this shared memory")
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
                    """
                    update memory_share
                    set status = 'declined',
                        accepted_version = null,
                        accepted_sha256 = null,
                        accepted_title = null,
                        accepted_body = null,
                        accepted_authority = null,
                        updated_at = now()
                    where share_id = %s
                    returning *
                    """,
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
            _require_memory_enabled(conn, actor)
            row = conn.execute("select * from memory_share where share_id = %s for update", (share_id,)).fetchone()
            if not row or actor not in (row["owner_id"], row["recipient_id"]):
                raise HTTPException(404, "unknown memory share")
            act_as(conn, actor)
            # M4: Clear accepted_* copies immediately on revoke so stale text does not persist!
            conn.execute(
                """
                update memory_share
                set status = 'revoked',
                    accepted_version = null,
                    accepted_sha256 = null,
                    accepted_title = null,
                    accepted_body = null,
                    accepted_authority = null,
                    updated_at = now()
                where share_id = %s
                """,
                (share_id,),
            )
            return {"revoked": True, "share_id": share_id}

    # ================================================================ 5. Governed Change Requests & Publications

    @router.post("/v1/memories/{memory_id}/publish", status_code=201)
    def publish_or_upgrade_memory(memory_id: str, body: PublishMemoryIn, _=EdgeOrCoreCaller) -> dict[str, Any]:
        with db.tx() as conn:
            require_active_principal(conn, body.actor)
            _require_memory_enabled(conn, body.actor, space_id=body.target_space_id)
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
            _require_memory_enabled(conn, viewer)
            managed_scopes = permission_scopes(conn, viewer, "memory.manage")
            has_global_manage = "*" in managed_scopes
            params: list[Any] = [viewer, viewer, has_global_manage, sorted(managed_scopes)]
            status_clause = ""
            if status:
                status_clause = "and r.status = %s"
                params.append(status)
            # M9: Filter candidates in SQL BEFORE limit 100 so >100 global requests never starve a viewer!
            rows = conn.execute(
                f"""
                select r.*, coalesce(p.display_name, r.requested_by) as requested_by_name,
                       d.display_name as target_division_name, s.name as target_space_name
                from memory_change_request r
                left join principal p on p.principal_id = r.requested_by
                left join division d on d.division_id = r.target_division_id
                left join space s on s.space_id = r.target_space_id
                where (
                  r.requested_by = %s
                  or (r.target_space_id is not null and exists (
                        select 1 from space_member sm
                        where sm.space_id = r.target_space_id and sm.principal_id = %s
                     ))
                  or (r.target_division_id is not null and (%s or r.target_division_id = any(%s)))
                )
                {status_clause}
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
                    rd = _maybe_redact_inaccessible_requester_view(conn, rd, viewer, can_dec)
                    rd["can_decide"] = can_dec
                    out.append(rd)
            return out

    @router.get("/v1/memory-change-requests/{request_id}")
    def get_memory_change_request(request_id: str, viewer: str, _=EdgeOrCoreCaller) -> dict[str, Any]:
        with db.tx() as conn:
            require_active_principal(conn, viewer)
            _require_memory_enabled(conn, viewer)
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
            rd = _maybe_redact_inaccessible_requester_view(conn, rd, viewer, can_dec)
            rd["can_decide"] = can_dec
            return rd

    @router.post("/v1/memory-change-requests/{request_id}/decide")
    def decide_memory_change(request_id: str, body: DecideMemoryChangeIn, _=EdgeOrCoreCaller) -> dict[str, Any]:
        with db.tx() as conn:
            _require_memory_enabled(conn, body.actor)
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
            _require_memory_enabled(conn, body.actor)
            return cancel_memory_change_in_tx(conn, request_id, actor=body.actor, reason=body.reason)

    # ================================================================ 6. Internal Temporal & Embeddings Routes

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
            # N-M2 & L9: Project stages strictly to workflow-state metadata (never expose free-text reason to Temporal!).
            out["stages"] = [
                {"stage": s.get("stage"), "kind": s.get("kind"), "status": s.get("status")}
                for s in (out.get("stages") or [])
                if isinstance(s, dict)
            ]
            return out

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
                    exists = conn.execute("select 1 from memory where memory_id = %s", (item.memory_id,)).fetchone()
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
        # M7: Run backfill strictly OUTSIDE DB transaction!
        backfilled = embed_pending_memories_with_db(db, batch_size=32) if body.run_backfill else 0
        return {"saved": saved, "backfilled": backfilled}

    return router
