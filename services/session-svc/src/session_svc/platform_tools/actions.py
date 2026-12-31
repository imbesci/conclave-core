"""Approval-gated internal platform action tools (26 Makers).

Every tool here is registered in ``platform_making.MAKERS`` and executes through
``platform_making.carry_out``. By default all 26 tools require human confirmation
via Temporal (``tool_approvals.DEFAULT_REQUIRED_TOOLS``); admins can unpromote any
tool to ``mode='none'`` (or re-promote it to ``mode='required'``) via
``PUT /v1/tool-approvals/{tool}``. Even when unpromoted, every IFC, DLP, barrier,
RBAC, membership, and Compliance ``approval_policy`` invariant still executes.
"""

from __future__ import annotations

import hashlib
import json
import mimetypes
import os
import tempfile
from datetime import UTC, datetime, time
from pathlib import Path
from typing import Annotated, Any, Literal
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

import httpx
import psycopg
from conclave_db import Database
from conclave_db.service_auth import outbound_headers
from conclave_labels import Label, label_set_readable
from conclave_policy import (
    authorize_join,
    flow_allowed,
    groups_of,
    intern_label,
    meets_admission,
    viewer_permitted,
)
from conclave_service import new_id
from fastapi import APIRouter, HTTPException
from pydantic import BeforeValidator, Field, StringConstraints

from session_svc.access.permissions import can, permission_scopes
from session_svc.access.viewer_access import (
    effective_thread_visibility,
    message_visible_in_scope,
    room_scope,
    visible_message,
)
from session_svc.agents.model_pool import require_enabled_model
from session_svc.approvals.tool_approvals import TOOL_REQUIRED_PERMISSIONS
from session_svc.automation.workflows_api import _can_manage_workflow, _can_view_workflow, launch_workflow_run
from session_svc.calculators import library as calc_lib
from session_svc.calculators import model as sm
from session_svc.calculators.house_calculators import text_with_notes
from session_svc.calculators.scenarios_api import _scan_doc_dlp
from session_svc.config.common import barrier_conflicts, latest_platform_config
from session_svc.documents.anchors import anchor_json, normalize_anchor
from session_svc.documents.artifacts_api import (
    _has_visible_text,
    _validate_flat_anchor,
    effective_render_mode,
    viewer_artifact,
)
from session_svc.documents.comments_api import MAX_ANCHOR_BYTES, MAX_REPLIES, comment_labels, load_comments
from session_svc.documents.reviews_api import MAX_PROMPT_CHARS
from session_svc.documents.reviews_api import PURPOSE as REVIEW_PURPOSE
from session_svc.documents.reviews_api import READ_TOOLS as REVIEW_READ_TOOLS
from session_svc.documents.reviews_api import TEXT_MODES as REVIEW_TEXT_MODES
from session_svc.documents.reviews_api import _mode as review_mode
from session_svc.documents.reviews_api import _prompt as review_prompt
from session_svc.documents.reviews_api import _signal as review_signal
from session_svc.documents.reviews_api import result_schema as review_result_schema
from session_svc.documents.text_edits import chart_blocks, text_blocks
from session_svc.features.features import (
    DEFAULT_APPROVAL_POLICY,
    ensure_feature_catalog,
    is_feature_owner,
    notify_feature_stage_in_tx,
)
from session_svc.files.file_sources_api import _usable as usable_file_source
from session_svc.files.file_text import copy_text
from session_svc.files.room_files import AgentsOrCoreCaller
from session_svc.files.stored_files import StoredFile, save_artifact, version_epoch
from session_svc.files.uploads import _division_upload_labels, _room_file_min_epoch
from session_svc.governance.compliance import expire_wall_crossings, has_active_wall_crossing
from session_svc.governance.content_guard import (
    check_text_dlp_global,
    classify_and_check_room_content,
    classify_text_to_label_ids,
    extract_text_values,
    match_group_dlp_patterns,
)
from session_svc.grids.grids_api import NEWEST_FIRST, _changed, _visible_ids, add_cells, add_columns, add_rows
from session_svc.grids.questions import Question
from session_svc.grids.reading import MAX_COLUMNS, MAX_ROWS, columns_of, open_grid
from session_svc.grids.runs import feed, require_agents
from session_svc.grids.runs import plan as plan_grid_runs
from session_svc.grids.runs import stop as stop_grid_runs
from session_svc.live.hub import hub
from session_svc.messages.mentions import CHAT_ROLES, parse_mentions, room_people, who_can_see
from session_svc.monitors.checks import checking, checks_today, start_check, stop_check
from session_svc.monitors.definition import (
    ConditionIn,
    FigureIn,
    MonitorIn,
    clean_definition,
    clean_people,
    parse_definition,
    update_definition,
)
from session_svc.monitors.schedule import next_check
from session_svc.monitors.store import may_edit, owner_gone, visible_monitor
from session_svc.notifications.event_notices import principal_name, settle_monitor_attention
from session_svc.notifications.notify import notify, user_channel
from session_svc.notifications.preferences import next_brief, preferences
from session_svc.platform_tools.making import (
    MAKERS,
    Ask,
    GridQuestion,
    Input,
    Maker,
    Named,
    OneLine,
    Proposal,
    _audience,
    _in_room,
    _reply,
    _target,
    canonical,
    carry_out,
    one_at_a_time,
    one_line,
    preflight_carry_out,
    reason_of,
)
from session_svc.platform_tools.task_access import is_alone
from session_svc.spaces.epochs import epoch_info, members, settle_entitlements, start_new_epoch
from session_svc.spaces.membership import (
    _admit,
    _advisory_lock_key,
    _event,
    _principal,
    _space,
    _space_barriers,
    check_cross_division_room_allowed,
    task_has_untrusted_reads,
)
from session_svc.spaces.promote_api import PromoteIn, promote_item_in_tx
from session_svc.spaces.read_state import mark_room
from session_svc.tasks.launches import enqueue_run
from session_svc.verification.send_gate import message_provenance_summary, release_requested
from session_svc.verification.verification import room_modes

_DB: Database | None = None


def _use_database(db: Database) -> None:
    global _DB
    _DB = db


def _current_database() -> Database | None:
    return _DB


_MAX_FOLDER_IMPORT_BYTES = 25 * 1024 * 1024

ShortStr = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=120)]
OptShort = Annotated[str, StringConstraints(strip_whitespace=True, max_length=120)]


def _require_operator_tool(conn, task: dict, space: dict, tool: str) -> None:
    """Enforce private personal session + RBAC permission for admin.* and compliance.* action tools."""
    if not is_alone(conn, space):
        raise HTTPException(
            403,
            "Admin and compliance tools only work in your private personal session so privileged data cannot leak into shared rooms.",
        )
    perms = TOOL_REQUIRED_PERMISSIONS.get(tool) or ()
    person = task["requested_by"]
    if perms and not any(permission_scopes(conn, person, perm) for perm in perms):
        raise HTTPException(403, f"you lack the required permission to use {tool}")


def _edge_internal_post(path: str, payload: dict[str, Any]) -> dict[str, Any] | None:
    edge_url = os.environ.get("CONCLAVE_EDGE_URL", "").strip().rstrip("/")
    if not edge_url:
        return None
    headers = outbound_headers("conclave-core")
    try:
        resp = httpx.post(f"{edge_url}{path}", json=payload, headers=headers, timeout=45.0)
    except httpx.HTTPError as exc:
        raise HTTPException(502, f"edge file-source helper unavailable: {exc}") from exc
    if resp.status_code >= 400:
        detail: Any
        try:
            detail = resp.json().get("detail", resp.text)
        except (ValueError, AttributeError):
            detail = resp.text
        raise HTTPException(resp.status_code, detail)
    return resp.json()


class CreateRoomIn(Input):
    name: OneLine
    members: list[ShortStr] = Field(default_factory=list, max_length=40)


def _create_room_find(conn, ask: Ask) -> dict:
    person = ask.who.principal_id
    initial = list(dict.fromkeys([person, *ask.args.members]))
    return {"members": initial}


def _create_room_card(conn, ask: Ask, plan: dict) -> Proposal:
    person = ask.who.principal_id
    initial = list(plan.get("members") or [person])
    rows = conn.execute(
        "select principal_id, display_name, active, is_service from principal where principal_id = any(%s)",
        (initial,),
    ).fetchall()
    by_id = {r["principal_id"]: r for r in rows}
    missing = [m for m in initial if m not in by_id or not by_id[m]["active"] or by_id[m]["is_service"]]
    if missing:
        raise HTTPException(404, f"unknown or inactive member(s): {', '.join(missing[:5])}")
    cross_ok, cross_reason = check_cross_division_room_allowed(conn, initial)
    if not cross_ok:
        raise HTTPException(403, cross_reason or "cross-division private room is not allowed")
    conflicts = barrier_conflicts(conn)
    all_barriers: list[str] = []
    for pid in initial:
        p = _principal(conn, pid)
        dec = authorize_join(
            p,
            {"space_id": "new-room", "kind": "private", "barriers": []},
            all_barriers,
            True,
            has_wall_crossing=False,
            conflict_pairs=conflicts,
        )
        if not dec.allowed:
            raise HTTPException(403, dec.reason or "ethical barrier conflict prevents creating this room")
        all_barriers.extend(p.get("barriers") or ([] if not p.get("barrier") else [p["barrier"]]))
    check_text_dlp_global(conn, actor=person, texts=[ask.args.name])
    name_labels = sorted({*ask.labels, *classify_text_to_label_ids(conn, [ask.args.name])})
    if name_labels and not flow_allowed(conn, name_labels, initial):
        raise HTTPException(
            403,
            "This room name or context carries restricted information that not all initial members may see.",
        )
    names = ", ".join(by_id[m]["display_name"] for m in initial[:8])
    if len(initial) > 8:
        names += f" and {len(initial) - 8} more"
    return Proposal(
        [("Room", ask.args.name), ("Kind", "Private room"), ("Members", names)],
        f"Create private room '{ask.args.name}' with {len(initial)} member(s).",
        plan,
        elsewhere=True,
        labels=ask.labels,
    )


def _create_room_make(conn, ask: Ask, plan: dict) -> tuple[str, str, dict[str, Any]]:
    person = ask.who.principal_id
    initial = list(dict.fromkeys([person, *(plan.get("members") or [])]))
    settle_entitlements(conn, initial)
    cross_ok, cross_reason = check_cross_division_room_allowed(conn, initial)
    if not cross_ok:
        raise HTTPException(403, cross_reason or "cross-division room denied")
    name_labels = sorted({*ask.labels, *classify_text_to_label_ids(conn, [ask.args.name])})
    if name_labels and not flow_allowed(conn, name_labels, initial):
        raise HTTPException(
            403,
            "This room name or context carries restricted information that not all initial members may see.",
        )
    space_id = new_id("sp")
    conn.execute(
        """insert into space (space_id, kind, name, created_by, admission, barriers, title_customized, title_source)
           values (%s, 'private', %s, %s, '[]', '{}', true, 'user')""",
        (space_id, ask.args.name, person),
    )
    space = _space(conn, space_id, for_update=True)
    for pid in initial:
        _admit(conn, space, pid)
        conn.execute("insert into space_member values (%s, %s, 1)", (space_id, pid))
    info = start_new_epoch(conn, space, None)
    check_text_dlp_global(conn, actor=person, texts=[ask.args.name], allowed_space=space)
    _event(conn, space_id, info["epoch"], f"Space created by {person}")
    return (
        "space",
        space_id,
        {"space_id": space_id, "name": ask.args.name, "epoch": info["epoch"], "members": initial},
    )


class InviteMemberIn(Input):
    principal_id: ShortStr
    room: Named = ""


def _invite_find(conn, ask: Ask) -> dict:
    room = _target(conn, ask, ask.args.room)
    return {"space_id": room["space_id"], "principal_id": ask.args.principal_id}


def _invite_card(conn, ask: Ask, plan: dict) -> Proposal:
    room = conn.execute("select * from space where space_id = %s", (plan["space_id"],)).fetchone()
    if not room or room.get("archived_at") is not None:
        raise HTTPException(404, "unknown or archived room")
    if room["kind"] == "personal":
        raise HTTPException(400, "personal sessions cannot have additional members")
    person = ask.who.principal_id
    current_mems = members(conn, room["space_id"])
    if person not in current_mems:
        raise HTTPException(403, "you are not a member of that room")
    pid = plan["principal_id"]
    expire_wall_crossings(conn, space_id=room["space_id"], principal_id=pid)
    cand = _principal(conn, pid)
    if not cand.get("active", True) or cand.get("is_service"):
        raise HTTPException(404, f"unknown or inactive principal {pid}")
    barriers = _space_barriers(conn, room["space_id"])
    crossed = has_active_wall_crossing(conn, pid, room["space_id"])
    admission = room.get("admission") or []
    qualifies = (not admission) or meets_admission(groups_of(conn, pid), admission)
    dec = authorize_join(
        cand, room, barriers, qualifies, has_wall_crossing=crossed, conflict_pairs=barrier_conflicts(conn)
    )
    if not dec.allowed:
        raise HTTPException(403, dec.reason or "this person cannot be invited to that room")
    if room["kind"] == "private":
        cross_ok, cross_reason = check_cross_division_room_allowed(
            conn, [*current_mems, pid], space_id=room["space_id"]
        )
        if not cross_ok:
            raise HTTPException(403, cross_reason or "cross-division invite denied")
    return Proposal(
        [("Room", room["name"]), ("Invite", cand["display_name"]), ("Principal ID", pid)],
        f"Invite {cand['display_name']} to '{room['name']}'.",
        plan,
        elsewhere=(room["space_id"] != ask.space["space_id"]),
        labels=ask.labels,
    )


def _invite_make(conn, ask: Ask, plan: dict) -> tuple[str, str, dict[str, Any]]:
    space_id, pid = plan["space_id"], plan["principal_id"]
    expire_wall_crossings(conn, space_id=space_id, principal_id=pid)
    space = _space(conn, space_id, for_update=True)
    if space["kind"] == "personal":
        raise HTTPException(400, "personal spaces have one member")
    if conn.execute(
        "select 1 from space_member where space_id = %s and principal_id = %s", (space_id, pid)
    ).fetchone():
        return (
            "space_member",
            f"{space_id}:{pid}",
            {"space_id": space_id, "principal_id": pid, "changed": False, "epoch": space["current_epoch"]},
        )
    settle_entitlements(conn, [pid])
    _admit(conn, space, pid)
    if space["kind"] == "private":
        cross_ok, cross_reason = check_cross_division_room_allowed(
            conn, [*members(conn, space_id), pid], space_id=space_id
        )
        if not cross_ok:
            raise HTTPException(403, cross_reason or "cross-division invite denied")
    name = _principal(conn, pid)["display_name"]
    if space["kind"] == "division":
        conn.execute("insert into space_member values (%s, %s, %s)", (space_id, pid, space["current_epoch"]))
        return (
            "space_member",
            f"{space_id}:{pid}",
            {"space_id": space_id, "principal_id": pid, "changed": False, "epoch": space["current_epoch"]},
        )
    conn.execute("insert into space_member values (%s, %s, %s)", (space_id, pid, space["current_epoch"] + 1))
    info = start_new_epoch(conn, space, "member_joined")
    _event(
        conn,
        space_id,
        info["epoch"],
        f"{name} joined · agents restarted for the people now here",
        kind_detail="member_joined",
        principal_id=pid,
    )
    return (
        "space_member",
        f"{space_id}:{pid}",
        {"space_id": space_id, "principal_id": pid, "changed": True, "epoch": info["epoch"]},
    )


class ForkRoomIn(Input):
    up_to_message_id: ShortStr
    room: Named = ""
    name: Annotated[str, BeforeValidator(one_line), StringConstraints(max_length=120)] = ""


def _fork_find(conn, ask: Ask) -> dict:
    room = _target(conn, ask, ask.args.room)
    return {"space_id": room["space_id"], "up_to_message_id": ask.args.up_to_message_id}


def _fork_card(conn, ask: Ask, plan: dict) -> Proposal:
    person = ask.who.principal_id
    source, min_epoch, mine = room_scope(conn, plan["space_id"], person)
    target = conn.execute(
        "select * from message where message_id = %s and space_id = %s and thread_root_id is null",
        (plan["up_to_message_id"], plan["space_id"]),
    ).fetchone()
    if not message_visible_in_scope(conn, source, min_epoch, mine, target):
        raise HTTPException(404, "unknown message")
    tbody = target["body"] if isinstance(target.get("body"), dict) else {}
    if tbody.get("released") or tbody.get("no_reshare"):
        raise HTTPException(403, "Compliance-released items marked no-reshare cannot be forked.")
    div_labels = _division_upload_labels(conn, source)
    if div_labels and not label_set_readable(div_labels, mine):
        raise HTTPException(403, "insufficient entitlements to fork this space")
    new_name = ask.args.name or f"Diverged · {source['name']}"[:120]
    return Proposal(
        [
            ("From room", source["name"]),
            ("Up to message", plan["up_to_message_id"]),
            ("New session", new_name),
        ],
        f"Fork conversation from '{source['name']}' into personal session '{new_name}'.",
        plan,
        elsewhere=True,
        labels=sorted({*ask.labels, *(target.get("label_ids") or []), *div_labels}),
    )


def _fork_make(conn, ask: Ask, plan: dict) -> tuple[str, str, dict[str, Any]]:
    person = ask.who.principal_id
    space_id, up_to_id = plan["space_id"], plan["up_to_message_id"]
    source, min_epoch, mine = room_scope(conn, space_id, person)
    target = conn.execute(
        "select * from message where message_id = %s and space_id = %s and thread_root_id is null",
        (up_to_id, space_id),
    ).fetchone()
    if not message_visible_in_scope(conn, source, min_epoch, mine, target):
        raise HTTPException(404, "unknown message")
    tbody = target["body"] if isinstance(target.get("body"), dict) else {}
    if tbody.get("released") or tbody.get("no_reshare"):
        raise HTTPException(403, "Compliance-released items marked no-reshare cannot be forked.")
    div_labels = _division_upload_labels(conn, source)
    if div_labels and not label_set_readable(div_labels, mine):
        raise HTTPException(403, "insufficient entitlements to fork this space")
    custom_name = (ask.args.name or "").strip()[:120]
    clean_name = custom_name or f"Diverged · {source['name']}"[:120]
    new_space_id = new_id("ps")
    conn.execute(
        """insert into space (space_id, kind, name, created_by, title_customized, title_source)
           values (%s, 'personal', %s, %s, %s, %s)""",
        (new_space_id, clean_name, person, bool(custom_name), "user" if custom_name else "default"),
    )
    new_space = _space(conn, new_space_id, for_update=True)
    _admit(conn, new_space, person)
    conn.execute("insert into space_member values (%s, %s, 1)", (new_space_id, person))
    info = start_new_epoch(conn, new_space, None)
    new_permitted = set(info["permitted_label_ids"])
    src_vmodes = room_modes(conn, space_id)
    if src_vmodes["mode"] != "off":
        conn.execute(
            "update space set verification_mode = %s, verification_changed_by = %s, verification_changed_at = now() where space_id = %s",
            (src_vmodes["mode"], person, new_space_id),
        )
    src_artifacts = conn.execute(
        """select * from artifact
           where space_id = %s and epoch >= %s and created_at <= %s and deleted_at is null
             and classification_state = 'ready'
           order by created_at asc, version asc, artifact_id asc""",
        (space_id, min_epoch, target["created_at"]),
    ).fetchall()
    old_art_to_new: dict[str, str] = {}
    old_series_to_new: dict[str, str] = {}
    for art in src_artifacts:
        art_labels = sorted(set(art["label_ids"] or []) | set(div_labels))
        if not label_set_readable(art_labels, new_permitted):
            continue
        new_art_id = new_id("art")
        old_art_to_new[art["artifact_id"]] = new_art_id
        new_series_id = old_series_to_new.setdefault(art["series_id"], new_art_id)
        new_parent_id = (
            old_art_to_new.get(art["parent_artifact_id"]) if art.get("parent_artifact_id") else None
        )
        conn.execute(
            """insert into artifact (
                   artifact_id, space_id, epoch, task_id, label_ids, uri, kind, name, size_bytes,
                   uploaded_by, page_count, meta, series_id, version, parent_artifact_id,
                   title, mime_type, content_sha256, render_mode, inline_content,
                   classification_state, text_sha256, created_at
               )
               values (%s, %s, 1, null, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)""",
            (
                new_art_id,
                new_space_id,
                art_labels,
                art["uri"],
                art["kind"],
                art["name"],
                art["size_bytes"],
                art.get("uploaded_by"),
                art.get("page_count"),
                json.dumps(art.get("meta") or {}),
                new_series_id,
                int(art.get("version") or 1),
                new_parent_id,
                art.get("title") or art["name"],
                art.get("mime_type") or "",
                art.get("content_sha256") or "",
                art.get("render_mode") or "",
                art.get("inline_content"),
                art.get("classification_state") or "ready",
                art.get("text_sha256"),
                art["created_at"],
            ),
        )
        copy_text(conn, art["artifact_id"], new_art_id, new_space_id, 1)

    src_msgs = conn.execute(
        """select m.*, coalesce(p.display_name, m.author) as author_name
           from message m left join principal p on p.principal_id = m.author
           where m.space_id = %s and m.thread_root_id is null and m.epoch >= %s
             and (m.created_at < %s or (m.created_at = %s and m.message_id <= %s))
             and m.kind in ('chat', 'task', 'agent')
           order by m.created_at asc, m.message_id asc""",
        (space_id, min_epoch, target["created_at"], target["created_at"], target["message_id"]),
    ).fetchall()
    copied_msgs = 0
    for m in src_msgs:
        m_body = m["body"] if isinstance(m.get("body"), dict) else {}
        if m_body.get("released") or m_body.get("no_reshare"):
            continue
        needs_ver, check_labels = (
            message_provenance_summary(conn, m) if m["kind"] == "agent" else (False, set())
        )
        m_labels = sorted(set(m["label_ids"] or []) | set(div_labels) | check_labels)
        if not label_set_readable(m_labels, new_permitted):
            continue
        new_kind = "agent" if m["kind"] == "agent" else "chat"
        new_body = {**m_body, "forked_from_space_id": space_id, "forked_from_message_id": m["message_id"]}
        if m["kind"] == "task":
            new_body = {
                "text": str(m_body.get("prompt") or m_body.get("text") or "").strip(),
                "author_name": m["author_name"],
                "forked_from_space_id": space_id,
                "forked_from_message_id": m["message_id"],
            }
        elif m["kind"] == "agent":
            new_body["untrusted"] = True
            if src_vmodes["effective"] == "required" or needs_ver:
                new_body["verification_required"] = True
        conn.execute(
            """insert into message (message_id, space_id, epoch, author, kind, body, label_ids, task_id, created_at)
               values (%s, %s, 1, %s, %s, %s, %s, null, %s)""",
            (
                new_id("msg"),
                new_space_id,
                m["author"],
                new_kind,
                json.dumps(new_body),
                m_labels,
                m["created_at"],
            ),
        )
        copied_msgs += 1
    _event(
        conn,
        new_space_id,
        info["epoch"],
        f"Diverged from {source['name']} · {copied_msgs} messages carried over",
        kind_detail="forked",
    )
    return (
        "space",
        new_space_id,
        {
            "space_id": new_space_id,
            "name": clean_name,
            "copied_messages": copied_msgs,
            "copied_artifacts": len(old_art_to_new),
        },
    )


class UpdateRoomIn(Input):
    room: Named = ""
    name: Annotated[str, BeforeValidator(one_line), StringConstraints(max_length=120)] | None = None
    archived: bool | None = None


def _update_room_find(conn, ask: Ask) -> dict:
    if ask.args.room:
        linked = ask.args.room
        found = [
            r
            for r in ask.who.rooms.values()
            if r.space_id == linked or r.name.strip().casefold() == linked.casefold()
        ]
        if not found:
            raise HTTPException(404, "unknown room")
        if len(found) > 1:
            raise HTTPException(409, "more than one room has that name; pass its space_id")
        return {"space_id": found[0].space_id}
    return {"space_id": ask.space["space_id"]}


def _update_room_card(conn, ask: Ask, plan: dict) -> Proposal:
    person = ask.who.principal_id
    if ask.args.name is None and ask.args.archived is None:
        raise HTTPException(422, "specify name and/or archived")
    space = conn.execute("select * from space where space_id = %s", (plan["space_id"],)).fetchone()
    if not space or space["kind"] != "personal" or space["created_by"] != person:
        raise HTTPException(403, "only your own personal sessions can be renamed or archived here")
    if ask.args.name is not None:
        cleaned = ask.args.name.strip()
        if not cleaned:
            raise HTTPException(400, "session name cannot be empty")
        check_text_dlp_global(conn, actor=person, texts=[cleaned], allowed_space=space)
    if ask.args.archived is True and space.get("archived_at") is None:
        others = conn.execute(
            """select count(*)::int as cnt from space s join space_member m using (space_id)
               where m.principal_id = %s and s.kind = 'personal' and s.archived_at is null and s.space_id <> %s""",
            (person, space["space_id"]),
        ).fetchone()["cnt"]
        if others < 1:
            raise HTTPException(400, "cannot archive your only active personal session")
    changes = []
    if ask.args.name is not None:
        changes.append(("New name", ask.args.name.strip()))
    if ask.args.archived is not None:
        changes.append(("Archive", "Yes" if ask.args.archived else "Unarchive"))
    return Proposal(
        [("Session", space["name"]), *changes],
        f"Update session '{space['name']}'.",
        plan,
        elsewhere=(space["space_id"] != ask.space["space_id"]),
        labels=ask.labels,
    )


def _update_room_make(conn, ask: Ask, plan: dict) -> tuple[str, str, dict[str, Any]]:
    person = ask.who.principal_id
    space_id = plan["space_id"]
    space = _space(conn, space_id, for_update=True)
    if space["kind"] != "personal" or space["created_by"] != person:
        raise HTTPException(403, "only your own personal sessions can be renamed or archived here")
    new_name = space["name"]
    new_custom = bool(space.get("title_customized"))
    new_source = space.get("title_source") or ("user" if new_custom else "default")
    if ask.args.name is not None:
        cleaned = ask.args.name.strip()[:120]
        if not cleaned:
            raise HTTPException(400, "session name cannot be empty")
        check_text_dlp_global(conn, actor=person, texts=[cleaned], allowed_space=space)
        new_name, new_custom, new_source = cleaned, True, "user"
    if ask.args.archived is True and space.get("archived_at") is None:
        conn.execute("select pg_advisory_xact_lock(%s)", (_advisory_lock_key(f"personal_archive:{person}"),))
        others = conn.execute(
            """select count(*)::int as cnt from space s join space_member m using (space_id)
               where m.principal_id = %s and s.kind = 'personal' and s.archived_at is null and s.space_id <> %s""",
            (person, space_id),
        ).fetchone()["cnt"]
        if others < 1:
            raise HTTPException(400, "cannot archive your only active personal session")
        cancelled = conn.execute(
            "update task set status = 'cancelled', ended_at = now() where space_id = %s and status = 'running' and task_id <> %s returning task_id",
            (space_id, ask.task["task_id"]),
        ).fetchall()
        if cancelled:
            conn.execute(
                "update approval set status = 'cancelled', decided_at = now() where task_id = any(%s) and status = 'pending'",
                ([r["task_id"] for r in cancelled],),
            )
        conn.execute(
            "update space set name = %s, title_customized = %s, title_source = %s, archived_at = now() where space_id = %s",
            (new_name, new_custom, new_source, space_id),
        )
    elif ask.args.archived is False:
        conn.execute(
            "update space set name = %s, title_customized = %s, title_source = %s, archived_at = null where space_id = %s",
            (new_name, new_custom, new_source, space_id),
        )
    else:
        conn.execute(
            "update space set name = %s, title_customized = %s, title_source = %s where space_id = %s",
            (new_name, new_custom, new_source, space_id),
        )
    updated = conn.execute("select * from space where space_id = %s", (space_id,)).fetchone()
    if updated["name"] != space["name"]:
        hub.publish_space_event(space_id, "renamed", epoch=int(updated["current_epoch"]), conn=conn)
    return (
        "space",
        space_id,
        {"space_id": space_id, "name": updated["name"], "archived": updated.get("archived_at") is not None},
    )


class PromoteItemIn(Input):
    kind: Literal["artifact", "message", "thread", "grid", "memory"]
    item_id: ShortStr
    room: Named = ""


def _promote_find(conn, ask: Ask) -> dict:
    room = _target(conn, ask, ask.args.room)
    return {"space_id": room["space_id"], "kind": ask.args.kind, "item_id": ask.args.item_id}


def _promote_card(conn, ask: Ask, plan: dict) -> Proposal:
    room = conn.execute("select * from space where space_id = %s", (plan["space_id"],)).fetchone()
    if not room or room["kind"] != "private":
        raise HTTPException(400, "only private rooms have pre-join items to promote")
    seen_by, plan["people"] = _audience(conn, ask, room)
    return Proposal(
        [("Room", room["name"]), ("Item", f"{plan['kind']} {plan['item_id']}"), ("Who will see it", seen_by)],
        f"Promote pre-join {plan['kind']} '{plan['item_id']}' into the current epoch of '{room['name']}'.",
        plan,
        elsewhere=(room["space_id"] != ask.space["space_id"]),
        labels=ask.labels,
    )


def _promote_make(conn, ask: Ask, plan: dict) -> tuple[str, str, dict[str, Any]]:
    res = promote_item_in_tx(
        conn,
        plan["space_id"],
        PromoteIn(actor=ask.who.principal_id, kind=plan["kind"], item_id=plan["item_id"]),
        db=_current_database(),
    )
    return plan["kind"], plan["item_id"], res


class GridAddColumnsIn(Input):
    grid_id: ShortStr
    questions: list[GridQuestion] = Field(min_length=1, max_length=MAX_COLUMNS)


def _grid_add_cols_find(conn, ask: Ask) -> dict:
    grid, space, _reader = open_grid(conn, ask.args.grid_id, ask.who.principal_id)
    return {"grid_id": grid["grid_id"], "space_id": space["space_id"]}


def _grid_add_cols_card(conn, ask: Ask, plan: dict) -> Proposal:
    grid, space, _reader = open_grid(conn, plan["grid_id"], ask.who.principal_id)
    require_agents(conn, grid, space)
    _room, seen_by = _in_room(conn, ask, plan, ask.labels)
    titles = ", ".join(q.title for q in ask.args.questions[:6])
    return Proposal(
        [
            ("Grid", grid["title"]),
            ("Room", space["name"]),
            ("Questions", titles),
            ("Who can see it", seen_by),
        ],
        f"Add {len(ask.args.questions)} question column(s) to review grid '{grid['title']}' and start answering.",
        plan,
        elsewhere=(space["space_id"] != ask.space["space_id"]),
        labels=ask.labels,
    )


def _grid_add_cols_make(conn, ask: Ask, plan: dict) -> tuple[str, str, dict[str, Any]]:
    person = ask.who.principal_id
    grid, space, reader = open_grid(conn, plan["grid_id"], person, lock=True)
    require_agents(conn, grid, space)
    _in_room(conn, ask, plan, ask.labels)
    qs = [Question(**q.model_dump()) for q in ask.args.questions]
    col_ids = add_columns(conn, grid, space, reader, qs, [], extra_label_ids=list(ask.labels))
    rows = _visible_ids(conn, grid["grid_id"], reader, None)
    plan_cells = add_cells(conn, grid, rows, col_ids)
    plan_grid_runs(conn, grid["grid_id"], person, plan_cells)
    feed(conn, grid["grid_id"])
    _changed(conn, grid)
    return (
        "grid",
        grid["grid_id"],
        {"grid_id": grid["grid_id"], "column_ids": col_ids, "queued_cells": len(plan_cells)},
    )


class GridAddFilesIn(Input):
    grid_id: ShortStr
    artifact_ids: list[ShortStr] = Field(min_length=1, max_length=MAX_ROWS)


def _grid_add_files_find(conn, ask: Ask) -> dict:
    grid, space, _reader = open_grid(conn, ask.args.grid_id, ask.who.principal_id)
    return {
        "grid_id": grid["grid_id"],
        "space_id": space["space_id"],
        "artifact_ids": list(dict.fromkeys(ask.args.artifact_ids)),
    }


def _grid_add_files_card(conn, ask: Ask, plan: dict) -> Proposal:
    grid, space, _reader = open_grid(conn, plan["grid_id"], ask.who.principal_id)
    require_agents(conn, grid, space)
    _room, seen_by = _in_room(conn, ask, plan, ask.labels)
    return Proposal(
        [
            ("Grid", grid["title"]),
            ("Room", space["name"]),
            ("Files", f"{len(plan['artifact_ids'])} file(s)"),
            ("Who can see it", seen_by),
        ],
        f"Add {len(plan['artifact_ids'])} file(s) to review grid '{grid['title']}' and start answering.",
        plan,
        elsewhere=(space["space_id"] != ask.space["space_id"]),
        labels=ask.labels,
    )


def _grid_add_files_make(conn, ask: Ask, plan: dict) -> tuple[str, str, dict[str, Any]]:
    person = ask.who.principal_id
    grid, space, reader = open_grid(conn, plan["grid_id"], person, lock=True)
    require_agents(conn, grid, space)
    _in_room(conn, ask, plan, ask.labels)
    rows, too_old, already = add_rows(
        conn, grid, space, reader, plan["artifact_ids"], extra_label_ids=list(ask.labels)
    )
    cols = columns_of(conn, grid["grid_id"], reader)
    cells = add_cells(conn, grid, rows, [c["column_id"] for c in cols])
    plan_grid_runs(conn, grid["grid_id"], person, cells)
    feed(conn, grid["grid_id"])
    _changed(conn, grid)
    return (
        "grid",
        grid["grid_id"],
        {"grid_id": grid["grid_id"], "added": len(rows), "already_there": already, "files_too_old": too_old},
    )


class GridRerunIn(Input):
    grid_id: ShortStr
    only: Literal["all", "failed", "flagged", "not_stated"] = "failed"
    row_ids: list[ShortStr] | None = Field(default=None, max_length=MAX_ROWS)
    column_ids: list[ShortStr] | None = Field(default=None, max_length=MAX_COLUMNS)
    replace_corrections: bool = False


def _grid_rerun_find(conn, ask: Ask) -> dict:
    grid, space, _reader = open_grid(conn, ask.args.grid_id, ask.who.principal_id)
    return {"grid_id": grid["grid_id"], "space_id": space["space_id"]}


def _grid_rerun_card(conn, ask: Ask, plan: dict) -> Proposal:
    grid, space, _reader = open_grid(conn, plan["grid_id"], ask.who.principal_id)
    require_agents(conn, grid, space)
    return Proposal(
        [("Grid", grid["title"]), ("Room", space["name"]), ("Scope", ask.args.only)],
        f"Re-run {ask.args.only} cells in review grid '{grid['title']}'.",
        plan,
        elsewhere=(space["space_id"] != ask.space["space_id"]),
        labels=ask.labels,
    )


def _grid_rerun_make(conn, ask: Ask, plan: dict) -> tuple[str, str, dict[str, Any]]:
    person = ask.who.principal_id
    grid, space, reader = open_grid(conn, plan["grid_id"], person, lock=True)
    require_agents(conn, grid, space)
    visible_cols = [c["column_id"] for c in columns_of(conn, grid["grid_id"], reader)]
    visible_col_set = set(visible_cols)
    cols = (
        visible_cols
        if ask.args.column_ids is None
        else [c for c in ask.args.column_ids if c in visible_col_set]
    )
    args = reader.args(
        grid["grid_id"],
        rows=_visible_ids(conn, grid["grid_id"], reader, ask.args.row_ids),
        columns=cols,
        only=ask.args.only,
        replace=ask.args.replace_corrections,
    )
    chosen = """
        e.grid_id = %(grid)s and e.row_id = any(%(rows)s)
        and e.column_id = any(%(columns)s)
        and e.state not in ('queued', 'running')
        and case %(only)s
              when 'failed' then e.state in ('failed', 'cancelled') or e.error <> ''
              when 'flagged' then e.flag <> ''
              when 'not_stated' then exists (
                select 1 from grid_answer n
                where n.answer_id = coalesce(e.correction_id, e.answer_id) and not n.stated
                  and n.epoch between %(floor)s and %(ceiling)s and n.label_ids <@ %(labels)s::int[])
              else true end
    """
    kept = conn.execute(
        f"select count(*)::int as n from grid_cell e where {chosen} and e.correction_id is not null and not %(replace)s",
        args,
    ).fetchone()["n"]
    cells = conn.execute(
        f"""update grid_cell e set state = 'queued', attempt = attempt + 1, error = '',
                   replace_correction = e.correction_id is not null
            where {chosen} and (e.correction_id is null or %(replace)s)
            returning e.row_id, e.column_id, e.attempt""",
        args,
    ).fetchall()
    few = len({c["row_id"] for c in cells}) <= NEWEST_FIRST
    plan_grid_runs(conn, grid["grid_id"], person, cells, priority=1 if few else 0)
    feed(conn, grid["grid_id"])
    _changed(conn, grid)
    return "grid", grid["grid_id"], {"grid_id": grid["grid_id"], "asked": len(cells), "corrected_kept": kept}


class GridStopIn(Input):
    grid_id: ShortStr
    row_ids: list[ShortStr] | None = Field(default=None, max_length=MAX_ROWS)


def _grid_stop_find(conn, ask: Ask) -> dict:
    grid, space, _reader = open_grid(conn, ask.args.grid_id, ask.who.principal_id)
    return {"grid_id": grid["grid_id"], "space_id": space["space_id"]}


def _grid_stop_card(conn, ask: Ask, plan: dict) -> Proposal:
    grid, space, _reader = open_grid(conn, plan["grid_id"], ask.who.principal_id)
    return Proposal(
        [("Grid", grid["title"]), ("Room", space["name"]), ("Action", "Stop queued and running cells")],
        f"Stop active extraction work on review grid '{grid['title']}'.",
        plan,
        elsewhere=(space["space_id"] != ask.space["space_id"]),
        labels=ask.labels,
    )


def _grid_stop_make(conn, ask: Ask, plan: dict) -> tuple[str, str, dict[str, Any]]:
    person = ask.who.principal_id
    grid, _space, reader = open_grid(conn, plan["grid_id"], person, lock=True)
    rows = _visible_ids(conn, grid["grid_id"], reader, ask.args.row_ids)
    cols = [c["column_id"] for c in columns_of(conn, grid["grid_id"], reader)]
    db = _current_database()
    if db is not None:
        stopped = stop_grid_runs(conn, db, grid, rows, cols)
    else:
        conn.execute(
            """update grid_run set state = 'cancelled', finished_at = now()
               where grid_id = %s and state in ('waiting', 'started') and row_id = any(%s)""",
            (grid["grid_id"], rows),
        )
        stopped = conn.execute(
            """update grid_cell set replace_correction = false,
                      state = case when answer_id is null and correction_id is null then 'cancelled' else 'answered' end
               where grid_id = %s and state in ('queued', 'running') and row_id = any(%s) and column_id = any(%s)""",
            (grid["grid_id"], rows, cols),
        ).rowcount
    feed(conn, grid["grid_id"])
    _changed(conn, grid)
    return "grid", grid["grid_id"], {"grid_id": grid["grid_id"], "stopped": stopped}


class MonitorUpdateIn(Input):
    monitor_id: ShortStr
    name: (
        Annotated[str, BeforeValidator(one_line), StringConstraints(min_length=1, max_length=120)] | None
    ) = None
    title: (
        Annotated[str, BeforeValidator(one_line), StringConstraints(min_length=1, max_length=120)] | None
    ) = None
    subjects: list[str] | None = Field(default=None, max_length=20)
    figures: list[FigureIn] | None = Field(default=None, max_length=8)
    conditions: list[ConditionIn] | None = Field(default=None, max_length=20)
    rules: list[dict[str, Any]] | None = Field(default=None, max_length=20)
    schedule: dict[str, Any] | None = None
    on_changes: list[Literal["files", "documents", "data"]] | None = None
    tell: Literal["people", "everyone"] | None = None
    tell_people: list[str] | None = Field(default=None, max_length=50)
    post_in_room: bool | None = None
    daily_limit: int | None = Field(default=None, ge=1, le=48)
    restart: bool = False


def _merge_monitor_in(m: dict[str, Any], args: MonitorUpdateIn) -> MonitorIn:
    """Merge partial monitor update inputs with existing ``monitor`` DB columns into a validated ``MonitorIn``."""
    sub_names = {s["id"]: s["name"] for s in (m.get("subjects") or [])}
    fig_names = {f["id"]: f["name"] for f in (m.get("figures") or [])}
    existing_conditions: list[dict[str, Any]] = []
    for cond in m.get("conditions") or []:
        c = {k: v for k, v in cond.items() if k != "id"}
        if c.get("subject") in sub_names:
            c["subject"] = sub_names[c["subject"]]
        if c.get("figure") in fig_names:
            c["figure"] = fig_names[c["figure"]]
        existing_conditions.append(c)

    if args.conditions is not None:
        raw_conditions = [c.model_dump() for c in args.conditions]
    elif args.rules is not None:
        raw_conditions = list(args.rules)
    else:
        raw_conditions = existing_conditions

    raw_figures = (
        [f.model_dump() for f in args.figures]
        if args.figures is not None
        else [{"name": f["name"], "note": f.get("note", "")} for f in (m.get("figures") or [])]
    )
    raw_name = args.name if args.name is not None else (args.title if args.title is not None else m["name"])
    return parse_definition(
        {
            "name": raw_name,
            "subjects": args.subjects
            if args.subjects is not None
            else [s["name"] for s in (m.get("subjects") or [])],
            "figures": raw_figures,
            "conditions": raw_conditions,
            "schedule": args.schedule if args.schedule is not None else m["schedule"],
            "on_changes": args.on_changes if args.on_changes is not None else list(m.get("on_changes") or []),
            "tell": args.tell if args.tell is not None else m.get("tell", "people"),
            "tell_people": args.tell_people
            if args.tell_people is not None
            else list(m.get("tell_people") or []),
            "post_in_room": args.post_in_room
            if args.post_in_room is not None
            else bool(m.get("post_in_room", False)),
            "daily_limit": args.daily_limit
            if args.daily_limit is not None
            else min(48, int(m.get("daily_limit") or 12)),
        }
    )


def _mon_find(conn, ask: Ask) -> dict:
    m, _scope, space = visible_monitor(conn, ask.args.monitor_id, ask.who.principal_id)
    return {"monitor_id": m["monitor_id"], "space_id": space["space_id"]}


def _mon_update_card(conn, ask: Ask, plan: dict) -> Proposal:
    m, _scope, space = visible_monitor(conn, plan["monitor_id"], ask.who.principal_id)
    if not may_edit(m, space, ask.who.principal_id):
        raise HTTPException(403, "only the person who set this up, or the space's owner, can change it")
    _in_room(conn, ask, plan, ask.labels)
    defn = clean_definition(_merge_monitor_in(m, ask.args), old=m)
    combined_lids = sorted({*(m["label_ids"] or []), *ask.labels})
    classify_and_check_room_content(
        conn,
        space=space,
        actor=ask.who.principal_id,
        texts=extract_text_values(defn),
        existing_label_ids=combined_lids,
        epoch=int(space["current_epoch"]),
        enforce_actor=True,
        enforce_epoch=True,
        enforce_epoch_on_existing=True,
    )
    return Proposal(
        [("Monitor", defn["name"]), ("Room", space["name"]), ("Action", "Update monitor definition")],
        f"Update monitor '{m['name']}' in '{space['name']}'.",
        plan,
        elsewhere=(space["space_id"] != ask.space["space_id"]),
        labels=combined_lids,
    )


def _mon_update_make(conn, ask: Ask, plan: dict) -> tuple[str, str, dict[str, Any]]:
    person = ask.who.principal_id
    before, _scope, space = visible_monitor(conn, plan["monitor_id"], person)
    if not may_edit(before, space, person):
        raise HTTPException(403, "only the person who set this up, or the space's owner, can change it")
    stop_check(conn, plan["monitor_id"])
    m, _scope, space = visible_monitor(conn, plan["monitor_id"], person, lock=True)
    _in_room(conn, ask, plan, ask.labels)
    mon_in = _merge_monitor_in(m, ask.args)
    defn = clean_definition(mon_in, old=m)
    combined_lids = sorted({*(m["label_ids"] or []), *ask.labels})
    next_labels = classify_and_check_room_content(
        conn,
        space=space,
        actor=person,
        texts=extract_text_values(defn),
        existing_label_ids=combined_lids,
        epoch=int(space["current_epoch"]),
        enforce_actor=True,
        enforce_epoch=True,
        enforce_epoch_on_existing=True,
    )
    people = clean_people(
        conn,
        m["space_id"],
        mon_in.tell_people,
        m["created_by"],
    )
    new_cells = {(s["id"], f["id"]) for s in defn["subjects"] for f in defn["figures"]} - {
        (s["id"], f["id"]) for s in m["subjects"] for f in m["figures"]
    }
    was_attention = m["state"] == "attention"
    m = update_definition(conn, m, defn, people)
    if was_attention:
        settle_monitor_attention(
            conn, m["monitor_id"], f"Updated by {principal_name(conn, person)}", notify_users=(person,)
        )
    if set(next_labels) - set(m["label_ids"] or []):
        m = conn.execute(
            """update monitor set label_ids = (
                   select coalesce(array_agg(distinct x order by x), '{}'::int[])
                   from unnest(monitor.label_ids || %s::int[]) as x
               ) where monitor_id = %s returning *""",
            (next_labels, m["monitor_id"]),
        ).fetchone()
    if ask.args.restart:
        conn.execute(
            "update monitor set baseline_at = now(), tripped = '{}' where monitor_id = %s", (m["monitor_id"],)
        )
    conn.execute(
        "update monitor_check set status = 'cancelled', ended_at = now() where monitor_id = %s and status = 'running'",
        (m["monitor_id"],),
    )
    if (new_cells or ask.args.restart) and m["state"] in ("watching", "attention"):
        start_check(conn, m, "first")
    return (
        "monitor",
        m["monitor_id"],
        {"monitor_id": m["monitor_id"], "name": m["name"], "title": m["name"], "state": m["state"]},
    )


class MonitorIdIn(Input):
    monitor_id: ShortStr


def _mon_resume_card(conn, ask: Ask, plan: dict) -> Proposal:
    m, _scope, space = visible_monitor(conn, plan["monitor_id"], ask.who.principal_id)
    orphaned = owner_gone(conn, m)
    if not may_edit(m, space, ask.who.principal_id) and not orphaned:
        raise HTTPException(403, "only the person who set this up, or the space's owner, can resume it")
    if m["state"] != "paused":
        raise HTTPException(409, "monitor is not paused")
    if space.get("archived_at") is not None:
        raise HTTPException(409, "this conversation is archived")
    return Proposal(
        [("Monitor", m["name"]), ("Room", space["name"]), ("Action", "Resume watching")],
        f"Resume paused monitor '{m['name']}'.",
        plan,
        elsewhere=(space["space_id"] != ask.space["space_id"]),
        labels=sorted({*ask.labels, *(m["label_ids"] or [])}),
    )


def _mon_resume_make(conn, ask: Ask, plan: dict) -> tuple[str, str, dict[str, Any]]:
    person = ask.who.principal_id
    m, _scope, space = visible_monitor(conn, plan["monitor_id"], person, lock=True)
    orphaned = owner_gone(conn, m)
    if not may_edit(m, space, person) and not orphaned:
        raise HTTPException(403, "only the person who set this up, or the space's owner, can resume it")
    if m["state"] != "paused":
        raise HTTPException(409, "monitor is not paused")
    if space.get("archived_at") is not None:
        raise HTTPException(409, "this conversation is archived")
    run_as = person if orphaned else m["run_as"]
    m = conn.execute(
        """update monitor set state = 'watching', state_reason = '', run_as = %s, next_check_at = %s, fail_count = 0,
                  told_attention = false, tell_people = %s, updated_at = now() where monitor_id = %s returning *""",
        (run_as, next_check(m["schedule"]), m["tell_people"] or [person], m["monitor_id"]),
    ).fetchone()
    settle_monitor_attention(
        conn, m["monitor_id"], f"Resumed by {principal_name(conn, person)}", notify_users=(person,)
    )
    seen = conn.execute(
        """select count(distinct (subject_id, figure_id))::int as n from monitor_reading
           where monitor_id = %s and status = 'value' and created_at > now() - interval '1 hour'""",
        (m["monitor_id"],),
    ).fetchone()["n"]
    if seen < len(m["subjects"]) * len(m["figures"]) and not checking(conn, m["monitor_id"]):
        start_check(conn, m, "first")
    return "monitor", m["monitor_id"], {"monitor_id": m["monitor_id"], "state": m["state"]}


def _mon_check_now_card(conn, ask: Ask, plan: dict) -> Proposal:
    m, _scope, space = visible_monitor(conn, plan["monitor_id"], ask.who.principal_id)
    if not may_edit(m, space, ask.who.principal_id):
        raise HTTPException(403, "only the person who set this up, or the space's owner, can run a check")
    if m["state"] not in ("watching", "attention"):
        raise HTTPException(409, "start or resume the monitor first")
    if not m["figures"]:
        raise HTTPException(409, "it waits for new documents, so there is nothing to check now")
    if checks_today(conn, m["monitor_id"]) >= m["daily_limit"]:
        raise HTTPException(429, f"it has used its {m['daily_limit']} checks for today")
    return Proposal(
        [("Monitor", m["name"]), ("Room", space["name"]), ("Action", "Run check immediately")],
        f"Trigger an immediate check for monitor '{m['name']}'.",
        plan,
        elsewhere=(space["space_id"] != ask.space["space_id"]),
        labels=sorted({*ask.labels, *(m["label_ids"] or [])}),
    )


def _mon_check_now_make(conn, ask: Ask, plan: dict) -> tuple[str, str, dict[str, Any]]:
    person = ask.who.principal_id
    m, _scope, space = visible_monitor(conn, plan["monitor_id"], person, lock=True)
    if not may_edit(m, space, person):
        raise HTTPException(403, "only the person who set this up, or the space's owner, can run a check")
    if m["state"] not in ("watching", "attention"):
        raise HTTPException(409, "start or resume the monitor first")
    if not m["figures"]:
        raise HTTPException(409, "it waits for new documents, so there is nothing to check now")
    if checking(conn, m["monitor_id"]):
        return "monitor", m["monitor_id"], {"monitor_id": m["monitor_id"], "already_checking": True}
    if checks_today(conn, m["monitor_id"]) >= m["daily_limit"]:
        raise HTTPException(429, f"it has used its {m['daily_limit']} checks for today")
    start_check(conn, m, "manual")
    return "monitor", m["monitor_id"], {"monitor_id": m["monitor_id"], "started": True}


class MonitorFollowIn(Input):
    monitor_id: ShortStr
    follow: bool = True


def _mon_follow_card(conn, ask: Ask, plan: dict) -> Proposal:
    m, _scope, space = visible_monitor(conn, plan["monitor_id"], ask.who.principal_id)
    verb = "Subscribe to" if ask.args.follow else "Unsubscribe from"
    return Proposal(
        [("Monitor", m["name"]), ("Room", space["name"]), ("Action", f"{verb} alerts")],
        f"{verb} alerts for monitor '{m['name']}'.",
        plan,
        elsewhere=(space["space_id"] != ask.space["space_id"]),
        labels=sorted({*ask.labels, *(m["label_ids"] or [])}),
    )


def _mon_follow_make(conn, ask: Ask, plan: dict) -> tuple[str, str, dict[str, Any]]:
    person = ask.who.principal_id
    m, _scope, _space = visible_monitor(conn, plan["monitor_id"], person, lock=True)
    people = [p for p in m["tell_people"] if p != person]
    updated = [*people, person] if ask.args.follow else people
    conn.execute("update monitor set tell_people = %s where monitor_id = %s", (updated, m["monitor_id"]))
    return "monitor", m["monitor_id"], {"monitor_id": m["monitor_id"], "following": ask.args.follow}


def _mon_delete_card(conn, ask: Ask, plan: dict) -> Proposal:
    m, _scope, space = visible_monitor(conn, plan["monitor_id"], ask.who.principal_id)
    if not may_edit(m, space, ask.who.principal_id):
        raise HTTPException(403, "only the person who set this up, or the space's owner, can delete it")
    return Proposal(
        [("Monitor", m["name"]), ("Room", space["name"]), ("Action", "Permanently delete monitor")],
        f"Permanently delete monitor '{m['name']}' and cancel any active check.",
        plan,
        elsewhere=(space["space_id"] != ask.space["space_id"]),
        labels=sorted({*ask.labels, *(m["label_ids"] or [])}),
    )


def _mon_delete_make(conn, ask: Ask, plan: dict) -> tuple[str, str, dict[str, Any]]:
    person = ask.who.principal_id
    before, _scope, space = visible_monitor(conn, plan["monitor_id"], person)
    if not may_edit(before, space, person):
        raise HTTPException(403, "only the person who set this up, or the space's owner, can delete it")
    stop_check(conn, plan["monitor_id"])
    conn.execute("delete from monitor where monitor_id = %s", (plan["monitor_id"],))
    settle_monitor_attention(conn, plan["monitor_id"], "No longer needed", notify_users=(person,))
    return "monitor", plan["monitor_id"], {"monitor_id": plan["monitor_id"], "deleted": True}


class CalcProposePromotionIn(Input):
    calc_id: ShortStr
    target_scope: Literal["space", "group", "division", "global"]
    request_kind: Literal["publish", "update", "enable_discovery"] = "publish"
    target_space_id: OptShort = ""
    target_group_id: OptShort = ""
    target_division_id: OptShort = ""
    target_slug: Annotated[str, StringConstraints(strip_whitespace=True, max_length=48)] = ""
    desired_agent_discoverable: bool = False
    rationale: Annotated[str, StringConstraints(strip_whitespace=True, max_length=1000)] = ""


def _calc_promo_find(conn, ask: Ask) -> dict:
    a = ask.args
    t_space = a.target_space_id or (ask.space["space_id"] if a.target_scope == "space" else None)
    return {"calc_id": a.calc_id, **({"space_id": t_space} if t_space else {})}


def _calc_promo_card(conn, ask: Ask, plan: dict) -> Proposal:
    person = ask.who.principal_id
    a = ask.args
    calc_lib.require_calculators_enabled(conn, person, space_id=plan.get("space_id"))
    calc_lib.require_user_authoring_enabled(conn, person, space_id=plan.get("space_id"))
    src = conn.execute(
        "select * from calculator_def where calc_id = %s and status <> 'archived'",
        (plan["calc_id"],),
    ).fetchone()
    if not src:
        raise HTTPException(404, "calculator not found")
    if list(src.get("label_ids") or []):
        raise HTTPException(
            422, "calculators carrying restricted data labels cannot be promoted to a shared library"
        )
    if a.request_kind != "enable_discovery" and (src["scope"] != "personal" or src["owner_id"] != person):
        raise HTTPException(403, "only the owner of a personal calculator can submit it for promotion")
    return Proposal(
        [
            ("Calculator", src["title"]),
            ("Target scope", a.target_scope),
            ("Agent discoverable", "Yes" if a.desired_agent_discoverable else "No"),
        ],
        f"Submit calculator '{src['title']}' for {a.target_scope} library promotion approval.",
        plan,
        elsewhere=True,
        labels=ask.labels,
    )


def _calc_promo_make(conn, ask: Ask, plan: dict) -> tuple[str, str, dict[str, Any]]:
    person = ask.who.principal_id
    a = ask.args
    p_row = calc_lib.require_active_human(conn, person)
    target_space_id = plan.get("space_id") if a.target_scope == "space" else None
    calc_lib.require_calculators_enabled(conn, person, space_id=target_space_id)
    calc_lib.require_user_authoring_enabled(conn, person, space_id=target_space_id)
    src = conn.execute(
        """select c.*, v.document, v.document_sha256, v.test_cases
           from calculator_def c
           join calculator_def_version v on v.calc_id = c.calc_id and v.version = c.active_version
           where c.calc_id = %s and c.status <> 'archived'""",
        (plan["calc_id"],),
    ).fetchone()
    v_divs = calc_lib.viewer_divisions(conn, person, p_row)
    v_mems = calc_lib.viewer_space_memberships(conn, person)
    if not src or not calc_lib.can_read_calculator(
        conn, dict(src), person, v_divs=v_divs, v_space_memberships=v_mems
    ):
        raise HTTPException(404, "calculator not found")
    if list(src.get("label_ids") or []):
        raise HTTPException(
            422, "calculators carrying restricted data labels cannot be promoted to a shared library"
        )

    if a.request_kind == "enable_discovery":
        if src["scope"] == "personal":
            raise HTTPException(400, "personal calculators can enable discovery directly without promotion")
        target_scope = src["scope"]
        target_space_id = src.get("space_id")
        target_group_id = src.get("group_id")
        target_division_id = src.get("division_id")
        target_slug = src["slug"]
        target_calc_id = src["calc_id"]
        desired_disc = True
    else:
        if src["scope"] != "personal" or src["owner_id"] != person:
            raise HTTPException(403, "only the owner of a personal calculator can submit it for promotion")
        target_scope = a.target_scope
        target_group_id = a.target_group_id or None if target_scope == "group" else None
        target_division_id = a.target_division_id or None if target_scope == "division" else None
        target_slug = calc_lib.normalize_slug(a.target_slug or src["slug"])
        target_calc_id = None
        desired_disc = bool(a.desired_agent_discoverable)

    target_space_row = None
    if target_scope == "space":
        if not target_space_id:
            raise HTTPException(400, "target_space_id is required when target_scope='space'")
        sp, _ep, _mine = room_scope(conn, target_space_id, person)
        if sp.get("archived_at") is not None:
            raise HTTPException(409, "target space is archived")
        target_space_row = dict(sp)
    elif target_scope == "group":
        if not target_group_id:
            raise HTTPException(400, "target_group_id is required when target_scope='group'")
        if not conn.execute("select 1 from acg_group where group_id = %s", (target_group_id,)).fetchone():
            raise HTTPException(404, "unknown group")
        if target_group_id not in groups_of(conn, person) and not can(conn, person, "calculators.manage"):
            raise HTTPException(403, "you must belong to the target group to promote a calculator to it")
    elif target_scope == "division":
        if not target_division_id:
            raise HTTPException(400, "target_division_id is required when target_scope='division'")
        if not conn.execute(
            "select 1 from division where division_id = %s", (target_division_id,)
        ).fetchone():
            raise HTTPException(404, "unknown division")
        if target_division_id not in v_divs:
            raise HTTPException(403, "you do not have access to the target division")

    existing_target = conn.execute(
        """select * from calculator_def
           where scope = %s and slug = %s and status <> 'archived'
             and space_id is not distinct from %s
             and group_id is not distinct from %s
             and division_id is not distinct from %s""",
        (target_scope, target_slug, target_space_id, target_group_id, target_division_id),
    ).fetchone()
    if existing_target and not target_calc_id:
        target_calc_id = existing_target["calc_id"]
    request_kind = (
        "update" if (a.request_kind == "publish" and existing_target is not None) else a.request_kind
    )

    raw_doc = calc_lib.strip_room_provenance(
        src["document"] if isinstance(src["document"], dict) else json.loads(src["document"])
    )
    try:
        doc, _warnings = sm.normalise(raw_doc)
    except sm.ScenarioProblems as exc:
        raise HTTPException(422, str(exc)) from exc
    model = sm.load(doc)
    require_tests = target_scope in ("group", "division", "global") and request_kind != "enable_discovery"
    norm_tests, test_results = calc_lib.validate_and_run_test_cases(
        model, list(src.get("test_cases") or []), require_non_empty=require_tests
    )
    if not test_results["all_passed"]:
        raise HTTPException(
            422, f"{test_results['failed']} of {test_results['total']} golden test cases failed"
        )

    when_to_use = calc_lib.clean_single_line(src.get("when_to_use") or "", 400)
    category = calc_lib.clean_single_line(src.get("category") or "Custom", 60) or "Custom"
    tags = calc_lib.clean_tags(list(src.get("tags") or []))
    rationale = calc_lib.clean_single_line(a.rationale, 1000)
    _scan_doc_dlp(conn, doc, src["title"], src.get("description") or "", when_to_use, rationale)
    promo_texts = [
        *extract_text_values(doc),
        src["title"],
        src.get("description") or "",
        when_to_use,
        category,
        rationale,
        *tags,
    ]
    if target_scope == "space" and target_space_row is not None:
        classify_and_check_room_content(
            conn,
            space=target_space_row,
            actor=person,
            texts=promo_texts,
            existing_label_ids=src.get("label_ids") or [],
            epoch=int(target_space_row["current_epoch"]),
            enforce_actor=True,
            enforce_epoch=True,
            enforce_epoch_on_existing=True,
        )
    elif target_scope == "group" and target_group_id:
        dlp_lids = classify_text_to_label_ids(conn, promo_texts)
        if dlp_lids:
            if not label_set_readable(dlp_lids, viewer_permitted(conn, person)):
                raise HTTPException(403, "This content is restricted and cannot be promoted here.")
            if not (match_group_dlp_patterns(conn, promo_texts) <= {target_group_id}):
                raise HTTPException(403, "This content is restricted and cannot be promoted to this group.")
    else:
        check_text_dlp_global(conn, texts=promo_texts, actor=person)

    _raw, sha = calc_lib.document_digest(doc)
    policy = calc_lib.resolve_approval_policy(conn, target_scope, target_division_id)
    raw_stages = list(policy.get("stages") or [])
    if (
        target_scope == "space"
        and target_space_row
        and target_space_row.get("kind") == "private"
        and policy.get("policy_id") == "cap_default_space"
    ):
        raw_stages = [{"kind": "room_peer", "label": "Room member"}]
    snapped_stages = [
        {
            "stage": i + 1,
            "kind": st["kind"],
            **({"id": st["id"]} if st.get("id") else {}),
            "label": st.get("label") or st.get("id") or st["kind"],
            "status": "pending",
            "decided_by": None,
            "decided_at": None,
        }
        for i, st in enumerate(raw_stages)
    ]
    req_id = new_id("cpr")
    try:
        row = conn.execute(
            """insert into calculator_promotion_request (
                 request_id, request_kind, source_calc_id, source_version,
                 target_scope, target_space_id, target_group_id, target_division_id,
                 target_slug, target_calc_id, desired_agent_discoverable,
                 title, description, when_to_use, category, tags,
                 document_snapshot, document_sha256, test_cases_snapshot, test_results,
                 rationale, requested_by, stages, current_stage, allow_self_approve,
                 reminder_hours, ttl_hours, status
               )
               values (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s,
                       %s::jsonb, %s, %s::jsonb, %s::jsonb, %s, %s, %s::jsonb, 0, false, %s, %s, 'pending')
               returning *""",
            (
                req_id,
                request_kind,
                src["calc_id"],
                int(src["active_version"]),
                target_scope,
                target_space_id,
                target_group_id,
                target_division_id,
                target_slug,
                target_calc_id,
                desired_disc,
                src["title"],
                src.get("description") or "",
                when_to_use,
                category,
                tags,
                json.dumps(doc),
                sha,
                json.dumps(norm_tests),
                json.dumps(test_results),
                rationale,
                person,
                json.dumps(snapped_stages),
                int(policy.get("reminder_hours") or 24),
                int(policy.get("ttl_hours") or 168),
            ),
        ).fetchone()
    except psycopg.errors.UniqueViolation as exc:
        raise HTTPException(
            409, f"a pending promotion request already exists for '{target_slug}' in this scope"
        ) from exc
    calc_lib.notify_promotion_stage_in_tx(conn, dict(row), reminder=False)
    return (
        "calculator_promotion",
        req_id,
        {"request_id": req_id, "status": "pending", "target_scope": target_scope, "target_slug": target_slug},
    )


class WorkflowRunIn(Input):
    workflow_id: ShortStr
    input: Annotated[str, StringConstraints(strip_whitespace=True, max_length=4000)] = ""


def _wf_run_find(conn, ask: Ask) -> dict:
    wf = conn.execute(
        "select * from workflow_agent where workflow_id = %s", (ask.args.workflow_id,)
    ).fetchone()
    if not wf or not _can_view_workflow(conn, wf, ask.who.principal_id):
        raise HTTPException(404, "unknown workflow")
    return {"workflow_id": wf["workflow_id"], **({"space_id": wf["space_id"]} if wf.get("space_id") else {})}


def _wf_run_card(conn, ask: Ask, plan: dict) -> Proposal:
    wf = conn.execute(
        "select * from workflow_agent where workflow_id = %s", (plan["workflow_id"],)
    ).fetchone()
    if not wf or not _can_manage_workflow(conn, wf, ask.who.principal_id):
        raise HTTPException(403, "not authorized to run this workflow")
    if wf["scope"] == "template":
        raise HTTPException(400, "cannot run a template directly; instantiate it first")
    if not wf["enabled"]:
        raise HTTPException(409, "workflow is disabled; turn it on first before running it")
    if plan.get("space_id"):
        _in_room(conn, ask, plan, ask.labels)
    return Proposal(
        [("Workflow", wf["name"]), ("Scope", wf["scope"]), ("Output", wf["output_mode"])],
        ask.args.input or f"Run workflow '{wf['name']}' now.",
        plan,
        elsewhere=True,
        labels=sorted({*ask.labels, *(wf.get("label_ids") or [])}),
    )


def _wf_run_make(conn, ask: Ask, plan: dict) -> tuple[str, str, dict[str, Any]]:
    person = ask.who.principal_id
    wf = conn.execute(
        "select * from workflow_agent where workflow_id = %s", (plan["workflow_id"],)
    ).fetchone()
    if not wf or not _can_manage_workflow(conn, wf, person):
        raise HTTPException(403, "not authorized to run this workflow")
    if not wf["enabled"]:
        raise HTTPException(409, "workflow is disabled")
    if plan.get("space_id"):
        _in_room(conn, ask, plan, ask.labels)
    untrusted = task_has_untrusted_reads(conn, ask.task["root_task_id"], exempt_history=True)
    run = launch_workflow_run(
        conn,
        wf,
        trigger_id=None,
        trigger_kind="manual",
        event_ids=[],
        chain_depth=0,
        untrusted=untrusted,
        manual_input=ask.args.input,
        manual_actor=person,
        extra_label_ids=ask.labels,
    )
    return (
        "workflow_run",
        run["run_id"],
        {"run_id": run["run_id"], "workflow_id": wf["workflow_id"], "status": run["status"]},
    )


class MemoryPinIn(Input):
    title: Annotated[str, BeforeValidator(one_line), StringConstraints(max_length=160)] = ""
    body: Annotated[str, StringConstraints(strip_whitespace=True, max_length=4000)] = ""
    source_message_id: OptShort = ""
    room: Named = ""


def _mem_pin_find(conn, ask: Ask) -> dict:
    room = _target(conn, ask, ask.args.room)
    return {"space_id": room["space_id"]}


def _mem_pin_card(conn, ask: Ask, plan: dict) -> Proposal:
    if not ask.args.body and not ask.args.source_message_id:
        raise HTTPException(422, "provide body text or source_message_id")
    room, seen_by = _in_room(conn, ask, plan, ask.labels)
    preview = ask.args.body[:400] or f"Pin message {ask.args.source_message_id}"
    return Proposal(
        [("Room", room["name"]), ("Title", ask.args.title or "Pinned note"), ("Who can see it", seen_by)],
        preview,
        plan,
        elsewhere=(room["space_id"] != ask.space["space_id"]),
        labels=ask.labels,
    )


def _mem_pin_make(conn, ask: Ask, plan: dict) -> tuple[str, str, dict[str, Any]]:
    person = ask.who.principal_id
    space_id = plan["space_id"]
    space = _space(conn, space_id, for_update=False)
    mem = conn.execute(
        "select joined_epoch from space_member where space_id = %s and principal_id = %s",
        (space_id, person),
    ).fetchone()
    if not mem:
        raise HTTPException(403, "not a member")
    mine = viewer_permitted(conn, person)
    title = ask.args.title.strip()[:160]
    text_body = ask.args.body.strip()[:4000]
    labels = list(ask.labels)
    source_msg_id = ask.args.source_message_id or None
    task_id = ask.task["task_id"]
    pin_untrusted = task_has_untrusted_reads(conn, ask.task["root_task_id"], exempt_history=True)
    pin_truncated = False

    if source_msg_id:
        src_msg = conn.execute(
            "select * from message where message_id = %s and space_id = %s", (source_msg_id, space_id)
        ).fetchone()
        min_ep = int(mem["joined_epoch"]) if space["kind"] == "private" else 0
        if not message_visible_in_scope(conn, space, min_ep, set(mine), src_msg):
            raise HTTPException(404, "unknown message")
        src_body = src_msg.get("body") or {}
        if src_body.get("released") or src_body.get("no_reshare"):
            raise HTTPException(403, "Compliance-released items marked no-reshare cannot be pinned.")
        epoch, labels, _rid = effective_thread_visibility(
            conn, space, epoch=int(src_msg["epoch"]), label_ids=labels, source_message=src_msg
        )
        raw_text = text_with_notes(src_body).strip()
        pin_truncated = len(raw_text) > 4000
        text_body = raw_text[:4000]
        if not title:
            said = str(src_body.get("text") or "").strip()
            title = (said.splitlines()[0] if said else "Pinned insight").lstrip("#*•- ").strip()[
                :90
            ] or "Pinned insight"
    else:
        epoch = int(space["current_epoch"])

    if not text_body:
        raise HTTPException(400, "memory body cannot be empty")
    from session_svc.memory.engine import _record_version, add_memory_evidence, assert_no_secrets

    assert_no_secrets(title, text_body)
    labels = classify_and_check_room_content(
        conn,
        space=space,
        actor=person,
        texts=[title, text_body],
        existing_label_ids=labels,
        epoch=epoch,
        enforce_actor=True,
        enforce_epoch=True,
        enforce_epoch_on_existing=False,
        include_space_admission=True,
    )
    if labels and not label_set_readable(labels, mine):
        raise HTTPException(403, "creator lacks required label entitlements")
    cur_ep = epoch_info(conn, space_id, int(space["current_epoch"]))
    if cur_ep and not label_set_readable(labels, set(cur_ep["permitted_label_ids"])):
        raise HTTPException(403, "memory labels exceed current room scope")

    memory_id = new_id("mem")
    row = conn.execute(
        """insert into memory (
             memory_id, space_id, epoch, task_id, source_message_id, label_ids,
             title, body, created_by, pinned, untrusted, truncated,
             scope, kind, authority, status, origin, updated_by
           )
           values (%s, %s, %s, %s, %s, %s, %s, %s, %s, true, %s, %s, 'space', 'reference', 'data', 'active', 'human', %s)
           returning *""",
        (
            memory_id,
            space_id,
            epoch,
            task_id,
            source_msg_id,
            labels,
            title,
            text_body,
            person,
            pin_untrusted,
            pin_truncated,
            person,
        ),
    ).fetchone()
    _record_version(conn, dict(row), edited_by=person, change_note="Pinned via agent")
    add_memory_evidence(
        conn,
        memory_id=memory_id,
        kind="pin",
        space_id=space_id,
        message_id=source_msg_id,
        task_id=task_id,
        speaker_id=person,
        quote=text_body[:400],
        label_ids=labels,
    )
    hub.publish_space_event(space_id, "memory", epoch=epoch, vis_epoch=epoch, vis_labels=labels, conn=conn)
    return "memory", memory_id, {"memory_id": memory_id, "space_id": space_id, "title": title}


class MemoryUnpinIn(Input):
    memory_id: ShortStr
    room: Named = ""


def _mem_unpin_find(conn, ask: Ask) -> dict:
    row = conn.execute(
        "select memory_id, space_id from memory where memory_id = %s and scope = 'space' and status = 'active'",
        (ask.args.memory_id,),
    ).fetchone()
    if not row:
        raise HTTPException(404, "unknown memory")
    return {"memory_id": row["memory_id"], "space_id": row["space_id"]}


def _mem_unpin_card(conn, ask: Ask, plan: dict) -> Proposal:
    person = ask.who.principal_id
    space, min_epoch, mine = room_scope(
        conn, plan["space_id"], person, not_member_status=404, not_member_detail="unknown memory"
    )
    row = conn.execute(
        "select * from memory where memory_id = %s and space_id = %s and scope = 'space' and status = 'active'",
        (plan["memory_id"], plan["space_id"]),
    ).fetchone()
    if not row or row["epoch"] < min_epoch or not label_set_readable(row["label_ids"], mine):
        raise HTTPException(404, "unknown memory")
    if space["kind"] == "division":
        if row["created_by"] != person and not can(
            conn, person, "content.moderate", space.get("division_id")
        ):
            raise HTTPException(403, "only the author or a division admin can unpin this item")
    elif space["kind"] == "private" and row["created_by"] != person:
        raise HTTPException(403, "only the author of this pin can unpin it in a private room")
    return Proposal(
        [
            ("Room", space["name"]),
            ("Pinned note", row["title"] or row["memory_id"]),
            ("Action", "Remove pin"),
        ],
        f"Remove pinned room note '{row['title'] or row['memory_id']}'.",
        plan,
        elsewhere=(space["space_id"] != ask.space["space_id"]),
        labels=sorted({*ask.labels, *(row["label_ids"] or [])}),
    )


def _mem_unpin_make(conn, ask: Ask, plan: dict) -> tuple[str, str, dict[str, Any]]:
    person = ask.who.principal_id
    space, min_epoch, mine = room_scope(
        conn, plan["space_id"], person, not_member_status=404, not_member_detail="unknown memory"
    )
    row = conn.execute(
        "select * from memory where memory_id = %s and space_id = %s and scope = 'space' and status = 'active'",
        (plan["memory_id"], plan["space_id"]),
    ).fetchone()
    if not row or row["epoch"] < min_epoch or not label_set_readable(row["label_ids"], mine):
        raise HTTPException(404, "unknown memory")
    if space["kind"] == "division":
        if row["created_by"] != person and not can(
            conn, person, "content.moderate", space.get("division_id")
        ):
            raise HTTPException(403, "only the author or a division admin can unpin this item")
    elif space["kind"] == "private" and row["created_by"] != person:
        raise HTTPException(403, "only the author of this pin can unpin it in a private room")
    conn.execute("delete from memory where memory_id = %s", (plan["memory_id"],))
    hub.publish_space_event(
        plan["space_id"],
        "memory",
        epoch=int(row["epoch"]),
        vis_epoch=int(row["epoch"]),
        vis_labels=list(row["label_ids"] or []),
        conn=conn,
    )
    return "memory", plan["memory_id"], {"memory_id": plan["memory_id"], "deleted": True}


class CommentAddIn(Input):
    artifact_id: ShortStr
    body: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=2000)]
    anchor: dict[str, Any] = Field(default_factory=dict)
    reply_to: OptShort = ""


def _comment_add_find(conn, ask: Ask) -> dict:
    art = conn.execute(
        "select artifact_id, space_id from artifact where artifact_id = %s and deleted_at is null",
        (ask.args.artifact_id,),
    ).fetchone()
    if not art:
        raise HTTPException(404, "unknown artifact")
    return {"artifact_id": art["artifact_id"], "space_id": art["space_id"]}


def _comment_add_card(conn, ask: Ask, plan: dict) -> Proposal:
    if not _has_visible_text(ask.args.body):
        raise HTTPException(400, "comment body cannot be empty")
    space, _mem, art, _mine = viewer_artifact(
        conn, plan["space_id"], plan["artifact_id"], ask.who.principal_id
    )
    if space.get("archived_at") is not None:
        raise HTTPException(409, "this session is archived; unarchive it to comment")
    _room, seen_by = _in_room(conn, ask, plan, sorted({*ask.labels, *(art["label_ids"] or [])}))
    return Proposal(
        [("Document", art.get("title") or art["name"]), ("Room", space["name"]), ("Who can see it", seen_by)],
        ask.args.body[:400],
        plan,
        elsewhere=(space["space_id"] != ask.space["space_id"]),
        labels=sorted({*ask.labels, *(art["label_ids"] or [])}),
    )


def _comment_add_make(conn, ask: Ask, plan: dict) -> tuple[str, str, dict[str, Any]]:
    person = ask.who.principal_id
    space, mem, art, mine = viewer_artifact(conn, plan["space_id"], plan["artifact_id"], person)
    if space.get("archived_at") is not None:
        raise HTTPException(409, "this session is archived; unarchive it to comment")
    labels = set(art["label_ids"] or []) | set(ask.labels)
    parent_id = None
    comment_epoch = version_epoch(space, int(art["epoch"]))
    if ask.args.reply_to:
        min_ep = mem["joined_epoch"] if space["kind"] == "private" else 0
        parent = None
        for c in load_comments(
            conn, space["space_id"], [art["series_id"]], min_epoch=min_ep, readers=[mine], limit=10000
        ):
            for row in (c, *c["replies"]):
                if row["comment_id"] == ask.args.reply_to and row["deleted_at"] is None:
                    parent = row
                    break
        if not parent:
            raise HTTPException(404, "unknown parent comment")
        parent_id = parent["parent_comment_id"] or parent["comment_id"]
        count = conn.execute(
            "select count(*)::int as n from artifact_comment where parent_comment_id = %s", (parent_id,)
        ).fetchone()["n"]
        if count >= MAX_REPLIES:
            raise HTTPException(409, "this comment has too many replies")
        on = parent["artifact_id"]
        labels |= {*(parent["label_ids"] or []), *(parent["parent_label_ids"] or [])}
        if space["kind"] == "private":
            comment_epoch = min(comment_epoch, int(parent["epoch"]), int(parent["parent_epoch"]))
        stored = "{}"
    else:
        on = art["artifact_id"]
        mode = effective_render_mode(art.get("render_mode"), art["kind"], art["name"])
        typed = normalize_anchor(ask.args.anchor, mode)
        if typed is None:
            _validate_flat_anchor(ask.args.anchor)
        stored = anchor_json(typed if typed is not None else ask.args.anchor)
        if typed is None and len(stored.encode("utf-8")) > MAX_ANCHOR_BYTES:
            raise HTTPException(400, "comment anchor metadata exceeds 1 KB limit")
    text = ask.args.body.strip()
    people, _role = parse_mentions(text, room_people(conn, space["space_id"]))
    sorted_labels = classify_and_check_room_content(
        conn,
        space=space,
        actor=person,
        texts=[text],
        existing_label_ids=labels,
        epoch=comment_epoch,
        enforce_actor=True,
        enforce_epoch=True,
        enforce_epoch_on_existing=False,
        include_space_admission=False,
    )
    cid = new_id("cmt")
    conn.execute(
        """insert into artifact_comment
             (comment_id, artifact_id, series_id, space_id, epoch, label_ids, author, anchor, body, parent_comment_id, mentions)
           values (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)""",
        (
            cid,
            on,
            art["series_id"],
            space["space_id"],
            comment_epoch,
            sorted_labels,
            person,
            stored,
            text,
            parent_id,
            people,
        ),
    )
    told = [p for p in people if p != person]
    if told:
        seers = who_can_see(conn, space, told, epoch=comment_epoch, label_ids=sorted_labels)
        if seers:
            who_row = _principal(conn, person)
            notify(
                conn,
                seers,
                kind="mention",
                title=f"{who_row['display_name']} mentioned you in a comment on {art.get('title') or art['name']}",
                body=f"{art.get('title') or art['name']}: {text}",
                link=f"/spaces/{space['space_id']}/artifacts/{art['artifact_id']}?comment={parent_id or cid}",
                space_id=space["space_id"],
                epoch=comment_epoch,
                label_ids=sorted_labels,
                source={
                    "feature": "comment",
                    "ref": cid,
                    "comment_id": cid,
                    "artifact_id": art["artifact_id"],
                },
                dedupe_key=f"mention:{cid}",
            )
    hub.publish_space_event(
        space["space_id"],
        "comment",
        epoch=comment_epoch,
        vis_epoch=comment_epoch,
        vis_labels=sorted_labels,
        conn=conn,
    )
    return "comment", cid, {"comment_id": cid, "artifact_id": on, "space_id": space["space_id"]}


class CommentResolveIn(Input):
    comment_id: ShortStr
    status: Literal["resolved", "open"] = "resolved"


def _comment_resolve_find(conn, ask: Ask) -> dict:
    row = conn.execute(
        "select comment_id, artifact_id, space_id from artifact_comment where comment_id = %s and deleted_at is null",
        (ask.args.comment_id,),
    ).fetchone()
    if not row:
        raise HTTPException(404, "unknown comment")
    return {"comment_id": row["comment_id"], "artifact_id": row["artifact_id"], "space_id": row["space_id"]}


def _comment_resolve_card(conn, ask: Ask, plan: dict) -> Proposal:
    person = ask.who.principal_id
    space, mem, art, mine = viewer_artifact(conn, plan["space_id"], plan["artifact_id"], person)
    min_ep = mem["joined_epoch"] if space["kind"] == "private" else 0
    found = next(
        (
            c
            for c in load_comments(
                conn, space["space_id"], [art["series_id"]], min_epoch=min_ep, readers=[mine], limit=10000
            )
            if c["comment_id"] == plan["comment_id"] and c["deleted_at"] is None
        ),
        None,
    )
    if not found:
        raise HTTPException(404, "unknown top-level comment")
    can_settle = (
        found["author"] == person
        or space["kind"] == "private"
        or can(conn, person, "content.moderate", space.get("division_id"))
    )
    if not can_settle:
        raise HTTPException(403, "only the comment author or an admin can update this comment")
    return Proposal(
        [
            ("Document", art.get("title") or art["name"]),
            ("Comment", found["body"][:80]),
            ("New status", ask.args.status),
        ],
        f"Mark comment '{found['comment_id']}' as {ask.args.status}.",
        plan,
        elsewhere=(space["space_id"] != ask.space["space_id"]),
        labels=sorted({*ask.labels, *(found["label_ids"] or [])}),
    )


def _comment_resolve_make(conn, ask: Ask, plan: dict) -> tuple[str, str, dict[str, Any]]:
    person = ask.who.principal_id
    space, mem, art, mine = viewer_artifact(conn, plan["space_id"], plan["artifact_id"], person)
    min_ep = mem["joined_epoch"] if space["kind"] == "private" else 0
    c = next(
        (
            x
            for x in load_comments(
                conn, space["space_id"], [art["series_id"]], min_epoch=min_ep, readers=[mine], limit=10000
            )
            if x["comment_id"] == plan["comment_id"] and x["deleted_at"] is None
        ),
        None,
    )
    if not c:
        raise HTTPException(404, "unknown top-level comment")
    done = ask.args.status == "resolved"
    row = conn.execute(
        """update artifact_comment
           set status = %s, resolved_by = %s, resolved_at = case when %s then now() end
           where comment_id = %s returning *""",
        (ask.args.status, person if done else None, done, plan["comment_id"]),
    ).fetchone()
    ev_ep = (
        min(version_epoch(space, int(art["epoch"])), int(c["epoch"]))
        if space["kind"] == "private"
        else int(space["current_epoch"])
    )
    ev_labels = sorted(set(row["label_ids"] or []) | set(art["label_ids"] or []))
    hub.publish_space_event(
        space["space_id"], "comment", epoch=ev_ep, vis_epoch=ev_ep, vis_labels=ev_labels, conn=conn
    )
    return "comment", plan["comment_id"], {"comment_id": plan["comment_id"], "status": ask.args.status}


class ReviewApplyCommentsIn(Input):
    artifact_id: ShortStr
    comment_ids: list[ShortStr] = Field(min_length=1, max_length=25)
    instruction: Annotated[str, StringConstraints(strip_whitespace=True, max_length=4000)] = ""
    role: Literal["lead", "analyst", "researcher", "reviewer"] = "lead"


def _review_apply_find(conn, ask: Ask) -> dict:
    art = conn.execute(
        "select artifact_id, space_id from artifact where artifact_id = %s and deleted_at is null",
        (ask.args.artifact_id,),
    ).fetchone()
    if not art:
        raise HTTPException(404, "unknown artifact")
    return {"artifact_id": art["artifact_id"], "space_id": art["space_id"]}


def _review_apply_card(conn, ask: Ask, plan: dict) -> Proposal:
    person = ask.who.principal_id
    _in_room(conn, ask, plan, ask.labels)
    space, _mem, art, mine = viewer_artifact(conn, plan["space_id"], plan["artifact_id"], person)
    if space.get("archived_at") is not None:
        raise HTTPException(409, "this session is archived")
    mode = review_mode(art)
    if mode not in REVIEW_TEXT_MODES:
        raise HTTPException(
            400,
            "agent review application currently supports inline text/markdown/html/chart/csv/json documents",
        )
    epoch = int(space["current_epoch"])
    permitted = set(epoch_info(conn, space["space_id"], epoch)["permitted_label_ids"])
    since = _room_file_min_epoch(conn, space)
    if (space["kind"] == "private" and art["epoch"] < since) or not label_set_readable(
        art["label_ids"], permitted
    ):
        raise HTTPException(403, "not everyone in this room can see this document")
    found = {
        c["comment_id"]: c
        for c in load_comments(
            conn,
            space["space_id"],
            [art["series_id"]],
            min_epoch=since,
            readers=[mine, permitted],
            open_only=True,
            limit=1000,
        )
    }
    wanted = list(dict.fromkeys(ask.args.comment_ids))
    if any(i not in found for i in wanted):
        raise HTTPException(409, "some comments were resolved, deleted, or are not accessible to the room")
    return Proposal(
        [
            ("Document", art.get("title") or art["name"]),
            ("Comments", f"{len(wanted)} open comment(s)"),
            ("Room", space["name"]),
        ],
        ask.args.instruction
        or f"Apply {len(wanted)} review comment(s) to '{art.get('title') or art['name']}'.",
        plan,
        elsewhere=(space["space_id"] != ask.space["space_id"]),
        labels=sorted({*ask.labels, *(art["label_ids"] or []), *comment_labels([found[i] for i in wanted])}),
    )


def _review_apply_make(conn, ask: Ask, plan: dict) -> tuple[str, str, dict[str, Any]]:
    person = ask.who.principal_id
    wanted = list(dict.fromkeys(ask.args.comment_ids))
    _in_room(conn, ask, plan, ask.labels)
    space, _mem, art, mine = viewer_artifact(conn, plan["space_id"], plan["artifact_id"], person)
    if space.get("archived_at") is not None:
        raise HTTPException(409, "this session is archived")
    require_enabled_model(latest_platform_config(conn), None)
    mode = review_mode(art)
    if mode not in REVIEW_TEXT_MODES:
        raise HTTPException(400, "comments can only be applied directly to inline text documents here")
    conn.execute("select artifact_id from artifact where series_id = %s for update", (art["series_id"],))
    epoch = int(space["current_epoch"])
    permitted = set(epoch_info(conn, space["space_id"], epoch)["permitted_label_ids"])
    since = _room_file_min_epoch(conn, space)
    found = {
        c["comment_id"]: c
        for c in load_comments(
            conn,
            space["space_id"],
            [art["series_id"]],
            min_epoch=since,
            readers=[mine, permitted],
            open_only=True,
            limit=1000,
        )
    }
    if any(i not in found for i in wanted):
        raise HTTPException(409, "some comments are no longer open")
    comments = [found[i] for i in wanted]
    text = art.get("inline_content") or ""
    blocks = (
        chart_blocks(text) if mode == "chart" else text_blocks(text, paragraphs=mode in ("markdown", "text"))
    )
    if not blocks:
        raise HTTPException(400, "this document has no text to change")
    size, partial = 0, False
    for n, b in enumerate(blocks):
        size += len(b["text"]) + len(b["ref"]) + 24
        if size > MAX_PROMPT_CHARS:
            blocks, partial = blocks[:n], True
            break
    review_id = new_id("rvw")
    labels = classify_and_check_room_content(
        conn,
        space=space,
        actor=person,
        texts=[ask.args.instruction],
        existing_label_ids=sorted({*ask.labels, *(art["label_ids"] or []), *comment_labels(comments)}),
        epoch=epoch,
        enforce_actor=True,
        enforce_epoch=True,
        enforce_epoch_on_existing=False,
        include_space_admission=(space["kind"] == "private" and bool(space.get("admission"))),
    )
    try:
        with conn.transaction():
            review = conn.execute(
                """insert into artifact_review
                     (review_id, space_id, epoch, label_ids, series_id, artifact_id, requested_by, role, instruction, comment_ids)
                   values (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s) returning *""",
                (
                    review_id,
                    space["space_id"],
                    epoch,
                    labels,
                    art["series_id"],
                    art["artifact_id"],
                    person,
                    ask.args.role,
                    ask.args.instruction.strip(),
                    wanted,
                ),
            ).fetchone()
    except psycopg.errors.UniqueViolation as exc:
        raise HTTPException(409, "comments are already being applied to this document") from exc
    enqueue_run(
        conn,
        space_id=space["space_id"],
        requested_by=person,
        role=ask.args.role if ask.args.role in CHAT_ROLES else "lead",
        prompt=review_prompt(art, mode, blocks, comments, ask.args.instruction, partial=partial, other=""),
        purpose=REVIEW_PURPOSE,
        purpose_ref=review_id,
        result_schema=review_result_schema(len(wanted)),
        group_key=f"review:{space['space_id']}",
        group_limit=3,
        allowed_tools=REVIEW_READ_TOOLS,
        source_artifact_ids=[art["artifact_id"]],
        extra_spec={"source_taint_label_ids": labels},
    )
    review_signal(conn, review)
    return (
        "review",
        review_id,
        {
            "review_id": review_id,
            "artifact_id": art["artifact_id"],
            "status": review["status"],
            "comment_count": len(wanted),
        },
    )


class FileSourceImportIn(Input):
    source_id: ShortStr
    at: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=1000)]
    room: Named = ""


def _fs_import_find(conn, ask: Ask) -> dict:
    room = _target(conn, ask, ask.args.room)
    src = usable_file_source(conn, ask.args.source_id, ask.who.principal_id)
    return {"source_id": src["source_id"], "space_id": room["space_id"], "at": ask.args.at}


def _fs_import_card(conn, ask: Ask, plan: dict) -> Proposal:
    src = usable_file_source(conn, plan["source_id"], ask.who.principal_id)
    src_lids = (
        [intern_label(conn, Label.of(any_of=list(src["allowed_groups"])))]
        if src.get("allowed_groups")
        else []
    )
    needed_labels = sorted({*ask.labels, *src_lids})
    room, seen_by = _in_room(conn, ask, plan, needed_labels)
    return Proposal(
        [
            ("Source", src["name"]),
            ("File", plan["at"]),
            ("Target room", room["name"]),
            ("Who can see it", seen_by),
        ],
        f"Import '{plan['at']}' from {src['name']} into '{room['name']}'.",
        plan,
        elsewhere=(room["space_id"] != ask.space["space_id"]),
        labels=needed_labels,
    )


def _fs_import_make(conn, ask: Ask, plan: dict) -> tuple[str, str, dict[str, Any]]:
    """Standalone local-folder fallback when ``CONCLAVE_EDGE_URL`` is unset (edge path runs outside DB tx in router)."""
    from session_svc.platform_tools.reading import _safe_folder_path

    person = ask.who.principal_id
    src = usable_file_source(conn, plan["source_id"], person)
    space = _space(conn, plan["space_id"], for_update=False)
    if space.get("archived_at") is not None:
        raise HTTPException(409, "target room is archived")
    if src["kind"] != "folder":
        raise HTTPException(502, "Microsoft 365 import requires CONCLAVE_EDGE_URL to be configured")
    target = _safe_folder_path(str((src.get("settings") or {}).get("path") or ""), plan["at"])
    if not target.is_file():
        raise HTTPException(404, "file not found in folder source")
    data = target.read_bytes()
    if len(data) > _MAX_FOLDER_IMPORT_BYTES:
        raise HTTPException(413, "file exceeds maximum import size (25 MB)")
    sha = hashlib.sha256(data).hexdigest()
    mime = mimetypes.guess_type(target.name)[0] or "application/octet-stream"
    text_sample = ""
    if mime.startswith("text/") or target.suffix.lower() in (".md", ".txt", ".csv", ".json"):
        text_sample = data.decode("utf-8", errors="replace")[:200_000]
    src_lids = (
        [intern_label(conn, Label.of(any_of=list(src["allowed_groups"])))]
        if src.get("allowed_groups")
        else []
    )
    labels = classify_and_check_room_content(
        conn,
        space=space,
        actor=person,
        texts=[target.name, text_sample] if text_sample else [target.name],
        existing_label_ids=sorted({*ask.labels, *src_lids}),
        epoch=int(space["current_epoch"]),
        enforce_actor=True,
        enforce_epoch=True,
        enforce_epoch_on_existing=True,
        include_space_admission=True,
    )
    base = os.environ.get("CONCLAVE_ARTIFACT_BASE", "").strip()
    if base.startswith("file://"):
        copy_dir = Path(base.removeprefix("file://")) / space["space_id"] / f"epoch-{space['current_epoch']}"
    else:
        copy_dir = Path(tempfile.gettempdir()) / "conclave-folder-imports" / space["space_id"]
    copy_dir.mkdir(parents=True, exist_ok=True)
    copy_path = copy_dir / f"{new_id('imp')}_{target.name}"
    copy_path.write_bytes(data)
    stored = StoredFile(
        uri=f"file://{copy_path}",
        name=target.name,
        kind="file",
        size_bytes=len(data),
        meta={
            "mime_type": mime,
            "content_sha256": sha,
            "imported_from_source_id": src["source_id"],
            "imported_path": plan["at"].lstrip("/"),
        },
    )
    saved = save_artifact(
        conn,
        stored,
        space=space,
        saved_by=person,
        label_ids=labels,
        inline_content=text_sample if (text_sample and len(data) <= 512_000) else None,
    )
    hub.publish_space_event(
        space["space_id"],
        "artifact",
        epoch=int(space["current_epoch"]),
        vis_epoch=int(space["current_epoch"]),
        vis_labels=labels,
        conn=conn,
    )
    return (
        "artifact",
        saved["artifact_id"],
        {"artifact_id": saved["artifact_id"], "name": target.name, "space_id": space["space_id"]},
    )


class DigestMarkIn(Input):
    item_id: ShortStr
    status: Literal["active", "saved", "dismissed", "acted"]


def _digest_mark_find(conn, ask: Ask) -> dict:
    item = conn.execute("select * from digest_item where item_id = %s", (ask.args.item_id,)).fetchone()
    if not item:
        raise HTTPException(404, "unknown digest item")
    return {"item_id": item["item_id"], "space_id": item["space_id"]}


def _digest_mark_card(conn, ask: Ask, plan: dict) -> Proposal:
    person = ask.who.principal_id
    item = conn.execute("select * from digest_item where item_id = %s", (plan["item_id"],)).fetchone()
    if not item:
        raise HTTPException(404, "unknown digest item")
    space, min_epoch, mine = room_scope(conn, item["space_id"], person)
    if (
        (item["principal_id"] and item["principal_id"] != person)
        or (space["kind"] == "private" and item["epoch"] < min_epoch)
        or not label_set_readable(item["label_ids"], mine)
    ):
        raise HTTPException(404, "unknown digest item")
    return Proposal(
        [("Digest item", item["title"]), ("New status", ask.args.status)],
        f"Mark Daily Digest item '{item['title']}' as {ask.args.status}.",
        plan,
        elsewhere=True,
        labels=sorted({*ask.labels, *(item["label_ids"] or [])}),
    )


def _digest_mark_make(conn, ask: Ask, plan: dict) -> tuple[str, str, dict[str, Any]]:
    person = ask.who.principal_id
    item = conn.execute("select * from digest_item where item_id = %s", (plan["item_id"],)).fetchone()
    if not item:
        raise HTTPException(404, "unknown digest item")
    space, min_epoch, mine = room_scope(conn, item["space_id"], person)
    if (
        (item["principal_id"] and item["principal_id"] != person)
        or (space["kind"] == "private" and item["epoch"] < min_epoch)
        or not label_set_readable(item["label_ids"], mine)
    ):
        raise HTTPException(404, "unknown digest item")
    conn.execute(
        """insert into digest_user_state (item_id, principal_id, status, updated_at)
           values (%s, %s, %s, now())
           on conflict (item_id, principal_id) do update
             set status = excluded.status, updated_at = now()""",
        (plan["item_id"], person, ask.args.status),
    )
    return "digest_item", plan["item_id"], {"item_id": plan["item_id"], "status": ask.args.status}


class NotificationsManageIn(Input):
    action: Literal["mark_read", "mark_unread", "clear", "mute_room", "unmute_room", "set_preferences"]
    notification_ids: list[ShortStr] = Field(default_factory=list, max_length=200)
    all: bool = False
    room: Named = ""
    quiet_enabled: bool | None = None
    quiet_start: OptShort = ""
    quiet_end: OptShort = ""
    brief_enabled: bool | None = None
    brief_time: OptShort = ""
    time_zone: OptShort = ""


def _notif_find(conn, ask: Ask) -> dict:
    if ask.args.action in ("mute_room", "unmute_room"):
        room = _target(conn, ask, ask.args.room)
        return {"space_id": room["space_id"], "action": ask.args.action}
    return {"action": ask.args.action}


def _notif_card(conn, ask: Ask, plan: dict) -> Proposal:
    a = ask.args
    if a.action == "set_preferences":
        if a.time_zone:
            try:
                ZoneInfo(a.time_zone)
            except ZoneInfoNotFoundError as exc:
                raise HTTPException(400, f"unknown time zone: {a.time_zone}") from exc
        for val in (a.quiet_start, a.quiet_end, a.brief_time):
            if val:
                try:
                    time.fromisoformat(val)
                except ValueError as exc:
                    raise HTTPException(400, f"invalid HH:MM clock time: {val}") from exc
    return Proposal(
        [
            ("Action", a.action),
            (
                "Scope",
                plan.get("space_id")
                or ("All notifications" if a.all else f"{len(a.notification_ids)} item(s)"),
            ),
        ],
        f"Update your notification settings ({a.action}).",
        plan,
        elsewhere=True,
        labels=ask.labels,
    )


def _notif_make(conn, ask: Ask, plan: dict) -> tuple[str, str, dict[str, Any]]:
    person = ask.who.principal_id
    a = ask.args
    if a.action in ("mark_read", "mark_unread", "clear"):
        mode = {"mark_read": "read", "mark_unread": "unread", "clear": "clear"}[a.action]
        where, val = (
            ("true", {})
            if a.all
            else (
                ("notification_id = any(%(ids)s)", {"ids": a.notification_ids})
                if a.notification_ids
                else ("false", {})
            )
        )
        change = {
            "read": "read_at = coalesce(read_at, now())",
            "unread": "read_at = null",
            "clear": "cleared_at = now(), read_at = coalesce(read_at, now())",
        }[mode]
        still = {"read": "read_at is null", "unread": "read_at is not null", "clear": "true"}[mode]
        rows = conn.execute(
            f"update notification set {change} where principal_id = %(pid)s and cleared_at is null and {still} and {where} returning notification_id",
            {"pid": person, **val},
        ).fetchall()
        if rows:
            hub.publish_space_event(user_channel(person), "read", conn=conn)
        return "notifications", person, {"action": a.action, "changed": len(rows)}

    if a.action in ("mute_room", "unmute_room"):
        res = mark_room(conn, person, plan["space_id"], muted=(a.action == "mute_room"))
        return "notifications", plan["space_id"], {"action": a.action, "space_id": plan["space_id"], **res}

    old = preferences(conn, person, for_update=True)
    pref = dict(old)
    if a.time_zone:
        pref["time_zone"] = a.time_zone
    if a.quiet_enabled is not None:
        pref["quiet_enabled"] = a.quiet_enabled
    if a.quiet_start:
        pref["quiet_start"] = time.fromisoformat(a.quiet_start)
    if a.quiet_end:
        pref["quiet_end"] = time.fromisoformat(a.quiet_end)
    if a.brief_enabled is not None:
        pref["brief_enabled"] = a.brief_enabled
    if a.brief_time:
        pref["brief_time"] = time.fromisoformat(a.brief_time)
    conn.execute(
        """update user_preference set time_zone = %s, quiet_enabled = %s, quiet_start = %s,
                  quiet_end = %s, brief_enabled = %s, brief_time = %s, next_brief_at = %s
           where principal_id = %s""",
        (
            pref["time_zone"],
            pref["quiet_enabled"],
            pref["quiet_start"],
            pref["quiet_end"],
            pref["brief_enabled"],
            pref["brief_time"],
            next_brief(pref, datetime.now(UTC)),
            person,
        ),
    )
    return (
        "notifications",
        person,
        {
            "action": "set_preferences",
            "quiet_enabled": pref["quiet_enabled"],
            "brief_enabled": pref["brief_enabled"],
        },
    )


class AdminProposeFeatureIn(Input):
    feature_key: ShortStr
    action: Literal["enable", "disable", "lift_kill", "set_rule", "remove_rule"]
    scope_kind: Literal["global", "division", "space", "group", "user"] | None = None
    scope_id: OptShort = ""
    effect: Literal["allow", "deny"] | None = None
    reason: Annotated[str, StringConstraints(strip_whitespace=True, max_length=1000)] = ""


def _admin_feat_card(conn, ask: Ask, plan: dict) -> Proposal:
    person = ask.who.principal_id
    _require_operator_tool(conn, ask.task, ask.space, "admin.propose_feature_request")
    ensure_feature_catalog(conn)
    flag = conn.execute(
        "select * from feature_flag where feature_key = %s", (ask.args.feature_key,)
    ).fetchone()
    if not flag:
        raise HTTPException(404, f"unknown feature {ask.args.feature_key!r}")
    if not (can(conn, person, "features.govern") or is_feature_owner(conn, person, flag)):
        raise HTTPException(403, "not authorized to propose changes for this feature")
    if ask.args.action in ("set_rule", "remove_rule") and not ask.args.scope_kind:
        raise HTTPException(400, f"action {ask.args.action!r} requires scope_kind")
    if ask.args.action == "set_rule" and ask.args.effect not in ("allow", "deny"):
        raise HTTPException(400, "set_rule requires effect ('allow' or 'deny')")
    return Proposal(
        [
            ("Feature", flag["display_name"]),
            ("Action", ask.args.action),
            ("Scope", ask.args.scope_kind or "global"),
        ],
        ask.args.reason or f"Submit feature change request ({ask.args.action}) for {flag['display_name']}.",
        plan,
        elsewhere=True,
        labels=ask.labels,
    )


def _admin_feat_make(conn, ask: Ask, _plan: dict) -> tuple[str, str, dict[str, Any]]:
    person = ask.who.principal_id
    _require_operator_tool(conn, ask.task, ask.space, "admin.propose_feature_request")
    ensure_feature_catalog(conn)
    flag = conn.execute(
        "select * from feature_flag where feature_key = %s for update", (ask.args.feature_key,)
    ).fetchone()
    if not flag:
        raise HTTPException(404, f"unknown feature {ask.args.feature_key!r}")
    if not (can(conn, person, "features.govern") or is_feature_owner(conn, person, flag)):
        raise HTTPException(403, "not authorized to propose changes for this feature")
    a = ask.args
    desired: dict[str, Any] = {}
    scope_kind = a.scope_kind
    scope_id = a.scope_id or None
    if a.action in ("set_rule", "remove_rule"):
        if scope_kind == "global":
            scope_id = "*"
        elif not scope_id:
            raise HTTPException(400, f"scope_kind {scope_kind!r} requires scope_id")
        desired = {
            "scope_kind": scope_kind,
            "scope_id": scope_id,
            **({"effect": a.effect} if a.action == "set_rule" else {}),
        }

    policy = flag.get("approval_policy") or DEFAULT_APPROVAL_POLICY
    stages_cfg = list(policy.get("enable_stages") or []) or [{"kind": "owner", "label": "Feature owner"}]
    snapped = [
        {
            "stage": i + 1,
            "kind": st["kind"],
            **({"id": st["id"]} if st.get("id") else {}),
            "label": st.get("label") or st.get("id") or st["kind"],
            "status": "pending",
            "decided_by": None,
            "decided_at": None,
        }
        for i, st in enumerate(stages_cfg)
    ]
    req_id = new_id("freq")
    row = conn.execute(
        """insert into feature_change_request (
             request_id, feature_key, action, desired_state, reason, requested_by,
             stages, current_stage, status
           )
           values (%s, %s, %s, %s::jsonb, %s, %s, %s::jsonb, 0, 'pending')
           returning *""",
        (req_id, a.feature_key, a.action, json.dumps(desired), a.reason, person, json.dumps(snapped)),
    ).fetchone()
    notify_feature_stage_in_tx(conn, row, flag)
    return (
        "feature_request",
        req_id,
        {"request_id": req_id, "feature_key": a.feature_key, "action": a.action, "status": "pending"},
    )


class ComplianceProposeIn(Input):
    kind: Literal["wall_crossing", "release"]
    principal_id: OptShort = ""
    space_id: OptShort = ""
    purpose: Annotated[str, StringConstraints(strip_whitespace=True, max_length=1000)] = ""
    duration_hours: int = Field(default=72, ge=1, le=720)
    source_message_id: OptShort = ""
    target_space_id: OptShort = ""
    redacted_text: Annotated[str, StringConstraints(strip_whitespace=True, max_length=16000)] = ""
    justification: Annotated[str, StringConstraints(strip_whitespace=True, max_length=2000)] = ""


def _comp_propose_card(conn, ask: Ask, plan: dict) -> Proposal:
    person = ask.who.principal_id
    _require_operator_tool(conn, ask.task, ask.space, "compliance.propose_request")
    a = ask.args
    if a.kind == "wall_crossing":
        if not a.principal_id or not a.space_id or len(a.purpose) < 3:
            raise HTTPException(
                422, "wall_crossing requires principal_id, space_id, and purpose (min 3 chars)"
            )
        p_row = conn.execute(
            "select principal_id, display_name, active, is_service from principal where principal_id = %s",
            (a.principal_id,),
        ).fetchone()
        if not p_row or not p_row["active"] or p_row["is_service"]:
            raise HTTPException(404, f"unknown or inactive principal {a.principal_id}")
        sp = conn.execute(
            "select space_id, kind, name from space where space_id = %s", (a.space_id,)
        ).fetchone()
        is_member = bool(
            sp
            and conn.execute(
                "select 1 from space_member where space_id = %s and principal_id = %s",
                (sp["space_id"], person),
            ).fetchone()
        )
        space_display = (
            sp["name"]
            if (sp and (sp["kind"] == "division" or (sp["kind"] == "private" and is_member)))
            else a.space_id
        )
        return Proposal(
            [
                ("Request", "Wall-crossing exception"),
                ("Principal", p_row["display_name"]),
                ("Space", space_display),
                ("Duration", f"{a.duration_hours}h"),
            ],
            a.purpose,
            plan,
            elsewhere=True,
            labels=ask.labels,
        )
    if not a.source_message_id or not a.target_space_id or not a.redacted_text or len(a.justification) < 3:
        raise HTTPException(
            422, "release requires source_message_id, target_space_id, redacted_text, and justification"
        )
    src, src_space, _mine = visible_message(conn, a.source_message_id, person)
    if src["kind"] != "agent" or src["body"].get("released"):
        raise HTTPException(404, "unknown source agent message")
    tgt, _ep, _m = room_scope(conn, a.target_space_id, person)
    _eff_ep, src_labels, _rid = effective_thread_visibility(
        conn, src_space, epoch=int(src["epoch"]), label_ids=src["label_ids"] or [], source_message=src
    )
    combined_rel_labels = sorted(
        {*src_labels, *ask.labels, *classify_text_to_label_ids(conn, [a.redacted_text, a.justification])}
    )
    if combined_rel_labels:
        forbidden = conn.execute(
            """select distinct g.group_id from label l
               join acg_group g on g.group_id = any(l.all_of || l.any_of)
               where l.label_id = any(%s) and not g.allow_release""",
            (combined_rel_labels,),
        ).fetchall()
        if forbidden:
            raise HTTPException(
                403, "Content carrying restricted barrier or deal-wall labels cannot be released."
            )
    preview_text = a.redacted_text if len(a.redacted_text) <= 400 else f"{a.redacted_text[:400]}…"
    return Proposal(
        [
            ("Request", "Compliance declassification release"),
            ("Source room", src_space["name"]),
            ("Target room", tgt["name"]),
            ("Redacted text", preview_text),
        ],
        a.justification,
        plan,
        elsewhere=True,
        labels=combined_rel_labels,
    )


def _comp_propose_make(conn, ask: Ask, _plan: dict) -> tuple[str, str, dict[str, Any]]:
    person = ask.who.principal_id
    _require_operator_tool(conn, ask.task, ask.space, "compliance.propose_request")
    a = ask.args
    if a.kind == "wall_crossing":
        sp = conn.execute("select * from space where space_id = %s", (a.space_id,)).fetchone()
        cid = new_id("wc")
        if sp and sp["kind"] != "personal":
            conn.execute(
                """insert into wall_crossing (crossing_id, principal_id, space_id, requested_by, purpose, duration_hours)
                   values (%s, %s, %s, %s, %s, %s)""",
                (cid, a.principal_id, a.space_id, person, a.purpose, a.duration_hours),
            )
        return "wall_crossing", cid, {"crossing_id": cid, "kind": "wall_crossing", "status": "pending"}

    src, src_space, _mine = visible_message(conn, a.source_message_id, person)
    if src["kind"] != "agent" or src["body"].get("released"):
        raise HTTPException(404, "unknown message")
    room_scope(conn, a.target_space_id, person)
    _eff_ep, src_labels, _rid = effective_thread_visibility(
        conn, src_space, epoch=int(src["epoch"]), label_ids=src["label_ids"] or [], source_message=src
    )
    combined_rel_labels = sorted(
        {*src_labels, *ask.labels, *classify_text_to_label_ids(conn, [a.redacted_text, a.justification])}
    )
    if combined_rel_labels:
        forbidden = conn.execute(
            """select distinct g.group_id from label l
               join acg_group g on g.group_id = any(l.all_of || l.any_of)
               where l.label_id = any(%s) and not g.allow_release""",
            (combined_rel_labels,),
        ).fetchall()
        if forbidden:
            raise HTTPException(
                403, "Content carrying restricted barrier or deal-wall labels cannot be released."
            )
    rid = new_id("rel")
    row = conn.execute(
        """insert into release_request (
             release_id, source_message_id, source_space_id, target_space_id, requested_by,
             original_label_ids, redacted_text, justification
           )
           values (%s, %s, %s, %s, %s, %s, %s, %s)
           returning *""",
        (
            rid,
            a.source_message_id,
            src["space_id"],
            a.target_space_id,
            person,
            combined_rel_labels,
            a.redacted_text,
            a.justification,
        ),
    ).fetchone()
    release_requested(conn, row)
    return "release_request", rid, {"release_id": rid, "kind": "release", "status": "pending"}


PLATFORM_ACTION_MAKERS: dict[str, Maker] = {
    "conclave.create_room": Maker(CreateRoomIn, _create_room_card, _create_room_make, _create_room_find),
    "conclave.invite_member": Maker(InviteMemberIn, _invite_card, _invite_make, _invite_find),
    "conclave.fork_room": Maker(ForkRoomIn, _fork_card, _fork_make, _fork_find),
    "conclave.update_room": Maker(UpdateRoomIn, _update_room_card, _update_room_make, _update_room_find),
    "conclave.promote_item": Maker(PromoteItemIn, _promote_card, _promote_make, _promote_find),
    "grids.add_columns": Maker(
        GridAddColumnsIn, _grid_add_cols_card, _grid_add_cols_make, _grid_add_cols_find
    ),
    "grids.add_files": Maker(
        GridAddFilesIn, _grid_add_files_card, _grid_add_files_make, _grid_add_files_find
    ),
    "grids.rerun": Maker(GridRerunIn, _grid_rerun_card, _grid_rerun_make, _grid_rerun_find),
    "grids.stop": Maker(GridStopIn, _grid_stop_card, _grid_stop_make, _grid_stop_find),
    "monitors.update": Maker(MonitorUpdateIn, _mon_update_card, _mon_update_make, _mon_find),
    "monitors.resume": Maker(MonitorIdIn, _mon_resume_card, _mon_resume_make, _mon_find),
    "monitors.check_now": Maker(MonitorIdIn, _mon_check_now_card, _mon_check_now_make, _mon_find),
    "monitors.follow": Maker(MonitorFollowIn, _mon_follow_card, _mon_follow_make, _mon_find),
    "monitors.delete": Maker(MonitorIdIn, _mon_delete_card, _mon_delete_make, _mon_find),
    "calculators.propose_promotion": Maker(
        CalcProposePromotionIn, _calc_promo_card, _calc_promo_make, _calc_promo_find
    ),
    "workflows.run": Maker(WorkflowRunIn, _wf_run_card, _wf_run_make, _wf_run_find),
    "memory.pin": Maker(MemoryPinIn, _mem_pin_card, _mem_pin_make, _mem_pin_find),
    "memory.unpin": Maker(MemoryUnpinIn, _mem_unpin_card, _mem_unpin_make, _mem_unpin_find),
    "comments.add": Maker(CommentAddIn, _comment_add_card, _comment_add_make, _comment_add_find),
    "comments.resolve": Maker(
        CommentResolveIn, _comment_resolve_card, _comment_resolve_make, _comment_resolve_find
    ),
    "reviews.apply_comments": Maker(
        ReviewApplyCommentsIn, _review_apply_card, _review_apply_make, _review_apply_find
    ),
    "file_sources.import": Maker(FileSourceImportIn, _fs_import_card, _fs_import_make, _fs_import_find),
    "digest.mark": Maker(DigestMarkIn, _digest_mark_card, _digest_mark_make, _digest_mark_find),
    "notifications.manage": Maker(NotificationsManageIn, _notif_card, _notif_make, _notif_find),
    "admin.propose_feature_request": Maker(AdminProposeFeatureIn, _admin_feat_card, _admin_feat_make),
    "compliance.propose_request": Maker(ComplianceProposeIn, _comp_propose_card, _comp_propose_make),
}


def register_platform_actions() -> None:
    """Register all 26 approval-gated platform action makers into ``platform_making.MAKERS``."""
    MAKERS.update(PLATFORM_ACTION_MAKERS)


def build_platform_actions_router(db: Database) -> APIRouter:
    _use_database(db)
    register_platform_actions()
    router = APIRouter()

    def answer(task_id: str, tool: str, body: dict[str, Any]) -> dict:
        call_id = str(body.get("call_id") or "")
        if not 1 <= len(call_id) <= 200:
            raise HTTPException(422, "this tool needs a call_id")
        args = canonical(tool, body)
        with db.tx() as conn:
            try:
                return carry_out(conn, task_id, tool, args, call_id)
            except HTTPException as exc:
                raise HTTPException(exc.status_code, reason_of(exc)) from exc

    @router.post("/v1/tasks/{task_id}/conclave/create-room")
    def act_create_room(task_id: str, body: dict[str, Any], _=AgentsOrCoreCaller) -> dict:
        return answer(task_id, "conclave.create_room", body)

    @router.post("/v1/tasks/{task_id}/conclave/invite-member")
    def act_invite_member(task_id: str, body: dict[str, Any], _=AgentsOrCoreCaller) -> dict:
        return answer(task_id, "conclave.invite_member", body)

    @router.post("/v1/tasks/{task_id}/conclave/fork-room")
    def act_fork_room(task_id: str, body: dict[str, Any], _=AgentsOrCoreCaller) -> dict:
        return answer(task_id, "conclave.fork_room", body)

    @router.post("/v1/tasks/{task_id}/conclave/update-room")
    def act_update_room(task_id: str, body: dict[str, Any], _=AgentsOrCoreCaller) -> dict:
        return answer(task_id, "conclave.update_room", body)

    @router.post("/v1/tasks/{task_id}/conclave/promote-item")
    def act_promote_item(task_id: str, body: dict[str, Any], _=AgentsOrCoreCaller) -> dict:
        return answer(task_id, "conclave.promote_item", body)

    @router.post("/v1/tasks/{task_id}/grids/{grid_id}/add-columns")
    def act_grid_add_columns(task_id: str, grid_id: str, body: dict[str, Any], _=AgentsOrCoreCaller) -> dict:
        return answer(task_id, "grids.add_columns", {**body, "grid_id": grid_id})

    @router.post("/v1/tasks/{task_id}/grids/{grid_id}/add-files")
    def act_grid_add_files(task_id: str, grid_id: str, body: dict[str, Any], _=AgentsOrCoreCaller) -> dict:
        return answer(task_id, "grids.add_files", {**body, "grid_id": grid_id})

    @router.post("/v1/tasks/{task_id}/grids/{grid_id}/rerun")
    def act_grid_rerun(task_id: str, grid_id: str, body: dict[str, Any], _=AgentsOrCoreCaller) -> dict:
        return answer(task_id, "grids.rerun", {**body, "grid_id": grid_id})

    @router.post("/v1/tasks/{task_id}/grids/{grid_id}/stop")
    def act_grid_stop(task_id: str, grid_id: str, body: dict[str, Any], _=AgentsOrCoreCaller) -> dict:
        return answer(task_id, "grids.stop", {**body, "grid_id": grid_id})

    @router.post("/v1/tasks/{task_id}/monitors/{monitor_id}/update")
    def act_mon_update(task_id: str, monitor_id: str, body: dict[str, Any], _=AgentsOrCoreCaller) -> dict:
        return answer(task_id, "monitors.update", {**body, "monitor_id": monitor_id})

    @router.post("/v1/tasks/{task_id}/monitors/{monitor_id}/resume")
    def act_mon_resume(task_id: str, monitor_id: str, body: dict[str, Any], _=AgentsOrCoreCaller) -> dict:
        return answer(task_id, "monitors.resume", {**body, "monitor_id": monitor_id})

    @router.post("/v1/tasks/{task_id}/monitors/{monitor_id}/check-now")
    def act_mon_check_now(task_id: str, monitor_id: str, body: dict[str, Any], _=AgentsOrCoreCaller) -> dict:
        return answer(task_id, "monitors.check_now", {**body, "monitor_id": monitor_id})

    @router.post("/v1/tasks/{task_id}/monitors/{monitor_id}/follow")
    def act_mon_follow(task_id: str, monitor_id: str, body: dict[str, Any], _=AgentsOrCoreCaller) -> dict:
        return answer(task_id, "monitors.follow", {**body, "monitor_id": monitor_id})

    @router.post("/v1/tasks/{task_id}/monitors/{monitor_id}/delete")
    def act_mon_delete(task_id: str, monitor_id: str, body: dict[str, Any], _=AgentsOrCoreCaller) -> dict:
        return answer(task_id, "monitors.delete", {**body, "monitor_id": monitor_id})

    @router.post("/v1/tasks/{task_id}/calculators/{calc_id}/propose-promotion")
    def act_calc_propose_promotion(
        task_id: str, calc_id: str, body: dict[str, Any], _=AgentsOrCoreCaller
    ) -> dict:
        return answer(task_id, "calculators.propose_promotion", {**body, "calc_id": calc_id})

    @router.post("/v1/tasks/{task_id}/workflows/{workflow_id}/run")
    def act_workflow_run(task_id: str, workflow_id: str, body: dict[str, Any], _=AgentsOrCoreCaller) -> dict:
        return answer(task_id, "workflows.run", {**body, "workflow_id": workflow_id})

    @router.post("/v1/tasks/{task_id}/room-memories/pin")
    def act_memory_pin(task_id: str, body: dict[str, Any], _=AgentsOrCoreCaller) -> dict:
        return answer(task_id, "memory.pin", body)

    @router.post("/v1/tasks/{task_id}/room-memories/{memory_id}/unpin")
    def act_memory_unpin(task_id: str, memory_id: str, body: dict[str, Any], _=AgentsOrCoreCaller) -> dict:
        return answer(task_id, "memory.unpin", {**body, "memory_id": memory_id})

    @router.post("/v1/tasks/{task_id}/comments/add")
    def act_comment_add(task_id: str, body: dict[str, Any], _=AgentsOrCoreCaller) -> dict:
        return answer(task_id, "comments.add", body)

    @router.post("/v1/tasks/{task_id}/comments/{comment_id}/resolve")
    def act_comment_resolve(
        task_id: str, comment_id: str, body: dict[str, Any], _=AgentsOrCoreCaller
    ) -> dict:
        return answer(task_id, "comments.resolve", {**body, "comment_id": comment_id})

    @router.post("/v1/tasks/{task_id}/reviews/apply-comments")
    def act_review_apply_comments(task_id: str, body: dict[str, Any], _=AgentsOrCoreCaller) -> dict:
        return answer(task_id, "reviews.apply_comments", body)

    @router.post("/v1/tasks/{task_id}/file-sources/{source_id}/import")
    def act_file_source_import(
        task_id: str, source_id: str, body: dict[str, Any], _=AgentsOrCoreCaller
    ) -> dict:
        if not os.environ.get("CONCLAVE_EDGE_URL", "").strip():
            return answer(task_id, "file_sources.import", {**body, "source_id": source_id})
        call_id = str(body.get("call_id") or "")
        if not 1 <= len(call_id) <= 200:
            raise HTTPException(422, "this tool needs a call_id")
        args = canonical("file_sources.import", {**body, "source_id": source_id})
        with db.tx() as conn:
            try:
                cached, ask, plan, ok_row = preflight_carry_out(
                    conn, task_id, "file_sources.import", args, call_id
                )
                if cached is not None:
                    return cached
                assert ask is not None and plan is not None
                space = _space(conn, plan["space_id"], for_update=False)
                if space.get("archived_at") is not None:
                    raise HTTPException(409, "target room is archived")
                person = ask.who.principal_id
                root_task_id = ask.task["root_task_id"]
                approval_id = ok_row["approval_id"] if ok_row else ""
                idem_key = f"{task_id}:{call_id}"
                existing_art = conn.execute(
                    """select artifact_id, name from artifact
                       where space_id = %s and deleted_at is null
                         and meta->>'import_idempotency_key' = %s
                       order by created_at limit 1""",
                    (space["space_id"], idem_key),
                ).fetchone()
                if existing_art:
                    conn.execute(
                        """insert into agent_made (made_id, tool, made_for, task_id, root_task_id, call_id, approval_id, object_kind, object_id)
                           values (%s, %s, %s, %s, %s, %s, %s, 'artifact', %s)
                           on conflict do nothing""",
                        (
                            new_id("mad"),
                            "file_sources.import",
                            person,
                            task_id,
                            root_task_id,
                            call_id,
                            approval_id,
                            existing_art["artifact_id"],
                        ),
                    )
                    return _reply(
                        conn,
                        dict(ask.task),
                        "artifact",
                        existing_art["artifact_id"],
                        extra={
                            "artifact_id": existing_art["artifact_id"],
                            "name": existing_art["name"],
                            "space_id": space["space_id"],
                        },
                        elsewhere=(space["space_id"] != ask.task["space_id"]),
                    )
                edge_payload = {
                    "viewer": person,
                    "at": plan["at"],
                    "space_id": space["space_id"],
                    "idempotency_key": idem_key,
                }
                edge_path = f"/internal/agent-ops/file-sources/{plan['source_id']}/import"
                task_snap = dict(ask.task)
            except HTTPException as exc:
                raise HTTPException(exc.status_code, reason_of(exc)) from exc
        edge_out = _edge_internal_post(edge_path, edge_payload)
        if not edge_out or not edge_out.get("artifact_id"):
            raise HTTPException(502, "edge file-source import did not return an artifact_id")
        artifact_id = str(edge_out["artifact_id"])
        with db.tx() as conn:
            one_at_a_time(conn, root_task_id)
            conn.execute(
                """insert into agent_made (made_id, tool, made_for, task_id, root_task_id, call_id, approval_id, object_kind, object_id)
                   values (%s, %s, %s, %s, %s, %s, %s, 'artifact', %s)
                   on conflict do nothing""",
                (
                    new_id("mad"),
                    "file_sources.import",
                    person,
                    task_id,
                    root_task_id,
                    call_id,
                    approval_id,
                    artifact_id,
                ),
            )
            return _reply(
                conn,
                task_snap,
                "artifact",
                artifact_id,
                extra=edge_out,
                elsewhere=(space["space_id"] != task_snap["space_id"]),
            )

    @router.post("/v1/tasks/{task_id}/digest/{item_id}/mark")
    def act_digest_mark(task_id: str, item_id: str, body: dict[str, Any], _=AgentsOrCoreCaller) -> dict:
        return answer(task_id, "digest.mark", {**body, "item_id": item_id})

    @router.post("/v1/tasks/{task_id}/notifications/manage")
    def act_notifications_manage(task_id: str, body: dict[str, Any], _=AgentsOrCoreCaller) -> dict:
        return answer(task_id, "notifications.manage", body)

    @router.post("/v1/tasks/{task_id}/admin/propose-feature-request")
    def act_admin_propose_feature(task_id: str, body: dict[str, Any], _=AgentsOrCoreCaller) -> dict:
        return answer(task_id, "admin.propose_feature_request", body)

    @router.post("/v1/tasks/{task_id}/compliance/propose-request")
    def act_compliance_propose(task_id: str, body: dict[str, Any], _=AgentsOrCoreCaller) -> dict:
        return answer(task_id, "compliance.propose_request", body)

    return router
