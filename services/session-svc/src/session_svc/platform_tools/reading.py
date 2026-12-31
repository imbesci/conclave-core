"""Read-only and private-draft internal platform tools for Conclave agents.

Every endpoint enforces active task + current epoch + tool policy checks, records IFC taint via ``read_log``,
respects shared-room reach intersection (never leaking private cross-room data into shared rooms), and verifies
granular RBAC permissions for admin/compliance operator tools.
"""

from __future__ import annotations

import json
import os
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

import httpx
from conclave_db import Database
from conclave_db.service_auth import outbound_headers
from conclave_labels import Label, label_set_readable
from conclave_policy import (
    authorize_join,
    barrier_conflicts,
    groups_of,
    intern_label,
    meets_admission,
    viewer_permitted,
)
from conclave_service import new_id
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from session_svc.access.permissions import can, can_any, permission_scopes
from session_svc.agents.model_quality import PERIODS, model_quality
from session_svc.agents.skills import (
    _PLACEHOLDER_RE,
    SkillParamDef,
    _clean_single_line,
    _validate_params,
    may_read_draft,
)
from session_svc.approvals.approval_engine import evaluate_approval_policies, person_first
from session_svc.automation.scheduler import compute_run_diff, extract_metrics
from session_svc.automation.workflows_api import (
    TriggerSpecIn,
    WorkflowIn,
    _can_view_workflow,
    _replace_triggers,
    _validate_triggers,
    make_workflow,
)
from session_svc.calculators import library as calc_lib
from session_svc.calculators import model as sm
from session_svc.calculators import workbook as sx
from session_svc.calculators.house_calculators import text_with_notes
from session_svc.calculators.templates import list_templates as list_scenario_templates
from session_svc.config.common import (
    can_view_playbook,
    canonical_tool_args,
    check_tool_policy_allowed,
    latest_platform_config,
)
from session_svc.documents.artifacts_api import _scan_inline_dlp
from session_svc.documents.comments_api import comment_labels, load_comments
from session_svc.documents.comments_api import for_agent as comment_for_agent
from session_svc.documents.diffs import _build_hunks, _chunk_lines, _load_visible_run, _text_lines
from session_svc.features.features import FEATURE_CATALOG, ensure_feature_catalog, get_feature_settings
from session_svc.files.room_files import AgentsOrCoreCaller, active_task, log_reads
from session_svc.governance.audit import _sanitize_audit_record
from session_svc.governance.compliance import expire_wall_crossings, has_active_wall_crossing
from session_svc.governance.content_guard import classify_text_to_label_ids, extract_text_values
from session_svc.grids.questions import STARTER_SETS, Question
from session_svc.grids.reading import (
    MAX_COLUMNS,
    MAX_ROWS,
    VISIBLE_ROWS,
    Reader,
    can_read,
    columns_of,
    read_rows,
)
from session_svc.monitors.store import Viewer as MonitorViewer
from session_svc.monitors.store import detail as monitor_detail
from session_svc.monitors.store import summaries as monitor_summaries
from session_svc.notifications.morning_brief import MAX_LINES, brief_lines
from session_svc.platform_tools.task_access import (
    NOT_PRIVATE,
    PRIVATE_SCOPE,
    SHARED_SCOPE,
    acting_for_task,
    check_person,
    is_alone,
)
from session_svc.search.sources import people_called
from session_svc.spaces.epochs import epoch_info
from session_svc.spaces.membership import (
    _context_label_set,
    _space_barriers,
    check_cross_division_room_allowed,
)
from session_svc.tasks.runs_api import _RUNNING, MAX_RUNS
from session_svc.tasks.runs_api import _readable as _readable_runs
from session_svc.tasks.runs_api import _view as _run_view
from session_svc.tasks.spend import _COST, _caps, _month
from session_svc.verification.signoff_api import approvals_of, why_not_approve
from session_svc.verification.verification import (
    check_message,
    current_check,
    message_run,
    message_text,
    text_digest,
)
from session_svc.verification.verification_api import answer_state

ALL_BRIEF_SECTIONS = ("waiting", "alerts", "mentions", "finished", "monitors", "grids", "today")
MAX_READ_ITEM_CHARS = 16_000


def _edge_url() -> str:
    return os.environ.get("CONCLAVE_EDGE_URL", "").strip().rstrip("/")


def _edge_headers() -> dict[str, str]:
    return outbound_headers("conclave-core")


def _call_edge(
    method: str, path: str, *, payload: dict[str, Any] | None = None, timeout: float = 30.0
) -> dict | None:
    base = _edge_url()
    if not base:
        return None
    try:
        r = httpx.request(method, f"{base}{path}", headers=_edge_headers(), json=payload, timeout=timeout)
        if r.status_code >= 400:
            detail = ""
            try:
                body = r.json()
                detail = str(body.get("detail") or body)
            except (ValueError, AttributeError):
                detail = r.text[:300]
            raise HTTPException(r.status_code, detail or f"edge error {r.status_code}")
        return r.json()
    except HTTPException:
        raise
    except httpx.HTTPError as exc:
        raise HTTPException(502, f"edge service unreachable: {exc}") from exc


def _require_task_tool(conn, task_id: str, tool: str) -> tuple[dict, dict, int, set[int]]:
    task, space, min_epoch, permitted = active_task(conn, task_id)
    blocked = check_tool_policy_allowed(conn, task, space, tool)
    if blocked is not None:
        raise HTTPException(403, blocked)
    from session_svc.approvals.tool_approvals import require_promoted_tool_approval

    require_promoted_tool_approval(conn, task, tool)
    return task, space, min_epoch, permitted


def _require_operator_task(conn, task_id: str, tool: str, *perms: str) -> tuple[dict, dict, str]:
    """Operator/compliance tools require an active human principal in a private personal session + RBAC permission."""
    task, space, _min_ep, _permitted = _require_task_tool(conn, task_id, tool)
    who = check_person(conn, task, space, tool)
    if not is_alone(conn, space):
        raise HTTPException(
            403,
            "Platform admin and compliance tools only work in your private personal session so privileged data cannot leak into shared rooms.",
        )
    if perms and not can_any(conn, who.principal_id, *perms):
        has_scoped = any(bool(permission_scopes(conn, who.principal_id, p)) for p in perms)
        if not has_scoped:
            raise HTTPException(403, f"you lack the required permission ({', '.join(perms)}) for {tool}")
    return task, space, who.principal_id


class ListRoomsIn(BaseModel):
    query: str = Field(default="", max_length=120)
    kind: Literal["all", "personal", "private", "division"] = "all"
    include_archived: bool = False
    limit: int = Field(default=30, ge=1, le=100)


class ListPeopleIn(BaseModel):
    query: str = Field(default="", max_length=120)
    in_this_room: bool = False
    limit: int = Field(default=30, ge=1, le=100)


class ListGroupsIn(BaseModel):
    query: str = Field(default="", max_length=120)
    limit: int = Field(default=50, ge=1, le=100)


class ReadItemIn(BaseModel):
    kind: Literal[
        "message", "answer", "file", "artifact", "note", "memory", "grid", "scenario", "calculator", "diagram"
    ]
    item_id: str = Field(min_length=1, max_length=160)
    from_section: int = Field(default=0, ge=0, le=1000)


class CheckInviteToolIn(BaseModel):
    candidate: str = Field(min_length=1, max_length=120)
    room: str = Field(default="", max_length=300)


class HistoryReadIn(BaseModel):
    before_message_id: str | None = Field(default=None, max_length=120)
    limit: int = Field(default=20, ge=1, le=50)
    query: str = Field(default="", max_length=200)


class QuestionSetSaveIn(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    description: str = Field(default="", max_length=400)
    questions: list[Question] = Field(min_length=1, max_length=MAX_COLUMNS)


class SavePersonalCalcIn(BaseModel):
    scenario_id: str | None = Field(default=None, max_length=120)
    document: dict[str, Any] | None = None
    title: str | None = Field(default=None, max_length=160)
    description: str | None = Field(default=None, max_length=500)
    when_to_use: str = Field(default="", max_length=400)
    category: str = Field(default="Custom", max_length=60)
    tags: list[str] = Field(default_factory=list, max_length=12)
    slug: str | None = Field(default=None, max_length=64)


class WorkflowUpdateDraftIn(BaseModel):
    name: str | None = Field(default=None, min_length=2, max_length=120)
    description: str | None = Field(default=None, max_length=600)
    instructions: str | None = Field(default=None, min_length=1, max_length=16_000)
    allowed_tools: list[str] | None = Field(default=None, max_length=100)
    write_policy: Literal["read_only", "propose_writes", "auto_internal"] | None = None
    output_mode: Literal["room", "inbox", "digest"] | None = None
    triggers: list[TriggerSpecIn] | None = Field(default=None, max_length=12)


class WorkflowInstantiateToolIn(BaseModel):
    name: str | None = Field(default=None, min_length=2, max_length=120)


class SkillUpdateDraftIn(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=120)
    description: str | None = Field(default=None, max_length=400)
    instructions: str | None = Field(default=None, min_length=1, max_length=16_000)
    inputs: list[SkillParamDef] | None = Field(default=None, max_length=12)


class PlaybookDiffIn(BaseModel):
    left_run_id: str | None = Field(default=None, max_length=120)
    right_run_id: str | None = Field(default=None, max_length=120)


class CompareFilesIn(BaseModel):
    left_artifact_id: str = Field(min_length=1, max_length=120)
    right_artifact_id: str = Field(min_length=1, max_length=120)


class VerificationStatusIn(BaseModel):
    message_id: str = Field(min_length=1, max_length=120)


class WorkbookCheckToolIn(BaseModel):
    artifact_id: str = Field(min_length=1, max_length=120)


class SignoffStatusIn(BaseModel):
    subject_kind: Literal["message", "artifact"]
    subject_id: str = Field(min_length=1, max_length=120)


class FileSourceBrowseIn(BaseModel):
    at: str = Field(default="", max_length=400)
    query: str = Field(default="", max_length=200)
    more: str = Field(default="", max_length=400)


class DigestListIn(BaseModel):
    min_score: int | None = Field(default=None, ge=0, le=100)
    status: Literal["active", "saved", "dismissed", "acted", "all"] = "active"
    limit: int = Field(default=25, ge=1, le=50)


class AdminSimulateApprovalIn(BaseModel):
    space_id: str = Field(min_length=1, max_length=120)
    tool: str = Field(min_length=3, max_length=120)
    label_ids: list[int] = Field(default_factory=list, max_length=50)
    untrusted_data_read: bool = True
    args: dict[str, Any] = Field(default_factory=dict)


class AdminSpendIn(BaseModel):
    month: str | None = Field(default=None, max_length=10)


class ComplianceAuditSearchIn(BaseModel):
    kind: Literal["events", "token_mints", "entitlements"] = "events"
    stream: str | None = Field(default=None, max_length=64)
    record_id: str | None = Field(default=None, max_length=160)
    task_id: str | None = Field(default=None, max_length=120)
    decision: Literal["all", "allowed", "denied"] = "all"
    limit: int = Field(default=40, ge=1, le=100)


class ComplianceLineageIn(BaseModel):
    source_ref: str | None = Field(default=None, max_length=200)
    task_id: str | None = Field(default=None, max_length=120)
    limit: int = Field(default=40, ge=1, le=100)


def _allowed_share_roots() -> list[Path]:
    raw = os.environ.get("CONCLAVE_FILE_SHARE_ROOTS", "").strip()
    if not raw:
        return []
    return [Path(p.strip()).resolve() for p in raw.split(os.pathsep) if p.strip()]


def _safe_folder_path(base_path: str, rel: str) -> Path:
    root = Path(base_path).resolve()
    roots = _allowed_share_roots()
    if not roots or not any(root == r or r in root.parents for r in roots):
        raise HTTPException(403, "network folder is outside configured CONCLAVE_FILE_SHARE_ROOTS")
    if "\x00" in rel or ".." in Path(rel).parts:
        raise HTTPException(400, "invalid folder path")
    target = (root / rel.lstrip("/")).resolve()
    if target != root and root not in target.parents:
        raise HTTPException(403, "path escapes network folder root")
    return target


def _browse_local_folder(base_path: str, at: str, query: str) -> dict[str, Any]:
    target = _safe_folder_path(base_path, at)
    if not target.exists() or not target.is_dir():
        raise HTTPException(404, "folder not found")
    root = Path(base_path).resolve()
    q = query.strip().lower()
    items: list[dict[str, Any]] = []
    entries = sorted(target.iterdir(), key=lambda p: (not p.is_dir(), p.name.lower()))
    for p in entries:
        if p.name.startswith("."):
            continue
        if q and q not in p.name.lower():
            continue
        rel = str(p.relative_to(root))
        try:
            st = p.stat()
            size = None if p.is_dir() else st.st_size
            changed = datetime.fromtimestamp(st.st_mtime, tz=UTC).isoformat()
        except OSError:
            size, changed = None, None
        items.append({"at": rel, "name": p.name, "folder": p.is_dir(), "size": size, "changed": changed})
        if len(items) >= 200:
            break
    return {"items": items, "more": None}


def build_platform_read_tools_router(db: Database) -> APIRouter:
    router = APIRouter()

    @router.post("/v1/tasks/{task_id}/conclave/list-rooms")
    def list_rooms_for_task(task_id: str, body: ListRoomsIn, _=AgentsOrCoreCaller) -> dict:
        with db.tx() as conn:
            _task, acting = acting_for_task(conn, task_id, "conclave.list_rooms")
            q = body.query.strip().lower()
            rooms = []
            for r in acting.reach.rooms.values():
                if not body.include_archived and r.archived:
                    continue
                if body.kind != "all" and r.kind != body.kind:
                    continue
                if q and q not in r.name.lower() and q not in r.space_id.lower():
                    continue
                rooms.append(
                    {
                        "space_id": r.space_id,
                        "name": r.name,
                        "kind": r.kind,
                        "archived": r.archived,
                        "link": f"/spaces/{r.space_id}",
                    }
                )
            rooms.sort(key=lambda x: (x["kind"] != "personal", x["name"].lower()))
            return {
                "rooms": rooms[: body.limit],
                "total": len(rooms),
                "scope": PRIVATE_SCOPE if acting.alone else SHARED_SCOPE,
            }

    @router.post("/v1/tasks/{task_id}/conclave/list-people")
    def list_people_for_task(task_id: str, body: ListPeopleIn, _=AgentsOrCoreCaller) -> dict:
        with db.tx() as conn:
            task, acting = acting_for_task(conn, task_id, "conclave.list_people")
            here_ids = {
                r["principal_id"]
                for r in conn.execute(
                    """select m.principal_id from space_member m join principal p using (principal_id)
                       where m.space_id = %s and p.active and not p.is_service""",
                    (task["space_id"],),
                ).fetchall()
            }
            if body.in_this_room:
                rows = conn.execute(
                    """select principal_id, display_name from principal
                       where principal_id = any(%s) order by display_name, principal_id""",
                    (sorted(here_ids),),
                ).fetchall()
                q = body.query.strip().lower()
                if q:
                    rows = [
                        r for r in rows if q in r["display_name"].lower() or q in r["principal_id"].lower()
                    ]
                people = [
                    {
                        "principal_id": r["principal_id"],
                        "display_name": r["display_name"],
                        "in_this_room": True,
                    }
                    for r in rows[: body.limit]
                ]
            else:
                found = people_called(conn, acting.reach, body.query, limit=body.limit)
                people = [
                    {
                        "principal_id": r["principal_id"],
                        "display_name": r["display_name"],
                        "in_this_room": r["principal_id"] in here_ids,
                    }
                    for r in found
                ]
            return {
                "people": people,
                "count": len(people),
                "scope": PRIVATE_SCOPE if acting.alone else SHARED_SCOPE,
            }

    @router.post("/v1/tasks/{task_id}/conclave/read-item")
    def read_item_for_task(task_id: str, body: ReadItemIn, _=AgentsOrCoreCaller) -> dict:
        """Full IFC-logged read of an item from any room in the acting person's permitted reach."""
        with db.tx() as conn:
            task, acting = acting_for_task(conn, task_id, "conclave.read_item")
            kind = body.kind
            _kind_to_gate = {
                "message": "message",
                "answer": "answer",
                "note": "note",
                "memory": "note",
                "file": "file",
                "artifact": "file",
                "scenario": "scenario",
                "calculator": "scenario",
                "diagram": "diagram",
                "grid": "grid",
            }
            if _kind_to_gate.get(kind) not in acting.kinds:
                raise HTTPException(403, f"reading {kind} items is disabled for this run")
            item_id = body.item_id.strip()
            if kind in ("message", "answer"):
                msg = conn.execute(
                    """select m.*, coalesce(p.display_name, m.author) as author_name
                       from message m left join principal p on p.principal_id = m.author
                       where m.message_id = %s""",
                    (item_id,),
                ).fetchone()
                if not msg or not acting.reach.can_read(msg["space_id"], msg["epoch"], msg["label_ids"]):
                    raise HTTPException(404, "item not found or outside permitted scope")
                if msg.get("thread_root_id"):
                    root = conn.execute(
                        "select epoch, label_ids from message where message_id = %s and space_id = %s",
                        (msg["thread_root_id"], msg["space_id"]),
                    ).fetchone()
                    if not root or not acting.reach.can_read(
                        msg["space_id"], root["epoch"], root["label_ids"]
                    ):
                        raise HTTPException(404, "item not found or outside permitted scope")
                mb = msg["body"] if isinstance(msg["body"], dict) else {}
                if mb.get("released") or mb.get("no_reshare"):
                    raise HTTPException(
                        403, "compliance-released no-reshare messages cannot be read across rooms"
                    )
                text = str(mb.get("prompt") or "") if msg["kind"] == "task" else text_with_notes(mb)
                labels = sorted(set(msg["label_ids"] or []))
                log_reads(
                    conn,
                    task,
                    "conclave",
                    [
                        (
                            msg["message_id"],
                            labels,
                            {
                                "kind": "passage",
                                "title": f"Message in {acting.reach.rooms[msg['space_id']].name}",
                                "text": text[:4000],
                                "from_space": msg["space_id"],
                                "untrusted": True,
                            },
                        )
                    ],
                )
                return {
                    "kind": "answer" if msg["kind"] == "agent" else "message",
                    "id": msg["message_id"],
                    "item_id": msg["message_id"],
                    "message_id": msg["message_id"],
                    "room": acting.reach.rooms[msg["space_id"]].name,
                    "space_id": msg["space_id"],
                    "author": msg["author_name"],
                    "created_at": msg["created_at"],
                    "text": text[:MAX_READ_ITEM_CHARS],
                    "truncated": len(text) > MAX_READ_ITEM_CHARS,
                    "link": f"/spaces/{msg['space_id']}/messages/{msg['message_id']}",
                    "label_ids": labels,
                }
            if kind in ("note", "memory"):
                mem = conn.execute(
                    """select m.*, coalesce(p.display_name, m.created_by) as author_name
                       from memory m left join principal p on p.principal_id = m.created_by
                       where m.memory_id = %s""",
                    (item_id,),
                ).fetchone()
                if not mem or not acting.reach.can_read(mem["space_id"], mem["epoch"], mem["label_ids"]):
                    raise HTTPException(404, "note not found or outside permitted scope")
                labels = sorted(set(mem["label_ids"] or []))
                log_reads(
                    conn,
                    task,
                    "conclave",
                    [
                        (
                            mem["memory_id"],
                            labels,
                            {
                                "kind": "passage",
                                "title": mem["title"] or "Pinned note",
                                "text": mem["body"][:4000],
                                "from_space": mem["space_id"],
                                "untrusted": True,
                            },
                        )
                    ],
                )
                return {
                    "kind": "note",
                    "id": mem["memory_id"],
                    "item_id": mem["memory_id"],
                    "memory_id": mem["memory_id"],
                    "room": acting.reach.rooms[mem["space_id"]].name,
                    "space_id": mem["space_id"],
                    "title": mem["title"] or "Pinned note",
                    "body": mem["body"],
                    "author": mem["author_name"],
                    "created_at": mem["created_at"],
                    "link": f"/spaces/{mem['space_id']}/notes/{mem['memory_id']}",
                    "label_ids": labels,
                }
            if kind in ("file", "artifact", "scenario", "calculator", "diagram"):
                art = conn.execute(
                    "select * from artifact where artifact_id = %s and deleted_at is null and classification_state = 'ready'",
                    (item_id,),
                ).fetchone()
                if not art or not acting.reach.can_read(art["space_id"], art["epoch"], art["label_ids"]):
                    raise HTTPException(404, "artifact not found or outside permitted scope")
                labels = sorted(set(art["label_ids"] or []))
                if art.get("inline_content") is not None:
                    content = str(art["inline_content"])
                    log_reads(
                        conn,
                        task,
                        "conclave",
                        [
                            (
                                art["artifact_id"],
                                labels,
                                {
                                    "kind": "artifact",
                                    "title": art.get("title") or art["name"],
                                    "text": content[:4000],
                                    "from_space": art["space_id"],
                                    "untrusted": True,
                                },
                            )
                        ],
                    )
                    return {
                        "kind": art["kind"],
                        "id": art["artifact_id"],
                        "item_id": art["artifact_id"],
                        "artifact_id": art["artifact_id"],
                        "room": acting.reach.rooms[art["space_id"]].name,
                        "space_id": art["space_id"],
                        "title": art.get("title") or art["name"],
                        "name": art["name"],
                        "version": art["version"],
                        "content": content[:MAX_READ_ITEM_CHARS],
                        "truncated": len(content) > MAX_READ_ITEM_CHARS,
                        "link": f"/spaces/{art['space_id']}/artifacts/{art['artifact_id']}",
                        "label_ids": labels,
                    }
                chunks = conn.execute(
                    """select chunk_id, page, ord, heading, text from space_file_chunk
                       where artifact_id = %s and ord >= %s order by ord limit 26""",
                    (art["artifact_id"], body.from_section),
                ).fetchall()
                more = len(chunks) > 25
                chunks = chunks[:25]
                combined = "\n\n".join(c["text"] for c in chunks)
                log_reads(
                    conn,
                    task,
                    "conclave",
                    [
                        (
                            art["artifact_id"],
                            labels,
                            {
                                "kind": "passage",
                                "title": art["name"],
                                "text": combined[:4000],
                                "from_space": art["space_id"],
                                "untrusted": True,
                            },
                        )
                    ],
                )
                return {
                    "kind": art["kind"],
                    "id": art["artifact_id"],
                    "item_id": art["artifact_id"],
                    "artifact_id": art["artifact_id"],
                    "room": acting.reach.rooms[art["space_id"]].name,
                    "space_id": art["space_id"],
                    "title": art.get("title") or art["name"],
                    "name": art["name"],
                    "chunks": [
                        {
                            "id": c["chunk_id"],
                            "page": c["page"],
                            "ord": c["ord"],
                            "heading": c["heading"],
                            "text": c["text"],
                        }
                        for c in chunks
                    ],
                    "next_section": chunks[-1]["ord"] + 1 if more else None,
                    "link": f"/spaces/{art['space_id']}/artifacts/{art['artifact_id']}",
                    "label_ids": labels,
                }
            grid = conn.execute("select * from grid where grid_id = %s", (item_id,)).fetchone()
            if not grid or not acting.reach.can_read(grid["space_id"], grid["epoch"], grid["label_ids"]):
                raise HTTPException(404, "grid not found or outside permitted scope")
            room = acting.reach.rooms[grid["space_id"]]
            reader = Reader(room.since, sorted(acting.reach.labels), ceiling=1_000_000_000)
            cols = columns_of(conn, grid["grid_id"], reader)
            rows = read_rows(conn, grid["grid_id"], reader, limit=40)
            label_set: set[int] = {*grid["label_ids"], *(lid for c in cols for lid in c["label_ids"])}
            for r_lbl in conn.execute(
                f"select r.label_ids || a.label_ids as label_ids {VISIBLE_ROWS}",
                reader.args(grid["grid_id"]),
            ).fetchall():
                label_set |= set(r_lbl["label_ids"] or [])
            labels = sorted(label_set)
            items = [
                {
                    "row_id": r["row_id"],
                    "artifact_id": r["artifact_id"],
                    "file": r["name"],
                    "answers": [
                        {
                            "column_id": c["column_id"],
                            "question": c["title"],
                            "answer": (r["cells"].get(c["column_id"]) or {}).get("text", ""),
                        }
                        for c in cols
                    ],
                }
                for r in rows
            ]
            log_reads(
                conn,
                task,
                "conclave",
                [
                    (
                        grid["grid_id"],
                        labels,
                        {
                            "kind": "passage",
                            "title": grid["title"],
                            "text": json.dumps(items)[:4000],
                            "from_space": grid["space_id"],
                            "untrusted": True,
                        },
                    )
                ],
            )
            return {
                "kind": "grid",
                "id": grid["grid_id"],
                "item_id": grid["grid_id"],
                "grid_id": grid["grid_id"],
                "room": room.name,
                "space_id": grid["space_id"],
                "title": grid["title"],
                "questions": [c["title"] for c in cols],
                "columns": [{"column_id": c["column_id"], "title": c["title"]} for c in cols],
                "items": items,
                "link": f"/grids/{grid['grid_id']}",
                "label_ids": labels,
            }

    @router.post("/v1/tasks/{task_id}/conclave/check-invite")
    def check_invite_for_task(task_id: str, body: CheckInviteToolIn, _=AgentsOrCoreCaller) -> dict:
        with db.tx() as conn:
            task, space, _min_ep, _permitted = _require_task_tool(conn, task_id, "conclave.check_invite")
            who = check_person(conn, task, space, "conclave.check_invite")
            cand_row = conn.execute(
                "select * from principal where principal_id = %s", (body.candidate.strip(),)
            ).fetchone()
            if not cand_row or not cand_row.get("active", True) or cand_row.get("is_service"):
                raise HTTPException(404, f"unknown active colleague {body.candidate!r}")
            target_space = space
            if body.room.strip():
                from session_svc.platform_tools.making import Ask, _target

                ask = Ask("conclave.check_invite", task, space, who, body, [], is_alone(conn, space))
                target_space = _target(conn, ask, body.room.strip())
                if target_space["space_id"] != space["space_id"] and not is_alone(conn, space):
                    raise HTTPException(403, NOT_PRIVATE)
            expire_wall_crossings(
                conn, space_id=target_space["space_id"], principal_id=cand_row["principal_id"]
            )
            current_mems = [
                r["principal_id"]
                for r in conn.execute(
                    "select principal_id from space_member where space_id = %s", (target_space["space_id"],)
                ).fetchall()
            ]
            barriers = _space_barriers(conn, target_space["space_id"])
            crossed = has_active_wall_crossing(conn, cand_row["principal_id"], target_space["space_id"])
            admission = target_space.get("admission") or []
            qualifies = (not admission) or meets_admission(
                groups_of(conn, cand_row["principal_id"]), admission
            )
            decision = authorize_join(
                cand_row,
                target_space,
                barriers,
                qualifies,
                has_wall_crossing=crossed,
                conflict_pairs=barrier_conflicts(conn),
            )
            allowed, reason = decision.allowed, decision.reason
            if allowed and target_space["kind"] == "private":
                cross_ok, cross_reason = check_cross_division_room_allowed(
                    conn, [*current_mems, cand_row["principal_id"]], space_id=target_space["space_id"]
                )
                if not cross_ok:
                    allowed, reason = False, cross_reason
            return {
                "candidate": cand_row["principal_id"],
                "display_name": cand_row["display_name"],
                "space_id": target_space["space_id"],
                "room": target_space["name"],
                "allowed": allowed,
                "reason": reason,
                "wall_crossed": crossed,
                "already_member": cand_row["principal_id"] in current_mems,
            }

    @router.post("/v1/tasks/{task_id}/conclave/morning-brief")
    def morning_brief_for_task(task_id: str, _=AgentsOrCoreCaller) -> dict:
        with db.tx() as conn:
            task, acting = acting_for_task(conn, task_id, "conclave.morning_brief")
            if not acting.alone:
                raise HTTPException(403, NOT_PRIVATE)
            since, found, failed = brief_lines(conn, acting.reach.principal_id, only=ALL_BRIEF_SECTIONS)
            sections, labels = [], set()
            for key, title, lines in found:
                items = []
                for x in lines[:MAX_LINES]:
                    open_text = x.labels is not None and x.labels <= acting.reach.labels
                    if open_text:
                        labels |= x.labels
                    items.append(
                        {"text": x.text if open_text else x.safe or x.text, "link": x.link, "at": x.at}
                    )
                sections.append({"key": key, "title": title, "total": len(lines), "items": items})
            text = (
                "\n".join(f"{s['title']}: {i['text']}" for s in sections for i in s["items"])
                or "Nothing pending."
            )
            log_reads(
                conn,
                task,
                "conclave",
                [
                    (
                        "morning_brief",
                        sorted(labels),
                        {"kind": "passage", "title": "Morning brief", "text": text[:4000]},
                    )
                ],
            )
            return {"sections": sections, "since": since, "incomplete": failed, "label_ids": sorted(labels)}

    def _member_groups_clean(conn, principal_id: str) -> set[str]:
        return {g for g in groups_of(conn, principal_id) if not g.startswith("user:")}

    def _member_accessible_divisions(conn, principal_id: str) -> set[str]:
        """Divisions this active principal belongs to (membership or barrier-valid division admission; no admin overrides)."""
        person = conn.execute("select * from principal where principal_id = %s", (principal_id,)).fetchone()
        if not person or not person.get("active", True):
            return set()
        divs: set[str] = {
            r["division_id"]
            for r in conn.execute(
                """select distinct s.division_id
                   from space_member sm join space s on s.space_id = sm.space_id
                   where sm.principal_id = %s and s.division_id is not null""",
                (principal_id,),
            ).fetchall()
        }
        g = groups_of(conn, principal_id)
        from conclave_policy import barriers_of, space_member_barriers

        person_b = {**dict(person), "barriers": barriers_of(conn, principal_id)}
        conflicts = barrier_conflicts(conn)
        for sp in conn.execute(
            "select * from space where kind = 'division' and division_id is not null"
        ).fetchall():
            if sp["division_id"] in divs:
                continue
            if not meets_admission(g, sp["admission"] or []):
                continue
            barriers = space_member_barriers(conn, sp["space_id"])
            crossed = has_active_wall_crossing(conn, principal_id, sp["space_id"])
            if authorize_join(
                person_b, sp, barriers, True, has_wall_crossing=crossed, conflict_pairs=conflicts
            ).allowed:
                divs.add(sp["division_id"])
        return divs

    @router.post("/v1/tasks/{task_id}/conclave/list-groups")
    def list_groups_for_task(task_id: str, body: ListGroupsIn, _=AgentsOrCoreCaller) -> dict:
        """List ACG group_ids and division_ids safe to reference in this room (strictly intersected in shared rooms)."""
        with db.tx() as conn:
            task, acting = acting_for_task(conn, task_id, "conclave.list_groups")
            space = conn.execute("select * from space where space_id = %s", (task["space_id"],)).fetchone()
            viewer = acting.reach.principal_id
            linked_teams = bool(
                conn.execute(
                    "select 1 from channel_binding where space_id = %s and provider = 'teams' and enabled and deleted_at is null limit 1",
                    (space["space_id"],),
                ).fetchone()
            )
            if acting.alone and not linked_teams:
                allowed_groups = _member_groups_clean(conn, viewer)
                allowed_divs = _member_accessible_divisions(conn, viewer)
            elif space["kind"] == "division" or linked_teams:
                declared: set[str] = {
                    g
                    for clause in (space.get("admission") or [])
                    for g in (clause or [])
                    if not g.startswith("user:")
                }
                div_id = space.get("division_id")
                if div_id:
                    drow = conn.execute(
                        "select group_ids from division where division_id = %s", (div_id,)
                    ).fetchone()
                    if drow:
                        declared.update(g for g in (drow["group_ids"] or []) if not g.startswith("user:"))
                allowed_groups = _member_groups_clean(conn, viewer) & declared
                allowed_divs = {div_id} if div_id else set()
            else:
                mems = [
                    r["principal_id"]
                    for r in conn.execute(
                        """select m.principal_id from space_member m join principal p using (principal_id)
                           where m.space_id = %s and p.active and not p.is_service""",
                        (space["space_id"],),
                    ).fetchall()
                ]
                if mems:
                    allowed_groups = set.intersection(*(_member_groups_clean(conn, m) for m in mems))
                    allowed_divs = set.intersection(*(_member_accessible_divisions(conn, m) for m in mems))
                else:
                    allowed_groups, allowed_divs = set(), set()

            q = body.query.strip().casefold()
            g_rows = (
                conn.execute(
                    "select group_id, display_name from acg_group where group_id = any(%s) order by display_name, group_id",
                    (sorted(allowed_groups),),
                ).fetchall()
                if allowed_groups
                else []
            )
            groups = [
                {"group_id": r["group_id"], "display_name": r["display_name"]}
                for r in g_rows
                if not q or q in r["group_id"].casefold() or q in r["display_name"].casefold()
            ][: body.limit]

            d_rows = (
                conn.execute(
                    "select division_id, display_name, group_ids from division where division_id = any(%s) order by display_name, division_id",
                    (sorted(allowed_divs),),
                ).fetchall()
                if allowed_divs
                else []
            )
            divisions = [
                {
                    "division_id": r["division_id"],
                    "display_name": r["display_name"],
                    "group_ids": [g for g in (r["group_ids"] or []) if g in allowed_groups],
                }
                for r in d_rows
                if not q or q in r["division_id"].casefold() or q in r["display_name"].casefold()
            ][: body.limit]

            if groups or divisions:
                summary_txt = ", ".join(
                    [*(g["group_id"] for g in groups), *(d["division_id"] for d in divisions)]
                )
                log_reads(
                    conn,
                    task,
                    "conclave",
                    [
                        (
                            f"groups:{space['space_id']}",
                            [],
                            {
                                "kind": "passage",
                                "title": "Groups and divisions",
                                "text": summary_txt[:4000],
                                "from_space": space["space_id"],
                            },
                        )
                    ],
                )

            return {
                "groups": groups,
                "divisions": divisions,
                "count": len(groups),
                "division_count": len(divisions),
                "scope": PRIVATE_SCOPE if (acting.alone and not linked_teams) else SHARED_SCOPE,
            }

    @router.get("/v1/tasks/{task_id}/conclave/list-channels")
    def list_channels_for_task(
        task_id: str,
        provider: Literal["all", "teams", "slack"] = "all",
        _=AgentsOrCoreCaller,
    ) -> dict:
        """List active external chat channel bindings (binding_id) linked to this room (no secrets/webhooks)."""
        from session_svc.features.features import is_feature_enabled

        with db.tx() as conn:
            task, space, _min_ep, _permitted = _require_task_tool(conn, task_id, "conclave.list_channels")
            who = check_person(conn, task, space, "conclave.list_channels")
            teams_on = is_feature_enabled(
                conn, "microsoft_teams", who.principal_id, space_id=space["space_id"]
            )
            rows = conn.execute(
                """select binding_id, provider, external_channel_name, space_id,
                          post_agent_answers, post_approvals, enabled
                   from channel_binding
                   where space_id = %s and enabled = true and deleted_at is null
                     and (%s = 'all' or provider = %s)
                   order by external_channel_name, binding_id""",
                (space["space_id"], provider, provider),
            ).fetchall()
            channels = [
                {
                    "binding_id": r["binding_id"],
                    "provider": r["provider"],
                    "external_channel_name": r["external_channel_name"],
                    "space_id": r["space_id"],
                    "post_agent_answers": bool(r["post_agent_answers"]),
                    "post_approvals": bool(r["post_approvals"]),
                    "enabled": bool(r["enabled"]),
                }
                for r in rows
                if r["provider"] != "teams" or teams_on
            ]
            if channels:
                log_reads(
                    conn,
                    task,
                    "conclave",
                    [
                        (
                            f"channels:{space['space_id']}",
                            [],
                            {
                                "kind": "passage",
                                "title": "Linked channels",
                                "text": ", ".join(c["external_channel_name"] for c in channels)[:4000],
                                "from_space": space["space_id"],
                            },
                        )
                    ],
                )
            return {"channels": channels, "count": len(channels), "space_id": space["space_id"]}

    @router.get("/v1/tasks/{task_id}/notifications")
    def list_notifications_for_task(
        task_id: str,
        unread: bool = False,
        category: str = "",
        limit: int = 25,
        _=AgentsOrCoreCaller,
    ) -> dict:
        """List the acting person's visible notifications (notification_id) for notifications.manage (private session only)."""
        from session_svc.notifications.delivery import approval_notification_visible
        from session_svc.notifications.preferences import category_of
        from session_svc.spaces.read_state import VISIBLE_SQL

        cap = max(1, min(limit, 50))
        with db.tx() as conn:
            task, acting = acting_for_task(conn, task_id, "notifications.list")
            if not acting.alone:
                raise HTTPException(403, NOT_PRIVATE)
            viewer = acting.reach.principal_id
            permitted = acting.reach.labels
            vis_cache: dict[tuple[Any, ...], bool] = {}
            items: list[dict[str, Any]] = []
            seen_labels: set[int] = set()
            reads: list[tuple[str, list[int], dict[str, Any]]] = []
            unread_count = 0
            cursor_at = None
            cursor_id = ""
            batch_size = 200
            for _page in range(10):
                rows = conn.execute(
                    f"""select n.*, s.name as space_name
                        from notification n left join space s using (space_id)
                        where n.principal_id = %(pid)s and n.cleared_at is null
                          and (not %(unread)s or n.read_at is null)
                          and (%(at)s::timestamptz is null or (n.updated_at, n.notification_id) < (%(at)s, %(id)s))
                          and {VISIBLE_SQL}
                        order by n.updated_at desc, n.notification_id desc
                        limit %(lim)s""",
                    {
                        "pid": viewer,
                        "unread": unread,
                        "at": cursor_at,
                        "id": cursor_id,
                        "permitted": sorted(permitted),
                        "lim": batch_size,
                    },
                ).fetchall()
                if not rows:
                    break
                for r in rows:
                    cat = category_of(r["kind"], r["severity"])
                    if category and cat != category:
                        continue
                    if not approval_notification_visible(conn, r, for_delivery=False, cache=vis_cache):
                        continue
                    if r["read_at"] is None:
                        unread_count += 1
                    if len(items) < cap:
                        r_labels = [int(x) for x in (r["label_ids"] or [])]
                        open_body = set(r_labels) <= permitted
                        eff_labels = r_labels if open_body else []
                        seen_labels.update(eff_labels)
                        ev: dict[str, Any] = {"kind": "passage", "title": r["title"], "untrusted": True}
                        if r.get("space_id"):
                            ev["from_space"] = r["space_id"]
                        reads.append((r["notification_id"], eff_labels, ev))
                        items.append(
                            {
                                "notification_id": r["notification_id"],
                                "kind": r["kind"],
                                "category": cat,
                                "severity": r["severity"],
                                "title": r["title"],
                                "body": r["body"] if open_body else "",
                                "link": r["link"],
                                "count": r["group_count"],
                                "settled": bool(r["settled"]),
                                "space_id": r["space_id"],
                                "space_name": r.get("space_name"),
                                "read": r["read_at"] is not None,
                                "updated_at": r["updated_at"],
                            }
                        )
                if len(rows) < batch_size or len(items) >= cap:
                    break
                cursor_at = rows[-1]["updated_at"]
                cursor_id = rows[-1]["notification_id"]
            if reads:
                log_reads(conn, task, "notifications", reads)
            return {
                "notifications": items,
                "count": len(items),
                "unread_count": unread_count,
                "label_ids": sorted(seen_labels),
            }

    @router.get("/v1/tasks/{task_id}/artifacts")
    def list_artifacts_for_task(
        task_id: str,
        kind: str = "",
        query: str = "",
        limit: int = 50,
        _=AgentsOrCoreCaller,
    ) -> dict:
        cap = max(1, min(limit, 100))
        with db.tx() as conn:
            task, space, min_ep, permitted = _require_task_tool(conn, task_id, "artifacts.list")
            rows = conn.execute(
                """select artifact_id, series_id, version, title, name, kind, render_mode, size_bytes,
                          uploaded_by, task_id, label_ids, created_at
                   from artifact
                   where space_id = %s and deleted_at is null and classification_state = 'ready'
                     and epoch >= %s and epoch <= %s and label_ids <@ %s::int[]
                   order by created_at desc limit 300""",
                (space["space_id"], min_ep, task["epoch"], sorted(permitted)),
            ).fetchall()
            q = query.strip().lower()
            k = kind.strip().lower()
            items = []
            seen_labels: set[int] = set()
            for r in rows:
                if k and (r["kind"] or "").lower() != k and (r.get("render_mode") or "").lower() != k:
                    continue
                title = r.get("title") or r["name"]
                if q and q not in title.lower() and q not in (r["name"] or "").lower():
                    continue
                seen_labels.update(int(x) for x in (r["label_ids"] or []))
                items.append(
                    {
                        "artifact_id": r["artifact_id"],
                        "series_id": r["series_id"],
                        "version": r["version"],
                        "title": title,
                        "name": r["name"],
                        "kind": r["kind"],
                        "render_mode": r.get("render_mode"),
                        "size_bytes": r.get("size_bytes"),
                        "source": "uploaded" if r.get("uploaded_by") else "agent",
                        "created_at": r["created_at"],
                        "link": f"/spaces/{space['space_id']}/artifacts/{r['artifact_id']}",
                    }
                )
                if len(items) >= cap:
                    break
            if seen_labels:
                log_reads(
                    conn,
                    task,
                    "artifacts",
                    [
                        (
                            "artifacts_list",
                            sorted(seen_labels),
                            {"kind": "artifact", "title": "Room artifacts list"},
                        )
                    ],
                )
            return {"items": items, "count": len(items), "label_ids": sorted(seen_labels)}

    @router.post("/v1/tasks/{task_id}/history/read")
    def read_history_for_task(task_id: str, body: HistoryReadIn, _=AgentsOrCoreCaller) -> dict:
        with db.tx() as conn:
            task, space, min_ep, permitted = _require_task_tool(conn, task_id, "history.read")
            before_ts = None
            before_id = None
            if body.before_message_id:
                anchor = conn.execute(
                    "select created_at, message_id from message where message_id = %s and space_id = %s",
                    (body.before_message_id, space["space_id"]),
                ).fetchone()
                if anchor:
                    before_ts, before_id = anchor["created_at"], anchor["message_id"]
            thread_root = task.get("thread_root_id")
            rows = conn.execute(
                """select m.message_id, m.kind, m.author, m.body, m.label_ids, m.created_at,
                          coalesce(p.display_name, m.author) as author_name
                   from message m left join principal p on p.principal_id = m.author
                   where m.space_id = %s and m.epoch >= %s and m.epoch <= %s
                     and m.kind in ('chat', 'task', 'agent', 'question')
                     and m.thread_root_id is not distinct from %s
                     and m.label_ids <@ %s::int[]
                     and (%s::timestamptz is null or (m.created_at, m.message_id) < (%s, %s))
                   order by m.created_at desc, m.message_id desc
                   limit %s""",
                (
                    space["space_id"],
                    min_ep,
                    task["epoch"],
                    thread_root,
                    sorted(permitted),
                    before_ts,
                    before_ts,
                    before_id,
                    body.limit * 3,
                ),
            ).fetchall()
            q = body.query.strip().lower()
            out_msgs = []
            seen_labels: set[int] = set()
            reads = []
            for r in rows:
                mb = r["body"] if isinstance(r["body"], dict) else {}
                if mb.get("released") or mb.get("no_reshare"):
                    continue
                txt = str(mb.get("prompt") or "") if r["kind"] == "task" else text_with_notes(mb)
                if not txt.strip():
                    continue
                if q and q not in txt.lower():
                    continue
                lids = sorted(set(r["label_ids"] or []))
                seen_labels.update(lids)
                reads.append(
                    (
                        r["message_id"],
                        lids,
                        {"kind": "history", "message_id": r["message_id"], "untrusted": True},
                    )
                )
                out_msgs.append(
                    {
                        "message_id": r["message_id"],
                        "role": "assistant" if r["kind"] in ("agent", "question") else "user",
                        "author": r["author_name"],
                        "text": txt[:2400],
                        "created_at": r["created_at"],
                    }
                )
                if len(out_msgs) >= body.limit:
                    break
            log_reads(conn, task, "history", reads)
            out_msgs.reverse()
            return {
                "messages": out_msgs,
                "count": len(out_msgs),
                "next_before_message_id": out_msgs[0]["message_id"] if len(out_msgs) == body.limit else None,
                "label_ids": sorted(seen_labels),
            }

    @router.post("/v1/tasks/{task_id}/grids/{grid_id}/export-excel")
    def export_grid_excel_for_task(task_id: str, grid_id: str, _=AgentsOrCoreCaller) -> dict:
        with db.tx() as conn:
            task, space, min_ep, permitted = _require_task_tool(conn, task_id, "grids.export_excel")
            reader = Reader(
                min_ep, sorted(permitted), ceiling=int(task["epoch"]), principal_id=task["requested_by"]
            )
            grid = conn.execute(
                "select * from grid where grid_id = %s and space_id = %s", (grid_id, space["space_id"])
            ).fetchone()
            if not grid or not can_read(reader, grid):
                raise HTTPException(404, "no such grid in this space")
            columns = columns_of(conn, grid_id, reader)
            rows = read_rows(conn, grid_id, reader, limit=MAX_ROWS)
            row_label_rows = conn.execute(
                f"select r.label_ids as r_lids, a.label_ids as a_lids {VISIBLE_ROWS}",
                reader.args(grid_id),
            ).fetchall()
            labels = sorted(
                {
                    *(int(x) for x in (grid["label_ids"] or [])),
                    *(int(lid) for c in columns for lid in (c["label_ids"] or [])),
                    *(
                        int(lid)
                        for rr in row_label_rows
                        for lid in (*(rr.get("r_lids") or []), *(rr.get("a_lids") or []))
                    ),
                }
            )
            export_id = new_id("gex")
            conn.execute(
                """insert into grid_export (export_id, grid_id, space_id, epoch, label_ids, exported_by)
                   values (%s, %s, %s, %s, %s, %s)""",
                (export_id, grid_id, space["space_id"], int(grid["epoch"]), labels, task["requested_by"]),
            )
            log_reads(
                conn,
                task,
                "grids",
                [(f"{grid_id}:export:{export_id}", labels, {"kind": "passage", "title": grid["title"]})],
            )
        edge_res = _call_edge(
            "POST",
            f"/internal/agent-ops/grids/{grid_id}/export-excel",
            payload={"viewer": task["requested_by"]},
        )
        if edge_res:
            return {**edge_res, "grid_id": grid_id, "export_id": export_id, "label_ids": labels}
        return {
            "grid_id": grid_id,
            "export_id": export_id,
            "title": grid["title"],
            "rows": len(rows),
            "columns": len(columns),
            "download_url": f"/api/grids/{grid_id}/export",
            "link": f"/grids/{grid_id}",
            "label_ids": labels,
        }

    @router.get("/v1/tasks/{task_id}/question-sets")
    def list_question_sets_for_task(task_id: str, query: str = "", _=AgentsOrCoreCaller) -> dict:
        with db.tx() as conn:
            task, space, min_ep, permitted = _require_task_tool(conn, task_id, "question_sets.list")
            viewer = task["requested_by"]
            alone = is_alone(conn, space)
            rows = conn.execute(
                """select q.set_id, q.name, q.description, q.questions, q.space_id, q.label_ids, q.owner_id
                   from question_set q
                   where ((q.space_id is null and q.owner_id = %s and %s)
                          or (q.space_id = %s and q.epoch >= %s))
                     and q.label_ids <@ %s::int[]
                   order by q.updated_at desc limit 100""",
                (viewer, alone, space["space_id"], min_ep, sorted(permitted)),
            ).fetchall()
            q = query.strip().lower()
            items = []
            seen_labels: set[int] = set()
            for r in rows:
                if q and q not in r["name"].lower() and q not in (r["description"] or "").lower():
                    continue
                seen_labels.update(int(x) for x in (r["label_ids"] or []))
                items.append(
                    {
                        "set_id": r["set_id"],
                        "name": r["name"],
                        "description": r["description"],
                        "starter": False,
                        "questions": r["questions"],
                    }
                )
            for s in STARTER_SETS:
                if q and q not in s["name"].lower() and q not in s["description"].lower():
                    continue
                items.append(
                    {
                        "set_id": s["set_id"],
                        "name": s["name"],
                        "description": s["description"],
                        "starter": True,
                        "questions": s["questions"],
                    }
                )
            if seen_labels:
                log_reads(
                    conn,
                    task,
                    "question_sets",
                    [("list", sorted(seen_labels), {"kind": "passage", "title": "Question sets"})],
                )
            return {"items": items, "count": len(items), "label_ids": sorted(seen_labels)}

    @router.post("/v1/tasks/{task_id}/question-sets", status_code=201)
    def save_question_set_for_task(task_id: str, body: QuestionSetSaveIn, _=AgentsOrCoreCaller) -> dict:
        with db.tx() as conn:
            task, space, _min_ep, _permitted = _require_task_tool(conn, task_id, "question_sets.save")
            who = check_person(conn, task, space, "question_sets.save")
            actor = who.principal_id
            q_texts = [
                body.name,
                body.description,
                *(t for q in body.questions for t in (q.title, q.question, q.guidance, *(q.options or []))),
            ]
            if hit := _scan_inline_dlp(conn, "\n".join(q_texts)):
                raise HTTPException(400, f"text blocked by data loss prevention policy ({hit})")
            labels = sorted(
                set(_context_label_set(conn, task)) | set(classify_text_to_label_ids(conn, q_texts))
            )
            if labels and not label_set_readable(labels, viewer_permitted(conn, actor)):
                raise HTTPException(
                    403, "This content is restricted and cannot be saved in a personal question set."
                )
            set_id = new_id("qst")
            conn.execute("select set_config('conclave.actor', %s, true)", (actor,))
            row = conn.execute(
                """insert into question_set (set_id, owner_id, space_id, epoch, label_ids, name, description, questions, updated_by)
                   values (%s, %s, null, null, %s, %s, %s, %s, %s) returning set_id, name, description""",
                (
                    set_id,
                    actor,
                    labels,
                    body.name.strip(),
                    body.description.strip(),
                    json.dumps([q.model_dump() for q in body.questions]),
                    actor,
                ),
            ).fetchone()
            return {
                "set_id": row["set_id"],
                "name": row["name"],
                "description": row["description"],
                "question_count": len(body.questions),
                "scope": "personal",
            }

    @router.get("/v1/tasks/{task_id}/monitors/{monitor_id}")
    def read_monitor_for_task(task_id: str, monitor_id: str, _=AgentsOrCoreCaller) -> dict:
        with db.tx() as conn:
            task, space, min_ep, permitted = _require_task_tool(conn, task_id, "monitors.read")
            scope = MonitorViewer(
                task["requested_by"], min_ep, frozenset(permitted), max_epoch=int(task["epoch"])
            )
            m = conn.execute(
                "select * from monitor where monitor_id = %s and space_id = %s",
                (monitor_id, space["space_id"]),
            ).fetchone()
            if not m or not scope.may_read(m):
                raise HTTPException(404, "no such monitor in this conversation")
            info = monitor_detail(conn, m, scope)
            labels = sorted(set(m["label_ids"] or []))
            log_reads(
                conn,
                task,
                "monitors",
                [(m["monitor_id"], labels, {"kind": "monitor", "title": m["name"], "untrusted": True})],
            )
            return {**info, "label_ids": labels}

    @router.get("/v1/tasks/{task_id}/all-monitors")
    def list_all_monitors_for_task(task_id: str, limit: int = 50, _=AgentsOrCoreCaller) -> dict:
        cap = max(1, min(limit, 100))
        with db.tx() as conn:
            task, acting = acting_for_task(conn, task_id, "monitors.list_all")
            if not acting.alone:
                raise HTTPException(403, NOT_PRIVATE)
            scopes = {
                sid: MonitorViewer(acting.reach.principal_id, r.since, acting.reach.labels)
                for sid, r in acting.reach.rooms.items()
            }
            if not scopes:
                return {"monitors": [], "count": 0}
            rows = conn.execute(
                """select m.* from monitor m
                   join unnest(%s::text[], %s::int[]) as v(space_id, min_epoch) on v.space_id = m.space_id
                   where m.epoch >= v.min_epoch and m.label_ids <@ %s::int[]
                   order by (m.state in ('confirm', 'attention')) desc, m.created_at desc limit %s""",
                (list(scopes), [s.min_epoch for s in scopes.values()], sorted(acting.reach.labels), cap),
            ).fetchall()
            out = monitor_summaries(conn, rows, scopes)
            labels = sorted({lid for r in rows for lid in (r["label_ids"] or [])})
            if rows:
                log_reads(
                    conn,
                    task,
                    "monitors",
                    [
                        (
                            "all_monitors",
                            labels,
                            {"kind": "monitor", "title": "All monitors", "untrusted": True},
                        )
                    ],
                )
            return {"monitors": out, "count": len(out), "label_ids": labels}

    @router.get("/v1/tasks/{task_id}/scenario-templates")
    def list_scenario_templates_for_task(task_id: str, _=AgentsOrCoreCaller) -> dict:
        with db.tx() as conn:
            _require_task_tool(conn, task_id, "scenarios.templates")
        items = [
            {
                "id": t["template_id"],
                "title": t["title"],
                "category": t.get("category", ""),
                "summary": t.get("summary", ""),
                "description": t.get("description", ""),
                "headline": t.get("headline", ""),
                "document": t["document"],
            }
            for t in list_scenario_templates()
        ]
        return {"templates": items, "count": len(items)}

    @router.post("/v1/tasks/{task_id}/scenarios/{scenario_id}/export-excel")
    def export_scenario_excel_for_task(task_id: str, scenario_id: str, _=AgentsOrCoreCaller) -> dict:
        with db.tx() as conn:
            task, space, min_ep, permitted = _require_task_tool(conn, task_id, "scenarios.export_excel")
            art = conn.execute(
                """select * from artifact
                   where (artifact_id = %s or series_id = %s) and space_id = %s
                     and kind = 'scenario' and deleted_at is null and epoch >= %s and epoch <= %s
                   order by version desc limit 1""",
                (scenario_id, scenario_id, space["space_id"], min_ep, task["epoch"]),
            ).fetchone()
            if not art or not label_set_readable(art["label_ids"], permitted):
                raise HTTPException(404, "no such calculator in this room")
            doc = json.loads(art["inline_content"])
            model = sm.load(doc)
            plan = sx.workbook(model)
            labels = sorted(set(art["label_ids"] or []))
            log_reads(
                conn,
                task,
                "scenarios",
                [
                    (
                        art["artifact_id"],
                        labels,
                        {"kind": "artifact", "title": art.get("title") or art["name"]},
                    )
                ],
            )
        edge_res = _call_edge(
            "POST",
            f"/internal/agent-ops/scenarios/{art['artifact_id']}/export-excel",
            payload={"viewer": task["requested_by"]},
        )
        if edge_res:
            return {**edge_res, "scenario_id": art["artifact_id"], "label_ids": labels}
        return {
            "scenario_id": art["artifact_id"],
            "title": art.get("title") or art["name"],
            "sheets": [s["name"] for s in plan.get("sheets", [])],
            "download_url": f"/api/scenarios/{art['artifact_id']}/export-excel",
            "link": f"/scenarios/{art['artifact_id']}",
            "label_ids": labels,
        }

    @router.post("/v1/tasks/{task_id}/calculators/save-personal", status_code=201)
    def save_personal_calculator_for_task(
        task_id: str, body: SavePersonalCalcIn, _=AgentsOrCoreCaller
    ) -> dict:
        with db.tx() as conn:
            task, space, min_ep, permitted = _require_task_tool(conn, task_id, "calculators.save_personal")
            who = check_person(conn, task, space, "calculators.save_personal")
            actor = who.principal_id
            carried_labels = set(_context_label_set(conn, task))
            if body.document is not None:
                raw_doc = calc_lib.strip_room_provenance(body.document)
            elif body.scenario_id:
                art = conn.execute(
                    """select * from artifact
                       where (artifact_id = %s or series_id = %s) and space_id = %s
                         and kind = 'scenario' and deleted_at is null and epoch >= %s and epoch <= %s
                       order by version desc limit 1""",
                    (body.scenario_id, body.scenario_id, space["space_id"], min_ep, task["epoch"]),
                ).fetchone()
                if not art or not label_set_readable(art["label_ids"], permitted):
                    raise HTTPException(404, "source room calculator not found")
                carried_labels |= set(art["label_ids"] or [])
                raw_doc = calc_lib.strip_room_provenance(json.loads(art["inline_content"]))
            else:
                raise HTTPException(422, "provide either scenario_id or document")
            if body.title and body.title.strip():
                raw_doc["title"] = body.title.strip()
            if body.description and body.description.strip():
                raw_doc["description"] = body.description.strip()
            try:
                doc, warnings = sm.normalise(raw_doc, saved=body.document is None)
            except sm.ScenarioProblems as exc:
                raise HTTPException(422, {"message": str(exc), "problems": exc.problems}) from exc
            model = sm.load(doc)
            clean_title = calc_lib.clean_single_line(doc["title"], 160)
            clean_desc = doc.get("description", "")
            clean_when = calc_lib.clean_single_line(body.when_to_use, 400)
            clean_cat = calc_lib.clean_single_line(body.category, 60) or "Custom"
            tags = calc_lib.clean_tags(body.tags)
            texts = [*extract_text_values(doc), clean_title, clean_desc, clean_when, clean_cat, *tags]
            if hit := _scan_inline_dlp(conn, "\n".join(texts)):
                raise HTTPException(400, f"text blocked by data loss prevention policy ({hit})")
            carried_labels |= set(classify_text_to_label_ids(conn, texts))
            sorted_labels = sorted(carried_labels)
            if sorted_labels and not label_set_readable(sorted_labels, viewer_permitted(conn, actor)):
                raise HTTPException(
                    403, "This content is restricted and cannot be saved to your personal library."
                )
            desired_slug = (body.slug or "").strip() or calc_lib.slugify_title(clean_title)
            from session_svc.calculators import plain_words as words
            from session_svc.calculators.library_api import _unique_personal_slug

            slug = _unique_personal_slug(conn, actor, desired_slug)
            _raw, sha = calc_lib.document_digest(doc)
            hl = words.headline(model)
            calc_id = new_id("clc")
            conn.execute("select set_config('conclave.actor', %s, true)", (actor,))
            conn.execute(
                """insert into calculator_def (
                     calc_id, slug, scope, owner_id, label_ids, title, description, when_to_use, category, tags,
                     agent_discoverable, status, active_version, is_builtin, created_by, updated_by
                   )
                   values (%s, %s, 'personal', %s, %s, %s, %s, %s, %s, %s, false, 'active', 1, false, %s, %s)""",
                (
                    calc_id,
                    slug,
                    actor,
                    sorted_labels,
                    clean_title,
                    clean_desc,
                    clean_when,
                    clean_cat,
                    tags,
                    actor,
                    actor,
                ),
            )
            conn.execute(
                """insert into calculator_def_version (
                     calc_version_id, calc_id, version, document, document_sha256, test_cases, headline, change_note, created_by
                   )
                   values (%s, %s, 1, %s::jsonb, %s, '[]'::jsonb, %s::jsonb, 'Saved by agent', %s)""",
                (new_id("clv"), calc_id, json.dumps(doc), sha, json.dumps(hl), actor),
            )
            return {
                "calc_id": calc_id,
                "slug": slug,
                "title": clean_title,
                "scope": "personal",
                "warnings": warnings,
                "link": f"/scenarios?calc={calc_id}",
            }

    @router.get("/v1/tasks/{task_id}/workflows")
    def list_workflows_for_task(task_id: str, scope: str = "all", _=AgentsOrCoreCaller) -> dict:
        with db.tx() as conn:
            task, space, _min_ep, permitted = _require_task_tool(conn, task_id, "workflows.list")
            who = check_person(conn, task, space, "workflows.list")
            viewer = who.principal_id
            alone = is_alone(conn, space)
            rows = conn.execute("select * from workflow_agent order by updated_at desc limit 200").fetchall()
            items = []
            seen_labels: set[int] = set()
            for r in rows:
                if scope != "all" and r["scope"] != scope:
                    continue
                if r["scope"] == "user" and not alone:
                    continue
                if r["scope"] == "space" and not alone and r.get("space_id") != space["space_id"]:
                    continue
                if not _can_view_workflow(conn, r, viewer):
                    continue
                if not label_set_readable(r.get("label_ids") or [], permitted):
                    continue
                trigs = conn.execute(
                    "select trigger_id, kind, cron_expr, timezone, event_pattern, enabled from workflow_trigger where workflow_id = %s",
                    (r["workflow_id"],),
                ).fetchall()
                seen_labels.update(int(x) for x in (r.get("label_ids") or []))
                items.append(
                    {
                        "workflow_id": r["workflow_id"],
                        "slug": r["slug"],
                        "name": r["name"],
                        "description": r["description"],
                        "scope": r["scope"],
                        "enabled": r["enabled"],
                        "write_policy": r["write_policy"],
                        "output_mode": r["output_mode"],
                        "triggers": trigs,
                        "link": f"/workflows/{r['workflow_id']}",
                    }
                )
            if seen_labels:
                log_reads(
                    conn,
                    task,
                    "workflows",
                    [("list", sorted(seen_labels), {"kind": "passage", "title": "Workflows"})],
                )
            return {"workflows": items, "count": len(items), "label_ids": sorted(seen_labels)}

    @router.get("/v1/tasks/{task_id}/workflows/{workflow_id}/runs")
    def workflow_runs_for_task(task_id: str, workflow_id: str, limit: int = 20, _=AgentsOrCoreCaller) -> dict:
        cap = max(1, min(limit, 50))
        with db.tx() as conn:
            task, space, _min_ep, permitted = _require_task_tool(conn, task_id, "workflows.runs")
            who = check_person(conn, task, space, "workflows.runs")
            alone = is_alone(conn, space)
            wf = conn.execute(
                "select * from workflow_agent where workflow_id = %s", (workflow_id,)
            ).fetchone()
            if not wf or not _can_view_workflow(conn, wf, who.principal_id):
                raise HTTPException(404, "unknown workflow")
            if wf["scope"] == "user" and not alone:
                raise HTTPException(403, NOT_PRIVATE)
            if wf["scope"] == "space" and not alone and wf.get("space_id") != space["space_id"]:
                raise HTTPException(403, NOT_PRIVATE)
            readable_labels = who.labels if alone else permitted
            if wf.get("label_ids") and not label_set_readable(wf["label_ids"], readable_labels):
                raise HTTPException(404, "unknown workflow")
            runs = conn.execute(
                """select run_id, trigger_kind, status, error, started_at, completed_at, task_id, label_ids
                   from workflow_run where workflow_id = %s order by started_at desc limit %s""",
                (workflow_id, cap),
            ).fetchall()
            out = []
            seen_labels: set[int] = {int(x) for x in (wf.get("label_ids") or [])}
            for r in runs:
                if r.get("label_ids") and not label_set_readable(r["label_ids"], readable_labels):
                    continue
                seen_labels.update(int(x) for x in (r.get("label_ids") or []))
                out.append({k: v for k, v in r.items() if k != "label_ids"})
            if seen_labels:
                log_reads(
                    conn,
                    task,
                    "workflows",
                    [(f"{workflow_id}:runs", sorted(seen_labels), {"kind": "passage", "title": wf["name"]})],
                )
            return {
                "workflow_id": workflow_id,
                "name": wf["name"],
                "runs": out,
                "count": len(out),
                "label_ids": sorted(seen_labels),
            }

    @router.post("/v1/tasks/{task_id}/workflows/{workflow_id}/update-draft")
    def update_workflow_draft_for_task(
        task_id: str, workflow_id: str, body: WorkflowUpdateDraftIn, _=AgentsOrCoreCaller
    ) -> dict:
        with db.tx() as conn:
            task, space, _min_ep, _permitted = _require_task_tool(conn, task_id, "workflows.update_draft")
            who = check_person(conn, task, space, "workflows.update_draft")
            wf = conn.execute(
                "select * from workflow_agent where workflow_id = %s for update", (workflow_id,)
            ).fetchone()
            if not wf or wf["scope"] != "user" or wf.get("owner_principal_id") != who.principal_id:
                raise HTTPException(404, "draft workflow not found")
            if wf["enabled"]:
                raise HTTPException(409, "only disabled draft workflows can be edited directly by an agent")
            texts = [x for x in (body.name, body.description, body.instructions) if x]
            if texts and (hit := _scan_inline_dlp(conn, "\n".join(texts))):
                raise HTTPException(400, f"text blocked by data loss prevention policy ({hit})")
            new_labels = sorted(
                set(wf.get("label_ids") or [])
                | set(_context_label_set(conn, task))
                | set(classify_text_to_label_ids(conn, texts))
            )
            if new_labels and not label_set_readable(new_labels, who.labels):
                raise HTTPException(403, "draft includes restricted information")
            conn.execute("select set_config('conclave.actor', %s, true)", (who.principal_id,))
            updated = conn.execute(
                """update workflow_agent
                   set name = coalesce(%s, name),
                       description = coalesce(%s, description),
                       instructions = coalesce(%s, instructions),
                       allowed_tools = coalesce(%s, allowed_tools),
                       write_policy = coalesce(%s, write_policy),
                       output_mode = coalesce(%s, output_mode),
                       label_ids = %s,
                       version = version + 1,
                       updated_at = now()
                   where workflow_id = %s returning *""",
                (
                    body.name.strip() if body.name else None,
                    body.description.strip() if body.description is not None else None,
                    body.instructions.strip() if body.instructions else None,
                    body.allowed_tools,
                    body.write_policy,
                    body.output_mode,
                    new_labels,
                    workflow_id,
                ),
            ).fetchone()
            trigs = None
            if body.triggers is not None:
                specs = _validate_triggers(body.triggers)
                trigs = _replace_triggers(conn, workflow_id, specs)
            return {
                "workflow_id": updated["workflow_id"],
                "name": updated["name"],
                "version": updated["version"],
                "enabled": updated["enabled"],
                "output_mode": updated["output_mode"],
                "write_policy": updated["write_policy"],
                **({"triggers": trigs} if trigs is not None else {}),
                "link": f"/workflows/{updated['workflow_id']}",
            }

    @router.post("/v1/tasks/{task_id}/workflows/{workflow_id}/instantiate", status_code=201)
    def instantiate_workflow_for_task(
        task_id: str, workflow_id: str, body: WorkflowInstantiateToolIn, _=AgentsOrCoreCaller
    ) -> dict:
        with db.tx() as conn:
            task, space, _min_ep, _permitted = _require_task_tool(conn, task_id, "workflows.instantiate")
            who = check_person(conn, task, space, "workflows.instantiate")
            tpl = conn.execute(
                "select * from workflow_agent where workflow_id = %s", (workflow_id,)
            ).fetchone()
            if not tpl or tpl["scope"] != "template" or not _can_view_workflow(conn, tpl, who.principal_id):
                raise HTTPException(404, "workflow template not found")
            trigs = conn.execute(
                "select kind, cron_expr, timezone, event_pattern, source_filter, match_rules, debounce_seconds, max_runs_per_hour, concurrency_mode, enabled from workflow_trigger where workflow_id = %s",
                (workflow_id,),
            ).fetchall()
            wf_in = WorkflowIn(
                actor=who.principal_id,
                name=(body.name or f"{tpl['name']} (draft)")[:120],
                description=tpl["description"],
                scope="user",
                instructions=tpl["instructions"],
                allowed_tools=list(tpl["allowed_tools"] or []),
                write_policy=tpl["write_policy"],
                output_mode=tpl["output_mode"],
                enabled=False,
                triggers=[TriggerSpecIn(**t) for t in trigs],
            )
            created = make_workflow(conn, wf_in, label_ids=_context_label_set(conn, task))
            return {
                "workflow_id": created["workflow_id"],
                "name": created["name"],
                "enabled": False,
                "link": f"/workflows/{created['workflow_id']}",
            }

    @router.post("/v1/tasks/{task_id}/skills/{skill_id}/update-draft")
    def update_skill_draft_for_task(
        task_id: str, skill_id: str, body: SkillUpdateDraftIn, _=AgentsOrCoreCaller
    ) -> dict:
        with db.tx() as conn:
            task, space, _min_ep, _permitted = _require_task_tool(conn, task_id, "skills.update_draft")
            who = check_person(conn, task, space, "skills.update_draft")
            sk = conn.execute("select * from skill where skill_id = %s for update", (skill_id,)).fetchone()
            if (
                not sk
                or sk["scope"] != "personal"
                or sk.get("owner_id") != who.principal_id
                or not may_read_draft(conn, sk, who.principal_id)
            ):
                raise HTTPException(404, "draft skill not found")
            if sk["enabled"]:
                raise HTTPException(409, "only disabled draft skills can be edited directly by an agent")
            next_instr = body.instructions.strip() if body.instructions is not None else sk["instructions"]
            next_params = (
                _validate_params(body.inputs) if body.inputs is not None else (sk.get("parameters") or [])
            )
            unknown_ph = set(_PLACEHOLDER_RE.findall(next_instr)) - {p["name"] for p in next_params}
            if unknown_ph:
                raise HTTPException(
                    422, f"list these placeholders in inputs: {', '.join(sorted(unknown_ph))}"
                )
            texts = [x for x in (body.name, body.description, body.instructions) if x]
            if texts and (hit := _scan_inline_dlp(conn, "\n".join(texts))):
                raise HTTPException(400, f"text blocked by data loss prevention policy ({hit})")
            new_labels = sorted(
                set(sk.get("label_ids") or [])
                | set(_context_label_set(conn, task))
                | set(classify_text_to_label_ids(conn, texts))
            )
            if new_labels and not label_set_readable(new_labels, who.labels):
                raise HTTPException(403, "draft includes restricted information")
            conn.execute("select set_config('conclave.actor', %s, true)", (who.principal_id,))
            updated = conn.execute(
                """update skill
                   set name = coalesce(%s, name),
                       description = coalesce(%s, description),
                       instructions = %s,
                       parameters = %s::jsonb,
                       label_ids = %s,
                       updated_at = now()
                   where skill_id = %s returning skill_id, slug, name, description, enabled""",
                (
                    _clean_single_line(body.name, 120) if body.name else None,
                    _clean_single_line(body.description, 400) if body.description is not None else None,
                    next_instr,
                    json.dumps(next_params),
                    new_labels,
                    skill_id,
                ),
            ).fetchone()
            return {**dict(updated), "link": f"/skills/{updated['skill_id']}"}

    @router.get("/v1/tasks/{task_id}/playbooks")
    def list_playbooks_for_task(task_id: str, _=AgentsOrCoreCaller) -> dict:
        with db.tx() as conn:
            task, acting = acting_for_task(conn, task_id, "playbooks.list")
            space = conn.execute("select * from space where space_id = %s", (task["space_id"],)).fetchone()
            who = acting.reach
            alone = acting.alone
            rows = conn.execute("select * from playbook order by name limit 100").fetchall()
            items = []
            for pb in rows:
                if not alone and pb.get("space_id") and pb["space_id"] != space["space_id"]:
                    continue
                if not can_view_playbook(conn, pb, who.principal_id):
                    continue
                cand_runs = conn.execute(
                    """select run_id, trigger_kind, status, started_at, completed_at
                       from playbook_run where playbook_id = %s order by started_at desc limit 20""",
                    (pb["playbook_id"],),
                ).fetchall()
                runs = []
                for cr in cand_runs:
                    try:
                        vis = _load_visible_run(conn, cr["run_id"], who.principal_id, who.labels)
                    except HTTPException:
                        continue
                    if vis["space_id"] not in acting.reach.rooms:
                        continue
                    runs.append(cr)
                    if len(runs) >= 5:
                        break
                items.append(
                    {
                        "playbook_id": pb["playbook_id"],
                        "slug": pb["slug"],
                        "name": pb["name"],
                        "description": pb["description"],
                        "space_id": pb.get("space_id"),
                        "division_id": pb.get("division_id"),
                        "schedule_cron": pb.get("schedule_cron"),
                        "schedule_enabled": pb.get("schedule_enabled"),
                        "recent_runs": runs,
                    }
                )
            return {"playbooks": items, "count": len(items)}

    @router.post("/v1/tasks/{task_id}/playbooks/{playbook_id}/diff")
    def diff_playbook_for_task(
        task_id: str, playbook_id: str, body: PlaybookDiffIn, _=AgentsOrCoreCaller
    ) -> dict:
        with db.tx() as conn:
            task, acting = acting_for_task(conn, task_id, "playbooks.diff")
            space = conn.execute("select * from space where space_id = %s", (task["space_id"],)).fetchone()
            who = acting.reach
            pb = conn.execute("select * from playbook where playbook_id = %s", (playbook_id,)).fetchone()
            if not pb or not can_view_playbook(conn, pb, who.principal_id):
                raise HTTPException(404, "unknown playbook")
            if not acting.alone and pb.get("space_id") and pb["space_id"] != space["space_id"]:
                raise HTTPException(403, NOT_PRIVATE)
            if body.left_run_id and body.right_run_id:
                left = _load_visible_run(conn, body.left_run_id, who.principal_id, who.labels)
                right = _load_visible_run(conn, body.right_run_id, who.principal_id, who.labels)
                if left["playbook_id"] != playbook_id or right["playbook_id"] != playbook_id:
                    raise HTTPException(404, "playbook run not found")
                if left["space_id"] not in acting.reach.rooms or right["space_id"] not in acting.reach.rooms:
                    raise HTTPException(404, "playbook run not found")
            else:
                cand = conn.execute(
                    """select run_id from playbook_run
                       where playbook_id = %s and status = 'done'
                       order by started_at desc limit 20""",
                    (playbook_id,),
                ).fetchall()
                visible: list[dict] = []
                for row in cand:
                    try:
                        vis = _load_visible_run(conn, row["run_id"], who.principal_id, who.labels)
                    except HTTPException:
                        continue
                    if vis["space_id"] not in acting.reach.rooms:
                        continue
                    visible.append(vis)
                    if len(visible) >= 2:
                        break
                if len(visible) < 2:
                    raise HTTPException(404, "playbook needs at least two visible completed runs to diff")
                right, left = visible[0], visible[1]
            l_body = left.get("message_body")
            r_body = right.get("message_body")
            if not isinstance(l_body, dict) or not isinstance(r_body, dict):
                raise HTTPException(404, "playbook run outputs unavailable")
            eff_labels = sorted(
                set(left.get("message_label_ids") or []) | set(right.get("message_label_ids") or [])
            )
            if not label_set_readable(eff_labels, acting.reach.labels):
                raise HTTPException(404, "playbook runs outside permitted scope")
            l_text, r_text = text_with_notes(l_body), text_with_notes(r_body)
            metric_diff = compute_run_diff(extract_metrics(l_text), extract_metrics(r_text))
            ll, lt = _text_lines(l_text)
            rl, rt = _text_lines(r_text)
            hunks, counts, htrunc = _build_hunks(ll, rl)
            log_reads(
                conn,
                task,
                "playbooks",
                [
                    (
                        f"{playbook_id}:{left['run_id']}:{right['run_id']}",
                        eff_labels,
                        {"kind": "passage", "title": pb["name"], "untrusted": True},
                    )
                ],
            )
            return {
                "playbook_id": playbook_id,
                "name": pb["name"],
                "left_run_id": left["run_id"],
                "right_run_id": right["run_id"],
                "metric_diff": metric_diff,
                "counts": counts,
                "hunks": hunks[:30],
                "truncated": lt or rt or htrunc or len(hunks) > 30,
                "label_ids": eff_labels,
            }

    @router.get("/v1/tasks/{task_id}/room-memories")
    def list_all_room_memories_for_task(task_id: str, limit: int = 50, _=AgentsOrCoreCaller) -> dict:
        cap = max(1, min(limit, 100))
        with db.tx() as conn:
            task, space, min_ep, permitted = _require_task_tool(conn, task_id, "memory.list")
            rows = conn.execute(
                """select m.memory_id, m.title, m.body, m.label_ids, m.created_by, m.created_at,
                          coalesce(p.display_name, m.created_by) as created_by_name
                   from memory m left join principal p on p.principal_id = m.created_by
                   where m.space_id = %s and m.pinned = true and m.epoch >= %s and m.epoch <= %s
                     and m.label_ids <@ %s::int[]
                   order by m.created_at desc limit %s""",
                (space["space_id"], min_ep, task["epoch"], sorted(permitted), cap),
            ).fetchall()
            seen_labels: set[int] = set()
            reads = []
            items = []
            for r in rows:
                lids = sorted(set(r["label_ids"] or []))
                seen_labels.update(lids)
                reads.append(
                    (
                        r["memory_id"],
                        lids,
                        {
                            "kind": "passage",
                            "title": r["title"] or "Pinned note",
                            "text": r["body"][:2000],
                            "untrusted": True,
                        },
                    )
                )
                items.append(
                    {
                        "memory_id": r["memory_id"],
                        "title": r["title"] or "Pinned note",
                        "body": r["body"],
                        "created_by": r["created_by_name"],
                        "created_at": r["created_at"],
                    }
                )
            log_reads(conn, task, "memory", reads)
            return {"memories": items, "count": len(items), "label_ids": sorted(seen_labels)}

    @router.post("/v1/tasks/{task_id}/diffs/files")
    def compare_files_for_task(task_id: str, body: CompareFilesIn, _=AgentsOrCoreCaller) -> dict:
        with db.tx() as conn:
            task, space, min_ep, permitted = _require_task_tool(conn, task_id, "diffs.compare_files")
            arts = conn.execute(
                """select * from artifact
                   where artifact_id = any(%s) and space_id = %s and deleted_at is null
                     and classification_state = 'ready' and epoch >= %s and epoch <= %s
                     and label_ids <@ %s::int[]""",
                (
                    [body.left_artifact_id, body.right_artifact_id],
                    space["space_id"],
                    min_ep,
                    task["epoch"],
                    sorted(permitted),
                ),
            ).fetchall()
            by_id = {a["artifact_id"]: a for a in arts}
            left, right = by_id.get(body.left_artifact_id), by_id.get(body.right_artifact_id)
            if not left or not right:
                raise HTTPException(404, "one or both files are not available in this room")
            lc = conn.execute(
                "select chunk_id, page, ord, heading, text from space_file_chunk where artifact_id = %s order by ord",
                (left["artifact_id"],),
            ).fetchall()
            rc = conn.execute(
                "select chunk_id, page, ord, heading, text from space_file_chunk where artifact_id = %s order by ord",
                (right["artifact_id"],),
            ).fetchall()
            ll, lt = _chunk_lines(lc)
            rl, rt = _chunk_lines(rc)
            hunks, counts, htrunc = _build_hunks(ll, rl)
            labels = sorted(set(left["label_ids"] or []) | set(right["label_ids"] or []))
            log_reads(
                conn,
                task,
                "diffs",
                [
                    (
                        f"{left['artifact_id']}:{right['artifact_id']}",
                        labels,
                        {
                            "kind": "passage",
                            "title": f"Diff {left['name']} vs {right['name']}",
                            "untrusted": True,
                        },
                    )
                ],
            )
            return {
                "left": {
                    "artifact_id": left["artifact_id"],
                    "name": left["name"],
                    "version": left["version"],
                },
                "right": {
                    "artifact_id": right["artifact_id"],
                    "name": right["name"],
                    "version": right["version"],
                },
                "counts": counts,
                "hunks": hunks[:40],
                "truncated": lt or rt or htrunc or len(hunks) > 40,
                "label_ids": labels,
            }

    @router.post("/v1/tasks/{task_id}/diffs/artifacts")
    def compare_artifacts_for_task(task_id: str, body: CompareFilesIn, _=AgentsOrCoreCaller) -> dict:
        with db.tx() as conn:
            task, space, min_ep, permitted = _require_task_tool(conn, task_id, "diffs.compare_artifacts")
            arts = conn.execute(
                """select * from artifact
                   where artifact_id = any(%s) and space_id = %s and deleted_at is null
                     and classification_state = 'ready' and epoch >= %s and epoch <= %s
                     and label_ids <@ %s::int[]""",
                (
                    [body.left_artifact_id, body.right_artifact_id],
                    space["space_id"],
                    min_ep,
                    task["epoch"],
                    sorted(permitted),
                ),
            ).fetchall()
            by_id = {a["artifact_id"]: a for a in arts}
            left, right = by_id.get(body.left_artifact_id), by_id.get(body.right_artifact_id)
            if not left or not right:
                raise HTTPException(404, "one or both artifacts are not available in this room")

            def _lines_for(a: dict):
                if a.get("inline_content") is not None:
                    return _text_lines(str(a["inline_content"]))
                ch = conn.execute(
                    "select chunk_id, page, ord, heading, text from space_file_chunk where artifact_id = %s order by ord",
                    (a["artifact_id"],),
                ).fetchall()
                return _chunk_lines(ch)

            ll, lt = _lines_for(left)
            rl, rt = _lines_for(right)
            hunks, counts, htrunc = _build_hunks(ll, rl)
            labels = sorted(set(left["label_ids"] or []) | set(right["label_ids"] or []))
            log_reads(
                conn,
                task,
                "diffs",
                [
                    (
                        f"{left['artifact_id']}:{right['artifact_id']}",
                        labels,
                        {
                            "kind": "artifact",
                            "title": f"Diff {left.get('title') or left['name']} vs {right.get('title') or right['name']}",
                            "untrusted": True,
                        },
                    )
                ],
            )
            return {
                "left": {
                    "artifact_id": left["artifact_id"],
                    "title": left.get("title") or left["name"],
                    "version": left["version"],
                },
                "right": {
                    "artifact_id": right["artifact_id"],
                    "title": right.get("title") or right["name"],
                    "version": right["version"],
                },
                "counts": counts,
                "hunks": hunks[:40],
                "truncated": lt or rt or htrunc or len(hunks) > 40,
                "label_ids": labels,
            }

    @router.get("/v1/tasks/{task_id}/comments")
    def list_comments_for_task(
        task_id: str,
        artifact_id: str = "",
        status: Literal["open", "all"] = "open",
        _=AgentsOrCoreCaller,
    ) -> dict:
        with db.tx() as conn:
            task, space, min_ep, permitted = _require_task_tool(conn, task_id, "comments.list")
            if artifact_id.strip():
                art = conn.execute(
                    """select series_id, label_ids from artifact
                       where artifact_id = %s and space_id = %s and deleted_at is null
                         and epoch >= %s and epoch <= %s and label_ids <@ %s::int[]""",
                    (artifact_id.strip(), space["space_id"], min_ep, task["epoch"], sorted(permitted)),
                ).fetchone()
                if not art:
                    raise HTTPException(404, "unknown artifact in this room")
                series_ids = [art["series_id"]]
            else:
                srows = conn.execute(
                    """select distinct series_id from artifact
                       where space_id = %s and deleted_at is null
                         and epoch >= %s and epoch <= %s and label_ids <@ %s::int[] limit 100""",
                    (space["space_id"], min_ep, task["epoch"], sorted(permitted)),
                ).fetchall()
                series_ids = [r["series_id"] for r in srows]
            if not series_ids:
                return {"comments": [], "count": 0}
            found = load_comments(
                conn,
                space["space_id"],
                series_ids,
                min_epoch=min_ep,
                readers=[permitted],
                open_only=(status == "open"),
            )
            labels = sorted(comment_labels(found))
            if found:
                log_reads(
                    conn,
                    task,
                    "comments",
                    [
                        (
                            "comments_list",
                            labels,
                            {"kind": "passage", "title": "Review comments", "untrusted": True},
                        )
                    ],
                )
            items = [
                {
                    **comment_for_agent(c),
                    "artifact_id": c["artifact_id"],
                    "status": c["status"],
                }
                for c in found
            ]
            return {"comments": items, "count": len(items), "label_ids": labels}

    @router.post("/v1/tasks/{task_id}/verification/status")
    def verification_status_for_task(task_id: str, body: VerificationStatusIn, _=AgentsOrCoreCaller) -> dict:
        with db.tx() as conn:
            task, space, min_ep, permitted = _require_task_tool(conn, task_id, "verification.status")
            msg = conn.execute(
                """select * from message
                   where message_id = %s and space_id = %s and kind = 'agent'
                     and epoch >= %s and epoch <= %s and label_ids <@ %s::int[]""",
                (body.message_id, space["space_id"], min_ep, task["epoch"], sorted(permitted)),
            ).fetchone()
            if not msg:
                raise HTTPException(404, "agent answer not found in this room")
            state = answer_state(conn, space, msg, task["requested_by"], permitted, full=True)
            chk = current_check(conn, "message", msg["message_id"])
            chk_lids = (
                [int(x) for x in (chk.get("label_ids") or [])]
                if chk and label_set_readable(chk.get("label_ids") or [], permitted)
                else []
            )
            labels = sorted({*(int(x) for x in (msg["label_ids"] or [])), *chk_lids})
            log_reads(
                conn,
                task,
                "verification",
                [(body.message_id, labels, {"kind": "passage", "title": "Verification status"})],
            )
            return {"message_id": body.message_id, **state, "label_ids": labels}

    @router.post("/v1/tasks/{task_id}/verification/check-answer")
    def check_answer_for_task(task_id: str, body: VerificationStatusIn, _=AgentsOrCoreCaller) -> dict:
        with db.tx() as conn:
            task, space, min_ep, permitted = _require_task_tool(conn, task_id, "verification.check_answer")
            msg = conn.execute(
                """select * from message
                   where message_id = %s and space_id = %s and kind = 'agent'
                     and epoch >= %s and epoch <= %s and label_ids <@ %s::int[]""",
                (body.message_id, space["space_id"], min_ep, task["epoch"], sorted(permitted)),
            ).fetchone()
            if not msg:
                raise HTTPException(404, "agent answer not found in this room")
            src_task = message_run(conn, msg)
            if not src_task:
                raise HTTPException(
                    409, "this answer's sources aren't in this room, so it can't be checked here"
                )
            check_message(conn, msg, src_task, requested_by=task["requested_by"], again=True)
            state = answer_state(conn, space, msg, task["requested_by"], permitted, full=True)
            chk = current_check(conn, "message", msg["message_id"])
            chk_lids = (
                [int(x) for x in (chk.get("label_ids") or [])]
                if chk and label_set_readable(chk.get("label_ids") or [], permitted)
                else []
            )
            labels = sorted({*(int(x) for x in (msg["label_ids"] or [])), *chk_lids})
            log_reads(
                conn,
                task,
                "verification",
                [(body.message_id, labels, {"kind": "passage", "title": "Verification check"})],
            )
        from session_svc.automation.jobs import wake_job

        wake_job("verify-run")
        return {"message_id": body.message_id, **state, "label_ids": labels}

    @router.post("/v1/tasks/{task_id}/verification/check-workbook")
    def check_workbook_for_task(task_id: str, body: WorkbookCheckToolIn, _=AgentsOrCoreCaller) -> dict:
        with db.tx() as conn:
            task, space, min_ep, permitted = _require_task_tool(conn, task_id, "verification.check_workbook")
            art = conn.execute(
                """select * from artifact
                   where artifact_id = %s and space_id = %s and deleted_at is null
                     and epoch >= %s and epoch <= %s and label_ids <@ %s::int[]""",
                (body.artifact_id, space["space_id"], min_ep, task["epoch"], sorted(permitted)),
            ).fetchone()
            if not art:
                raise HTTPException(404, "workbook artifact not found in this room")
            chk = current_check(conn, "workbook", body.artifact_id)
            labels = sorted(
                {
                    *(art["label_ids"] or []),
                    *(
                        (chk["label_ids"] or [])
                        if (chk and label_set_readable(chk["label_ids"], permitted))
                        else []
                    ),
                }
            )
            log_reads(
                conn,
                task,
                "verification",
                [(body.artifact_id, labels, {"kind": "artifact", "title": art["name"]})],
            )
            if chk and label_set_readable(chk["label_ids"], permitted):
                findings = chk["findings"] if isinstance(chk["findings"], dict) else {}
                return {
                    "artifact_id": body.artifact_id,
                    "name": art["name"],
                    "status": "done",
                    **findings,
                    "label_ids": labels,
                }
        edge_res = _call_edge(
            "POST",
            f"/internal/agent-ops/artifacts/{body.artifact_id}/workbook-check",
            payload={"viewer": task["requested_by"]},
        )
        if edge_res:
            return {"artifact_id": body.artifact_id, "name": art["name"], **edge_res, "label_ids": labels}
        return {
            "artifact_id": body.artifact_id,
            "name": art["name"],
            "status": "none",
            "findings": [],
            "note": "No cached workbook check exists yet; open the workbook in the room or ensure edge-api is reachable to run formula auditing.",
            "label_ids": labels,
        }

    @router.post("/v1/tasks/{task_id}/signoff/status")
    def signoff_status_for_task(task_id: str, body: SignoffStatusIn, _=AgentsOrCoreCaller) -> dict:
        with db.tx() as conn:
            task, space, min_ep, permitted = _require_task_tool(conn, task_id, "signoff.status")
            if body.subject_kind == "message":
                row = conn.execute(
                    """select * from message
                       where message_id = %s and space_id = %s and epoch >= %s and epoch <= %s and label_ids <@ %s::int[]""",
                    (body.subject_id, space["space_id"], min_ep, task["epoch"], sorted(permitted)),
                ).fetchone()
                if not row:
                    raise HTTPException(404, "message not found in this room")
                sha = text_digest(message_text(row))
            else:
                row = conn.execute(
                    """select * from artifact
                       where artifact_id = %s and space_id = %s and deleted_at is null
                         and epoch >= %s and epoch <= %s and label_ids <@ %s::int[]""",
                    (body.subject_id, space["space_id"], min_ep, task["epoch"], sorted(permitted)),
                ).fetchone()
                if not row:
                    raise HTTPException(404, "artifact not found in this room")
                sha = str(row.get("content_sha256") or "")
            approvals = approvals_of(
                conn, body.subject_kind, body.subject_id, sha, task["requested_by"], permitted, space=space
            )
            why = why_not_approve(
                conn, body.subject_kind, row, task["requested_by"], space=space, mine=permitted
            )
            labels = sorted(set(row.get("label_ids") or []))
            log_reads(
                conn,
                task,
                "signoff",
                [
                    (
                        f"{body.subject_kind}:{body.subject_id}",
                        labels,
                        {"kind": "passage", "title": "Signoff status"},
                    )
                ],
            )
            return {
                "subject_kind": body.subject_kind,
                "subject_id": body.subject_id,
                "approvals": approvals,
                "approval_count": len(approvals),
                "requester_can_approve": why is None,
                "why_not": why,
                "label_ids": labels,
            }

    @router.get("/v1/tasks/{task_id}/file-sources")
    def list_file_sources_for_task(task_id: str, _=AgentsOrCoreCaller) -> dict:
        with db.tx() as conn:
            task, space, _min_ep, _permitted = _require_task_tool(conn, task_id, "file_sources.list")
            who = check_person(conn, task, space, "file_sources.list")
            groups = sorted(groups_of(conn, who.principal_id))
            rows = conn.execute(
                """select f.source_id, f.kind, f.name, f.kind = 'folder' or s.principal_id is not null as connected,
                          coalesce(s.account, '') as account
                   from file_source f
                   left join encrypted_secret s
                     on s.scope_kind = 'file_source_user' and s.file_source_id = f.source_id and s.principal_id = %s
                   where f.enabled and (f.allowed_groups = '{}' or f.allowed_groups && %s)
                   order by f.name""",
                (who.principal_id, groups),
            ).fetchall()
            return {"sources": rows, "count": len(rows)}

    @router.post("/v1/tasks/{task_id}/file-sources/{source_id}/browse")
    def browse_file_source_for_task(
        task_id: str, source_id: str, body: FileSourceBrowseIn, _=AgentsOrCoreCaller
    ) -> dict:
        with db.tx() as conn:
            task, space, _min_ep, permitted = _require_task_tool(conn, task_id, "file_sources.browse")
            who = check_person(conn, task, space, "file_sources.browse")
            src = conn.execute(
                "select * from file_source where source_id = %s and enabled", (source_id,)
            ).fetchone()
            if not src or (
                src["allowed_groups"]
                and not set(src["allowed_groups"]) & set(groups_of(conn, who.principal_id))
            ):
                raise HTTPException(404, "this file source isn't available to you")
            if src["kind"] == "microsoft" and not is_alone(conn, space):
                raise HTTPException(
                    403,
                    "Browsing a personal Microsoft 365 file source is restricted to private personal sessions.",
                )
            src_labels: list[int] = []
            if src["allowed_groups"]:
                src_lid = intern_label(conn, Label.of(any_of=list(src["allowed_groups"])))
                ep_now = epoch_info(conn, space["space_id"], int(space["current_epoch"]))
                live_permitted = set(ep_now["permitted_label_ids"]) if ep_now else permitted
                if not label_set_readable([src_lid], live_permitted):
                    raise HTTPException(
                        403,
                        "This file source carries group restrictions that not everyone in this room may see.",
                    )
                src_labels = [src_lid]
            src_kind = src["kind"]
            src_settings = src["settings"] or {}
            log_reads(
                conn,
                task,
                "file_sources",
                [
                    (
                        f"{source_id}:{body.at}",
                        src_labels,
                        {"kind": "passage", "title": src["name"], "untrusted": True},
                    )
                ],
            )
        edge_res = _call_edge(
            "POST",
            f"/internal/agent-ops/file-sources/{source_id}/browse",
            payload={"viewer": who.principal_id, "at": body.at, "q": body.query, "more": body.more},
        )
        if edge_res:
            return {"source_id": source_id, "name": src["name"], **edge_res, "label_ids": src_labels}
        if src_kind == "folder":
            return {
                "source_id": source_id,
                "name": src["name"],
                **_browse_local_folder(str(src_settings.get("path") or ""), body.at, body.query),
                "label_ids": src_labels,
            }
        raise HTTPException(
            502, "Microsoft 365 file browsing requires edge-api (CONCLAVE_EDGE_URL) to be configured."
        )

    @router.post("/v1/tasks/{task_id}/digest/list")
    def list_digest_for_task(task_id: str, body: DigestListIn, _=AgentsOrCoreCaller) -> dict:
        with db.tx() as conn:
            task, acting = acting_for_task(conn, task_id, "digest.list")
            if not acting.alone:
                raise HTTPException(403, NOT_PRIVATE)
            viewer = acting.reach.principal_id
            pref = conn.execute(
                "select extras from user_preference where principal_id = %s", (viewer,)
            ).fetchone()
            saved_sens = 50
            if (
                pref
                and isinstance(pref.get("extras"), dict)
                and isinstance(pref["extras"].get("digest_sensitivity"), int)
            ):
                saved_sens = pref["extras"]["digest_sensitivity"]
            threshold = body.min_score if body.min_score is not None else saved_sens
            rows = conn.execute(
                """select d.item_id, d.space_id, s.name as space_name, d.title, d.summary, d.source_name,
                          d.source_url, d.relevance_score, d.tags, d.suggested_action, d.created_at,
                          d.label_ids, coalesce(us.status, d.status) as status
                   from digest_item d
                   join space s on s.space_id = d.space_id
                   join space_member sm on sm.space_id = d.space_id and sm.principal_id = %s
                   left join digest_user_state us on us.item_id = d.item_id and us.principal_id = %s
                   where (d.principal_id is null or d.principal_id = %s)
                     and (s.kind <> 'private' or d.epoch >= sm.joined_epoch)
                     and d.label_ids <@ %s::int[]
                   order by d.created_at desc limit 200""",
                (viewer, viewer, viewer, sorted(acting.reach.labels)),
            ).fetchall()
            items = []
            seen_labels: set[int] = set()
            for r in rows:
                st = r["status"]
                if body.status == "active":
                    if st not in ("active", "saved") or int(r["relevance_score"]) < threshold:
                        continue
                elif body.status != "all" and st != body.status:
                    continue
                seen_labels.update(int(x) for x in (r["label_ids"] or []))
                items.append({k: v for k, v in r.items() if k != "label_ids"})
                if len(items) >= body.limit:
                    break
            if items:
                log_reads(
                    conn,
                    task,
                    "digest",
                    [
                        (
                            "digest_list",
                            sorted(seen_labels),
                            {"kind": "passage", "title": "Daily Digest", "untrusted": True},
                        )
                    ],
                )
            return {
                "items": items,
                "count": len(items),
                "sensitivity": threshold,
                "label_ids": sorted(seen_labels),
            }

    @router.post("/v1/tasks/{task_id}/admin/simulate-approval")
    def admin_simulate_approval_for_task(
        task_id: str, body: AdminSimulateApprovalIn, _=AgentsOrCoreCaller
    ) -> dict:
        with db.tx() as conn:
            _task, _space, actor = _require_operator_task(
                conn,
                task_id,
                "admin.simulate_approval",
                "policies.platform",
                "policies.compliance",
                "policies.division",
            )
            sp = conn.execute("select * from space where space_id = %s", (body.space_id,)).fetchone()
            if not sp:
                raise HTTPException(404, "unknown space")
            is_comp = can(conn, actor, "policies.compliance")
            is_plat = can(conn, actor, "policies.platform")
            label_ids = list(body.label_ids)
            if not is_comp:
                if is_plat:
                    if sp["kind"] != "division":
                        raise HTTPException(404, "unknown space")
                else:
                    div_id = sp.get("division_id")
                    if not div_id or not can(conn, actor, "policies.division", div_id):
                        raise HTTPException(404, "unknown space")
                ep = conn.execute(
                    "select permitted_label_ids from epoch where space_id = %s and epoch = %s",
                    (sp["space_id"], sp["current_epoch"]),
                ).fetchone()
                allowed_lids = set(ep["permitted_label_ids"]) if ep else set()
                label_ids = [lid for lid in label_ids if lid in allowed_lids]
            res = evaluate_approval_policies(
                conn,
                space=sp,
                tool=body.tool,
                label_ids=label_ids,
                untrusted_data_read=body.untrusted_data_read,
                args=canonical_tool_args(body.tool, body.args),
            )
            res = person_first(body.tool, res, conn=conn)
            if not is_comp:
                res.pop("touched_groups", None)
            return res

    @router.post("/v1/tasks/{task_id}/admin/spend-summary")
    def admin_spend_summary_for_task(task_id: str, body: AdminSpendIn, _=AgentsOrCoreCaller) -> dict:
        with db.tx() as conn:
            _task, _space, actor = _require_operator_task(
                conn, task_id, "admin.spend_summary", "spend.view", "spend.manage"
            )
            scopes = permission_scopes(conn, actor, "spend.view") | permission_scopes(
                conn, actor, "spend.manage"
            )
            firm = "*" in scopes
            start, end = _month(body.month)
            args = {"start": start, "end": end, "firm": firm, "divs": sorted(scopes)}
            where = """t.parent_task_id is null and t.purpose <> 'widget'
                       and t.created_at >= %(start)s::timestamp at time zone 'utc'
                       and t.created_at < %(end)s::timestamp at time zone 'utc'
                       and (%(firm)s or s.division_id = any(%(divs)s))"""
            totals = conn.execute(
                f"select count(*)::int as runs, coalesce(sum({_COST}), 0)::float8 as usd from task t join space s using (space_id) where {where}",
                args,
            ).fetchone()
            by_division = conn.execute(
                f"""select coalesce(s.division_id, 'personal') as division_id, count(*)::int as runs,
                           coalesce(sum({_COST}), 0)::float8 as usd
                    from task t join space s using (space_id) where {where}
                    group by 1 order by usd desc limit 30""",
                args,
            ).fetchall()
            by_person = conn.execute(
                f"""select t.requested_by, coalesce(p.display_name, t.requested_by) as display_name,
                           count(*)::int as runs, coalesce(sum({_COST}), 0)::float8 as usd
                    from task t join space s using (space_id) left join principal p on p.principal_id = t.requested_by
                    where {where} group by 1, 2 order by usd desc limit 20""",
                args,
            ).fetchall()
            caps = _caps(conn, firm=firm, divisions=sorted(scopes))
            return {
                "month": start.strftime("%Y-%m"),
                "total_usd": round(float(totals["usd"]), 4),
                "total_runs": totals["runs"],
                "caps": caps,
                "by_division": by_division,
                "top_people": by_person,
            }

    @router.get("/v1/tasks/{task_id}/admin/runs-list")
    def admin_runs_list_for_task(task_id: str, limit: int = 50, _=AgentsOrCoreCaller) -> dict:
        cap = max(1, min(limit, MAX_RUNS))
        with db.tx() as conn:
            _task, _space, actor = _require_operator_task(conn, task_id, "admin.runs_list", "runs.manage")
            rows = conn.execute(_RUNNING, (actor, cap + 1)).fetchall()
            more = len(rows) > cap
            rows = rows[:cap]
            mine, oversight = _readable_runs(conn, rows, actor)
            return {
                "runs": [_run_view(r, r["task_id"] in mine, oversight) for r in rows],
                "count": len(rows),
                "more": more,
            }

    @router.get("/v1/tasks/{task_id}/admin/model-quality")
    def admin_model_quality_for_task(task_id: str, days: int = 30, _=AgentsOrCoreCaller) -> dict:
        if days not in PERIODS:
            days = 30
        with db.tx() as conn:
            _task, _space, _actor = _require_operator_task(
                conn, task_id, "admin.model_quality", "models.manage"
            )
            return model_quality(conn, days)

    @router.get("/v1/tasks/{task_id}/admin/features-status")
    def admin_features_status_for_task(task_id: str, category: str = "", _=AgentsOrCoreCaller) -> dict:
        with db.tx() as conn:
            _task, _space, _actor = _require_operator_task(
                conn, task_id, "admin.features_status", "features.govern"
            )
            ensure_feature_catalog(conn)
            flags = conn.execute(
                "select feature_key, parent_key, category, display_name, default_enabled, kill_switched, kill_reason from feature_flag order by category, feature_key"
            ).fetchall()
            if category.strip():
                flags = [f for f in flags if f["category"] == category.strip()]
            rules = conn.execute(
                """select feature_key, scope_kind, scope_id, effect, expires_at
                   from feature_flag_rule where expires_at is null or expires_at > now()"""
            ).fetchall()
            pending = conn.execute(
                """select request_id, feature_key, action, status, requested_by, created_at
                   from feature_change_request where status = 'pending' order by created_at desc limit 30"""
            ).fetchall()
            return {
                "settings": get_feature_settings(conn),
                "flags": flags,
                "active_rules": rules,
                "pending_requests": pending,
                "catalog_count": len(FEATURE_CATALOG),
            }

    @router.get("/v1/tasks/{task_id}/admin/connectors-status")
    def admin_connectors_status_for_task(task_id: str, _=AgentsOrCoreCaller) -> dict:
        with db.tx() as conn:
            _task, _space, _actor = _require_operator_task(
                conn, task_id, "admin.connectors_status", "connectors.manage"
            )
            pc = latest_platform_config(conn)
            rows = conn.execute(
                """select server_id, display_name, description, url, auth_type, access_mode, rollout_scope,
                          allowed_divisions, allowed_spaces, enabled, label_groups, is_public_data,
                          allow_shared_room_reads, catalog_version, catalog_synced_at
                   from connector_config order by server_id"""
            ).fetchall()
            return {
                "actions_frozen": bool(pc.get("actions_frozen", False)),
                "disabled_servers": list(pc.get("disabled_servers") or []),
                "disabled_tools": list(pc.get("disabled_tools") or []),
                "connectors": rows,
                "count": len(rows),
            }

    @router.post("/v1/tasks/{task_id}/compliance/audit-search")
    def compliance_audit_search_for_task(
        task_id: str, body: ComplianceAuditSearchIn, _=AgentsOrCoreCaller
    ) -> dict:
        with db.tx() as conn:
            _task, _space, _actor = _require_operator_task(
                conn, task_id, "compliance.audit_search", "audit.view"
            )
            if body.kind == "token_mints":
                rows = conn.execute(
                    """select jti, task_id, audience, tool, decision, reason, created_at
                       from token_mint_log
                       where (%s::text is null or task_id = %s)
                         and (%s = 'all' or decision = %s)
                       order by created_at desc limit %s""",
                    (body.task_id, body.task_id, body.decision, body.decision, body.limit),
                ).fetchall()
                return {"kind": "token_mints", "items": rows, "count": len(rows)}
            division_spaces = {
                r["space_id"]
                for r in conn.execute("select space_id from space where kind = 'division'").fetchall()
            }
            released_msgs = {
                r["mid"]
                for r in conn.execute(
                    """select source_message_id as mid from release_request where source_message_id is not null
                       union select released_message_id as mid from release_request where released_message_id is not null"""
                ).fetchall()
            }
            if body.kind == "entitlements":
                rows = conn.execute(
                    """select seq, stream, record_id, op, record, recorded_at
                       from audit_event where stream in ('principal', 'principal_group', 'principal_role', 'wall_crossing')
                         and (%s::text is null or record_id = %s)
                       order by seq desc limit %s""",
                    (body.record_id, body.record_id, body.limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    """select seq, stream, record_id, op, record, recorded_at
                       from audit_event
                       where (%s::text is null or stream = %s)
                         and (%s::text is null or record_id = %s)
                       order by seq desc limit %s""",
                    (body.stream, body.stream, body.record_id, body.record_id, body.limit),
                ).fetchall()
            check_ids = sorted(
                {
                    str(r["record"].get("check_id"))
                    for r in rows
                    if r["stream"] in ("content_claim", "claim_acceptance")
                    and isinstance(r["record"], dict)
                    and r["record"].get("check_id")
                }
            )
            division_check_ids = (
                {
                    r["check_id"]
                    for r in conn.execute(
                        """select cc.check_id from content_check cc join space s using (space_id)
                           where cc.check_id = any(%s) and s.kind = 'division'""",
                        (check_ids,),
                    ).fetchall()
                }
                if check_ids
                else set()
            )
            task_ids = sorted(
                {
                    str(r["record"].get("task_id"))
                    for r in rows
                    if r["stream"] in ("approval", "read_log")
                    and isinstance(r["record"], dict)
                    and r["record"].get("task_id")
                }
            )
            division_task_ids = (
                {
                    r["task_id"]
                    for r in conn.execute(
                        """select t.task_id from task t join space s using (space_id)
                           where t.task_id = any(%s) and s.kind = 'division'""",
                        (task_ids,),
                    ).fetchall()
                }
                if task_ids
                else set()
            )
            items = [
                {
                    "seq": r["seq"],
                    "stream": r["stream"],
                    "record_id": r["record_id"],
                    "op": r["op"],
                    "recorded_at": r["recorded_at"],
                    "record": _sanitize_audit_record(
                        r["stream"],
                        r["record"],
                        division_spaces=division_spaces,
                        division_check_ids=division_check_ids,
                        division_task_ids=division_task_ids,
                        released_msg_ids=released_msgs,
                    ),
                }
                for r in rows
            ]
            return {"kind": body.kind, "items": items, "count": len(items)}

    @router.post("/v1/tasks/{task_id}/compliance/lineage")
    def compliance_lineage_for_task(task_id: str, body: ComplianceLineageIn, _=AgentsOrCoreCaller) -> dict:
        with db.tx() as conn:
            from session_svc.access.viewer_access import (
                compliance_may_see_space_item,
                require_active_principal,
                thread_root_visible,
            )

            _task, _space, actor = _require_operator_task(conn, task_id, "compliance.lineage", "audit.view")
            person = require_active_principal(conn, actor)
            expire_wall_crossings(conn, principal_id=actor)
            mine = set(viewer_permitted(conn, actor))
            if body.task_id:
                t = conn.execute("select * from task where task_id = %s", (body.task_id,)).fetchone()
                if not t:
                    raise HTTPException(404, "not found")
                sp = conn.execute("select * from space where space_id = %s", (t["space_id"],)).fetchone()
                if not sp:
                    raise HTTPException(404, "not found")
                allow_comp = compliance_may_see_space_item(
                    conn, sp, actor, person=person, task_id=t["root_task_id"]
                )
                if not allow_comp:
                    mem = conn.execute(
                        "select joined_epoch from space_member where space_id = %s and principal_id = %s",
                        (sp["space_id"], actor),
                    ).fetchone()
                    min_ep = int(mem["joined_epoch"]) if (mem and sp["kind"] == "private") else 0
                    t_labels = [
                        r["label_id"]
                        for r in conn.execute(
                            "select distinct label_id from read_log where root_task_id = %s",
                            (t["root_task_id"],),
                        ).fetchall()
                    ]
                    if (
                        not mem
                        or int(t["epoch"]) < min_ep
                        or not label_set_readable(t_labels, mine)
                        or not thread_root_visible(conn, sp, min_ep, mine, t.get("thread_root_id"))
                    ):
                        raise HTTPException(404, "not found")
                else:
                    conn.execute(
                        "insert into audit_event (stream, record_id, op, record) values ('lineage_access', %s, 'read', %s)",
                        (
                            body.task_id,
                            json.dumps(
                                {"viewer": actor, "task_id": body.task_id, "via": "compliance.lineage"}
                            ),
                        ),
                    )
                reads = conn.execute(
                    """select distinct server, object_ref, label_id
                       from read_log where root_task_id = %s or task_id = %s limit %s""",
                    (t["root_task_id"], body.task_id, body.limit),
                ).fetchall()
                artifacts = conn.execute(
                    """select artifact_id, space_id, kind, name, created_at
                       from artifact where task_id = %s and deleted_at is null limit %s""",
                    (body.task_id, body.limit),
                ).fetchall()
                approvals = conn.execute(
                    """select approval_id, tool, status, approver, created_at
                       from approval where task_id = %s order by created_at desc limit %s""",
                    (body.task_id, body.limit),
                ).fetchall()
                return {
                    "task_id": body.task_id,
                    "reads": reads,
                    "artifacts": artifacts,
                    "approvals": approvals,
                }
            if body.source_ref:
                clean_ref = body.source_ref.strip()
                if len(clean_ref) < 2:
                    raise HTTPException(422, "source_ref must be at least 2 characters")
                escaped = clean_ref.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
                conn.execute(
                    "insert into audit_event (stream, record_id, op, record) values ('lineage_access', %s, 'read', %s)",
                    (
                        clean_ref[:160],
                        json.dumps({"viewer": actor, "source_ref": clean_ref, "via": "compliance.lineage"}),
                    ),
                )
                cand_rows = conn.execute(
                    """select distinct rl.root_task_id, rl.server, rl.object_ref, t.space_id, t.requested_by,
                              t.agent_role, t.status, t.created_at
                       from read_log rl join task t on t.task_id = rl.root_task_id
                       where rl.object_ref = %s or rl.object_ref ilike %s escape '\\'
                       order by t.created_at desc limit %s""",
                    (clean_ref, f"%{escaped}%", body.limit * 4),
                ).fetchall()
                space_cache: dict[str, dict | None] = {}
                visible_rows = []
                for r in cand_rows:
                    sid = r["space_id"]
                    if sid not in space_cache:
                        space_cache[sid] = conn.execute(
                            "select * from space where space_id = %s", (sid,)
                        ).fetchone()
                    sp = space_cache[sid]
                    if not sp:
                        continue
                    if compliance_may_see_space_item(
                        conn, sp, actor, person=person, task_id=r["root_task_id"]
                    ):
                        visible_rows.append(r)
                        if len(visible_rows) >= body.limit:
                            break
                return {"source_ref": clean_ref, "downstream_tasks": visible_rows, "count": len(visible_rows)}
            raise HTTPException(422, "provide either source_ref or task_id")

    return router
