"""Agent definitions, task creation, read-log taint tracking, label-set, and flow-checked delivery."""

from __future__ import annotations

import json
import re
from typing import Any, Literal

from conclave_contracts import CHILD_DENIED_TOOLS, AgentDefinition, TaskRecord
from conclave_db import Database
from conclave_labels import Label, label_set_readable
from conclave_policy import intern_label, viewer_permitted
from conclave_service import (
    AppCaller,
    EdgeOrCoreCaller,
    ServiceCaller,
    ServiceIdentity,
    new_id,
    require_app_caller,
    require_caller_roles,
)
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from .approval_engine import about_elsewhere, without_details
from .bridge import publish_space_answer_to_bridges
from .citations_api import _task_sources
from .compliance import expire_wall_crossings
from .config_api import latest_platform_config
from .config_common import _BUILTIN_MCP_SERVERS, connector_permits_space, workflow_for_task
from .epochs import epoch_info, members
from .helpers import (
    LEFT_BY_UNFINISHED_CHILD,
    _close_children,
    _context_label_set,
    _ensure_personal_space,
    _event,
    _principal,
    _space,
    _task,
    intersect_scope,
    log,
    task_has_untrusted_reads,
)
from .house_calculators import Checked, check_for_delivery, without_the_room
from .jobs import periodic
from .live import hub, utc_iso
from .messages_api import latest_versions
from .notify import notify
from .pages_api import published_in_run
from .room_files import log_reads
from .scheduler import finalize_playbook_run, service_principal_id
from .spend import require_budget
from .threads import require_thread
from .viewer_access import (
    effective_thread_visibility,
    hidden_thread_roots,
    room_scope,
    visible_task,
)
from .workflows_api import finalize_workflow_run

MAX_ATTACHED_ARTIFACTS = 50
_AGENTS_WORKER_OR_CORE = require_caller_roles("agents:conclave-agents-worker", "core:conclave-core")
_AGENTS = require_caller_roles("agents:conclave-agents-worker", "agents:conclave-agents-api")
_AUTO_TITLE_THINK_CLOSED_RE = re.compile(r"<think>[\s\S]*?</think>", re.IGNORECASE)
_AUTO_TITLE_THINK_UNCLOSED_RE = re.compile(r"<think>[\s\S]*$", re.IGNORECASE)
# Strip control, bidi, zero-width (preserving ZWNJ \u200c and ZWJ \u200d), invisible filler, and tag chars.
_AUTO_TITLE_CTRL_RE = re.compile(
    r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\u0085\u061c\u115f\u1160\u200b\u200e\u200f\u2028-\u202e\u2060-\u2069\u2800\u3164\ufeff\uffa0\U000e0000-\U000e007f]"
)
_AUTO_TITLE_MD_LEAD_RE = re.compile(r"^(?:#+\s+|[-*•]\s+)")
_AUTO_TITLE_PREFIX_RE = re.compile(r"^(?:(?:session\s+)?title|name)\s*:\s*", re.IGNORECASE)
_AUTO_TITLE_PREAMBLE_RE = re.compile(
    r"^(?:(?:sure|certainly|of course)[!,.]?\s+)?(?:here(?:'s|\s+is)\b.*|suggested\s+title\b.*|session\s+title\b.*)$",
    re.IGNORECASE,
)
_AUTO_TITLE_REFUSAL_RE = re.compile(
    r"^(?:i\s+(?:can(?:not|'t)|am\s+unable|apologize|sorry)|sorry,?\s+i\b|as\s+an\s+ai\b)",
    re.IGNORECASE,
)
_AUTO_TITLE_GENERIC = frozenset({"new session", "new chat", "untitled", "untitled session", "session", "chat"})
_AUTO_TITLE_TRAIL_PERIOD_RE = re.compile(r"(?<![A-Za-z]\.[A-Za-z])\.+$")
_AUTO_TITLE_ALNUM_RE = re.compile(r"[^\W_]", re.UNICODE)


class AutoTitleIn(BaseModel):
    title: str = Field(min_length=1, max_length=200)


def _strip_auto_title_trailing(text: str) -> str:
    text = text.rstrip(" :;,-")
    text = _AUTO_TITLE_TRAIL_PERIOD_RE.sub("", text)
    return text.rstrip(" :;,-")


def _sanitize_auto_title(raw: str) -> str:
    if "\x00" in raw:
        raise HTTPException(400, "title can't contain NUL characters")
    without_think = _AUTO_TITLE_THINK_UNCLOSED_RE.sub(
        " ", _AUTO_TITLE_THINK_CLOSED_RE.sub(" ", raw)
    )
    cleaned_lines = [
        ln
        for ln in (_AUTO_TITLE_CTRL_RE.sub(" ", line).strip() for line in without_think.splitlines())
        if ln
    ]
    if not cleaned_lines:
        raise HTTPException(400, "title cannot be empty")
    first = cleaned_lines[0]
    if len(cleaned_lines) > 1 and (first.endswith(":") or _AUTO_TITLE_PREAMBLE_RE.match(first)):
        first = cleaned_lines[1]
    first = _AUTO_TITLE_MD_LEAD_RE.sub("", first)
    first = _AUTO_TITLE_PREFIX_RE.sub("", first).strip()
    for _ in range(3):
        prev = first
        if len(first) >= 4 and (
            (first.startswith("**") and first.endswith("**"))
            or (first.startswith("__") and first.endswith("__"))
        ):
            first = first[2:-2].strip()
        elif len(first) >= 2 and (
            (first[0] == first[-1] and first[0] in ('"', "'", "`", "*", "_"))
            or (first[0] == "\u201c" and first[-1] == "\u201d")
            or (first[0] == "\u2018" and first[-1] == "\u2019")
        ):
            first = first[1:-1].strip()
        if first == prev:
            break
    first = _strip_auto_title_trailing(re.sub(r"\s+", " ", first).strip())
    if len(first) > 80:
        cut = first[:80]
        if " " in cut and len(cut.rsplit(" ", 1)[0]) >= 24:
            cut = cut.rsplit(" ", 1)[0]
        first = _strip_auto_title_trailing(cut)
    if (
        len(first) < 2
        or not _AUTO_TITLE_ALNUM_RE.search(first)
        or first.lower() in _AUTO_TITLE_GENERIC
        or _AUTO_TITLE_PREAMBLE_RE.match(first)
        or _AUTO_TITLE_REFUSAL_RE.match(first)
    ):
        raise HTTPException(400, "title cannot be empty")
    return first


class TaskIn(BaseModel):
    space_id: str | None = None
    requested_by: str | None = None
    agent_role: str
    parent_task_id: str | None = None
    title: str | None = Field(default=None, max_length=120, description="What a lead calls the work it hands over")
    prompt: str | None = Field(default=None, max_length=120_000, description="Optional prompt text to screen & taint before launch")
    thread_root_id: str | None = None
    allowed_tools: list[str] | None = None
    source_artifact_ids: list[str] = Field(default_factory=list, max_length=MAX_ATTACHED_ARTIFACTS)
    source_taint_label_ids: list[int] = Field(default_factory=list, max_length=200)
    check_answer: bool = Field(default=False, description="Check the answer's figures against its sources when it lands")
    can_ask: bool = Field(default=False, description="Somebody is in the conversation, in an app that can show a question")


class SteerScreenIn(BaseModel):
    author: str = Field(min_length=1, max_length=120)
    text: str = Field(min_length=1, max_length=120_000)
    mode: Literal["steer", "follow_up"] = "steer"
    steer_id: str | None = Field(default=None, max_length=80)


_INTERNAL_READ_SERVERS = frozenset({
    "store1", "docs", "crm", "actions", "sandbox", "conclave", "monitors", "event_bus",
    "room_files", "memory", "history", "artifacts", "diagrams", "scenarios", "grids", "skills",
    "workflow_state", "digest", "events", "prompt", "steer",
    "question_sets", "calculators", "workflows", "playbooks", "diffs", "comments", "reviews",
    "verification", "signoff", "file_sources", "notifications", "admin", "compliance",
})


def _create_task_in_tx(
    conn,
    *,
    agent_role: str,
    space_id: str | None = None,
    requested_by: str | None = None,
    parent_task_id: str | None = None,
    title: str | None = None,
    prompt: str | None = None,
    thread_root_id: str | None = None,
    allowed_tools: list[str] | None = None,
    source_artifact_ids: list[str] | None = None,
    source_taint_label_ids: list[int] | None = None,
    allow_service_requester: bool = False,
    purpose: str = "chat",
    purpose_ref: str | None = None,
    result_schema: dict[str, Any] | None = None,
    check_answer: bool = False,
    can_ask: bool = False,
) -> dict:
    if title and "\x00" in title:
        raise HTTPException(400, "title can't contain NUL characters")
    definition = conn.execute(
        "select * from agent_definition where role = %s order by version desc limit 1", (agent_role,)
    ).fetchone()
    if not definition:
        raise HTTPException(400, f"no agent definition for role {agent_role}")
    # "*" means whatever the parent has. Without a parent there is nothing to narrow it to.
    if not parent_task_id and (agent_role == "subagent" or "*" in definition["tools"]):
        raise HTTPException(400, "subagent tasks require a parent_task_id")
    if parent_task_id:
        # Held until the child is in, so a parent that ends meanwhile either refuses it or closes it with the rest.
        parent = conn.execute("select * from task where task_id = %s for share", (parent_task_id,)).fetchone()
        if not parent:
            raise HTTPException(404, "unknown task")
        if parent["parent_task_id"] is not None:
            raise HTTPException(400, "nested delegation beyond depth 1 is not permitted")
        if parent["status"] != "running":
            raise HTTPException(409, "parent task is not running")
        from .features import is_feature_enabled

        if not is_feature_enabled(conn, "parallel_subagents", parent["requested_by"], space_id=parent["space_id"]):
            raise HTTPException(403, "parallel subagents are disabled by feature flag policy")
        space_id, epoch, requested_by = parent["space_id"], parent["epoch"], parent["requested_by"]
        scope = intersect_scope(definition["tools"], parent["scope"])
        if allowed_tools is not None:  # an empty list means no tools, not no limit
            scope = intersect_scope(allowed_tools, scope)
        # `sandbox.*` can't be written without these two, so the broker and the tool policy refuse them to children too.
        scope = [t for t in scope if t not in CHILD_DENIED_TOOLS]
        root = parent["root_task_id"]
        thread_root_id = parent.get("thread_root_id")
    else:
        if not (space_id and requested_by):
            raise HTTPException(400, "a root task needs space_id and requested_by")
        expire_wall_crossings(conn, space_id=space_id)
        requester = _principal(conn, requested_by)
        if not requester.get("active", True):
            raise HTTPException(403, "account is inactive")
        space = _space(conn, space_id, for_update=True)
        if space.get("archived_at") is not None:
            raise HTTPException(409, "this room is closed" if space.get("closed_by") else "this session is archived; unarchive it to start new tasks")
        if requester.get("is_service"):
            if not allow_service_requester:
                raise HTTPException(403, "service principals may only be triggered via scheduled playbooks")
            holds_role = conn.execute(
                "select 1 from principal_role where principal_id = %s limit 1", (requested_by,)
            ).fetchone()
            if requester.get("can_act") or holds_role:
                raise HTTPException(403, "service principal violates read-only invariants")
            has_groups = conn.execute(
                "select 1 from principal_group where principal_id = %s limit 1", (requested_by,)
            ).fetchone()
            if has_groups:
                raise HTTPException(403, "service principal cannot hold IdP groups")
            if space["kind"] != "division" or requested_by != service_principal_id(space_id):
                raise HTTPException(403, "service principal does not match target division space")
        elif requested_by not in members(conn, space_id):
            raise HTTPException(403, "requester is not in this space")
        # Enforce per-room concurrency ceiling (min of platform and division limits).
        pc = latest_platform_config(conn)
        cap = int(pc["max_concurrent_tasks_per_room"])
        if space.get("division_id"):
            div = conn.execute(
                "select max_concurrent_tasks_per_room from division where division_id = %s",
                (space["division_id"],),
            ).fetchone()
            if div:
                cap = min(cap, int(div["max_concurrent_tasks_per_room"]))
        active_count = conn.execute(
            """select count(*)::int as n from task
               where space_id = %s and parent_task_id is null and status = 'running' and purpose = 'chat'""",
            (space_id,),
        ).fetchone()["n"]
        # Background runs have their own limits (see launches) and never use up a room's chat slots.
        if purpose == "chat" and active_count >= cap:
            raise HTTPException(429, f"room concurrency limit ({cap} running tasks) reached")
        if thread_root_id:
            require_thread(conn, space, thread_root_id, None if requester.get("is_service") else requested_by)
        require_budget(conn, space.get("division_id"))
        epoch = space["current_epoch"]
        scope_set = set(definition["tools"])
        # Dynamically include enabled custom MCP connectors permitted for this space/division on lead runs
        # so admins can register new remote MCP servers without code edits or restarts.
        from .features import is_feature_enabled

        if agent_role == "lead" and is_feature_enabled(conn, "custom_connectors", requested_by, space_id=space_id):
            disabled_servers = set(pc.get("disabled_servers") or [])
            div_id = space.get("division_id")
            div_ceiling: list[str] = []
            if div_id:
                div_row = conn.execute(
                    "select enabled_tools from division where division_id = %s", (div_id,)
                ).fetchone()
                if div_row and div_row["enabled_tools"]:
                    div_ceiling = list(div_row["enabled_tools"])
            for cc in conn.execute(
                "select * from connector_config where enabled = true and url <> ''"
            ).fetchall():
                sid = cc["server_id"]
                if sid in _BUILTIN_MCP_SERVERS or sid in disabled_servers:
                    continue
                if not connector_permits_space(cc, space_id, div_id):
                    continue
                if div_ceiling and not any(
                    p == f"{sid}.*" or p == "*" or p.startswith(f"{sid}.") for p in div_ceiling
                ):
                    continue
                # P2-C4 / P2-N11: Unclassified non-OAuth custom connectors (including broker_jwt) fail closed!
                if cc.get("auth_type") != "user_oauth" and not cc.get("label_groups") and not cc.get("is_public_data"):
                    continue
                if cc.get("label_groups"):
                    conn_lid = intern_label(conn, Label.of(all_of=sorted(cc["label_groups"])))
                    ep_now = epoch_info(conn, space_id, epoch)
                    if not ep_now or not label_set_readable([conn_lid], set(ep_now["permitted_label_ids"])):
                        continue
                if cc.get("auth_type") == "user_oauth":
                    if space["kind"] == "division":
                        continue
                    if space["kind"] == "private":
                        active_m_cnt = conn.execute(
                            """select count(*)::int as n from space_member m join principal p using (principal_id)
                               where m.space_id = %s and p.active and not p.is_service""",
                            (space_id,),
                        ).fetchone()["n"]
                        if active_m_cnt > 1 and (
                            not cc.get("allow_shared_room_reads")
                            or cc.get("access_mode") != "read_only"
                            or not (cc.get("read_only_tools") or [])
                        ):
                            continue
                scope_set.add(f"{sid}.*")
        # RBAC dynamic scoping: expand/filter admin.* and compliance.* strictly to tools this human
        # holds permissions for, and ONLY inside their private personal session.
        from .permissions import permission_scopes
        from .tool_approvals import TOOL_REQUIRED_PERMISSIONS

        for op_ns in ("admin", "compliance"):
            wild = f"{op_ns}.*"
            had_wild = wild in scope_set
            scope_set.discard(wild)
            for op_tool, req_perms in TOOL_REQUIRED_PERMISSIONS.items():
                if not op_tool.startswith(f"{op_ns}."):
                    continue
                was_requested = had_wild or (op_tool in scope_set)
                scope_set.discard(op_tool)
                if not was_requested:
                    continue
                if requester.get("is_service") or space["kind"] != "personal":
                    continue
                if any(permission_scopes(conn, requested_by, p) for p in req_perms):
                    scope_set.add(op_tool)

        scope = sorted(scope_set)
        if allowed_tools:
            scope = intersect_scope(allowed_tools, scope)
        if purpose == "workflow" and agent_role == "lead":
            for wf_tool in ("workflow_state.*", "digest.*", "events.emit"):
                if wf_tool not in scope:
                    scope.append(wf_tool)
            scope.sort()
        root = None
    # P1-C3 / P2-H1: Screen prompt & title BEFORE creating the task (zero leak window before launch!)
    # and collect prompt + room admission labels to seed into read_log right after insert.
    prompt_taint_labels: list[int] = []
    if not parent_task_id:
        from .content_guard import classify_and_check_room_content, space_admission_labels

        include_priv_adm = space["kind"] == "private" and bool(space.get("admission"))
        screen_texts = [t for t in (prompt, title) if isinstance(t, str) and t.strip()]
        if screen_texts:
            prompt_labels = classify_and_check_room_content(
                conn,
                space=space,
                actor=None if requester.get("is_service") else requested_by,
                texts=screen_texts,
                epoch=int(epoch),
                enforce_actor=not requester.get("is_service"),
                enforce_epoch=True,
                include_space_admission=include_priv_adm,
            )
            prompt_taint_labels = sorted(
                set(prompt_labels) | (set(space_admission_labels(conn, space)) if include_priv_adm else set())
            )
        elif include_priv_adm:
            prompt_taint_labels = sorted(set(space_admission_labels(conn, space)))
    task_id = new_id("t")
    conn.execute(
        """
        insert into task (task_id, space_id, epoch, requested_by, agent_role, agent_version, parent_task_id, root_task_id,
                          scope, thread_root_id, purpose, purpose_ref, result_schema, check_answer, title, can_ask)
        values (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
        """,
        (
            task_id,
            space_id,
            epoch,
            requested_by,
            agent_role,
            definition["version"],
            parent_task_id,
            root or task_id,
            scope,
            thread_root_id,
            parent["purpose"] if parent_task_id else purpose,
            parent["purpose_ref"] if parent_task_id else purpose_ref,
            json.dumps(result_schema) if result_schema else None,
            check_answer and not parent_task_id,
            (title or "").strip() or None,
            can_ask and not parent_task_id and purpose == "chat" and not requester.get("is_service"),
        ),
    )
    if prompt_taint_labels and not parent_task_id:
        log_reads(conn, {"task_id": task_id, "root_task_id": task_id}, "prompt", [("prompt", prompt_taint_labels, {})])
    # C1 & C2: Atomically validate and record read_log taint for any attached/referenced source artifacts
    # (and their visible open comments) INSIDE the task-creation transaction so there is zero race window
    # and zero label laundering!
    extra_taint_lids = sorted({int(x) for x in (source_taint_label_ids or [])})
    valid_source_aids = [aid for aid in (source_artifact_ids or [])[:MAX_ATTACHED_ARTIFACTS] if aid]
    if extra_taint_lids and parent_task_id:
        raise HTTPException(422, "source_taint_label_ids is only valid on root tasks")
    if extra_taint_lids and not valid_source_aids:
        # What it starts with doesn't come from a file, such as a skill that an agent wrote.
        start = epoch_info(conn, space_id, int(epoch))
        if not start or not label_set_readable(extra_taint_lids, set(start["permitted_label_ids"])):
            raise HTTPException(403, "what this starts from includes information that this room may not see")
        log_reads(conn, {"task_id": task_id, "root_task_id": task_id}, "history", [("start", extra_taint_lids, {})])
    if valid_source_aids and not parent_task_id:
        from .uploads import _room_file_min_epoch

        sp_row = _space(conn, space_id, for_update=False)
        ep_row = epoch_info(conn, space_id, int(epoch))
        if not ep_row:
            raise HTTPException(409, "space epoch unavailable")
        permitted = set(ep_row["permitted_label_ids"])
        min_ep = _room_file_min_epoch(conn, sp_row)
        # C4: If preflight (revise-check) injected dirty live diagram state into the prompt, stamp its
        # taint_label_ids verbatim even if the canvas was saved/discarded between revise-check and create_task.
        if extra_taint_lids and not label_set_readable(extra_taint_lids, permitted):
            raise HTTPException(403, "preflight source labels exceed current room epoch")
        seen_aids: set[str] = set()
        stamped_extra = False
        for aid in valid_source_aids:
            if aid in seen_aids:
                continue
            seen_aids.add(aid)
            art = conn.execute(
                "select * from artifact where artifact_id = %s and space_id = %s and deleted_at is null",
                (aid, space_id),
            ).fetchone()
            if not art:
                raise HTTPException(404, "unknown source artifact")
            if sp_row["kind"] == "private" and art["epoch"] < min_ep:
                raise HTTPException(
                    403,
                    "cannot reference an artifact created before newer room members joined",
                )
            if not label_set_readable(art["label_ids"], permitted):
                raise HTTPException(403, "source artifact labels exceed current room epoch")
            taint_lids = set(art["label_ids"] or [])
            if not stamped_extra and extra_taint_lids:
                taint_lids |= set(extra_taint_lids)
                stamped_extra = True
            # If this is a collaborative diagram with readable unsaved live edits (injected on Turn 1 of revision),
            # stamp live_state.vis_labels atomically on task creation so zero label-laundering window exists.
            if art.get("kind") == "diagram" and art.get("series_id"):
                lr = conn.execute(
                    """
                    select base_artifact_id, base_version, vis_epoch, vis_labels, dirty
                    from diagram_live_state
                    where series_id = %s
                    """,
                    (art["series_id"],),
                ).fetchone()
                if (
                    lr
                    and bool(lr["dirty"])
                    and lr["base_artifact_id"] == art["artifact_id"]
                    and int(lr["base_version"]) == int(art["version"])
                    and label_set_readable(lr["vis_labels"], permitted)
                    and (sp_row["kind"] != "private" or min_ep <= int(lr["vis_epoch"]) <= int(epoch))
                ):
                    taint_lids |= set(lr["vis_labels"] or [])
            # L20: Stamp ALL visible comments in the series (open or recently resolved) so a race between
            # revise-check and task creation can never leave a comment's labels unstamped!
            cmt_rows = conn.execute(
                """
                select c.label_ids, pa.label_ids as parent_label_ids
                from artifact_comment c
                join artifact pa on pa.artifact_id = c.artifact_id
                where c.space_id = %s and c.series_id = %s
                  and c.epoch >= %s and pa.epoch >= %s
                """,
                (space_id, art["series_id"], min_ep, min_ep),
            ).fetchall()
            for cr in cmt_rows:
                if label_set_readable(cr["label_ids"], permitted) and label_set_readable(
                    cr["parent_label_ids"], permitted
                ):
                    taint_lids |= set(cr["label_ids"] or [])
                    taint_lids |= set(cr["parent_label_ids"] or [])
            if not taint_lids:
                taint_lids.add(int(intern_label(conn, Label.of([], []))))
            for idx, lid in enumerate(sorted(taint_lids)):
                conn.execute(
                    """
                    insert into read_log (task_id, root_task_id, label_id, server, object_ref, evidence)
                    values (%s, %s, %s, 'artifacts', %s, %s)
                    """,
                    (
                        task_id,
                        root or task_id,
                        int(lid),
                        aid,
                        json.dumps({"kind": "artifact", "title": art.get("title") or art["name"]})
                        if idx == 0
                        else "{}",
                    ),
                )
    auto_title = False
    if parent_task_id is None and purpose == "chat":
        claimed = conn.execute(
            """update space
               set title_source = 'pending'
               where space_id = %s
                 and kind = 'personal'
                 and space_id <> 'personal_' || created_by
                 and archived_at is null
                 and not title_customized
                 and title_source = 'default'
               returning 1""",
            (space_id,),
        ).fetchone()
        auto_title = claimed is not None
    return {**_task(conn, task_id), "auto_title": auto_title}


def _post_task_message_in_tx(
    conn,
    *,
    space_id: str,
    epoch: int,
    author: str,
    task_id: str,
    body: dict,
    label_ids: list[int] | None = None,
    seed_read_log: bool = True,
) -> str:
    from .content_guard import classify_and_check_room_content, extract_text_values, space_admission_labels

    sp_row = _space(conn, space_id, for_update=False)
    is_service_author = str(author or "").startswith("svc:")
    include_priv_adm = sp_row["kind"] == "private" and bool(sp_row.get("admission"))
    classified = classify_and_check_room_content(
        conn,
        space=sp_row,
        actor=None if is_service_author else author,
        texts=extract_text_values(body),
        existing_label_ids=label_ids or [],
        epoch=epoch,
        enforce_actor=not is_service_author,
        enforce_epoch=True,
        enforce_epoch_on_existing=False,
        include_space_admission=include_priv_adm,
    )
    if seed_read_log:
        t_row = conn.execute("select task_id, root_task_id from task where task_id = %s", (task_id,)).fetchone()
        if t_row:
            taint = set(classified) | (set(space_admission_labels(conn, sp_row)) if include_priv_adm else set())
            if taint:
                already = {
                    int(r["label_id"])
                    for r in conn.execute(
                        "select distinct label_id from read_log where root_task_id = %s",
                        (t_row["root_task_id"],),
                    ).fetchall()
                }
                missing = sorted(taint - already)
                if missing:
                    log_reads(conn, t_row, "prompt", [("prompt", missing, {})])
    message_id = new_id("msg")
    conn.execute(
        """insert into message (message_id, space_id, epoch, author, kind, body, task_id, label_ids)
           values (%s, %s, %s, %s, 'task', %s, %s, %s)""",
        (message_id, space_id, epoch, author, json.dumps(body), task_id, classified),
    )
    hub.publish_space_event(space_id, "message", epoch=epoch, task_id=task_id, vis_labels=classified or None, conn=conn)
    return message_id


def start_chat_run(
    conn, space_id: str, person: str, prompt: str, about: dict[str, Any], *, label_ids: list[int] | None = None
) -> dict:
    """Start the lead on ``prompt`` as if ``person`` had asked it in the room, for a request that didn't come from the web app."""
    task = _create_task_in_tx(conn, agent_role="lead", space_id=space_id, requested_by=person, prompt=prompt)
    message_id = _post_task_message_in_tx(
        conn, space_id=space_id, epoch=task["epoch"], author=person, task_id=task["task_id"], label_ids=label_ids,
        body={"prompt": prompt, "role": "lead", **about},
        seed_read_log=not bool(about.get("by_agent")),
    )  # fmt: skip
    # The agents service picks this up with the features' queued runs. The task exists already, so the row starts out
    # claimed long ago: the next claim hands it over at once, and a failed start is reported instead of tried again.
    conn.execute(
        """insert into agent_launch (launch_id, space_id, requested_by, role, prompt, purpose, purpose_ref, spec, group_key,
                                     status, task_id, attempts, claimed_at)
           values (%s, %s, %s, 'lead', %s, 'chat', %s, '{}', %s, 'claimed', %s, 99, now() - interval '1 day')""",
        (new_id("lnc"), space_id, person, prompt, message_id, f"chat:{space_id}", task["task_id"]),
    )
    return task


class AtWorkIn(BaseModel):
    after: str = ""
    limit: int = Field(default=500, ge=1, le=1000)


class RunIdsIn(BaseModel):
    task_ids: list[str] = Field(max_length=1000)


class StoppedIn(BaseModel):
    task_ids: list[str] = Field(max_length=1000)


class StatusIn(BaseModel):
    status: Literal["done", "cancelled", "failed"]
    usage: dict[str, Any] | None = None


class ReadItem(BaseModel):
    label_id: int | None = None
    object_ref: str | None = None
    evidence: dict[str, Any] = Field(default_factory=dict)


class ReadsIn(BaseModel):
    server: str
    items: list[ReadItem]


def _cap_evidence(ev: dict[str, Any]) -> str:
    if not ev:
        return "{}"
    raw = json.dumps(ev, default=str)
    if len(raw) <= 16_000:
        return raw
    slim: dict[str, Any] = {}
    for k, v in ev.items():
        if isinstance(v, str) and len(v) > 2000:
            slim[k] = v[:2000] + "…"
        else:
            slim[k] = v
    raw2 = json.dumps(slim, default=str)
    if len(raw2) <= 16_000:
        return raw2
    least = {"kind": ev.get("kind"), "title": str(ev.get("title", ""))[:200]}
    # A long answer still says what was asked, so it can be asked again.
    with_query = json.dumps({**least, "query": ev.get("query")}, default=str)
    return with_query if isinstance(ev.get("query"), dict) and len(with_query) <= 16_000 else json.dumps(least)


class DeliverIn(BaseModel):
    body: dict
    author: str = "agent:lead"
    failed: bool = False
    usage: dict[str, Any] | None = None


def end_run(conn, task_id: str, status: str, usage: dict[str, Any] | None = None) -> None:
    """End a task and everything it started, and close the approvals they were waiting for.

    Only the end of the whole run tells the open pages and closes its playbook or workflow run. A subagent that ends
    leaves its lead at work, whose live answer must go on.
    """
    # Locked before looking for its subagents: one that is just being started holds this row until it is in, so it is
    # either found below or refused because its parent is over. Also before playbook_run, in the same order as deliver().
    conn.execute("select 1 from task where task_id = %s for update", (task_id,))
    tree_rows = conn.execute(
        """
        with recursive tree as (
          select task_id, root_task_id, space_id, epoch, thread_root_id from task where task_id = %s
          union all select t.task_id, t.root_task_id, t.space_id, t.epoch, t.thread_root_id from task t join tree on t.parent_task_id = tree.task_id
        )
        select task_id, root_task_id, space_id, epoch, thread_root_id from tree order by task_id
        """,
        (task_id,),
    ).fetchall()
    tree_ids = [r["task_id"] for r in tree_rows]
    if tree_ids:
        conn.execute(
            "update task set status = %s, ended_at = now() where task_id = any(%s) and status = 'running'",
            (status, tree_ids),
        )
        if usage:
            conn.execute(
                "update task set usage = %s::jsonb where task_id = %s",
                (json.dumps(usage, default=str), task_id),
            )
        is_root = any(r["task_id"] == task_id and r["root_task_id"] == task_id for r in tree_rows)
        # An approval of the root's own outlives a run that ends well; nobody is left to use a subagent's.
        withdrawn = [t for t in tree_ids if not is_root or t != task_id or status in ("cancelled", "failed")]
        if withdrawn:
            conn.execute(
                "update approval set status = 'cancelled', decided_at = now() where task_id = any(%s) and status = 'pending'",
                (withdrawn,),
            )
        ended = next(r for r in tree_rows if r["task_id"] == task_id)
        sp_row = conn.execute(
            "select space_id, kind from space where space_id = %s", (ended["space_id"],)
        ).fetchone()
        eff_epoch, eff_labels, tr_id = (
            effective_thread_visibility(conn, sp_row, epoch=int(ended["epoch"]), task=ended)
            if sp_row
            else (int(ended["epoch"]), [], ended.get("thread_root_id"))
        )
        if not is_root:
            # Only for those who may see its steps too.
            vis_labels = sorted({*eff_labels, *_context_label_set(conn, ended)})
            ended_at = conn.execute("select ended_at from task where task_id = %s", (task_id,)).fetchone()["ended_at"]
            hub.update_subagent_status(
                ended["space_id"],
                ended["root_task_id"],
                task_id,
                status,
                ended_at=utc_iso(ended_at),
                epoch=int(ended["epoch"]),
                thread_root_id=tr_id,
                vis_epoch=eff_epoch,
                vis_labels=vis_labels,
                conn=conn,
            )
            return
        hub.clear_task(
            ended["space_id"],
            ended["root_task_id"],
            int(ended["epoch"]),
            terminal=True,
            thread_root_id=tr_id,
            vis_epoch=eff_epoch,
            vis_labels=eff_labels,
            conn=conn,
        )
        hub.publish_space_event(
            ended["space_id"],
            "status",
            epoch=eff_epoch,
            task_id=ended["root_task_id"],
            thread_root_id=tr_id,
            vis_epoch=eff_epoch,
            vis_labels=eff_labels,
            conn=conn,
        )
        if status in ("cancelled", "failed"):
            finalize_playbook_run(conn, task_id, status=status)
            finalize_workflow_run(conn, task_id, status=status)
            if sp_row and sp_row["kind"] == "personal":
                # SKIP LOCKED avoids lock-order inversion with archive (which locks space then task and resets pending itself).
                unlocked = conn.execute(
                    """select 1 from space
                       where space_id = %s and not title_customized and title_source = 'pending'
                       for update skip locked""",
                    (ended["space_id"],),
                ).fetchone()
                if unlocked:
                    conn.execute(
                        "update space set title_source = 'default' where space_id = %s",
                        (ended["space_id"],),
                    )


# A run is left "running" for good when its worker or workflow is lost. The margin covers waiting for a sandbox or a retry.
LOST_MARGIN_SECONDS = 3600
LOST_CHAT_SECONDS = 24 * 3600


# How old a run is before the agents service may look for its workflow: starting one takes a moment.
UNSTARTED_SECONDS = 600


_SHOULD_HAVE_WORKFLOW = """t.status = 'running' and t.parent_task_id is null
    and t.created_at < now() - make_interval(secs => %(age)s)
    and not exists (select 1 from agent_launch l where l.task_id = t.task_id and l.status = 'claimed')"""


def _end_lost(conn, task_id: str) -> None:
    log.error("run %s never reported back; ending it", task_id)
    end_run(conn, task_id, "failed")
    conn.execute(
        "update task set result = %s where task_id = %s and result is null",
        (json.dumps({"error": "the run stopped responding"}), task_id),
    )


@periodic("lost-runs", seconds=60)
def end_lost_runs(conn) -> int:
    """End runs that can't still be working, so they stop using up the firm's and the rooms' limits. The feature that
    asked hears of it like any other failed run. A chat run may wait for an approval or an answer for days, so it is left
    alone while one is open and until a day after the last thing it did. Subagents whose run is already over go too."""
    limit = int(latest_platform_config(conn)["max_task_runtime_seconds"]) * 2 + LOST_MARGIN_SECONDS
    lost = conn.execute(
        """select t.task_id from task t
           where t.status = 'running' and t.parent_task_id is null
             and case when t.purpose not in ('chat', 'workflow') then t.created_at < now() - make_interval(secs => %(limit)s)
                 else t.created_at < now() - make_interval(secs => %(chat)s)
                   and not exists (select 1 from task c join approval a using (task_id)
                                   where c.root_task_id = t.task_id
                                     and ((a.status = 'pending' and coalesce(a.expires_at, now()) >= now() - make_interval(secs => %(chat)s))
                                          or a.decided_at > now() - make_interval(secs => %(chat)s)))
                   and not exists (select 1 from agent_question q where q.task_id = t.task_id
                                   and (q.status = 'pending' or q.settled_at > now() - make_interval(secs => %(chat)s)))
                   and not exists (select 1 from task c where c.root_task_id = t.task_id
                                   and greatest(c.created_at, c.ended_at) > now() - make_interval(secs => %(chat)s))
                 end
           order by t.created_at limit 50""",
        {"limit": limit, "chat": LOST_CHAT_SECONDS},
    ).fetchall()
    for r in lost:
        _end_lost(conn, r["task_id"])
    # From the few that are still running or pending, each with an index of its own, to the runs they belong to.
    left_running = conn.execute(
        """select distinct c.root_task_id from task c join task r on r.task_id = c.root_task_id
           where c.parent_task_id is not null and c.status = 'running' and r.status <> 'running'
           order by c.root_task_id limit 200"""
    ).fetchall()
    left_pending = conn.execute(
        """select distinct c.root_task_id from approval a join task c on c.task_id = a.task_id
             join task r on r.task_id = c.root_task_id
           where a.status = 'pending' and c.parent_task_id is not null and r.status <> 'running'
           order by c.root_task_id limit 200"""
    ).fetchall()
    for root_task_id in sorted({r["root_task_id"] for r in [*left_running, *left_pending]}):
        _close_children(conn, root_task_id)
    return len(lost)


def build_tasks_router(db: Database) -> APIRouter:
    router = APIRouter()

    @router.post("/v1/agent-definitions")
    def register_agent(body: AgentDefinition, _=AppCaller) -> dict:
        db.execute(
            """
            insert into agent_definition (role, version, tools, model, description) values (%s, %s, %s, %s, %s)
            on conflict (role, version) do nothing
            """,
            body.role,
            body.version,
            body.tools,
            body.model,
            body.description,
        )
        return {"ok": True}

    @router.post("/v1/tasks", response_model=TaskRecord)
    def create_task(body: TaskIn, _=AppCaller) -> Any:
        with db.tx() as conn:
            return _create_task_in_tx(
                conn,
                agent_role=body.agent_role,
                space_id=body.space_id,
                requested_by=body.requested_by,
                parent_task_id=body.parent_task_id,
                title=body.title,
                prompt=body.prompt,
                thread_root_id=body.thread_root_id,
                allowed_tools=body.allowed_tools,
                source_artifact_ids=body.source_artifact_ids,
                source_taint_label_ids=body.source_taint_label_ids,
                check_answer=body.check_answer,
                can_ask=body.can_ask,
            )

    @router.post("/v1/tasks/{task_id}/steer:screen")
    def screen_steer(task_id: str, body: SteerScreenIn, _=AppCaller) -> dict:
        """Screen live steer/follow-up text against room DLP & admission rules, persist as a first-class message,
        and record sound IFC/FIDES taint (author != requester is always untrusted; requester's own steer is trusted)."""
        from .content_guard import classify_and_check_room_content, space_admission_labels

        with db.tx() as conn:
            task = _task(conn, task_id)
            if task["status"] != "running":
                raise HTTPException(409, f"cannot steer task in status {task['status']}")
            space, _min_ep, _mine = room_scope(
                conn, task["space_id"], body.author, not_member_status=403, not_member_detail="not a member"
            )
            labels = classify_and_check_room_content(
                conn,
                space=space,
                actor=body.author,
                texts=[body.text],
                epoch=int(task["epoch"]),
                enforce_actor=True,
                enforce_epoch=True,
                include_space_admission=True,
            )
            taint = sorted(set(labels) | set(space_admission_labels(conn, space)))
            is_untrusted = body.author != task["requested_by"]
            # L3: Deduplicate retries on steer_id so duplicate steer rows are never created.
            existing_steer = (
                conn.execute(
                    """select message_id from message
                       where task_id = %s and kind = 'steer' and body ->> 'steer_id' = %s
                       limit 1""",
                    (task["task_id"], body.steer_id),
                ).fetchone()
                if body.steer_id
                else None
            )
            if existing_steer:
                return {
                    "allowed": True,
                    "label_ids": taint,
                    "message_id": existing_steer["message_id"],
                    "untrusted": is_untrusted,
                }
            msg_id = new_id("msg")
            msg_body: dict[str, Any] = {"text": body.text, "mode": body.mode}
            if body.steer_id:
                msg_body["steer_id"] = body.steer_id
            conn.execute(
                """insert into message (message_id, space_id, epoch, author, kind, body, label_ids, task_id, thread_root_id)
                   values (%s, %s, %s, %s, 'steer', %s, %s, %s, %s)""",
                (
                    msg_id,
                    task["space_id"],
                    int(task["epoch"]),
                    body.author,
                    json.dumps(msg_body),
                    taint,
                    task["task_id"],
                    task.get("thread_root_id"),
                ),
            )
            read_lids = taint or ([int(intern_label(conn, Label.of([], [])))] if is_untrusted else [])
            if read_lids:
                log_reads(
                    conn,
                    task,
                    "steer",
                    [
                        (
                            msg_id,
                            read_lids,
                            {
                                "kind": "steer",
                                "author": body.author,
                                "message_id": msg_id,
                                **({"steer_id": body.steer_id} if body.steer_id else {}),
                                "untrusted": is_untrusted,
                            },
                        )
                    ],
                )
            return {"allowed": True, "label_ids": taint, "message_id": msg_id, "untrusted": is_untrusted}


    @router.get("/v1/tasks/{task_id}", response_model=TaskRecord)
    def get_task(task_id: str, viewer: str | None = None, caller: ServiceIdentity = ServiceCaller) -> Any:
        if viewer:
            require_app_caller(caller)
        with db.tx() as conn:
            t = _task(conn, task_id)
            # Real-time wall-crossing expiry check for ANY member of this space (not only task requester — M9).
            if t["status"] == "running":
                expired = expire_wall_crossings(conn, space_id=t["space_id"])
                if expired:
                    t = _task(conn, task_id)
            if viewer:
                t, space, _min_epoch, mine = visible_task(conn, task_id, viewer)
                if t["title"] and not label_set_readable(_context_label_set(conn, t), mine):
                    t["title"] = None
            else:
                space = _space(conn, t["space_id"], for_update=False)
            token_budget: int | None = None
            if space.get("division_id"):
                div = conn.execute(
                    "select token_budget_per_task from division where division_id = %s",
                    (space["division_id"],),
                ).fetchone()
                if div and div.get("token_budget_per_task") is not None:
                    token_budget = int(div["token_budget_per_task"])
            wf_extra: dict[str, Any] = {}
            wf = workflow_for_task(conn, t)
            if wf:
                wf_extra = {
                    "workflow_id": wf["workflow_id"],
                    "workflow_instructions": wf.get("instructions") or "",
                    "workflow_write_policy": wf.get("write_policy") or "propose_writes",
                    "workflow_output_mode": wf.get("output_mode") or "room",
                }
                if wf.get("token_budget") is not None:
                    wf_b = int(wf["token_budget"])
                    token_budget = min(token_budget, wf_b) if token_budget is not None else wf_b
            from .features import disabled_tools_for_task
            from .questions_api import questions_allowed

            return {
                **t,
                "can_ask": questions_allowed(conn, t),
                "disabled_feature_tools": disabled_tools_for_task(conn, t, space),
                # A scheduled playbook runs in the name of the room and otherwise looks like a run from the conversation.
                "unattended": bool(_principal(conn, t["requested_by"]).get("is_service")),
                "token_budget": token_budget,
                **wf_extra,
            }

    @router.get("/v1/tasks/{task_id}/details")
    def get_task_details(task_id: str, viewer: str, _=EdgeOrCoreCaller) -> dict:
        """Rich view of a task for the Task Detail screen: children, sources, artifacts and approvals."""
        with db.tx() as conn:
            task, space, _min_epoch, mine = visible_task(conn, task_id, viewer, not_member_status=403)
            children = conn.execute(
                "select task_id, parent_task_id, agent_role, title, status, scope, created_at, ended_at from task where root_task_id = %s order by created_at",
                (task["root_task_id"],),
            ).fetchall()
            artifacts = [
                a
                for a in conn.execute(
                    f"""select a.* from artifact a join task t on t.task_id = a.task_id
                        where a.task_id = any(%s) and a.deleted_at is null and not {LEFT_BY_UNFINISHED_CHILD}
                        order by a.created_at""",
                    ([c["task_id"] for c in children],),
                ).fetchall()
                if label_set_readable(a["label_ids"], mine)
            ]
            label_ids = _context_label_set(conn, task)
            can_read_context = label_set_readable(label_ids, mine)
            if not can_read_context:  # a lead words the titles from what it has read
                for t in (task, *children):
                    t["title"] = None
            from .viewer_access import compliance_may_see_space_item, viewer_may_read_approval

            all_task_approvals = conn.execute(
                "select approval_id, task_id, approver, tool, summary, status, policy_id, stages, current_stage, expires_at, decision_reason, created_at, decided_at from approval where task_id = any(%s) order by created_at",
                ([c["task_id"] for c in children],),
            ).fetchall()
            # C1 + single Compliance rule: strip full draft `body` unless viewer is authorized via
            # viewer_may_read_approval; only show context-restricted approvals when Compliance oversight applies.
            approvals = []
            for ap in all_task_approvals:
                if not can_read_context and not compliance_may_see_space_item(conn, space, viewer, approval=ap):
                    continue
                summary = dict(ap["summary"]) if isinstance(ap["summary"], dict) else {}
                if not viewer_may_read_approval(conn, ap, viewer):
                    if about_elsewhere(ap):
                        approvals.append(without_details(conn, ap))
                        continue
                    summary.pop("body", None)
                approvals.append({**ap, "summary": summary})
            prompt_msg = conn.execute(
                "select body, label_ids from message where task_id = %s and kind = 'task' order by created_at limit 1",
                (task["root_task_id"],),
            ).fetchone()
            if prompt_msg and not label_set_readable(prompt_msg["label_ids"], mine):
                prompt_msg = None  # the message itself is hidden from them in the conversation too
            ep = epoch_info(conn, task["space_id"], task["epoch"])
            # Only expose sources if the viewer can read the task's entire label set.
            sources = _task_sources(conn, task["root_task_id"]) if can_read_context else []
            token_mints = conn.execute(
                """select jti, task_id, audience, tool, decision, reason, created_at
                   from token_mint_log where task_id = any(%s) order by created_at""",
                ([c["task_id"] for c in children],),
            ).fetchall()
            sandbox_events = conn.execute(
                """select event_id, task_id, root_task_id, session_id, session_kind, sandbox_id, parent_session_id,
                          event_kind, detail, occurred_at, created_at
                   from sandbox_audit_event where root_task_id = %s
                   order by occurred_at, source_event_id nulls last, created_at, event_id""",
                (task["root_task_id"],),
            ).fetchall()
            from .questions_api import questions_of_run

            questions = questions_of_run(conn, task["root_task_id"]) if can_read_context else []
            if not can_read_context:
                for ev in sandbox_events:
                    ev.pop("detail", None)
        return {
            "task": task,
            "prompt": (prompt_msg["body"].get("prompt") if prompt_msg else None),
            "space": {"space_id": space["space_id"], "kind": space["kind"], "name": space["name"]},
            "participants": ep["participants"] if ep else [],
            "children": children,
            "sources": sources,
            "artifacts": artifacts,
            "approvals": approvals,
            "questions": questions,
            "token_mints": token_mints,
            "sandbox_events": sandbox_events,
            "usage": task.get("usage") or {},
        }


    @router.get("/v1/spaces/{space_id}/tasks")
    def list_space_tasks(space_id: str, viewer: str, limit: int = 25, _=EdgeOrCoreCaller) -> list[dict]:
        with db.tx() as conn:
            space, min_epoch, mine = room_scope(
                conn, space_id, viewer, not_member_status=403, not_member_detail="not a member"
            )
            cap = max(1, min(limit, 100))
            rows = conn.execute(
                """
                select t.task_id, t.epoch, t.requested_by, t.agent_role, t.status, t.usage,
                       t.thread_root_id, t.created_at, t.ended_at,
                       case when q.label_ids <@ %s::int[] then q.body->>'prompt' end as prompt
                from task t
                left join lateral (select m.body, m.label_ids from message m
                                   where m.task_id = t.task_id and m.kind = 'task' order by m.created_at limit 1) q on true
                where t.space_id = %s and t.parent_task_id is null and t.purpose = 'chat' and t.epoch >= %s
                order by t.created_at desc
                limit %s
                """,
                (sorted(mine), space_id, min_epoch, cap * 3),
            ).fetchall()
            hidden = hidden_thread_roots(conn, space, min_epoch, mine, (r.get("thread_root_id") for r in rows))
            return [r for r in rows if not r.get("thread_root_id") or r["thread_root_id"] not in hidden][:cap]

    @router.post("/v1/tasks/{task_id}/status")
    def set_status(task_id: str, body: StatusIn, _=AppCaller) -> dict:
        with db.tx() as conn:
            if body.status == "done":
                t = conn.execute("select purpose, parent_task_id from task where task_id = %s", (task_id,)).fetchone()
                if t and t["purpose"] not in ("chat", "workflow") and t["parent_task_id"] is None:
                    raise HTTPException(409, "a background run ends with a result")
            end_run(conn, task_id, body.status, body.usage)
        return {"ok": True}

    @router.post("/v1/tasks/stopped")
    def stopped(body: StoppedIn, _=AppCaller) -> dict:
        """Which of these runs somebody stopped, and how many seconds ago, so the agents can end what still goes on."""
        with db.tx() as conn:
            rows = conn.execute(
                """select task_id, extract(epoch from now() - coalesce(ended_at, now()))::float as ago
                   from task where task_id = any(%s) and status = 'cancelled'""",
                (body.task_ids,),
            ).fetchall()
        return {"stopped": {r["task_id"]: r["ago"] for r in rows}}

    @router.post("/v1/tasks/at-work")
    def at_work(body: AtWorkIn, _=_AGENTS) -> dict:
        """The runs that should have a workflow by now, so the agents can tell which have lost theirs. One that is still
        being started isn't among them: its launch is handed out again."""
        with db.tx() as conn:
            rows = conn.execute(
                f"""select t.task_id from task t
                    where t.task_id > %(after)s and {_SHOULD_HAVE_WORKFLOW} order by t.task_id limit %(limit)s""",
                {"after": body.after, "limit": body.limit, "age": UNSTARTED_SECONDS},
            ).fetchall()
        return {"task_ids": [r["task_id"] for r in rows]}

    @router.post("/v1/tasks/lost")
    def lost(body: RunIdsIn, _=_AGENTS) -> dict:
        """End the runs whose workflow is gone from Temporal, or over without having told us."""
        ended = []
        for task_id in body.task_ids:
            with db.tx() as conn:
                if conn.execute(
                    f"select 1 from task t where t.task_id = %(id)s and {_SHOULD_HAVE_WORKFLOW} for update of t",
                    {"id": task_id, "age": UNSTARTED_SECONDS},
                ).fetchone():
                    _end_lost(conn, task_id)
                    ended.append(task_id)
        return {"ended": ended}

    @router.post("/v1/tasks/{task_id}/reopen")
    def reopen(task_id: str, _=_AGENTS_WORKER_OR_CORE) -> dict:
        """Put a subagent that is done back to work, for a follow-up from its lead: same task, scope and Python session.

        Only while its run goes on. One that was cancelled stays so, as someone stopped it."""
        with db.tx() as conn:
            task = _task(conn, task_id)
            if task["parent_task_id"] is None:
                raise HTTPException(400, "only a subagent can be put back to work")
            # Held until this is in, so a run that ends meanwhile either refuses it or closes it with the rest.
            parent = conn.execute(
                "select status from task where task_id = %s for share", (task["parent_task_id"],)
            ).fetchone()
            if not parent or parent["status"] != "running":
                raise HTTPException(409, "parent task is not running")
            row = conn.execute(
                """update task set status = 'running', ended_at = null
                   where task_id = %s and status in ('running', 'done', 'failed') returning *""",
                (task_id,),
            ).fetchone()
            if not row:
                raise HTTPException(409, "this subagent was stopped")
            return row

    @router.post("/v1/tasks/{task_id}/auto-title")
    def set_auto_title(task_id: str, body: AutoTitleIn, _=_AGENTS_WORKER_OR_CORE) -> dict:
        """Apply a solo-LLM-generated title to an untitled personal session; never overwrites a manual rename."""
        cleaned = _sanitize_auto_title(body.title)
        with db.tx() as conn:
            task = _task(conn, task_id)
            if task["parent_task_id"] is not None or task.get("purpose") != "chat":
                raise HTTPException(400, "auto-title is only valid for root chat tasks")
            space = _space(conn, task["space_id"], for_update=True)
            if space["kind"] != "personal" or space["space_id"] == f"personal_{space['created_by']}":
                raise HTTPException(400, "auto-title only applies to personal sessions")
            if task["status"] == "cancelled" and not conn.execute(
                "select 1 from message where task_id = %s limit 1", (task_id,)
            ).fetchone():
                return {"updated": False, "space_id": space["space_id"], "name": space["name"]}
            row = conn.execute(
                """update space
                   set name = %s, title_customized = true, title_source = 'auto'
                   where space_id = %s
                     and kind = 'personal'
                     and space_id <> 'personal_' || created_by
                     and archived_at is null
                     and ((not title_customized and title_source in ('default', 'pending'))
                          or title_source = 'fallback')
                   returning space_id, name, current_epoch""",
                (cleaned, space["space_id"]),
            ).fetchone()
            if not row:
                return {"updated": False, "space_id": space["space_id"], "name": space["name"]}
            hub.publish_space_event(space["space_id"], "renamed", epoch=int(row["current_epoch"]), conn=conn)
            return {"updated": True, "space_id": row["space_id"], "name": row["name"]}

    @router.post("/v1/tasks/{task_id}/reads")
    def record_reads(task_id: str, body: ReadsIn, _=ServiceCaller) -> dict:
        """Data servers (and external MCP connectors) report reads: label high-water mark, taint, and citation evidence."""
        with db.tx() as conn:
            task = _task(conn, task_id)
            cc = conn.execute(
                "select enabled, auth_type, label_groups, is_public_data from connector_config where server_id = %s",
                (body.server,),
            ).fetchone()
            is_custom_server = body.server not in _INTERNAL_READ_SERVERS
            if is_custom_server:
                # P2-M12 & P2-C4: Fail closed if connector was deleted/disabled mid-run OR lacks explicit classification!
                if not cc or not cc.get("enabled"):
                    raise HTTPException(403, "connector is no longer available")
                if cc.get("auth_type") != "user_oauth" and not cc.get("label_groups") and not cc.get("is_public_data"):
                    raise HTTPException(403, "connector data classification is required")
            connector_lids: list[int] = []
            if cc and cc.get("label_groups"):
                connector_lids.append(int(intern_label(conn, Label.of(all_of=sorted(cc["label_groups"])))))
            if cc and cc.get("auth_type") == "user_oauth":
                sp_row = conn.execute("select kind from space where space_id = %s", (task["space_id"],)).fetchone()
                if sp_row and sp_row["kind"] == "division":
                    raise HTTPException(403, "per-user OAuth connectors cannot be used in division spaces")
                if sp_row and sp_row["kind"] in ("personal", "private"):
                    ep = epoch_info(conn, task["space_id"], int(task["epoch"]))
                    parts = sorted(set(ep["participants"])) if (ep and ep.get("participants")) else [task["requested_by"]]
                    user_groups = [f"user:{p}" for p in parts if not str(p).startswith("svc:")]
                    if user_groups:
                        connector_lids.append(int(intern_label(conn, Label.of(any_of=user_groups))))
            public_lid: int | None = None
            rows_to_insert = []
            for i in body.items:
                ev_json = _cap_evidence(i.evidence)
                lids_for_item: list[int] = []
                if i.label_id is not None:
                    lids_for_item.append(int(i.label_id))
                for clid in connector_lids:
                    if clid not in lids_for_item:
                        lids_for_item.append(clid)
                if not lids_for_item:
                    if public_lid is None:
                        public_lid = intern_label(conn, Label())
                    lids_for_item.append(public_lid)
                for idx, lid in enumerate(lids_for_item):
                    rows_to_insert.append(
                        (
                            task_id,
                            task["root_task_id"],
                            lid,
                            body.server,
                            i.object_ref,
                            ev_json if idx == 0 else "{}",
                        )
                    )
            with conn.cursor() as cur:
                cur.executemany(
                    "insert into read_log (task_id, root_task_id, label_id, server, object_ref, evidence) values (%s, %s, %s, %s, %s, %s)",
                    rows_to_insert,
                )
        return {"recorded": len(body.items)}

    @router.get("/v1/tasks/{task_id}/label-set")
    def label_set(task_id: str, _=ServiceCaller) -> dict:
        with db.tx() as conn:
            task = _task(conn, task_id)
            ids = _context_label_set(conn, task)
            tainted = task_has_untrusted_reads(conn, task["root_task_id"], exempt_history=True)
            return {"label_ids": ids, "untrusted_data_read": tainted}

    @router.post("/v1/tasks/{task_id}/deliver")
    def deliver(task_id: str, payload: DeliverIn, _=AppCaller) -> dict:
        """Post a task's result. Same epoch: run the flow check and post to the space.

        * Cancelled tasks and tasks from revoked epochs are NEVER delivered: their context is discarded.
        * A same-epoch flow mismatch is an invariant violation: block with 403 and log a critical security alert.
        * If the epoch changed for a non-revocation reason (join/leave), deliver privately to the requester, who
          could read every source, and post a room notice offering a re-run.
        * If `failed=True`, posts the error notice to the space/requester and marks task & playbook_run as `failed`
          WITHOUT computing a diff or poisoning the run-over-run baseline (H2).
        """
        blocked_exc: HTTPException | None = None
        result: dict | None = None
        final_task_status = "failed" if payload.failed else "done"
        checked = Checked() if payload.failed else check_for_delivery(db, task_id, str(payload.body.get("text") or ""))
        with db.tx() as conn:
            # The space, then the task, then playbook_run: the order of every path that takes access away, so an answer
            # that lands meanwhile waits instead of deadlocking with it.
            at = conn.execute("select space_id from task where task_id = %s", (task_id,)).fetchone()
            if not at:
                raise HTTPException(404, "unknown task")
            space = _space(conn, at["space_id"], for_update=True)
            task = conn.execute("select * from task where task_id = %s for update", (task_id,)).fetchone()
            if not task:
                raise HTTPException(404, "unknown task")
            if task["parent_task_id"] is not None:
                raise HTTPException(
                    409, {"error": "task_not_deliverable", "reason": "only a root task may deliver"}
                )
            earlier = conn.execute(
                "select message_id, space_id, label_ids from message where task_id = %s and kind = 'agent' order by created_at limit 1",
                (task_id,),
            ).fetchone()
            if earlier:
                to = "space" if earlier["space_id"] == task["space_id"] else "requester"
                return {
                    "delivered_to": to,
                    "space_id": earlier["space_id"],
                    "message_id": earlier["message_id"],
                    "label_ids": earlier["label_ids"],
                    "repeat": True,
                }
            root = _task(conn, task["root_task_id"])
            if root["purpose"] not in ("chat", "workflow"):
                # The feature that asked is waiting for it at /result; nobody in the room asked for a message.
                raise HTTPException(409, {"error": "task_not_deliverable", "reason": "a background run ends with a result"})
            wf = workflow_for_task(conn, root) if root["purpose"] == "workflow" else None
            info = epoch_info(conn, space["space_id"], task["epoch"])
            if task["status"] != "running" or (info and info["end_reason"] == "revocation"):
                raise HTTPException(
                    409, {"error": "task_not_deliverable", "reason": "task was cancelled or revoked"}
                )
            label_ids = _context_label_set(conn, task)
            # P1-C3: Union prompt message labels, deal-room admission labels, and any DLP-matched labels on the answer
            # itself into read_log and label_ids BEFORE delivery flow checks!
            from .content_guard import (
                classify_and_check_room_content,
                extract_text_values,
                space_admission_labels,
            )

            include_priv_adm = space["kind"] == "private" and bool(space.get("admission"))
            delivery_extra: set[int] = set(space_admission_labels(conn, space)) if include_priv_adm else set()
            for pm in conn.execute(
                "select label_ids from message where task_id = %s and kind = 'task'", (task_id,)
            ).fetchall():
                delivery_extra |= {int(x) for x in (pm.get("label_ids") or [])}
            if not payload.failed:
                dlp_lids = classify_and_check_room_content(
                    conn,
                    space=space,
                    actor=None,
                    texts=extract_text_values(payload.body),
                    existing_label_ids=set(label_ids) | delivery_extra,
                    epoch=int(task["epoch"]),
                    enforce_actor=False,
                    enforce_epoch=False,
                    include_space_admission=include_priv_adm,
                )
                delivery_extra |= set(dlp_lids)
            missing_lids = sorted(delivery_extra - set(label_ids))
            if missing_lids:
                log_reads(conn, task, "prompt", [("delivery", missing_lids, {})])
                label_ids = sorted(set(label_ids) | set(missing_lids))
            eff_epoch, eff_labels, tr_id = effective_thread_visibility(
                conn, space, epoch=int(task["epoch"]), label_ids=label_ids, task=root
            )
            sources = _task_sources(conn, task["root_task_id"])
            enriched_body = {**payload.body}
            # C3 / L2: Strip personal/session memory titles from correction_warnings before persisting
            # into WORM-audited `message.body` (keep only memory_id + fixed non-PII notice).
            if isinstance(enriched_body.get("correction_warnings"), list):
                sanitized_cw: list[dict[str, str]] = []
                for cw in enriched_body["correction_warnings"][:6]:
                    if not isinstance(cw, dict):
                        continue
                    mid_w = str(cw.get("memory_id") or "").strip()[:80]
                    if mid_w:
                        sanitized_cw.append(
                            {
                                "memory_id": mid_w,
                                "detail": "An active session correction may not have been fully followed.",
                            }
                        )
                if sanitized_cw:
                    enriched_body["correction_warnings"] = sanitized_cw
                else:
                    enriched_body.pop("correction_warnings", None)
            if sources and "sources" not in enriched_body:
                enriched_body["sources"] = sources
            if isinstance(enriched_body.get("artifacts"), list):
                enriched_body["artifacts"] = latest_versions(conn, enriched_body["artifacts"])
            if payload.usage and "usage" not in enriched_body:
                enriched_body["usage"] = payload.usage
            if wf:
                enriched_body["workflow_id"] = wf["workflow_id"]
                enriched_body["workflow_name"] = wf["name"]
                enriched_body["workflow_run_id"] = wf["workflow_run_id"]
            same_epoch = space["current_epoch"] == task["epoch"]
            permitted = set(info["permitted_label_ids"]) if info else set()
            # What the figures rest on, and which pages were published, is for core to say, never for the answer itself.
            for claimed in ("calculations", "calculations_more", "house_figures", "figure_notes", "pages"):
                enriched_body.pop(claimed, None)
            # Only ids: whoever reads the answer is asked about each page again, and not everyone may open it.
            if pages := published_in_run(conn, task["root_task_id"]):
                enriched_body["pages"] = pages
            plain_text = str(enriched_body.get("text") or "")
            if not payload.failed:
                if not same_epoch:
                    checked = without_the_room(checked)
                if checked.runs:
                    enriched_body["calculations"] = checked.runs
                if checked.more_runs:
                    enriched_body["calculations_more"] = checked.more_runs
                if checked.missing:
                    enriched_body["house_figures"] = checked.missing
                    enriched_body["figure_notes"] = checked.note()
                    # Digests, emails and channel posts show only text, and often only the start of it.
                    plain_text = f"{checked.note()}\n\n{plain_text}"
            if same_epoch:
                if not label_set_readable(label_ids, permitted):
                    log.critical(
                        "SECURITY_ALERT delivery_label_mismatch task=%s space=%s epoch=%s read_labels=%s",
                        task_id,
                        space["space_id"],
                        task["epoch"],
                        label_ids,
                    )
                    conn.execute(
                        "update task set status = 'failed', ended_at = now() where task_id = %s and status = 'running'",
                        (task_id,),
                    )
                    if wf:
                        finalize_workflow_run(
                            conn, task_id, status="failed", error="read log exceeds epoch scope"
                        )
                    blocked_exc = HTTPException(
                        403, {"error": "delivery_blocked", "reason": "read log exceeds epoch scope"}
                    )
                elif wf and wf.get("output_mode") in ("digest", "inbox") and not payload.failed:
                    # Quiet workflow delivery: items go to Daily Digest or Inbox without flooding the room feed.
                    summary_txt = plain_text
                    finalize_workflow_run(
                        conn,
                        task_id,
                        status="done",
                        summary=summary_txt,
                        label_ids=eff_labels,
                        epoch=eff_epoch,
                    )
                    if wf.get("output_mode") == "inbox":
                        recipients = (
                            [wf["owner_principal_id"]]
                            if wf.get("owner_principal_id")
                            else [
                                r["principal_id"]
                                for r in conn.execute(
                                    "select principal_id from space_member where space_id = %s",
                                    (space["space_id"],),
                                ).fetchall()
                            ]
                        )
                        readable_recipients = [
                            pid for pid in recipients if label_set_readable(eff_labels, viewer_permitted(conn, pid))
                        ]
                        if readable_recipients:
                            notify(
                                conn,
                                readable_recipients,
                                kind="workflow.completed",
                                title=f"{wf['name']} finished",
                                body=summary_txt[:400],
                                link="/workflows",
                                space_id=space["space_id"],
                                epoch=eff_epoch,
                                label_ids=eff_labels,
                                dedupe_key=f"wf:{wf['workflow_run_id']}",
                                source={"workflow_id": wf["workflow_id"], "run_id": wf["workflow_run_id"]},
                            )
                    result = {
                        "delivered_to": wf["output_mode"],
                        "space_id": space["space_id"],
                        "message_id": None,
                        "label_ids": eff_labels,
                        "workflow_run_id": wf["workflow_run_id"],
                    }
                else:
                    message_id = new_id("msg")
                    conn.execute(
                        """insert into message (message_id, space_id, epoch, author, kind, body, label_ids, task_id, thread_root_id)
                           values (%s, %s, %s, %s, 'agent', %s, %s, %s, %s)""",
                        (
                            message_id,
                            space["space_id"],
                            eff_epoch,
                            payload.author,
                            json.dumps(enriched_body),
                            eff_labels,
                            task_id,
                            tr_id,
                        ),
                    )
                    if payload.failed:
                        pb_run = finalize_playbook_run(
                            conn,
                            task_id,
                            status="failed",
                            epoch=task["epoch"],
                        )
                        if wf:
                            finalize_workflow_run(
                                conn, task_id, status="failed", error=str(enriched_body.get("text") or "failed")[:500]
                            )
                    else:
                        pb_run = finalize_playbook_run(
                            conn,
                            task_id,
                            status="done",
                            message_id=message_id,
                            summary_text=str(enriched_body.get("text") or ""),
                            sources=sources,
                            epoch=eff_epoch,
                            label_ids=eff_labels,
                        )
                        if wf:
                            finalize_workflow_run(
                                conn,
                                task_id,
                                status="done",
                                summary=plain_text,
                                label_ids=eff_labels,
                                epoch=eff_epoch,
                            )
                        # M9: Never bridge answers into external Teams channels if personal user_oauth data was read in a shared room.
                        read_user_oauth_shared = space["kind"] != "personal" and bool(
                            conn.execute(
                                """select 1 from read_log rl
                                   join connector_config cc on cc.server_id = rl.server
                                   where rl.root_task_id = %s and cc.auth_type = 'user_oauth' limit 1""",
                                (task["root_task_id"],),
                            ).fetchone()
                        )
                        if not read_user_oauth_shared:
                            publish_space_answer_to_bridges(
                                conn,
                                space=space,
                                epoch=eff_epoch,
                                permitted_label_ids=permitted,
                                message_id=message_id,
                                text=plain_text,
                                label_ids=eff_labels,
                                sources=sources,
                                diff=pb_run["diff_summary"] if pb_run else None,
                            )
                    result = {
                        "delivered_to": "space",
                        "space_id": space["space_id"],
                        "message_id": message_id,
                        "label_ids": eff_labels,
                        **(
                            {"playbook_run_id": pb_run["run_id"], "material_change": pb_run["material_change"]}
                            if pb_run
                            else {}
                        ),
                        **({"workflow_run_id": wf["workflow_run_id"]} if wf else {}),
                    }
            else:
                requester_row = _principal(conn, root["requested_by"])
                if requester_row.get("is_service"):
                    conn.execute(
                        "update task set status = 'cancelled', ended_at = now() where task_id = %s and status = 'running'",
                        (task_id,),
                    )
                    finalize_playbook_run(conn, task_id, status="cancelled", epoch=task["epoch"])
                    if wf:
                        finalize_workflow_run(
                            conn, task_id, status="cancelled", error="division policy changed during workflow run"
                        )
                    blocked_exc = HTTPException(
                        409,
                        {"error": "task_not_deliverable", "reason": "division policy changed during scheduled brief"},
                    )
                # Verify the requester can still read every source (and thread root) before delivering privately.
                elif not label_set_readable(eff_labels, viewer_permitted(conn, root["requested_by"])):
                    log.critical(
                        "SECURITY_ALERT private_delivery_label_mismatch task=%s requester=%s",
                        task_id,
                        root["requested_by"],
                    )
                    conn.execute(
                        "update task set status = 'cancelled', ended_at = now() where task_id = %s and status = 'running'",
                        (task_id,),
                    )
                    if wf:
                        finalize_workflow_run(
                            conn, task_id, status="cancelled", error="requester can no longer read task sources"
                        )
                    blocked_exc = HTTPException(
                        409,
                        {"error": "task_not_deliverable", "reason": "requester can no longer read task sources"},
                    )
                else:
                    active_personal = conn.execute(
                        """
                        select s.space_id, s.current_epoch
                        from space s join space_member m using (space_id)
                        where m.principal_id = %s and s.kind = 'personal' and s.archived_at is null
                        order by (s.space_id = %s) desc, s.created_at asc
                        limit 1
                        """,
                        (root["requested_by"], f"personal_{root['requested_by']}"),
                    ).fetchone()
                    if active_personal:
                        target_space = active_personal["space_id"]
                        personal_epoch = {"current_epoch": active_personal["current_epoch"]}
                    else:
                        target_space = _ensure_personal_space(conn, root["requested_by"])
                        conn.execute("update space set archived_at = null where space_id = %s", (target_space,))
                        personal_epoch = conn.execute(
                            "select current_epoch from space where space_id = %s", (target_space,)
                        ).fetchone()
                    prompt_row = conn.execute(
                        "select body->>'prompt' as prompt from message where task_id = %s and kind = 'task' order by created_at limit 1",
                        (task["root_task_id"],),
                    ).fetchone()
                    prompt_text = prompt_row["prompt"] if prompt_row else None
                    requester_name = _principal(conn, root["requested_by"])["display_name"]
                    body = {
                        **enriched_body,
                        "note": f"Started in {space['name']} before the room changed. You can run it again there.",
                        "origin_space_id": space["space_id"],
                        "origin_prompt": prompt_text,
                    }
                    message_id = new_id("msg")
                    conn.execute(
                        """insert into message (message_id, space_id, epoch, author, kind, body, label_ids, task_id)
                           values (%s, %s, %s, %s, 'agent', %s, %s, %s)""",
                        (
                            message_id,
                            target_space,
                            personal_epoch["current_epoch"],
                            payload.author,
                            json.dumps(body),
                            eff_labels,
                            task_id,
                        ),
                    )
                    # Finalize playbook_run as cancelled (not delivered to target division/private room) so it never stays 'running'.
                    finalize_playbook_run(
                        conn, task_id, status="failed" if payload.failed else "cancelled", epoch=task["epoch"]
                    )
                    if wf:
                        # H4: Cross-epoch answer was delivered privately to requester — do NOT store summary on the
                        # shared workflow_run or emit workflow.completed into the room's bus!
                        finalize_workflow_run(
                            conn,
                            task_id,
                            status="failed" if payload.failed else "done",
                            label_ids=eff_labels,
                            epoch=eff_epoch,
                            store_summary=False,
                            emit_event=False,
                        )
                    # Never include the pre-join prompt or task_id in the new-epoch room event (M1).
                    _event(
                        conn,
                        space["space_id"],
                        space["current_epoch"],
                        f"Work started by {requester_name} for an earlier group went back to them. They can run it again here.",
                        kind_detail="earlier_epoch_finished",
                        requested_by=root["requested_by"],
                        requested_by_name=requester_name,
                    )
                    result = {
                        "delivered_to": "requester",
                        "space_id": target_space,
                        "message_id": message_id,
                        "label_ids": eff_labels,
                    }
            # Every way here ends the run, so its subagents end with it.
            _close_children(conn, task_id)
            if blocked_exc is None:
                if payload.usage:
                    conn.execute(
                        "update task set status = %s, usage = %s::jsonb, ended_at = now() where task_id = %s and status = 'running'",
                        (final_task_status, json.dumps(payload.usage, default=str), task_id),
                    )
                else:
                    conn.execute(
                        "update task set status = %s, ended_at = now() where task_id = %s and status = 'running'",
                        (final_task_status, task_id),
                    )
                hub.clear_task(
                    space["space_id"],
                    task_id,
                    task["epoch"],
                    terminal=True,
                    thread_root_id=tr_id,
                    vis_epoch=eff_epoch,
                    vis_labels=eff_labels,
                    conn=conn,
                )
                if result and result.get("space_id") and result.get("message_id"):
                    is_same = result["space_id"] == space["space_id"]
                    hub.publish_space_event(
                        result["space_id"],
                        "message",
                        epoch=eff_epoch if is_same else int(task["epoch"]),
                        task_id=task_id,
                        thread_root_id=tr_id if is_same else None,
                        vis_epoch=eff_epoch if is_same else int(task["epoch"]),
                        vis_labels=eff_labels,
                        conn=conn,
                    )
                if result and result.get("space_id") != space["space_id"]:
                    # Never include pre-join task_id in the current-epoch room event (L6).
                    hub.publish_space_event(space["space_id"], "message", epoch=space["current_epoch"], conn=conn)
            else:
                # Always clear active streaming drafts even when delivery is blocked (M9).
                hub.clear_task(
                    space["space_id"],
                    task_id,
                    task["epoch"],
                    terminal=True,
                    thread_root_id=tr_id,
                    vis_epoch=eff_epoch,
                    vis_labels=eff_labels,
                    conn=conn,
                )
                hub.publish_space_event(
                    space["space_id"],
                    "status",
                    epoch=eff_epoch,
                    thread_root_id=tr_id,
                    vis_epoch=eff_epoch,
                    vis_labels=eff_labels,
                    conn=conn,
                )
        if blocked_exc is not None:
            raise blocked_exc
        assert result is not None
        if not payload.failed and result.get("delivered_to") == "space":
            from .jobs import wake_job

            wake_job("verify-new-answers")
        return result

    return router
