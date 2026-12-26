"""Agent definitions, task creation, read-log taint tracking, label-set, and flow-checked delivery."""

from __future__ import annotations

import json
from typing import Any, Literal

from conclave_contracts import AgentDefinition, TaskRecord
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
)
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from .bridge import publish_space_answer_to_bridges
from .citations_api import _task_sources
from .compliance import expire_wall_crossings
from .config_api import latest_platform_config
from .config_common import _BUILTIN_MCP_SERVERS, connector_permits_space, workflow_for_task
from .epochs import epoch_info, members
from .helpers import (
    _context_label_set,
    _ensure_personal_space,
    _event,
    _principal,
    _space,
    _task,
    intersect_scope,
    log,
)
from .jobs import periodic
from .live import hub
from .messages_api import latest_versions
from .notify import notify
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


class TaskIn(BaseModel):
    space_id: str | None = None
    requested_by: str | None = None
    agent_role: str
    parent_task_id: str | None = None
    thread_root_id: str | None = None
    allowed_tools: list[str] | None = None
    source_artifact_ids: list[str] = Field(default_factory=list, max_length=MAX_ATTACHED_ARTIFACTS)
    source_taint_label_ids: list[int] = Field(default_factory=list, max_length=200)
    check_answer: bool = Field(default=False, description="Check the answer's figures against its sources when it lands")


def _create_task_in_tx(
    conn,
    *,
    agent_role: str,
    space_id: str | None = None,
    requested_by: str | None = None,
    parent_task_id: str | None = None,
    thread_root_id: str | None = None,
    allowed_tools: list[str] | None = None,
    source_artifact_ids: list[str] | None = None,
    source_taint_label_ids: list[int] | None = None,
    allow_service_requester: bool = False,
    purpose: str = "chat",
    purpose_ref: str | None = None,
    result_schema: dict[str, Any] | None = None,
    check_answer: bool = False,
) -> dict:
    definition = conn.execute(
        "select * from agent_definition where role = %s order by version desc limit 1", (agent_role,)
    ).fetchone()
    if not definition:
        raise HTTPException(400, f"no agent definition for role {agent_role}")
    if parent_task_id:
        parent = _task(conn, parent_task_id)
        if parent["status"] != "running":
            raise HTTPException(409, "parent task is not running")
        space_id, epoch, requested_by = parent["space_id"], parent["epoch"], parent["requested_by"]
        scope = intersect_scope(definition["tools"], parent["scope"])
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
            if requester.get("can_act") or requester.get("is_compliance"):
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
        if agent_role == "lead":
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
                scope_set.add(f"{sid}.*")
        scope = sorted(scope_set)
        if allowed_tools:
            scope = intersect_scope(allowed_tools, scope)
        if purpose == "workflow" and agent_role == "lead":
            for wf_tool in ("workflow_state.*", "digest.*", "events.emit"):
                if wf_tool not in scope:
                    scope.append(wf_tool)
            scope.sort()
        root = None
    task_id = new_id("t")
    conn.execute(
        """
        insert into task (task_id, space_id, epoch, requested_by, agent_role, agent_version, parent_task_id, root_task_id,
                          scope, thread_root_id, purpose, purpose_ref, result_schema, check_answer)
        values (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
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
        ),
    )
    # C1 & C2: Atomically validate and record read_log taint for any attached/referenced source artifacts
    # (and their visible open comments) INSIDE the task-creation transaction so there is zero race window
    # and zero label laundering!
    extra_taint_lids = sorted({int(x) for x in (source_taint_label_ids or [])})
    valid_source_aids = [aid for aid in (source_artifact_ids or [])[:MAX_ATTACHED_ARTIFACTS] if aid]
    if extra_taint_lids and parent_task_id:
        raise HTTPException(422, "source_taint_label_ids is only valid on root tasks")
    if extra_taint_lids and not valid_source_aids:
        raise HTTPException(422, "source_taint_label_ids requires at least one valid source_artifact_id")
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
                "select * from artifact where artifact_id = %s and space_id = %s",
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
    return _task(conn, task_id)


def _post_task_message_in_tx(conn, *, space_id: str, epoch: int, author: str, task_id: str, body: dict) -> str:
    message_id = new_id("msg")
    conn.execute(
        """insert into message (message_id, space_id, epoch, author, kind, body, task_id)
           values (%s, %s, %s, %s, 'task', %s, %s)""",
        (message_id, space_id, epoch, author, json.dumps(body), task_id),
    )
    hub.publish_space_event(space_id, "message", epoch=epoch, task_id=task_id, conn=conn)
    return message_id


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
    return raw2 if len(raw2) <= 16_000 else json.dumps({"kind": ev.get("kind"), "title": str(ev.get("title", ""))[:200]})


class DeliverIn(BaseModel):
    body: dict
    author: str = "agent:lead"
    failed: bool = False
    usage: dict[str, Any] | None = None


def end_run(conn, task_id: str, status: str, usage: dict[str, Any] | None = None) -> None:
    """End a run and everything it started, tell the open pages, and close its approvals and playbook run."""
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
        # Lock task rows before touching playbook_run (consistent lock order with deliver()).
        conn.execute(
            "update task set status = %s, ended_at = now() where task_id = any(%s) and status = 'running'",
            (status, tree_ids),
        )
        if usage:
            conn.execute(
                "update task set usage = %s::jsonb where task_id = %s",
                (json.dumps(usage, default=str), task_id),
            )
        root_row = tree_rows[0]
        sp_row = conn.execute(
            "select space_id, kind from space where space_id = %s", (root_row["space_id"],)
        ).fetchone()
        eff_epoch, eff_labels, tr_id = (
            effective_thread_visibility(conn, sp_row, epoch=int(root_row["epoch"]), task=root_row)
            if sp_row
            else (int(root_row["epoch"]), [], root_row.get("thread_root_id"))
        )
        hub.clear_task(
            root_row["space_id"],
            root_row["root_task_id"],
            int(root_row["epoch"]),
            terminal=True,
            thread_root_id=tr_id,
            vis_epoch=eff_epoch,
            vis_labels=eff_labels,
            conn=conn,
        )
        hub.publish_space_event(
            root_row["space_id"],
            "status",
            epoch=eff_epoch,
            task_id=root_row["root_task_id"],
            thread_root_id=tr_id,
            vis_epoch=eff_epoch,
            vis_labels=eff_labels,
            conn=conn,
        )
        if status in ("cancelled", "failed"):
            conn.execute(
                "update approval set status = 'cancelled', decided_at = now() where task_id = any(%s) and status = 'pending'",
                (tree_ids,),
            )
            for tid in tree_ids:
                finalize_playbook_run(conn, tid, status=status)
                finalize_workflow_run(conn, tid, status=status)


# A run is left "running" for good when its worker or workflow is lost. The margin covers waiting for a sandbox or a retry.
LOST_MARGIN_SECONDS = 3600
LOST_CHAT_SECONDS = 24 * 3600


@periodic("lost-runs", seconds=60)
def end_lost_runs(conn) -> int:
    """End runs that can't still be working, so they stop using up the firm's and the rooms' limits. The feature that
    asked hears of it like any other failed run. A chat run may wait for an approval for days, so it is left alone while
    one is open and until a day after the last thing it did."""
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
                   and not exists (select 1 from task c where c.root_task_id = t.task_id
                                   and greatest(c.created_at, c.ended_at) > now() - make_interval(secs => %(chat)s))
                 end
           order by t.created_at limit 50""",
        {"limit": limit, "chat": LOST_CHAT_SECONDS},
    ).fetchall()
    for r in lost:
        log.error("run %s never reported back; ending it", r["task_id"])
        end_run(conn, r["task_id"], "failed")
        conn.execute(
            "update task set result = %s where task_id = %s and result is null",
            (json.dumps({"error": "the run stopped responding"}), r["task_id"]),
        )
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
                thread_root_id=body.thread_root_id,
                allowed_tools=body.allowed_tools,
                source_artifact_ids=body.source_artifact_ids,
                source_taint_label_ids=body.source_taint_label_ids,
                check_answer=body.check_answer,
            )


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
                t, space, _min_epoch, _mine = visible_task(conn, task_id, viewer)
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
            return {**t, "token_budget": token_budget, **wf_extra}

    @router.get("/v1/tasks/{task_id}/details")
    def get_task_details(task_id: str, viewer: str, _=EdgeOrCoreCaller) -> dict:
        """Rich view of a task for the Task Detail screen: children, sources, artifacts and approvals."""
        with db.tx() as conn:
            task, space, _min_epoch, mine = visible_task(conn, task_id, viewer, not_member_status=403)
            children = conn.execute(
                "select task_id, agent_role, status, scope, created_at, ended_at from task where root_task_id = %s order by created_at",
                (task["root_task_id"],),
            ).fetchall()
            artifacts = [
                a
                for a in conn.execute(
                    "select * from artifact where task_id = any(%s) order by created_at",
                    ([c["task_id"] for c in children],),
                ).fetchall()
                if label_set_readable(a["label_ids"], mine)
            ]
            label_ids = _context_label_set(conn, task)
            can_read_context = label_set_readable(label_ids, mine)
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
        return {
            "task": task,
            "prompt": (prompt_msg["body"].get("prompt") if prompt_msg else None),
            "space": {"space_id": space["space_id"], "kind": space["kind"], "name": space["name"]},
            "participants": ep["participants"] if ep else [],
            "children": children,
            "sources": sources,
            "artifacts": artifacts,
            "approvals": approvals,
            "token_mints": token_mints,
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

    @router.post("/v1/tasks/{task_id}/reads")
    def record_reads(task_id: str, body: ReadsIn, _=ServiceCaller) -> dict:
        """Data servers (and external MCP connectors) report reads: label high-water mark, taint, and citation evidence."""
        with db.tx() as conn:
            task = _task(conn, task_id)
            public_lid: int | None = None
            rows_to_insert = []
            for i in body.items:
                lid = i.label_id
                if lid is None:
                    if public_lid is None:
                        public_lid = intern_label(conn, Label())
                    lid = public_lid
                rows_to_insert.append(
                    (task_id, task["root_task_id"], lid, body.server, i.object_ref, _cap_evidence(i.evidence))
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
            row = conn.execute(
                """select exists (
                     select 1 from read_log
                     where root_task_id = %s
                       and (server not in ('memory', 'history') or coalesce((evidence->>'untrusted')::boolean, false) = true)
                   ) as tainted""",
                (task["root_task_id"],),
            ).fetchone()
            return {"label_ids": ids, "untrusted_data_read": bool(row["tainted"])}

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
            eff_epoch, eff_labels, tr_id = effective_thread_visibility(
                conn, space, epoch=int(task["epoch"]), label_ids=label_ids, task=root
            )
            sources = _task_sources(conn, task["root_task_id"])
            enriched_body = {**payload.body}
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
                    summary_txt = str(enriched_body.get("text") or "")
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
                                summary=str(enriched_body.get("text") or ""),
                                label_ids=eff_labels,
                                epoch=eff_epoch,
                            )
                        # M9: Never bridge answers into external Teams/Slack channels if personal user_oauth data was read in a shared room.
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
                                text=str(enriched_body.get("text") or ""),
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
