from __future__ import annotations

import json
from typing import Any

from conclave_contracts import CHILD_DENIED_TOOLS
from conclave_labels import Label, label_set_readable
from conclave_policy import intern_label
from conclave_service import new_id
from fastapi import HTTPException

from session_svc.automation.scheduler.principals import service_principal_id
from session_svc.config.connector_ids import _BUILTIN_MCP_SERVERS
from session_svc.config.connector_urls import connector_permits_space
from session_svc.config.platform_settings import latest_platform_config
from session_svc.files.room_files import log_reads
from session_svc.governance.compliance.wall_crossings import expire_wall_crossings
from session_svc.live.hub.live_hub import hub
from session_svc.messages.threads import require_thread
from session_svc.spaces.epochs import epoch_info, members
from session_svc.spaces.membership.lookups import _principal, _space
from session_svc.spaces.membership.task_context import _task, intersect_scope
from session_svc.tasks.spend import require_budget

MAX_ATTACHED_ARTIFACTS = 50


_INTERNAL_READ_SERVERS = frozenset(
    {
        "store1",
        "docs",
        "crm",
        "actions",
        "sandbox",
        "conclave",
        "monitors",
        "event_bus",
        "room_files",
        "memory",
        "history",
        "artifacts",
        "diagrams",
        "scenarios",
        "grids",
        "skills",
        "workflow_state",
        "digest",
        "events",
        "prompt",
        "steer",
        "question_sets",
        "calculators",
        "workflows",
        "playbooks",
        "diffs",
        "comments",
        "reviews",
        "verification",
        "signoff",
        "file_sources",
        "notifications",
        "admin",
        "compliance",
    }
)


def _check_service_requester(
    conn, space_id: str | None, requested_by: str | None, allow_service_requester: bool, requester, space
) -> None:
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


def _task_scope(
    conn,
    agent_role: str,
    space_id: str | None,
    requested_by: str | None,
    thread_root_id: str | None,
    purpose: str,
    definition,
    requester,
    space,
):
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
    if purpose == "chat" and active_count >= cap:
        raise HTTPException(429, f"room concurrency limit ({cap} running tasks) reached")
    if thread_root_id:
        require_thread(conn, space, thread_root_id, None if requester.get("is_service") else requested_by)
    require_budget(conn, space.get("division_id"))
    epoch = space["current_epoch"]
    scope_set = set(definition["tools"])
    from session_svc.features.evaluation import is_feature_enabled

    if agent_role == "lead" and is_feature_enabled(
        conn, "custom_connectors", requested_by, space_id=space_id
    ):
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
            if (
                cc.get("auth_type") != "user_oauth"
                and not cc.get("label_groups")
                and not cc.get("is_public_data")
            ):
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
    from session_svc.access.permissions import permission_scopes
    from session_svc.approvals.tool_approvals.defaults import TOOL_REQUIRED_PERMISSIONS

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
    return epoch, scope_set


def _attach_files(
    conn, space_id: str | None, epoch, root, task_id, extra_taint_lids, valid_source_aids
) -> None:
    from session_svc.files.uploads.room_files import _room_file_min_epoch

    sp_row = _space(conn, space_id, for_update=False)
    ep_row = epoch_info(conn, space_id, int(epoch))
    if not ep_row:
        raise HTTPException(409, "space epoch unavailable")
    permitted = set(ep_row["permitted_label_ids"])
    min_ep = _room_file_min_epoch(conn, sp_row)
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
    if not parent_task_id and (agent_role == "subagent" or "*" in definition["tools"]):
        raise HTTPException(400, "subagent tasks require a parent_task_id")
    if parent_task_id:
        parent = conn.execute("select * from task where task_id = %s for share", (parent_task_id,)).fetchone()
        if not parent:
            raise HTTPException(404, "unknown task")
        if parent["parent_task_id"] is not None:
            raise HTTPException(400, "nested delegation beyond depth 1 is not permitted")
        if parent["status"] != "running":
            raise HTTPException(409, "parent task is not running")
        from session_svc.features.evaluation import is_feature_enabled

        if not is_feature_enabled(
            conn, "parallel_subagents", parent["requested_by"], space_id=parent["space_id"]
        ):
            raise HTTPException(403, "parallel subagents are disabled by feature flag policy")
        space_id, epoch, requested_by = parent["space_id"], parent["epoch"], parent["requested_by"]
        scope = intersect_scope(definition["tools"], parent["scope"])
        if allowed_tools is not None:
            scope = intersect_scope(allowed_tools, scope)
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
            raise HTTPException(
                409,
                "this room is closed"
                if space.get("closed_by")
                else "this session is archived; unarchive it to start new tasks",
            )
        _check_service_requester(conn, space_id, requested_by, allow_service_requester, requester, space)
        epoch, scope_set = _task_scope(
            conn, agent_role, space_id, requested_by, thread_root_id, purpose, definition, requester, space
        )

        scope = sorted(scope_set)
        if allowed_tools:
            scope = intersect_scope(allowed_tools, scope)
        if purpose == "workflow" and agent_role == "lead":
            for wf_tool in ("workflow_state.*", "digest.*", "events.emit"):
                if wf_tool not in scope:
                    scope.append(wf_tool)
            scope.sort()
        root = None
    prompt_taint_labels: list[int] = []
    if not parent_task_id:
        from session_svc.governance.content_guard.admission import space_admission_labels
        from session_svc.governance.content_guard.checking import classify_and_check_room_content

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
        log_reads(
            conn,
            {"task_id": task_id, "root_task_id": task_id},
            "prompt",
            [("prompt", prompt_taint_labels, {})],
        )
    extra_taint_lids = sorted({int(x) for x in (source_taint_label_ids or [])})
    valid_source_aids = [aid for aid in (source_artifact_ids or [])[:MAX_ATTACHED_ARTIFACTS] if aid]
    if extra_taint_lids and parent_task_id:
        raise HTTPException(422, "source_taint_label_ids is only valid on root tasks")
    if extra_taint_lids and not valid_source_aids:
        start = epoch_info(conn, space_id, int(epoch))
        if not start or not label_set_readable(extra_taint_lids, set(start["permitted_label_ids"])):
            raise HTTPException(403, "what this starts from includes information that this room may not see")
        log_reads(
            conn, {"task_id": task_id, "root_task_id": task_id}, "history", [("start", extra_taint_lids, {})]
        )
    if valid_source_aids and not parent_task_id:
        _attach_files(conn, space_id, epoch, root, task_id, extra_taint_lids, valid_source_aids)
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
    from session_svc.governance.content_guard.admission import space_admission_labels
    from session_svc.governance.content_guard.checking import classify_and_check_room_content
    from session_svc.governance.content_guard.normalizing import extract_text_values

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
        t_row = conn.execute(
            "select task_id, root_task_id from task where task_id = %s", (task_id,)
        ).fetchone()
        if t_row:
            taint = set(classified) | (
                set(space_admission_labels(conn, sp_row)) if include_priv_adm else set()
            )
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
    hub.publish_space_event(
        space_id, "message", epoch=epoch, task_id=task_id, vis_labels=classified or None, conn=conn
    )
    return message_id


def start_chat_run(
    conn,
    space_id: str,
    person: str,
    prompt: str,
    about: dict[str, Any],
    *,
    label_ids: list[int] | None = None,
) -> dict:
    """Start the lead on ``prompt`` as if ``person`` had asked it in the room, for a request that didn't come from the web app."""
    task = _create_task_in_tx(conn, agent_role="lead", space_id=space_id, requested_by=person, prompt=prompt)
    message_id = _post_task_message_in_tx(
        conn,
        space_id=space_id,
        epoch=task["epoch"],
        author=person,
        task_id=task["task_id"],
        label_ids=label_ids,
        body={"prompt": prompt, "role": "lead", **about},
        seed_read_log=not bool(about.get("by_agent")),
    )
    conn.execute(
        """insert into agent_launch (launch_id, space_id, requested_by, role, prompt, purpose, purpose_ref, spec, group_key,
                                     status, task_id, attempts, claimed_at)
           values (%s, %s, %s, 'lead', %s, 'chat', %s, '{}', %s, 'claimed', %s, 99, now() - interval '1 day')""",
        (new_id("lnc"), space_id, person, prompt, message_id, f"chat:{space_id}", task["task_id"]),
    )
    return task
