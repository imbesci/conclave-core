from __future__ import annotations

import json

from conclave_db import Database
from conclave_labels import Label, label_set_readable
from conclave_policy import intern_label
from conclave_service import ServiceCaller
from fastapi import APIRouter, HTTPException

from session_svc.automation.workflows.schemas import (
    _STATE_KEY_RE,
    MAX_STATE_KEYS_PER_WORKFLOW,
    MAX_STATE_VALUE_BYTES,
    WorkflowStatePutIn,
)
from session_svc.config.playbook_access import workflow_for_task
from session_svc.files.uploads.room_files import _room_file_min_epoch
from session_svc.spaces.epochs import epoch_info
from session_svc.spaces.membership.task_context import _context_label_set, _task
from session_svc.spaces.membership.untrusted_reads import task_has_untrusted_reads


def _task_workflow_scope(conn, task_id: str, tool: str) -> tuple[dict, dict, dict, set[int], int]:
    task = _task(conn, task_id)
    if task["status"] != "running":
        raise HTTPException(409, f"task is {task['status']}")
    wf = workflow_for_task(conn, task)
    if not wf:
        raise HTTPException(403, "workflow_state is only available to workflow agent runs")
    space = conn.execute("select * from space where space_id = %s", (task["space_id"],)).fetchone()
    if not space:
        raise HTTPException(404, "unknown space")
    from session_svc.config.tool_policy import check_tool_policy_allowed

    blocked = check_tool_policy_allowed(conn, task, space, tool)
    if blocked:
        raise HTTPException(403, blocked)
    ep = epoch_info(conn, task["space_id"], task["epoch"])
    if not ep or ep.get("end_reason") == "revocation":
        raise HTTPException(409, "epoch ended by an entitlement change")
    min_ep = _room_file_min_epoch(conn, space) if space["kind"] == "private" else 0
    return task, wf, space, set(ep["permitted_label_ids"]), min_ep


def _record_state_read_taint(
    conn, task: dict, wf_id: str, key: str, label_ids: list[int], untrusted: bool
) -> None:
    taint_lids = sorted({int(x) for x in label_ids})
    if untrusted and not taint_lids:
        taint_lids = [int(intern_label(conn, Label()))]
    for idx, lid in enumerate(taint_lids):
        conn.execute(
            """insert into read_log (task_id, root_task_id, label_id, server, object_ref, evidence)
                   values (%s, %s, %s, 'memory', %s, %s)""",
            (
                task["task_id"],
                task["root_task_id"],
                lid,
                f"workflow_state:{wf_id}:{key}",
                json.dumps({"kind": "workflow_state", "key": key, "untrusted": bool(untrusted)})
                if idx == 0
                else "{}",
            ),
        )


def _task_list_workflow_state(task_id: str, db: Database) -> dict:
    with db.tx() as conn:
        task, wf, space, permitted, min_ep = _task_workflow_scope(conn, task_id, "workflow_state.list")
        rows = conn.execute(
            "select state_key, epoch, label_ids, untrusted, updated_at from workflow_state where workflow_id = %s order by state_key",
            (wf["workflow_id"],),
        ).fetchall()
        visible: list[dict] = []
        seen_labels: set[int] = set()
        any_untrusted = False
        for r in rows:
            if space["kind"] == "private" and int(r["epoch"]) < min_ep:
                continue
            if not label_set_readable(r["label_ids"], permitted):
                continue
            visible.append({"key": r["state_key"], "updated_at": r["updated_at"]})
            seen_labels.update(int(x) for x in (r["label_ids"] or []))
            if r.get("untrusted"):
                any_untrusted = True
        if seen_labels or any_untrusted:
            _record_state_read_taint(conn, task, wf["workflow_id"], "*", sorted(seen_labels), any_untrusted)
    return {"workflow_id": wf["workflow_id"], "keys": visible}


def _task_get_workflow_state(task_id: str, state_key: str, db: Database) -> dict:
    if not _STATE_KEY_RE.fullmatch(state_key):
        raise HTTPException(400, "invalid state_key")
    with db.tx() as conn:
        task, wf, space, permitted, min_ep = _task_workflow_scope(conn, task_id, "workflow_state.get")
        row = conn.execute(
            "select state_key, value, epoch, label_ids, untrusted, updated_at from workflow_state where workflow_id = %s and state_key = %s",
            (wf["workflow_id"], state_key),
        ).fetchone()
        if (
            not row
            or (space["kind"] == "private" and int(row["epoch"]) < min_ep)
            or not label_set_readable(row["label_ids"], permitted)
        ):
            return {"found": False, "key": state_key, "value": None}
        _record_state_read_taint(
            conn,
            task,
            wf["workflow_id"],
            state_key,
            list(row["label_ids"] or []),
            bool(row.get("untrusted")),
        )
        return {
            "found": True,
            "key": row["state_key"],
            "value": row["value"],
            "updated_at": row["updated_at"],
        }


def _task_put_workflow_state(task_id: str, state_key: str, body: WorkflowStatePutIn, db: Database) -> dict:
    if not _STATE_KEY_RE.fullmatch(state_key):
        raise HTTPException(400, "invalid state_key")
    raw = json.dumps(body.value, default=str)
    if len(raw.encode("utf-8")) > MAX_STATE_VALUE_BYTES:
        raise HTTPException(400, f"workflow state value exceeds {MAX_STATE_VALUE_BYTES} bytes")
    with db.tx() as conn:
        task, wf, _space, permitted, _min_ep = _task_workflow_scope(conn, task_id, "workflow_state.set")
        existing = conn.execute(
            "select 1 from workflow_state where workflow_id = %s and state_key = %s",
            (wf["workflow_id"], state_key),
        ).fetchone()
        if not existing:
            count = conn.execute(
                "select count(*)::int as n from workflow_state where workflow_id = %s",
                (wf["workflow_id"],),
            ).fetchone()["n"]
            if count >= MAX_STATE_KEYS_PER_WORKFLOW:
                raise HTTPException(400, f"workflow state key limit ({MAX_STATE_KEYS_PER_WORKFLOW}) reached")
        lids = _context_label_set(conn, task)
        if not label_set_readable(lids, permitted):
            raise HTTPException(403, "task context labels exceed epoch scope")
        is_untrusted = bool(
            wf.get("untrusted_trigger")
            or task_has_untrusted_reads(conn, task["root_task_id"], exempt_history=False)
        )
        row = conn.execute(
            """
                insert into workflow_state (workflow_id, state_key, value, epoch, label_ids, untrusted, updated_by_task_id, updated_at)
                values (%s, %s, %s::jsonb, %s, %s, %s, %s, now())
                on conflict (workflow_id, state_key) do update
                  set value = excluded.value,
                      epoch = excluded.epoch,
                      label_ids = excluded.label_ids,
                      untrusted = excluded.untrusted,
                      updated_by_task_id = excluded.updated_by_task_id,
                      updated_at = now()
                returning state_key, updated_at
                """,
            (wf["workflow_id"], state_key, raw, int(task["epoch"]), lids, is_untrusted, task["task_id"]),
        ).fetchone()
    return {"ok": True, "key": row["state_key"], "updated_at": row["updated_at"]}


def _task_delete_workflow_state(task_id: str, state_key: str, db: Database) -> dict:
    if not _STATE_KEY_RE.fullmatch(state_key):
        raise HTTPException(400, "invalid state_key")
    with db.tx() as conn:
        _task_row, wf, _space, _permitted, _min_ep = _task_workflow_scope(
            conn, task_id, "workflow_state.delete"
        )
        conn.execute(
            "delete from workflow_state where workflow_id = %s and state_key = %s",
            (wf["workflow_id"], state_key),
        )
    return {"ok": True, "deleted": True, "key": state_key}


def add_agent_state_routes(router: APIRouter, db: Database) -> None:

    @router.get("/v1/tasks/{task_id}/workflow-state")
    def task_list_workflow_state(task_id: str, _=ServiceCaller) -> dict:
        return _task_list_workflow_state(task_id, db)

    @router.get("/v1/tasks/{task_id}/workflow-state/{state_key}")
    def task_get_workflow_state(task_id: str, state_key: str, _=ServiceCaller) -> dict:
        return _task_get_workflow_state(task_id, state_key, db)

    @router.put("/v1/tasks/{task_id}/workflow-state/{state_key}")
    def task_put_workflow_state(
        task_id: str, state_key: str, body: WorkflowStatePutIn, _=ServiceCaller
    ) -> dict:
        return _task_put_workflow_state(task_id, state_key, body, db)

    @router.delete("/v1/tasks/{task_id}/workflow-state/{state_key}")
    def task_delete_workflow_state(task_id: str, state_key: str, _=ServiceCaller) -> dict:
        return _task_delete_workflow_state(task_id, state_key, db)
