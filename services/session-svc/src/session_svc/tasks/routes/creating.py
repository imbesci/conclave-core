from __future__ import annotations

import json
from typing import Any

from conclave_contracts import AgentDefinition, TaskRecord
from conclave_db import Database
from conclave_labels import Label
from conclave_policy import intern_label
from conclave_service import AppCaller, new_id
from fastapi import APIRouter, HTTPException

from session_svc.access.viewer_access.rooms import room_scope
from session_svc.files.room_files import log_reads
from session_svc.spaces.membership.task_context import _task
from session_svc.tasks.creation.creating import create_task_in_tx
from session_svc.tasks.creation.new_task import NewTask
from session_svc.tasks.schemas import SteerScreenIn, TaskIn


def add_creating_routes(router: APIRouter, db: Database) -> None:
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
            return create_task_in_tx(
                conn,
                NewTask(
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
                ),
            )

    @router.post("/v1/tasks/{task_id}/steer:screen")
    def screen_steer(task_id: str, body: SteerScreenIn, _=AppCaller) -> dict:
        """Screen live steer/follow-up text against room DLP & admission rules, persist as a first-class message,
        and record sound IFC/FIDES taint (author != requester is always untrusted; requester's own steer is trusted)."""
        from session_svc.governance.content_guard.admission import space_admission_labels
        from session_svc.governance.content_guard.checking import classify_and_check_room_content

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
