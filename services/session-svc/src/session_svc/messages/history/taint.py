from __future__ import annotations

import json
import re

from conclave_labels import Label
from conclave_policy import intern_label
from conclave_service import require_caller_roles
from fastapi import HTTPException
from pydantic import BaseModel, Field

from session_svc.governance.compliance.wall_crossings import expire_wall_crossings
from session_svc.spaces.epochs import epoch_info
from session_svc.spaces.membership.lookups import _space


class MemoryIn(BaseModel):
    task_id: str | None = None
    source_message_id: str | None = None
    label_ids: list[int] = Field(default_factory=list)
    title: str = Field(default="", max_length=160)
    body: str = Field(default="", max_length=4000)
    created_by: str = Field(min_length=1, max_length=120)
    pinned: bool = True


_MemoryWriteCaller = require_caller_roles(
    "edge:conclave-edge-api",
    "core:conclave-core",
    "agents:conclave-agents-worker",
    "agents:conclave-agents-api",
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
    lids = sorted(
        {int(x) for x in (msg_row.get("label_ids") or [])} | {int(x) for x in (extra_label_ids or [])}
    )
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
