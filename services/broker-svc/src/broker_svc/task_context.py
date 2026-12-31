from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from conclave_policy import expire_space_wall_crossings
from conclave_telemetry import bind_log_context
from fastapi import HTTPException


@dataclass
class TaskContext:
    """The task asking for a token, with its epoch, requester, room and the connector it wants to use."""

    task: dict[str, Any]
    epoch: dict[str, Any]
    requester: dict[str, Any]
    space: dict[str, Any]
    connector: dict[str, Any] | None
    root_status: str | None
    root_purpose_ref: str | None

    @property
    def is_child(self) -> bool:
        return self.task["parent_task_id"] is not None or self.task["root_task_id"] != self.task["task_id"]

    @property
    def run_status(self) -> str | None:
        """The status of the run this task belongs to, None if the run's first task is gone."""
        return self.root_status if self.is_child else self.task["status"]


@dataclass(frozen=True)
class WorkflowRun:
    write_policy: str
    untrusted_trigger: bool


def load_task_context(conn, task_id: str, server: str) -> TaskContext:
    row = conn.execute(
        """
        select to_jsonb(t.*) as task_row,
               to_jsonb(e.*) as epoch_row,
               to_jsonb(p.*) as requester_row,
               to_jsonb(cc.*) as connector_row,
               to_jsonb(s.*) as space_row,
               rt.status as root_status,
               rt.purpose_ref as root_purpose_ref
        from task t
        join epoch e on e.space_id = t.space_id and e.epoch = t.epoch
        join principal p on p.principal_id = t.requested_by
        join space s on s.space_id = t.space_id
        left join task rt on rt.task_id = t.root_task_id
        left join connector_config cc on cc.server_id = %s
        where t.task_id = %s
        """,
        (server, task_id),
    ).fetchone()
    if not row:
        raise HTTPException(404, "unknown task")
    context = TaskContext(
        task=row["task_row"],
        epoch=row["epoch_row"],
        requester=row["requester_row"],
        space=row["space_row"],
        connector=row["connector_row"],
        root_status=row["root_status"],
        root_purpose_ref=row["root_purpose_ref"],
    )
    task = context.task
    bind_log_context(
        root_task_id=task["root_task_id"],
        space_id=task["space_id"],
        epoch=task["epoch"],
        principal_id=task["requested_by"],
        agent=task["agent_role"],
    )
    if task["status"] == "running":
        _end_expired_wall_crossings(conn, context)
    return context


def _end_expired_wall_crossings(conn, context: TaskContext) -> None:
    if not expire_space_wall_crossings(conn, context.task["space_id"], origin="broker-svc"):
        return
    context.task = conn.execute(
        "select * from task where task_id = %s", (context.task["task_id"],)
    ).fetchone()
    context.epoch = conn.execute(
        "select * from epoch where space_id = %s and epoch = %s",
        (context.task["space_id"], context.task["epoch"]),
    ).fetchone()


def load_workflow_run(conn, context: TaskContext) -> WorkflowRun | None:
    if context.task.get("purpose") != "workflow":
        return None
    run_id = context.task.get("purpose_ref") or (context.root_purpose_ref if context.is_child else None)
    if not run_id:
        return None
    row = conn.execute(
        """select w.write_policy, r.untrusted_trigger
           from workflow_run r join workflow_agent w using (workflow_id)
           where r.run_id = %s""",
        (run_id,),
    ).fetchone()
    return WorkflowRun(row["write_policy"], bool(row["untrusted_trigger"])) if row else None
