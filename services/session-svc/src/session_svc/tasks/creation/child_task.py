from __future__ import annotations

from conclave_contracts import CHILD_DENIED_TOOLS
from fastapi import HTTPException

from session_svc.features.evaluation import is_feature_enabled
from session_svc.spaces.membership.task_context import intersect_scope
from session_svc.tasks.creation.new_task import NewTask, TaskPlace


def place_child_task(conn, new: NewTask, definition) -> TaskPlace:
    """A subagent works where its parent does, with no more tools than the parent has."""
    parent = conn.execute("select * from task where task_id = %s for share", (new.parent_task_id,)).fetchone()
    if not parent:
        raise HTTPException(404, "unknown task")
    if parent["parent_task_id"] is not None:
        raise HTTPException(400, "nested delegation beyond depth 1 is not permitted")
    if parent["status"] != "running":
        raise HTTPException(409, "parent task is not running")
    if not is_feature_enabled(
        conn, "parallel_subagents", parent["requested_by"], space_id=parent["space_id"]
    ):
        raise HTTPException(403, "parallel subagents are disabled by feature flag policy")
    scope = intersect_scope(definition["tools"], parent["scope"])
    if new.allowed_tools is not None:
        scope = intersect_scope(new.allowed_tools, scope)
    return TaskPlace(
        space_id=parent["space_id"],
        epoch=parent["epoch"],
        requested_by=parent["requested_by"],
        scope=[tool for tool in scope if tool not in CHILD_DENIED_TOOLS],
        purpose=parent["purpose"],
        purpose_ref=parent["purpose_ref"],
        thread_root_id=parent.get("thread_root_id"),
        parent_task_id=new.parent_task_id,
        root_task_id=parent["root_task_id"],
    )
