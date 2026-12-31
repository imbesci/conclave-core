from __future__ import annotations

from conclave_contracts import CHILD_DENIED_TOOLS, tool_matches
from conclave_policy import authorize_tool

from broker_svc.checks.service_writes import service_may_write
from broker_svc.denials import Denied
from broker_svc.task_context import TaskContext, WorkflowRun
from broker_svc.tool_call import ToolCall


def check_task(conn, call: ToolCall, context: TaskContext, workflow: WorkflowRun | None) -> None:
    """Refuse unless the run is live, the tool is part of the agent's job and the requester may use it."""
    task, requester = context.task, context.requester
    if task["status"] != "running":
        raise Denied(f"task is {task['status']}")
    if context.run_status != "running":
        raise Denied(f"root task is {'missing' if context.run_status is None else context.run_status}")
    if context.is_child and call.tool in CHILD_DENIED_TOOLS:
        raise Denied(f"{call.tool} is not available to a delegated task")
    if not requester.get("active", True):
        raise Denied("requester account is inactive")
    if context.epoch["end_reason"] == "revocation":
        raise Denied("epoch ended by an entitlement change")
    if not any(tool_matches(pattern, call.tool) for pattern in task["scope"]):
        raise Denied(f"{call.tool} is outside this agent's scope")
    if workflow and workflow.write_policy == "read_only" and call.writes:
        raise Denied("workflow agent is configured as read-only")
    if not authorize_tool(requester, call.tool, writes=call.writes) and not service_may_write(
        conn, call, context, workflow
    ):
        raise Denied(f"{task['requested_by']} may not use {call.tool}")
