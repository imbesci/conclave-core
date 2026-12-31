from __future__ import annotations

from typing import Annotated, Any

from fastapi import HTTPException
from pydantic import StringConstraints

from session_svc.automation.workflows.access import _can_manage_workflow, _can_view_workflow
from session_svc.automation.workflows.runs import launch_workflow_run
from session_svc.platform_tools.actions.common import ShortStr
from session_svc.platform_tools.making.audience import _in_room
from session_svc.platform_tools.making.inputs import Input
from session_svc.platform_tools.making.proposals import Ask, Proposal
from session_svc.spaces.membership.untrusted_reads import task_has_untrusted_reads


class WorkflowRunIn(Input):
    workflow_id: ShortStr
    input: Annotated[str, StringConstraints(strip_whitespace=True, max_length=4000)] = ""


def _wf_run_find(conn, ask: Ask) -> dict:
    wf = conn.execute(
        "select * from workflow_agent where workflow_id = %s", (ask.args.workflow_id,)
    ).fetchone()
    if not wf or not _can_view_workflow(conn, wf, ask.who.principal_id):
        raise HTTPException(404, "unknown workflow")
    return {"workflow_id": wf["workflow_id"], **({"space_id": wf["space_id"]} if wf.get("space_id") else {})}


def _wf_run_card(conn, ask: Ask, plan: dict) -> Proposal:
    wf = conn.execute(
        "select * from workflow_agent where workflow_id = %s", (plan["workflow_id"],)
    ).fetchone()
    if not wf or not _can_manage_workflow(conn, wf, ask.who.principal_id):
        raise HTTPException(403, "not authorized to run this workflow")
    if wf["scope"] == "template":
        raise HTTPException(400, "cannot run a template directly; instantiate it first")
    if not wf["enabled"]:
        raise HTTPException(409, "workflow is disabled; turn it on first before running it")
    if plan.get("space_id"):
        _in_room(conn, ask, plan, ask.labels)
    return Proposal(
        [("Workflow", wf["name"]), ("Scope", wf["scope"]), ("Output", wf["output_mode"])],
        ask.args.input or f"Run workflow '{wf['name']}' now.",
        plan,
        elsewhere=True,
        labels=sorted({*ask.labels, *(wf.get("label_ids") or [])}),
    )


def _wf_run_make(conn, ask: Ask, plan: dict) -> tuple[str, str, dict[str, Any]]:
    person = ask.who.principal_id
    wf = conn.execute(
        "select * from workflow_agent where workflow_id = %s", (plan["workflow_id"],)
    ).fetchone()
    if not wf or not _can_manage_workflow(conn, wf, person):
        raise HTTPException(403, "not authorized to run this workflow")
    if not wf["enabled"]:
        raise HTTPException(409, "workflow is disabled")
    if plan.get("space_id"):
        _in_room(conn, ask, plan, ask.labels)
    untrusted = task_has_untrusted_reads(conn, ask.task["root_task_id"], exempt_history=True)
    run = launch_workflow_run(
        conn,
        wf,
        trigger_id=None,
        trigger_kind="manual",
        event_ids=[],
        chain_depth=0,
        untrusted=untrusted,
        manual_input=ask.args.input,
        manual_actor=person,
        extra_label_ids=ask.labels,
    )
    return (
        "workflow_run",
        run["run_id"],
        {"run_id": run["run_id"], "workflow_id": wf["workflow_id"], "status": run["status"]},
    )
