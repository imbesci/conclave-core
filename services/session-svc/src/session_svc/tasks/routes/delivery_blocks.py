from __future__ import annotations

from fastapi import HTTPException

from session_svc.automation.scheduler.run_diff import finalize_playbook_run
from session_svc.automation.workflows.runs import finalize_workflow_run
from session_svc.spaces.membership.barriers import log


def _keep_correction_warnings(enriched_body) -> None:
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


def _block_missing_epoch(task_id: str, conn, task, wf) -> HTTPException | None:
    conn.execute(
        "update task set status = 'cancelled', ended_at = now() where task_id = %s and status = 'running'",
        (task_id,),
    )
    finalize_playbook_run(conn, task_id, status="cancelled", epoch=task["epoch"])
    if wf:
        finalize_workflow_run(
            conn,
            task_id,
            status="cancelled",
            error="division policy changed during workflow run",
        )
    blocked_exc = HTTPException(
        409,
        {
            "error": "task_not_deliverable",
            "reason": "division policy changed during scheduled brief",
        },
    )
    return blocked_exc


def _block_unreadable_answer(task_id: str, conn, root, wf) -> HTTPException | None:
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
            conn,
            task_id,
            status="cancelled",
            error="requester can no longer read task sources",
        )
    blocked_exc = HTTPException(
        409,
        {
            "error": "task_not_deliverable",
            "reason": "requester can no longer read task sources",
        },
    )
    return blocked_exc
