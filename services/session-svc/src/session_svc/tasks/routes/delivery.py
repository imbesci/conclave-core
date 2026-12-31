from __future__ import annotations

from conclave_db import Database
from conclave_labels import label_set_readable
from conclave_policy import viewer_permitted
from conclave_service import AppCaller
from fastapi import APIRouter, HTTPException

from session_svc.access.viewer_access.threads import effective_thread_visibility
from session_svc.automation.workflows.runs import finalize_workflow_run
from session_svc.calculators.house.answer_check import Checked
from session_svc.calculators.house.delivery import check_for_delivery, without_the_room
from session_svc.config.playbook_access import workflow_for_task
from session_svc.files.room_files import log_reads
from session_svc.messages.feed import latest_versions
from session_svc.pages.versions import published_in_run
from session_svc.spaces.epochs import epoch_info
from session_svc.spaces.membership.barriers import log
from session_svc.spaces.membership.child_tasks import _close_children
from session_svc.spaces.membership.lookups import _principal, _space
from session_svc.spaces.membership.task_context import _context_label_set, _task
from session_svc.tasks.routes.delivery_blocks import (
    _block_missing_epoch,
    _block_unreadable_answer,
    _keep_correction_warnings,
)
from session_svc.tasks.routes.delivery_steps import (
    _deliver_answer_message,
    _deliver_private_notice,
    _deliver_workflow_to_inbox,
    _finish_delivery,
)
from session_svc.tasks.schemas import DeliverIn
from session_svc.verification.citations.task_sources import _task_sources


def _deliver_result(
    task_id: str,
    payload: DeliverIn,
    blocked_exc: HTTPException | None,
    result: dict | None,
    final_task_status,
    checked,
    conn,
    space,
    task,
    root,
    wf,
    info,
    label_ids,
):
    eff_epoch, eff_labels, tr_id = effective_thread_visibility(
        conn, space, epoch=int(task["epoch"]), label_ids=label_ids, task=root
    )
    sources = _task_sources(conn, task["root_task_id"])
    enriched_body = {**payload.body}
    _keep_correction_warnings(enriched_body)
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
    for claimed in ("calculations", "calculations_more", "house_figures", "figure_notes", "pages"):
        enriched_body.pop(claimed, None)
    if pages := published_in_run(conn, task["root_task_id"]):
        enriched_body["pages"] = pages
    plain_text = str(enriched_body.get("text") or "")
    if not payload.failed:
        if not same_epoch:
            checked = without_the_room(checked)
        if checked.runs:
            enriched_body["calculations"] = checked.runs
        if checked.more_runs:
            enriched_body["calculations_more"] = checked.more_runs
        if checked.missing:
            enriched_body["house_figures"] = checked.missing
            enriched_body["figure_notes"] = checked.note()
            plain_text = f"{checked.note()}\n\n{plain_text}"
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
                finalize_workflow_run(conn, task_id, status="failed", error="read log exceeds epoch scope")
            blocked_exc = HTTPException(
                403, {"error": "delivery_blocked", "reason": "read log exceeds epoch scope"}
            )
        elif wf and wf.get("output_mode") in ("digest", "inbox") and not payload.failed:
            result = _deliver_workflow_to_inbox(task_id, conn, space, wf, eff_epoch, eff_labels, plain_text)
        else:
            result = _deliver_answer_message(
                task_id,
                payload,
                conn,
                space,
                task,
                wf,
                eff_epoch,
                eff_labels,
                tr_id,
                sources,
                enriched_body,
                permitted,
                plain_text,
            )
    else:
        requester_row = _principal(conn, root["requested_by"])
        if requester_row.get("is_service"):
            blocked_exc = _block_missing_epoch(task_id, conn, task, wf)
        elif not label_set_readable(eff_labels, viewer_permitted(conn, root["requested_by"])):
            blocked_exc = _block_unreadable_answer(task_id, conn, root, wf)
        else:
            result = _deliver_private_notice(
                task_id, payload, conn, space, task, root, wf, eff_epoch, eff_labels, enriched_body
            )
    _close_children(conn, task_id)
    _finish_delivery(
        task_id,
        payload,
        blocked_exc,
        result,
        final_task_status,
        conn,
        space,
        task,
        eff_epoch,
        eff_labels,
        tr_id,
    )
    return blocked_exc, result


def add_delivery_routes(router: APIRouter, db: Database) -> None:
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
        checked = (
            Checked()
            if payload.failed
            else check_for_delivery(db, task_id, str(payload.body.get("text") or ""))
        )
        with db.tx() as conn:
            at = conn.execute("select space_id from task where task_id = %s", (task_id,)).fetchone()
            if not at:
                raise HTTPException(404, "unknown task")
            space = _space(conn, at["space_id"], for_update=True)
            task = conn.execute("select * from task where task_id = %s for update", (task_id,)).fetchone()
            if not task:
                raise HTTPException(404, "unknown task")
            if task["parent_task_id"] is not None:
                raise HTTPException(
                    409, {"error": "task_not_deliverable", "reason": "only a root task may deliver"}
                )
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
                raise HTTPException(
                    409, {"error": "task_not_deliverable", "reason": "a background run ends with a result"}
                )
            wf = workflow_for_task(conn, root) if root["purpose"] == "workflow" else None
            info = epoch_info(conn, space["space_id"], task["epoch"])
            if task["status"] != "running" or (info and info["end_reason"] == "revocation"):
                raise HTTPException(
                    409, {"error": "task_not_deliverable", "reason": "task was cancelled or revoked"}
                )
            label_ids = _context_label_set(conn, task)
            from session_svc.governance.content_guard.admission import space_admission_labels
            from session_svc.governance.content_guard.checking import classify_and_check_room_content
            from session_svc.governance.content_guard.normalizing import extract_text_values

            include_priv_adm = space["kind"] == "private" and bool(space.get("admission"))
            delivery_extra: set[int] = set(space_admission_labels(conn, space)) if include_priv_adm else set()
            for pm in conn.execute(
                "select label_ids from message where task_id = %s and kind = 'task'", (task_id,)
            ).fetchall():
                delivery_extra |= {int(x) for x in (pm.get("label_ids") or [])}
            if not payload.failed:
                dlp_lids = classify_and_check_room_content(
                    conn,
                    space=space,
                    actor=None,
                    texts=extract_text_values(payload.body),
                    existing_label_ids=set(label_ids) | delivery_extra,
                    epoch=int(task["epoch"]),
                    enforce_actor=False,
                    enforce_epoch=False,
                    include_space_admission=include_priv_adm,
                )
                delivery_extra |= set(dlp_lids)
            missing_lids = sorted(delivery_extra - set(label_ids))
            if missing_lids:
                log_reads(conn, task, "prompt", [("delivery", missing_lids, {})])
                label_ids = sorted(set(label_ids) | set(missing_lids))
            blocked_exc, result = _deliver_result(
                task_id,
                payload,
                blocked_exc,
                result,
                final_task_status,
                checked,
                conn,
                space,
                task,
                root,
                wf,
                info,
                label_ids,
            )
        if blocked_exc is not None:
            raise blocked_exc
        assert result is not None
        if not payload.failed and result.get("delivered_to") == "space":
            from session_svc.automation.jobs import wake_job

            wake_job("verify-new-answers")
        return result
