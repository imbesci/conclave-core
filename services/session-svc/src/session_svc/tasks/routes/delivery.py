from __future__ import annotations

import json

from conclave_db import Database
from conclave_labels import label_set_readable
from conclave_policy import viewer_permitted
from conclave_service import AppCaller, new_id
from fastapi import APIRouter, HTTPException

from session_svc.access.viewer_access.threads import effective_thread_visibility
from session_svc.automation.scheduler.run_diff import finalize_playbook_run
from session_svc.automation.workflows.runs import finalize_workflow_run
from session_svc.calculators.house.answer_check import Checked
from session_svc.calculators.house.delivery import check_for_delivery, without_the_room
from session_svc.config.playbook_access import workflow_for_task
from session_svc.files.room_files import log_reads
from session_svc.live.hub.live_hub import hub
from session_svc.messages.feed import latest_versions
from session_svc.notifications.notify import notify
from session_svc.pages.versions import published_in_run
from session_svc.spaces.epochs import epoch_info
from session_svc.spaces.membership.barriers import log
from session_svc.spaces.membership.child_tasks import _close_children
from session_svc.spaces.membership.lookups import _ensure_personal_space, _principal, _space
from session_svc.spaces.membership.task_context import _context_label_set, _event, _task
from session_svc.tasks.schemas import DeliverIn
from session_svc.teams.bridge.publishing import publish_space_answer_to_bridges
from session_svc.verification.citations.task_sources import _task_sources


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
            eff_epoch, eff_labels, tr_id = effective_thread_visibility(
                conn, space, epoch=int(task["epoch"]), label_ids=label_ids, task=root
            )
            sources = _task_sources(conn, task["root_task_id"])
            enriched_body = {**payload.body}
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
                        finalize_workflow_run(
                            conn, task_id, status="failed", error="read log exceeds epoch scope"
                        )
                    blocked_exc = HTTPException(
                        403, {"error": "delivery_blocked", "reason": "read log exceeds epoch scope"}
                    )
                elif wf and wf.get("output_mode") in ("digest", "inbox") and not payload.failed:
                    summary_txt = plain_text
                    finalize_workflow_run(
                        conn,
                        task_id,
                        status="done",
                        summary=summary_txt,
                        label_ids=eff_labels,
                        epoch=eff_epoch,
                    )
                    if wf.get("output_mode") == "inbox":
                        recipients = (
                            [wf["owner_principal_id"]]
                            if wf.get("owner_principal_id")
                            else [
                                r["principal_id"]
                                for r in conn.execute(
                                    "select principal_id from space_member where space_id = %s",
                                    (space["space_id"],),
                                ).fetchall()
                            ]
                        )
                        readable_recipients = [
                            pid
                            for pid in recipients
                            if label_set_readable(eff_labels, viewer_permitted(conn, pid))
                        ]
                        if readable_recipients:
                            notify(
                                conn,
                                readable_recipients,
                                kind="workflow.completed",
                                title=f"{wf['name']} finished",
                                body=summary_txt[:400],
                                link="/workflows",
                                space_id=space["space_id"],
                                epoch=eff_epoch,
                                label_ids=eff_labels,
                                dedupe_key=f"wf:{wf['workflow_run_id']}",
                                source={"workflow_id": wf["workflow_id"], "run_id": wf["workflow_run_id"]},
                            )
                    result = {
                        "delivered_to": wf["output_mode"],
                        "space_id": space["space_id"],
                        "message_id": None,
                        "label_ids": eff_labels,
                        "workflow_run_id": wf["workflow_run_id"],
                    }
                else:
                    message_id = new_id("msg")
                    conn.execute(
                        """insert into message (message_id, space_id, epoch, author, kind, body, label_ids, task_id, thread_root_id)
                           values (%s, %s, %s, %s, 'agent', %s, %s, %s, %s)""",
                        (
                            message_id,
                            space["space_id"],
                            eff_epoch,
                            payload.author,
                            json.dumps(enriched_body),
                            eff_labels,
                            task_id,
                            tr_id,
                        ),
                    )
                    if payload.failed:
                        pb_run = finalize_playbook_run(
                            conn,
                            task_id,
                            status="failed",
                            epoch=task["epoch"],
                        )
                        if wf:
                            finalize_workflow_run(
                                conn,
                                task_id,
                                status="failed",
                                error=str(enriched_body.get("text") or "failed")[:500],
                            )
                    else:
                        pb_run = finalize_playbook_run(
                            conn,
                            task_id,
                            status="done",
                            message_id=message_id,
                            summary_text=str(enriched_body.get("text") or ""),
                            sources=sources,
                            epoch=eff_epoch,
                            label_ids=eff_labels,
                        )
                        if wf:
                            finalize_workflow_run(
                                conn,
                                task_id,
                                status="done",
                                summary=plain_text,
                                label_ids=eff_labels,
                                epoch=eff_epoch,
                            )
                        read_user_oauth_shared = space["kind"] != "personal" and bool(
                            conn.execute(
                                """select 1 from read_log rl
                                   join connector_config cc on cc.server_id = rl.server
                                   where rl.root_task_id = %s and cc.auth_type = 'user_oauth' limit 1""",
                                (task["root_task_id"],),
                            ).fetchone()
                        )
                        if not read_user_oauth_shared:
                            publish_space_answer_to_bridges(
                                conn,
                                space=space,
                                epoch=eff_epoch,
                                permitted_label_ids=permitted,
                                message_id=message_id,
                                text=plain_text,
                                label_ids=eff_labels,
                                sources=sources,
                                diff=pb_run["diff_summary"] if pb_run else None,
                            )
                    result = {
                        "delivered_to": "space",
                        "space_id": space["space_id"],
                        "message_id": message_id,
                        "label_ids": eff_labels,
                        **(
                            {
                                "playbook_run_id": pb_run["run_id"],
                                "material_change": pb_run["material_change"],
                            }
                            if pb_run
                            else {}
                        ),
                        **({"workflow_run_id": wf["workflow_run_id"]} if wf else {}),
                    }
            else:
                requester_row = _principal(conn, root["requested_by"])
                if requester_row.get("is_service"):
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
                elif not label_set_readable(eff_labels, viewer_permitted(conn, root["requested_by"])):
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
                else:
                    active_personal = conn.execute(
                        """
                        select s.space_id, s.current_epoch
                        from space s join space_member m using (space_id)
                        where m.principal_id = %s and s.kind = 'personal' and s.archived_at is null
                        order by (s.space_id = %s) desc, s.created_at asc
                        limit 1
                        """,
                        (root["requested_by"], f"personal_{root['requested_by']}"),
                    ).fetchone()
                    if active_personal:
                        target_space = active_personal["space_id"]
                        personal_epoch = {"current_epoch": active_personal["current_epoch"]}
                    else:
                        target_space = _ensure_personal_space(conn, root["requested_by"])
                        conn.execute(
                            "update space set archived_at = null where space_id = %s", (target_space,)
                        )
                        personal_epoch = conn.execute(
                            "select current_epoch from space where space_id = %s", (target_space,)
                        ).fetchone()
                    prompt_row = conn.execute(
                        "select body->>'prompt' as prompt from message where task_id = %s and kind = 'task' order by created_at limit 1",
                        (task["root_task_id"],),
                    ).fetchone()
                    prompt_text = prompt_row["prompt"] if prompt_row else None
                    requester_name = _principal(conn, root["requested_by"])["display_name"]
                    body = {
                        **enriched_body,
                        "note": f"Started in {space['name']} before the room changed. You can run it again there.",
                        "origin_space_id": space["space_id"],
                        "origin_prompt": prompt_text,
                    }
                    message_id = new_id("msg")
                    conn.execute(
                        """insert into message (message_id, space_id, epoch, author, kind, body, label_ids, task_id)
                           values (%s, %s, %s, %s, 'agent', %s, %s, %s)""",
                        (
                            message_id,
                            target_space,
                            personal_epoch["current_epoch"],
                            payload.author,
                            json.dumps(body),
                            eff_labels,
                            task_id,
                        ),
                    )
                    finalize_playbook_run(
                        conn, task_id, status="failed" if payload.failed else "cancelled", epoch=task["epoch"]
                    )
                    if wf:
                        finalize_workflow_run(
                            conn,
                            task_id,
                            status="failed" if payload.failed else "done",
                            label_ids=eff_labels,
                            epoch=eff_epoch,
                            store_summary=False,
                            emit_event=False,
                        )
                    _event(
                        conn,
                        space["space_id"],
                        space["current_epoch"],
                        f"Work started by {requester_name} for an earlier group went back to them. They can run it again here.",
                        kind_detail="earlier_epoch_finished",
                        requested_by=root["requested_by"],
                        requested_by_name=requester_name,
                    )
                    result = {
                        "delivered_to": "requester",
                        "space_id": target_space,
                        "message_id": message_id,
                        "label_ids": eff_labels,
                    }
            _close_children(conn, task_id)
            if blocked_exc is None:
                if payload.usage:
                    conn.execute(
                        "update task set status = %s, usage = %s::jsonb, ended_at = now() where task_id = %s and status = 'running'",
                        (final_task_status, json.dumps(payload.usage, default=str), task_id),
                    )
                else:
                    conn.execute(
                        "update task set status = %s, ended_at = now() where task_id = %s and status = 'running'",
                        (final_task_status, task_id),
                    )
                hub.clear_task(
                    space["space_id"],
                    task_id,
                    task["epoch"],
                    terminal=True,
                    thread_root_id=tr_id,
                    vis_epoch=eff_epoch,
                    vis_labels=eff_labels,
                    conn=conn,
                )
                if result and result.get("space_id") and result.get("message_id"):
                    is_same = result["space_id"] == space["space_id"]
                    hub.publish_space_event(
                        result["space_id"],
                        "message",
                        epoch=eff_epoch if is_same else int(task["epoch"]),
                        task_id=task_id,
                        thread_root_id=tr_id if is_same else None,
                        vis_epoch=eff_epoch if is_same else int(task["epoch"]),
                        vis_labels=eff_labels,
                        conn=conn,
                    )
                if result and result.get("space_id") != space["space_id"]:
                    hub.publish_space_event(
                        space["space_id"], "message", epoch=space["current_epoch"], conn=conn
                    )
            else:
                hub.clear_task(
                    space["space_id"],
                    task_id,
                    task["epoch"],
                    terminal=True,
                    thread_root_id=tr_id,
                    vis_epoch=eff_epoch,
                    vis_labels=eff_labels,
                    conn=conn,
                )
                hub.publish_space_event(
                    space["space_id"],
                    "status",
                    epoch=eff_epoch,
                    thread_root_id=tr_id,
                    vis_epoch=eff_epoch,
                    vis_labels=eff_labels,
                    conn=conn,
                )
        if blocked_exc is not None:
            raise blocked_exc
        assert result is not None
        if not payload.failed and result.get("delivered_to") == "space":
            from session_svc.automation.jobs import wake_job

            wake_job("verify-new-answers")
        return result
