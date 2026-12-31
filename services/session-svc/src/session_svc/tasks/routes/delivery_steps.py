from __future__ import annotations

import json

from conclave_labels import label_set_readable
from conclave_policy import viewer_permitted
from conclave_service import new_id
from fastapi import HTTPException

from session_svc.automation.scheduler.run_diff import finalize_playbook_run
from session_svc.automation.workflows.runs import finalize_workflow_run
from session_svc.live.hub.live_hub import hub
from session_svc.notifications.notify import notify
from session_svc.spaces.membership.lookups import _ensure_personal_space, _principal
from session_svc.spaces.membership.task_context import _event
from session_svc.tasks.schemas import DeliverIn
from session_svc.teams.bridge.publishing import publish_space_answer_to_bridges


def _deliver_workflow_to_inbox(
    task_id: str, conn, space, wf, eff_epoch, eff_labels, plain_text
) -> dict | None:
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
            pid for pid in recipients if label_set_readable(eff_labels, viewer_permitted(conn, pid))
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
    return result


def _delivery_result(space, wf, eff_labels, message_id, pb_run):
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
    return result


def _deliver_answer_message(
    task_id: str,
    payload: DeliverIn,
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
) -> dict | None:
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
    result = _delivery_result(space, wf, eff_labels, message_id, pb_run)
    return result


def _deliver_private_notice(
    task_id: str, payload: DeliverIn, conn, space, task, root, wf, eff_epoch, eff_labels, enriched_body
) -> dict | None:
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
        conn.execute("update space set archived_at = null where space_id = %s", (target_space,))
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
    return result


def _finish_delivery(
    task_id: str,
    payload: DeliverIn,
    blocked_exc: HTTPException | None,
    result: dict | None,
    final_task_status,
    conn,
    space,
    task,
    eff_epoch,
    eff_labels,
    tr_id,
) -> None:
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
            hub.publish_space_event(space["space_id"], "message", epoch=space["current_epoch"], conn=conn)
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
