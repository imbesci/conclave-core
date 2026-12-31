from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta

import psycopg
from conclave_db import Database
from conclave_service import AppCaller, ServiceCaller, new_id, require_caller_roles
from fastapi import APIRouter, HTTPException

from session_svc.approvals.approval_cards import post_card
from session_svc.approvals.confirmations import FOR_THE_PERSON, new_stages, person_first
from session_svc.approvals.policy_matching import evaluate_approval_policies, expire_pending_approvals
from session_svc.approvals.schemas import ApprovalIn, DeliveryIn
from session_svc.approvals.stages import ensure_approval_satisfies_stages, rewrite_stages_for_service_workflow
from session_svc.approvals.tool_approvals.modes import requires_default_approval
from session_svc.approvals.who_decides import nobody_for
from session_svc.config.playbook_access import workflow_for_task
from session_svc.live.hub.live_hub import hub
from session_svc.spaces.membership.lookups import _space
from session_svc.spaces.membership.task_context import _context_label_set, _task
from session_svc.verification.send_gate.provenance import may_send
from session_svc.verification.send_gate.requesting import approval_requested


def add_requests_routes(router: APIRouter, db: Database) -> None:
    @router.post("/v1/approvals")
    def request_approval(body: ApprovalIn, _=ServiceCaller) -> dict:
        """The approver is always the person whose request started the work: it goes out with their authority.

        Also evaluates declarative `approval_policy` rules server-side so direct MCP calls can never downgrade a
        multi-stage policy to single-stage. Full draft body stays strictly on the approval row (C1).
        """
        if body.tool in FOR_THE_PERSON:
            raise HTTPException(400, "this tool is approved through its own check")
        with db.tx() as conn:
            task = _task(conn, body.task_id)
            if task["status"] != "running":
                raise HTTPException(409, f"task is {task['status']}")
            approver = _task(conn, task["root_task_id"])["requested_by"]
            label_ids = _context_label_set(conn, task)
            space = _space(conn, task["space_id"], for_update=False)
            untrusted = body.summary.get("integrity") == "untrusted_data_read" or bool(label_ids)
            ev = evaluate_approval_policies(
                conn,
                space=space,
                tool=body.tool,
                label_ids=label_ids,
                untrusted_data_read=untrusted,
                args=body.summary,
            )
            approver_row = conn.execute(
                "select is_service from principal where principal_id = %s", (approver,)
            ).fetchone()
            if approver_row and approver_row.get("is_service"):
                wf = workflow_for_task(conn, task)
                if not wf:
                    raise HTTPException(403, "scheduled service runs cannot request interactive approvals")
                ev = {
                    **ev,
                    "stages": rewrite_stages_for_service_workflow(
                        ev["stages"], space, wf, require_human_stage=True
                    ),
                }
            else:
                ev = person_first(body.tool, ev, conn=conn)
            auto_approve_unpromoted = (
                not ev["required"]
                and not requires_default_approval(conn, body.tool)
                and not (approver_row and approver_row.get("is_service"))
            )
            policy_id = ev["matched_policies"][0]["policy_id"] if ev["matched_policies"] else None
            stages_init = [] if auto_approve_unpromoted else new_stages(conn, ev["stages"])
            summary_doc = dict(body.summary)
            if auto_approve_unpromoted:
                summary_doc["auto_approved_unpromoted"] = True
            elif stages_init and "stages" not in summary_doc:
                summary_doc["stages"] = stages_init
                summary_doc["matched_policies"] = [p["name"] for p in ev["matched_policies"]]
            expire_pending_approvals(conn, space_id=task["space_id"])
            policy_ttl = int(ev.get("ttl_minutes") or 4320)
            eff_ttl = min(policy_ttl, body.ttl_minutes) if body.ttl_minutes else policy_ttl
            expires_at = datetime.now(UTC) + timedelta(minutes=eff_ttl)
            initial_status = "approved" if auto_approve_unpromoted else "pending"
            row = conn.execute(
                """
                insert into approval (approval_id, task_id, approver, tool, args_digest, summary, policy_id, stages, current_stage, expires_at, status, decided_at)
                values (%s, %s, %s, %s, %s, %s, %s, %s, 0, %s, %s, case when %s = 'approved' then now() else null end)
                on conflict (task_id, tool, args_digest) do update set summary = approval.summary
                returning *
                """,
                (
                    new_id("apr"),
                    body.task_id,
                    approver,
                    body.tool,
                    body.args_digest,
                    json.dumps(summary_doc),
                    policy_id,
                    json.dumps(stages_init),
                    expires_at,
                    initial_status,
                    initial_status,
                ),
            ).fetchone()
            row = ensure_approval_satisfies_stages(
                conn,
                row,
                required_stages=ev["stages"],
                policy_id=policy_id,
                summary_doc=summary_doc,
            )
            if row["status"] == "pending":
                nobody = nobody_for(conn, row, task=task)
                if nobody:
                    raise HTTPException(403, nobody)
            row = approval_requested(conn, row, task)
            if row["status"] == "pending":
                card = {k: v for k, v in summary_doc.items() if k != "body"}
                if row.get("stages"):
                    card["stages"] = row["stages"]
                if row.get("expires_at"):
                    card["expires_at"] = row["expires_at"].isoformat()
                post_card(
                    conn,
                    space=space,
                    task=task,
                    approval=row,
                    label_ids=label_ids,
                    card={"approval_id": row["approval_id"], "approver": approver, **card},
                )
        return row

    @router.get("/v1/approvals/{approval_id}")
    def get_approval(approval_id: str, viewer: str | None = None, _=AppCaller) -> dict:
        with db.tx() as conn:
            expire_pending_approvals(conn, approval_id=approval_id)
            row = conn.execute("select * from approval where approval_id = %s", (approval_id,)).fetchone()
            if not row:
                raise HTTPException(404, "unknown approval")
            if viewer:
                from session_svc.access.viewer_access.approvals import viewer_may_read_approval
                from session_svc.access.viewer_access.rooms import require_active_principal

                p = require_active_principal(conn, viewer)
                if not viewer_may_read_approval(conn, row, viewer, person=p):
                    raise HTTPException(403, "only an authorized approver may inspect this approval draft")
            return row

    @router.get("/v1/approvals/{approval_id}/send-check")
    def send_check(approval_id: str, args_digest: str, _=ServiceCaller) -> dict:
        """The outbound relay asks this right before it sends."""
        with db.tx() as conn:
            allowed, reason = may_send(conn, approval_id, args_digest)
        return {"allowed": allowed, "reason": reason}

    DataOrCoreCaller = require_caller_roles("data:conclave-data", "core:conclave-core")

    @router.post("/v1/approvals/{approval_id}/delivery")
    def not_delivered(approval_id: str, body: DeliveryIn, _=DataOrCoreCaller) -> dict:
        """The outbound relay reports an approved email that did not go out, or may not have. Told once per email."""
        from session_svc.notifications.notify import notify

        why = body.reason.replace("\x00", "").strip()[:500]
        with db.tx() as conn:
            a = conn.execute(
                """select a.*, t.space_id, t.epoch, t.thread_root_id, s.kind as space_kind, s.name as space_name
                   from approval a join task t using (task_id) join space s using (space_id)
                   where a.approval_id = %s""",
                (approval_id,),
            ).fetchone()
            if not a:
                raise HTTPException(404, "unknown approval")
            if a["status"] != "approved" or not a["tool"].startswith("actions."):
                raise HTTPException(409, "nothing was sent for this approval")
            try:
                with conn.transaction():
                    new = conn.execute(
                        """update approval set delivery_outbox_id = %s, delivery_status = %s, delivery_reason = %s,
                                  delivery_reported_at = now()
                           where approval_id = %s and delivery_outbox_id is null
                             and not exists (select 1 from approval where delivery_outbox_id = %s)
                           returning approval_id""",
                        (body.outbox_id, body.status, why, approval_id, body.outbox_id),
                    ).fetchone()
            except psycopg.errors.UniqueViolation:
                new = None
            if not new:
                return {"ok": True}
            text = {
                "failed": "The approved email was not sent.",
                "blocked": "The approved email was stopped before it was sent.",
                "unconfirmed": "The approved email may not have been sent. Check with the recipient before you send it again.",
            }[body.status]
            full = f"{text} {why}".strip()
            card = conn.execute(
                """select epoch, label_ids, thread_root_id from message
                   where kind = 'approval' and task_id = %s and body->>'approval_id' = %s order by created_at desc limit 1""",
                (a["task_id"], approval_id),
            ).fetchone() or {
                "epoch": a["epoch"],
                "thread_root_id": a["thread_root_id"],
                "label_ids": _context_label_set(conn, _task(conn, a["task_id"])),
            }
            conn.execute(
                """insert into message (message_id, space_id, epoch, author, kind, body, label_ids, thread_root_id)
                   values (%s, %s, %s, 'system', 'event', %s, %s, %s)""",
                (
                    new_id("msg"),
                    a["space_id"],
                    card["epoch"],
                    json.dumps({"text": full, "approval_id": approval_id}),
                    card["label_ids"],
                    card["thread_root_id"],
                ),
            )
            hub.publish_space_event(
                a["space_id"],
                "message",
                epoch=card["epoch"],
                thread_root_id=card["thread_root_id"],
                vis_epoch=card["epoch"],
                vis_labels=card["label_ids"],
                conn=conn,
            )
            room = "" if a["space_kind"] == "personal" else f" ({a['space_name']})"
            notify(
                conn,
                [a["approver"]],
                kind="approval.not_delivered",
                severity="alert",
                title=text.partition(".")[0] + room,
                body=full,
                link=f"/spaces/{a['space_id']}",
                space_id=a["space_id"],
                epoch=card["epoch"],
                label_ids=card["label_ids"],
                dedupe_key=f"undelivered:{body.outbox_id}",
                source={"approval_id": approval_id},
            )
        return {"ok": True}
