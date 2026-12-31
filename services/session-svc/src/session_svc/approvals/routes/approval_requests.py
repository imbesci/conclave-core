from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from typing import Any

from conclave_service import new_id

from session_svc.approvals.approval_cards import post_card
from session_svc.approvals.confirmations import KEPT, new_stages
from session_svc.approvals.policy_matching import _args_digest, call_digest, expire_pending_approvals
from session_svc.approvals.policy_schemas import ToolGateCheckIn, _NobodyToApprove
from session_svc.approvals.routes.approval_evidence import _add_proposal_to_summary, _approval_summary
from session_svc.approvals.stages import ensure_approval_satisfies_stages
from session_svc.approvals.who_decides import nobody_for


def _request_approval(
    body: ToolGateCheckIn,
    conn,
    server,
    task,
    canon,
    proposal,
    wf,
    untrusted,
    email_attachments_meta: list[dict[str, Any]],
    ev,
):
    if server == "actions" or not body.call_id:
        digest = _args_digest(canon)
    else:
        digest = call_digest(canon, body.call_id)
    root = conn.execute(
        "select requested_by from task where task_id = %s", (task["root_task_id"],)
    ).fetchone()
    approver = root["requested_by"]
    stages_init = new_stages(conn, ev["stages"])
    compact_summary = _approval_summary(body, canon, untrusted, email_attachments_meta, ev, stages_init)
    _add_proposal_to_summary(server, canon, proposal, compact_summary)
    full_summary = {
        **compact_summary,
        "args": canon,
        **({"call_id": body.call_id} if body.call_id and server != "actions" else {}),
        **(proposal or {}),
    }
    if canon.get("body"):
        full_summary["body"] = str(canon["body"])

    policy_id = ev["matched_policies"][0]["policy_id"]
    expire_pending_approvals(conn, space_id=task["space_id"])
    ttl_min = int(ev.get("ttl_minutes") or 4320)
    if wf:
        ttl_min = min(ttl_min, 1440)
    expires_at = datetime.now(UTC) + timedelta(minutes=ttl_min)
    row = conn.execute(
        """
                insert into approval (approval_id, task_id, approver, tool, args_digest, summary, policy_id, stages, current_stage, expires_at)
                values (%s, %s, %s, %s, %s, %s, %s, %s, 0, %s)
                on conflict (task_id, tool, args_digest) do update set summary = approval.summary
                returning *
                """,
        (
            new_id("apr"),
            body.task_id,
            approver,
            body.tool,
            digest,
            json.dumps(full_summary, default=str),
            policy_id,
            json.dumps(stages_init),
            expires_at,
        ),
    ).fetchone()
    if proposal:
        full_summary |= {k: row["summary"][k] for k in KEPT if k in row["summary"]}
    row = ensure_approval_satisfies_stages(
        conn,
        row,
        required_stages=ev["stages"],
        policy_id=policy_id,
        summary_doc=full_summary,
    )
    if row["status"] == "pending":
        nobody = nobody_for(conn, row, task=task)
        if nobody:
            raise _NobodyToApprove(nobody)
    from session_svc.verification.send_gate.requesting import approval_requested

    row = approval_requested(conn, row, task)
    return approver, compact_summary, row


def _recheck_attachments(email_attachments_meta: list[dict[str, Any]], row):
    if row["status"] == "approved" and email_attachments_meta:
        existing_atts = {
            str(a.get("artifact_id")): str(a.get("sha256") or "")
            for a in ((row.get("summary") or {}).get("attachments") or [])
            if isinstance(a, dict)
        }
        for item in email_attachments_meta:
            if existing_atts.get(item["artifact_id"]) != item["sha256"]:
                return {
                    "status": "declined",
                    "approval_id": row["approval_id"],
                    "reason": f"attachment {item['artifact_id']} changed after approval",
                }


def _announce_request(
    conn, space, label_ids, task, proposal, ev, approver, compact_summary, row
) -> dict | None:
    if row["status"] == "pending":
        post_card(
            conn,
            space=space,
            task=task,
            approval=row,
            label_ids=label_ids,
            card={
                "approval_id": row["approval_id"],
                "approver": approver,
                **compact_summary,
                **({"confirm": row["summary"]["confirm"]} if proposal else {}),
                "stages": row["stages"],
                "expires_at": row["expires_at"].isoformat() if row.get("expires_at") else None,
            },
        )
        res_out = {
            "status": "approval_required",
            "approval_id": row["approval_id"],
            "approver": approver,
            "stages": row["stages"],
            "expires_at": row["expires_at"].isoformat() if row.get("expires_at") else None,
            "matched_policies": ev["matched_policies"],
        }
    else:
        res_out = {
            "status": "approved"
            if row["status"] == "approved"
            else ("expired" if row["status"] == "expired" else "declined"),
            "approval_id": row["approval_id"],
            "stages": row["stages"],
            "matched_policies": ev["matched_policies"],
        }
    return res_out
