from __future__ import annotations

import hashlib
from typing import Any

from conclave_contracts import server_of_tool
from conclave_db import Database
from conclave_labels import label_set_readable
from conclave_service import EdgeOrCoreCaller, ServiceCaller
from fastapi import APIRouter, HTTPException

from session_svc.access.permissions import can
from session_svc.approvals.confirmations import (
    FOR_THE_PERSON,
    IN_ROOM,
    RULE_ASKS_HERE,
    RULE_ASKS_MEMBER,
    RULE_ASKS_SOURCE,
    _both_rules,
    person_first,
)
from session_svc.approvals.policy_matching import evaluate_approval_policies
from session_svc.approvals.policy_schemas import SimulateApprovalIn, ToolGateCheckIn, _NobodyToApprove
from session_svc.approvals.routes.approval_evidence import (
    _add_connector_evidence,
    _attachment_bytes,
    _check_email_recipients,
    _evidence_without_policy,
    _read_labels_and_trust,
)
from session_svc.approvals.routes.approval_requests import (
    _announce_request,
    _recheck_attachments,
    _request_approval,
)
from session_svc.approvals.tool_approvals.modes import requires_default_approval
from session_svc.config.playbook_access import workflow_for_task
from session_svc.config.roles import _require_active
from session_svc.config.tool_arguments import canonical_tool_args
from session_svc.config.tool_policy import check_tool_policy_allowed, is_connector_write_tool


def add_tool_gate_routes(router: APIRouter, db: Database) -> None:
    @router.post("/v1/policies/simulate-approval")
    def simulate_approval(body: SimulateApprovalIn, _=EdgeOrCoreCaller) -> dict:
        """Dry-run simulator: test which declarative approval policies & stages fire for a given call."""
        with db.tx() as conn:
            _require_active(conn, body.actor)
            is_comp = can(conn, body.actor, "policies.compliance")
            is_plat = can(conn, body.actor, "policies.platform")
            space = conn.execute("select * from space where space_id = %s", (body.space_id,)).fetchone()
            if not space:
                raise HTTPException(404, "unknown space")
            label_ids = list(body.label_ids)
            hide_groups = False
            if not is_comp:
                hide_groups = True
                if is_plat:
                    if space["kind"] != "division":
                        raise HTTPException(404, "unknown space")
                else:
                    div_id = space.get("division_id")
                    if not div_id or not can(conn, body.actor, "policies.division", div_id):
                        raise HTTPException(404, "unknown space")
                ep = conn.execute(
                    "select permitted_label_ids from epoch where space_id = %s and epoch = %s",
                    (space["space_id"], space["current_epoch"]),
                ).fetchone()
                allowed_lids = set(ep["permitted_label_ids"]) if ep else set()
                label_ids = [lid for lid in label_ids if lid in allowed_lids]
            res = evaluate_approval_policies(
                conn,
                space=space,
                tool=body.tool,
                label_ids=label_ids,
                untrusted_data_read=body.untrusted_data_read,
                args=canonical_tool_args(body.tool, body.args),
            )
            res = person_first(body.tool, res, conn=conn)
            if hide_groups:
                res.pop("touched_groups", None)
            return res

    @router.post("/v1/tasks/check-tool-approval")
    def check_tool_approval(body: ToolGateCheckIn, _=ServiceCaller) -> dict:
        """Runtime gate called before executing an MCP tool.

        Enforces live kill-switches, recipient flow checks (for actions.*), declarative approval policies,
        and per-call / content-bound digests so approvals cannot be replayed across different arguments or calls.
        """
        try:
            return _gate(body)
        except _NobodyToApprove as exc:
            return {"status": "declined", "reason": str(exc)}

    def _gate(body: ToolGateCheckIn) -> dict:
        try:
            server = server_of_tool(body.tool)
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from exc
        res_out: dict | None = None
        with db.tx() as conn:
            task = conn.execute("select * from task where task_id = %s", (body.task_id,)).fetchone()
            if not task:
                raise HTTPException(404, "unknown task")
            if task["status"] != "running":
                raise HTTPException(409, f"task is {task['status']}")
            space = conn.execute("select * from space where space_id = %s", (task["space_id"],)).fetchone()
            canon = canonical_tool_args(body.tool, body.args)
            blocked_reason = check_tool_policy_allowed(
                conn, task, space, body.tool, args=canon, for_approval_gate=True
            )
            if blocked_reason:
                return {"status": "blocked", "reason": blocked_reason}
            requester = conn.execute(
                "select * from principal where principal_id = %s", (task["requested_by"],)
            ).fetchone()
            if body.tool in FOR_THE_PERSON:
                from session_svc.platform_tools.making.proposals import reason_of
                from session_svc.platform_tools.making.proposing import canonical, one_at_a_time, propose

                if not body.call_id:
                    raise HTTPException(400, "this tool needs a call_id")
                one_at_a_time(conn, task["root_task_id"])
                try:
                    canon = canonical(body.tool, body.args)
                    proposal = propose(conn, task, body.tool, canon, body.call_id)
                except HTTPException as exc:
                    return {"status": "declined", "reason": reason_of(exc)}
            else:
                proposal = None
            wf = workflow_for_task(conn, task)
            cc = conn.execute("select * from connector_config where server_id = %s", (server,)).fetchone()
            is_write_connector = is_connector_write_tool(cc, server, body.tool)

            label_ids, untrusted, tier1_tainted = _read_labels_and_trust(conn, task, wf)

            email_attachments_meta: list[dict[str, Any]] = []
            if (
                body.tool == "actions.email_send"
                and isinstance(canon.get("attachments"), list)
                and canon["attachments"]
            ):
                from conclave_contracts.attachment_text import Unreadable, attachment_texts

                from session_svc.documents.artifacts.content_scan import _scan_inline_dlp
                from session_svc.spaces.epochs import epoch_info

                ep_att = epoch_info(conn, space["space_id"], int(task["epoch"]))
                if not ep_att or ep_att.get("end_reason") == "revocation":
                    return {"status": "declined", "reason": "originating epoch is no longer active"}
                ep_permitted = set(ep_att.get("permitted_label_ids") or [])
                min_att_ep = 0
                if space["kind"] == "private":
                    mr = conn.execute(
                        "select coalesce(max(joined_epoch), 0) as m from space_member where space_id = %s",
                        (space["space_id"],),
                    ).fetchone()
                    min_att_ep = int(mr["m"]) if mr else 0
                for aid in canon["attachments"]:
                    art = conn.execute(
                        "select * from artifact where artifact_id = %s and space_id = %s and deleted_at is null",
                        (aid, space["space_id"]),
                    ).fetchone()
                    if not art or int(art["epoch"]) < min_att_ep or int(art["epoch"]) > int(task["epoch"]):
                        return {
                            "status": "declined",
                            "reason": f"attachment {aid} is not accessible in this room",
                        }
                    if art.get("classification_state", "ready") != "ready":
                        return {
                            "status": "declined",
                            "reason": f"attachment {aid} is not ready for outbound delivery",
                        }
                    if not label_set_readable(art.get("label_ids") or [], ep_permitted):
                        return {
                            "status": "declined",
                            "reason": f"attachment {aid} is outside this room's permitted scope",
                        }
                    uri = str(art.get("uri") or "").strip()
                    try:
                        att_bytes = _attachment_bytes(art, uri)
                    except Exception:
                        return {
                            "status": "declined",
                            "reason": f"attachment {aid} bytes are not available for outbound delivery",
                        }
                    att_name = str(art.get("title") or art.get("name") or aid)
                    try:
                        att_texts = attachment_texts(att_name, att_bytes)
                    except Unreadable as exc:
                        return {
                            "status": "declined",
                            "reason": f"{att_name} can't be checked for sensitive content, so it can't be sent: {exc}.",
                        }
                    stored = conn.execute(
                        "select heading, text from space_file_chunk where artifact_id = %s order by ord",
                        (art["artifact_id"],),
                    ).fetchall()
                    dlp_hit = _scan_inline_dlp(
                        conn, att_name, *att_texts, "\n".join(f"{c['heading']}\n{c['text']}" for c in stored)
                    )
                    if dlp_hit:
                        return {
                            "status": "declined",
                            "reason": f"attachment {att_name} blocked by DLP policy ({dlp_hit})",
                        }
                    label_ids = sorted({*label_ids, *(int(x) for x in (art.get("label_ids") or []))})
                    email_attachments_meta.append(
                        {
                            "artifact_id": str(art["artifact_id"]),
                            "name": att_name,
                            "size_bytes": len(att_bytes),
                            "sha256": hashlib.sha256(att_bytes).hexdigest(),
                        }
                    )

            if server == "actions" and isinstance(canon.get("to"), list):
                decided = _check_email_recipients(conn, label_ids, canon)
                if decided is not None:
                    return decided

            about = [*label_ids, *(proposal["content_labels"] if proposal else [])]
            ev = evaluate_approval_policies(
                conn,
                space=space,
                tool=body.tool,
                label_ids=about,
                untrusted_data_read=untrusted,
                args=canon,
            )
            target_id = proposal["plan"].get("space_id") if proposal else None
            for room_id in proposal["content_rooms"] if proposal else []:
                if room_id == space["space_id"]:
                    continue
                room = conn.execute("select * from space where space_id = %s", (room_id,)).fetchone()
                there = evaluate_approval_policies(
                    conn,
                    space=room,
                    tool=body.tool,
                    label_ids=about,
                    untrusted_data_read=untrusted,
                    args=canon,
                )
                if any(s["role"] in IN_ROOM for s in there["stages"]):
                    return {
                        "status": "declined",
                        "reason": RULE_ASKS_MEMBER if room_id == target_id else RULE_ASKS_SOURCE,
                    }
                ev = _both_rules(ev, there)
            if proposal and proposal["elsewhere"] and any(s["role"] in IN_ROOM for s in ev["stages"]):
                return {"status": "declined", "reason": RULE_ASKS_HERE}
            if requester.get("is_service"):
                tool_needs = requires_default_approval(conn, body.tool)
                if not wf:
                    if not ev["required"] and not tool_needs:
                        return {"status": "ok", "matched_policies": []}
                    return {
                        "status": "blocked",
                        "reason": "scheduled service runs cannot request interactive approvals",
                    }
                explicit_policy_matched = any(
                    p.get("policy_id") is not None or p.get("owner_tier") == "compliance"
                    for p in ev["matched_policies"]
                )
                auto_internal_ok = (
                    wf.get("write_policy") == "auto_internal"
                    and not tier1_tainted
                    and server != "actions"
                    and cc is not None
                    and cc.get("auth_type") == "broker_jwt"
                    and not explicit_policy_matched
                    and not tool_needs
                )
                if not is_write_connector and not ev["required"] and not tool_needs:
                    return {"status": "ok", "matched_policies": []}
                if is_write_connector and auto_internal_ok:
                    return {"status": "ok", "matched_policies": []}
                ev = _evidence_without_policy(space, wf, ev)
            else:
                ev = _add_connector_evidence(body, conn, server, wf, is_write_connector, ev)
                ev = person_first(body.tool, ev, conn=conn)
                if not ev["required"]:
                    return {"status": "ok", "matched_policies": []}

            approver, compact_summary, row = _request_approval(
                body, conn, server, task, canon, proposal, wf, untrusted, email_attachments_meta, ev
            )
            decided = _recheck_attachments(email_attachments_meta, row)
            if decided is not None:
                return decided
            res_out = _announce_request(
                conn, space, label_ids, task, proposal, ev, approver, compact_summary, row
            )
        assert res_out is not None
        return res_out
