from __future__ import annotations

import hashlib
import json
import re
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from conclave_contracts import server_of_tool
from conclave_db import Database
from conclave_labels import label_set_readable
from conclave_policy import flow_allowed
from conclave_service import EdgeOrCoreCaller, ServiceCaller, new_id
from fastapi import APIRouter, HTTPException

from session_svc.access.permissions import can
from session_svc.approvals.approval_cards import post_card
from session_svc.approvals.confirmations import (
    FOR_THE_PERSON,
    IN_ROOM,
    KEPT,
    RULE_ASKS_HERE,
    RULE_ASKS_MEMBER,
    RULE_ASKS_SOURCE,
    _both_rules,
    new_stages,
    person_first,
)
from session_svc.approvals.policy_matching import (
    _args_digest,
    call_digest,
    evaluate_approval_policies,
    expire_pending_approvals,
)
from session_svc.approvals.policy_schemas import SimulateApprovalIn, ToolGateCheckIn, _NobodyToApprove
from session_svc.approvals.stages import ensure_approval_satisfies_stages, rewrite_stages_for_service_workflow
from session_svc.approvals.tool_approvals.modes import requires_default_approval
from session_svc.approvals.who_decides import nobody_for
from session_svc.config.connector_ids import _BUILTIN_MCP_SERVERS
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

            from session_svc.spaces.membership.untrusted_reads import task_has_untrusted_reads

            reads = conn.execute(
                "select distinct label_id from read_log where root_task_id = %s order by label_id",
                (task["root_task_id"],),
            ).fetchall()
            label_ids = [r["label_id"] for r in reads]
            untrusted = task_has_untrusted_reads(conn, task["root_task_id"], exempt_history=True)
            tier1_tainted = bool(
                untrusted
                or task_has_untrusted_reads(conn, task["root_task_id"], exempt_history=False)
                or (wf and wf.get("untrusted_trigger"))
            )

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
                        if art.get("inline_content") is not None:
                            att_bytes = str(art["inline_content"]).encode()
                        elif uri.startswith("file://"):
                            p = Path(uri.removeprefix("file://"))
                            if not p.is_file():
                                raise ValueError("file not found")
                            att_bytes = p.read_bytes()
                        elif uri.startswith("s3://"):
                            import boto3

                            bkt, _, key = uri.removeprefix("s3://").partition("/")
                            if not bkt or not key:
                                raise ValueError("invalid s3 URI")
                            att_bytes = boto3.client("s3").get_object(Bucket=bkt, Key=key)["Body"].read()
                        else:
                            raise ValueError("attachment bytes unavailable")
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
                recipients = canon["to"]
                if not recipients:
                    return {"status": "declined", "reason": "no recipients"}
                known = {
                    r["principal_id"]
                    for r in conn.execute(
                        "select principal_id from principal where principal_id = any(%s)", (recipients,)
                    ).fetchall()
                }
                unknown = sorted(set(recipients) - known)
                if unknown:
                    return {"status": "declined", "reason": f"unknown recipients: {', '.join(unknown)}"}
                if not flow_allowed(conn, label_ids, recipients):
                    return {
                        "status": "declined",
                        "reason": "This work includes information that can't go to all of these recipients.",
                    }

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
                ev = {
                    **ev,
                    "required": True,
                    "stages": rewrite_stages_for_service_workflow(
                        ev["stages"], space, wf, require_human_stage=True
                    ),
                }
                if not ev["matched_policies"]:
                    ev["matched_policies"] = [
                        {
                            "policy_id": None,
                            "name": f"Workflow write approval ({wf['name']})",
                            "owner_tier": "platform",
                        }
                    ]
            else:
                if (
                    wf
                    and is_write_connector
                    and server == "actions"
                    and not ev["required"]
                    and requires_default_approval(conn, body.tool)
                ):
                    ev = {
                        **ev,
                        "required": True,
                        "stages": [{"role": "requester"}],
                        "matched_policies": [
                            {
                                "policy_id": None,
                                "name": f"Workflow outbound action approval ({wf['name']})",
                                "owner_tier": "platform",
                            }
                        ],
                    }
                ev = person_first(body.tool, ev, conn=conn)
                if not ev["required"]:
                    return {"status": "ok", "matched_policies": []}

            if server == "actions" or not body.call_id:
                digest = _args_digest(canon)
            else:
                digest = call_digest(canon, body.call_id)
            root = conn.execute(
                "select requested_by from task where task_id = %s", (task["root_task_id"],)
            ).fetchone()
            approver = root["requested_by"]
            stages_init = new_stages(conn, ev["stages"])
            _tool_actions = {
                "actions.email_send": "Send email",
                "actions.teams_send": "Send Teams message",
                "crm.create_note": "Save CRM client note",
                "docs.publish": "Publish document to library",
                "sandbox.export": "Export sandbox file",
                "sandbox.snapshot": "Snapshot sandbox workspace",
                "sandbox.office_create": "Create Office document",
                "sandbox.office_mutate": "Edit Office document",
                "sandbox.render_deliverable": "Generate Office deliverable",
                "sandbox.exec": "Run sandbox command",
                "sandbox.python": "Run Python analysis",
                "artifacts.create": "Create artifact",
                "artifacts.revise": "Revise artifact",
                "conclave.start_session": "Start a private session",
                "conclave.copy_to_room": "Copy to another room",
                "conclave.create_grid": "Set up a review grid",
                "conclave.post_to_room": "Post to another room",
                "conclave.save_draft": "Save a draft",
                "conclave.create_room": "Create a shared room",
                "conclave.invite_member": "Invite member to room",
                "conclave.fork_room": "Fork conversation into new room",
                "conclave.update_room": "Update room settings",
                "conclave.promote_item": "Promote pre-join item to room",
                "grids.add_columns": "Add questions to review grid",
                "grids.add_files": "Add files to review grid",
                "grids.rerun": "Re-run review grid cells",
                "grids.stop": "Stop active review grid",
                "monitors.update": "Update monitor configuration",
                "monitors.resume": "Resume paused monitor",
                "monitors.check_now": "Run immediate monitor check",
                "monitors.follow": "Update monitor alert subscription",
                "monitors.delete": "Delete monitor",
                "calculators.propose_promotion": "Propose calculator library promotion",
                "workflows.run": "Trigger autonomous workflow run",
                "memory.pin": "Pin note to room context",
                "memory.unpin": "Remove pinned room note",
                "comments.add": "Add review comment",
                "comments.resolve": "Resolve or reopen review comment",
                "reviews.apply_comments": "Apply review comments as tracked changes",
                "file_sources.import": "Import file from external source",
                "digest.mark": "Update Daily Digest item state",
                "notifications.manage": "Update notifications or mute settings",
                "admin.propose_feature_request": "Propose feature flag change",
                "compliance.propose_request": "Propose compliance exception or release",
            }
            human_action = _tool_actions.get(body.tool)
            if not human_action:
                leaf = body.tool.split(".", 1)[-1].replace("_", " ").strip().title()
                human_action = f'Run "{leaf}"' if leaf else f"Run {body.tool}"
            compact_summary: dict[str, Any] = {
                "action": human_action,
                "tool": body.tool,
                "matched_policies": [p["name"] for p in ev["matched_policies"]],
                "stages": stages_init,
                "integrity": "untrusted_data_read" if untrusted else "user_only",
            }
            if isinstance(canon.get("to"), list):
                compact_summary["to"] = canon["to"]
            if canon.get("subject"):
                compact_summary["subject"] = str(canon["subject"])[:200]
            if canon.get("path"):
                compact_summary["path"] = str(canon["path"])[:200]
            if canon.get("source"):
                compact_summary["source"] = str(canon["source"])[:200]
            if canon.get("output_path"):
                compact_summary["output_path"] = str(canon["output_path"])[:200]
            if canon.get("artifact_id"):
                compact_summary["artifact_id"] = str(canon["artifact_id"])[:120]
            if "export_artifact" in canon:
                compact_summary["export_artifact"] = bool(canon["export_artifact"])
            if canon.get("bytes") is not None:
                compact_summary["bytes"] = canon["bytes"]
            if canon.get("content_sha256"):
                compact_summary["content_sha256"] = str(canon["content_sha256"])[:80]
            if canon.get("body"):
                compact_summary["preview"] = str(canon["body"])[:280]
            if email_attachments_meta:
                compact_summary["attachments"] = email_attachments_meta
            if body.tool == "docs.publish":
                if canon.get("label_groups"):
                    compact_summary["audience"] = f"Groups: {', '.join(canon['label_groups'])}"
                elif canon.get("audience") == "firm_wide":
                    compact_summary["audience"] = "Firm-wide (all employees)"
            if (
                canon
                and not proposal
                and (
                    server not in _BUILTIN_MCP_SERVERS
                    or not any(
                        k in compact_summary
                        for k in ("to", "subject", "path", "source", "output_path", "artifact_id", "preview")
                    )
                )
            ):
                _secret_key_re = re.compile(
                    r"(?:token|secret|password|passwd|api[_-]?key|authorization|cookie|bearer)", re.IGNORECASE
                )
                safe_preview = {
                    str(k)[:48]: ("[redacted]" if _secret_key_re.search(str(k)) else v)
                    for k, v in list(canon.items())[:12]
                }
                compact_summary["args_preview"] = json.dumps(
                    safe_preview, default=str, separators=(",", ":")
                )[:360]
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
        assert res_out is not None
        return res_out
