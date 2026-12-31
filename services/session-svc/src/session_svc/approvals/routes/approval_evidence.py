from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from conclave_policy import flow_allowed

from session_svc.approvals.policy_schemas import ToolGateCheckIn
from session_svc.approvals.stages import rewrite_stages_for_service_workflow
from session_svc.approvals.tool_approvals.modes import requires_default_approval
from session_svc.config.connector_ids import _BUILTIN_MCP_SERVERS


def _attachment_bytes(art, uri):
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
    return att_bytes


def _check_email_recipients(conn, label_ids, canon):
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


def _add_connector_evidence(body: ToolGateCheckIn, conn, server, wf, is_write_connector, ev):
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
    return ev


def _approval_summary(
    body: ToolGateCheckIn, canon, untrusted, email_attachments_meta: list[dict[str, Any]], ev, stages_init
) -> dict[str, Any]:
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
    return compact_summary


def _add_proposal_to_summary(server, canon, proposal, compact_summary: dict[str, Any]) -> None:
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
        compact_summary["args_preview"] = json.dumps(safe_preview, default=str, separators=(",", ":"))[:360]


def _read_labels_and_trust(conn, task, wf):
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
    return label_ids, untrusted, tier1_tainted


def _evidence_without_policy(space, wf, ev):
    ev = {
        **ev,
        "required": True,
        "stages": rewrite_stages_for_service_workflow(ev["stages"], space, wf, require_human_stage=True),
    }
    if not ev["matched_policies"]:
        ev["matched_policies"] = [
            {
                "policy_id": None,
                "name": f"Workflow write approval ({wf['name']})",
                "owner_tier": "platform",
            }
        ]
    return ev
