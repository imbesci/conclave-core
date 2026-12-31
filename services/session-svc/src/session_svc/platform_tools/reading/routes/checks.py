from __future__ import annotations

from typing import Literal

from conclave_db import Database
from conclave_labels import label_set_readable
from fastapi import APIRouter, HTTPException

from session_svc.documents.comments_api import comment_labels, load_comments
from session_svc.documents.comments_api import for_agent as comment_for_agent
from session_svc.files.room_files import AgentsOrCoreCaller, log_reads
from session_svc.platform_tools.reading.common import _call_edge, _require_task_tool
from session_svc.platform_tools.reading.schemas import (
    SignoffStatusIn,
    VerificationStatusIn,
    WorkbookCheckToolIn,
)
from session_svc.verification.checks.settings import current_check, text_digest
from session_svc.verification.checks.starting import check_message, message_run, message_text
from session_svc.verification.signoff.approvals import approvals_of
from session_svc.verification.signoff.eligibility import why_not_approve
from session_svc.verification.verification_api import answer_state


def add_checks_routes(router: APIRouter, db: Database) -> None:
    @router.get("/v1/tasks/{task_id}/comments")
    def list_comments_for_task(
        task_id: str,
        artifact_id: str = "",
        status: Literal["open", "all"] = "open",
        _=AgentsOrCoreCaller,
    ) -> dict:
        with db.tx() as conn:
            task, space, min_ep, permitted = _require_task_tool(conn, task_id, "comments.list")
            if artifact_id.strip():
                art = conn.execute(
                    """select series_id, label_ids from artifact
                       where artifact_id = %s and space_id = %s and deleted_at is null
                         and epoch >= %s and epoch <= %s and label_ids <@ %s::int[]""",
                    (artifact_id.strip(), space["space_id"], min_ep, task["epoch"], sorted(permitted)),
                ).fetchone()
                if not art:
                    raise HTTPException(404, "unknown artifact in this room")
                series_ids = [art["series_id"]]
            else:
                srows = conn.execute(
                    """select distinct series_id from artifact
                       where space_id = %s and deleted_at is null
                         and epoch >= %s and epoch <= %s and label_ids <@ %s::int[] limit 100""",
                    (space["space_id"], min_ep, task["epoch"], sorted(permitted)),
                ).fetchall()
                series_ids = [r["series_id"] for r in srows]
            if not series_ids:
                return {"comments": [], "count": 0}
            found = load_comments(
                conn,
                space["space_id"],
                series_ids,
                min_epoch=min_ep,
                readers=[permitted],
                open_only=(status == "open"),
            )
            labels = sorted(comment_labels(found))
            if found:
                log_reads(
                    conn,
                    task,
                    "comments",
                    [
                        (
                            "comments_list",
                            labels,
                            {"kind": "passage", "title": "Review comments", "untrusted": True},
                        )
                    ],
                )
            items = [
                {
                    **comment_for_agent(c),
                    "artifact_id": c["artifact_id"],
                    "status": c["status"],
                }
                for c in found
            ]
            return {"comments": items, "count": len(items), "label_ids": labels}

    @router.post("/v1/tasks/{task_id}/verification/status")
    def verification_status_for_task(task_id: str, body: VerificationStatusIn, _=AgentsOrCoreCaller) -> dict:
        with db.tx() as conn:
            task, space, min_ep, permitted = _require_task_tool(conn, task_id, "verification.status")
            msg = conn.execute(
                """select * from message
                   where message_id = %s and space_id = %s and kind = 'agent'
                     and epoch >= %s and epoch <= %s and label_ids <@ %s::int[]""",
                (body.message_id, space["space_id"], min_ep, task["epoch"], sorted(permitted)),
            ).fetchone()
            if not msg:
                raise HTTPException(404, "agent answer not found in this room")
            state = answer_state(conn, space, msg, task["requested_by"], permitted, full=True)
            chk = current_check(conn, "message", msg["message_id"])
            chk_lids = (
                [int(x) for x in (chk.get("label_ids") or [])]
                if chk and label_set_readable(chk.get("label_ids") or [], permitted)
                else []
            )
            labels = sorted({*(int(x) for x in (msg["label_ids"] or [])), *chk_lids})
            log_reads(
                conn,
                task,
                "verification",
                [(body.message_id, labels, {"kind": "passage", "title": "Verification status"})],
            )
            return {"message_id": body.message_id, **state, "label_ids": labels}

    @router.post("/v1/tasks/{task_id}/verification/check-answer")
    def check_answer_for_task(task_id: str, body: VerificationStatusIn, _=AgentsOrCoreCaller) -> dict:
        with db.tx() as conn:
            task, space, min_ep, permitted = _require_task_tool(conn, task_id, "verification.check_answer")
            msg = conn.execute(
                """select * from message
                   where message_id = %s and space_id = %s and kind = 'agent'
                     and epoch >= %s and epoch <= %s and label_ids <@ %s::int[]""",
                (body.message_id, space["space_id"], min_ep, task["epoch"], sorted(permitted)),
            ).fetchone()
            if not msg:
                raise HTTPException(404, "agent answer not found in this room")
            src_task = message_run(conn, msg)
            if not src_task:
                raise HTTPException(
                    409, "this answer's sources aren't in this room, so it can't be checked here"
                )
            check_message(conn, msg, src_task, requested_by=task["requested_by"], again=True)
            state = answer_state(conn, space, msg, task["requested_by"], permitted, full=True)
            chk = current_check(conn, "message", msg["message_id"])
            chk_lids = (
                [int(x) for x in (chk.get("label_ids") or [])]
                if chk and label_set_readable(chk.get("label_ids") or [], permitted)
                else []
            )
            labels = sorted({*(int(x) for x in (msg["label_ids"] or [])), *chk_lids})
            log_reads(
                conn,
                task,
                "verification",
                [(body.message_id, labels, {"kind": "passage", "title": "Verification check"})],
            )
        from session_svc.automation.jobs import wake_job

        wake_job("verify-run")
        return {"message_id": body.message_id, **state, "label_ids": labels}

    @router.post("/v1/tasks/{task_id}/verification/check-workbook")
    def check_workbook_for_task(task_id: str, body: WorkbookCheckToolIn, _=AgentsOrCoreCaller) -> dict:
        with db.tx() as conn:
            task, space, min_ep, permitted = _require_task_tool(conn, task_id, "verification.check_workbook")
            art = conn.execute(
                """select * from artifact
                   where artifact_id = %s and space_id = %s and deleted_at is null
                     and epoch >= %s and epoch <= %s and label_ids <@ %s::int[]""",
                (body.artifact_id, space["space_id"], min_ep, task["epoch"], sorted(permitted)),
            ).fetchone()
            if not art:
                raise HTTPException(404, "workbook artifact not found in this room")
            chk = current_check(conn, "workbook", body.artifact_id)
            labels = sorted(
                {
                    *(art["label_ids"] or []),
                    *(
                        (chk["label_ids"] or [])
                        if (chk and label_set_readable(chk["label_ids"], permitted))
                        else []
                    ),
                }
            )
            log_reads(
                conn,
                task,
                "verification",
                [(body.artifact_id, labels, {"kind": "artifact", "title": art["name"]})],
            )
            if chk and label_set_readable(chk["label_ids"], permitted):
                findings = chk["findings"] if isinstance(chk["findings"], dict) else {}
                return {
                    "artifact_id": body.artifact_id,
                    "name": art["name"],
                    "status": "done",
                    **findings,
                    "label_ids": labels,
                }
        edge_res = _call_edge(
            "POST",
            f"/internal/agent-ops/artifacts/{body.artifact_id}/workbook-check",
            payload={"viewer": task["requested_by"]},
        )
        if edge_res:
            return {"artifact_id": body.artifact_id, "name": art["name"], **edge_res, "label_ids": labels}
        return {
            "artifact_id": body.artifact_id,
            "name": art["name"],
            "status": "none",
            "findings": [],
            "note": "No cached workbook check exists yet; open the workbook in the room or ensure edge-api is reachable to run formula auditing.",
            "label_ids": labels,
        }

    @router.post("/v1/tasks/{task_id}/signoff/status")
    def signoff_status_for_task(task_id: str, body: SignoffStatusIn, _=AgentsOrCoreCaller) -> dict:
        with db.tx() as conn:
            task, space, min_ep, permitted = _require_task_tool(conn, task_id, "signoff.status")
            if body.subject_kind == "message":
                row = conn.execute(
                    """select * from message
                       where message_id = %s and space_id = %s and epoch >= %s and epoch <= %s and label_ids <@ %s::int[]""",
                    (body.subject_id, space["space_id"], min_ep, task["epoch"], sorted(permitted)),
                ).fetchone()
                if not row:
                    raise HTTPException(404, "message not found in this room")
                sha = text_digest(message_text(row))
            else:
                row = conn.execute(
                    """select * from artifact
                       where artifact_id = %s and space_id = %s and deleted_at is null
                         and epoch >= %s and epoch <= %s and label_ids <@ %s::int[]""",
                    (body.subject_id, space["space_id"], min_ep, task["epoch"], sorted(permitted)),
                ).fetchone()
                if not row:
                    raise HTTPException(404, "artifact not found in this room")
                sha = str(row.get("content_sha256") or "")
            approvals = approvals_of(
                conn, body.subject_kind, body.subject_id, sha, task["requested_by"], permitted, space=space
            )
            why = why_not_approve(
                conn, body.subject_kind, row, task["requested_by"], space=space, mine=permitted
            )
            labels = sorted(set(row.get("label_ids") or []))
            log_reads(
                conn,
                task,
                "signoff",
                [
                    (
                        f"{body.subject_kind}:{body.subject_id}",
                        labels,
                        {"kind": "passage", "title": "Signoff status"},
                    )
                ],
            )
            return {
                "subject_kind": body.subject_kind,
                "subject_id": body.subject_id,
                "approvals": approvals,
                "approval_count": len(approvals),
                "requester_can_approve": why is None,
                "why_not": why,
                "label_ids": labels,
            }
