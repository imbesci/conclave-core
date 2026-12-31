"""People signing work off ("Desk-approved") and saying when a citation is wrong. Both are kept and audited."""

from __future__ import annotations

from conclave_contracts import EvidenceRef
from conclave_db import Database
from conclave_labels import label_set_readable
from conclave_policy import viewer_permitted
from conclave_service import EdgeOrCoreCaller, new_id
from fastapi import APIRouter, HTTPException

from session_svc.access.viewer_access.messages import visible_message
from session_svc.notifications.notify import notify
from session_svc.verification.checks.settings import current_check
from session_svc.verification.signoff.approvals import approvals_of
from session_svc.verification.signoff.eligibility import (
    _subject,
    viewer_can_see_verification_sources,
    why_not_approve,
)
from session_svc.verification.signoff.reports import _evidence_in_check, reports_of
from session_svc.verification.signoff.schemas import CitationReportIn, DeskApprovalIn, Kind, WithdrawIn, clean


def build_signoff_router(db: Database) -> APIRouter:
    router = APIRouter()

    @router.get("/v1/desk-approvals")
    def list_desk_approvals(viewer: str, subject_kind: Kind, subject_id: str, _=EdgeOrCoreCaller) -> dict:
        with db.tx() as conn:
            row, space, mine, sha = _subject(conn, subject_kind, subject_id, viewer)
            why = why_not_approve(conn, subject_kind, row, viewer, space=space, mine=mine)
            return {
                "approvals": approvals_of(conn, subject_kind, subject_id, sha, viewer, mine, space=space),
                "can_approve": why is None,
                "why_not": why,
            }

    @router.post("/v1/desk-approvals", status_code=201)
    def desk_approve(body: DeskApprovalIn, _=EdgeOrCoreCaller) -> dict:
        note = clean(body.note)
        with db.tx() as conn:
            from session_svc.features.evaluation import is_feature_enabled

            row, space, mine, sha = _subject(conn, body.subject_kind, body.subject_id, body.principal_id)
            if not is_feature_enabled(conn, "desk_signoff", body.principal_id, space_id=space["space_id"]):
                raise HTTPException(403, "Feature 'desk_signoff' is disabled")
            if body.subject_kind == "artifact":
                conn.execute(
                    "select 1 from artifact where series_id = %s order by artifact_id for update",
                    (row["series_id"],),
                ).fetchall()
                still_live = conn.execute(
                    "select 1 from artifact where artifact_id = %s and deleted_at is null",
                    (body.subject_id,),
                ).fetchone()
                if not still_live:
                    raise HTTPException(404, "unknown artifact")
            why = why_not_approve(conn, body.subject_kind, row, body.principal_id, space=space, mine=mine)
            if why:
                raise HTTPException(403, why)
            conn.execute(
                """update desk_approval set withdrawn_at = now(), withdrawn_by = 'system', withdrawn_reason = 'changed'
                   where subject_kind = %s and subject_id = %s and withdrawn_at is null and content_sha256 <> %s""",
                (body.subject_kind, body.subject_id, sha),
            )
            from session_svc.access.viewer_access.threads import effective_thread_visibility
            from session_svc.governance.content_guard.checking import classify_and_check_room_content

            dsk_epoch, dsk_labels, _rid = (
                effective_thread_visibility(
                    conn, space, epoch=int(row["epoch"]), label_ids=row["label_ids"] or [], source_message=row
                )
                if body.subject_kind == "message"
                else (int(row["epoch"]), list(row["label_ids"] or []), None)
            )
            dsk_labels = classify_and_check_room_content(
                conn,
                space=space,
                actor=body.principal_id,
                texts=[note],
                existing_label_ids=dsk_labels,
                epoch=dsk_epoch,
                enforce_actor=True,
                enforce_epoch=True,
                enforce_epoch_on_existing=False,
            )
            conn.execute(
                """insert into desk_approval (desk_approval_id, subject_kind, subject_id, series_id, space_id, epoch,
                                              label_ids, content_sha256, approved_by, note)
                   values (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                   on conflict (subject_kind, subject_id, approved_by) where withdrawn_at is null do nothing""",
                (
                    new_id("dsk"),
                    body.subject_kind,
                    body.subject_id,
                    row.get("series_id"),
                    space["space_id"],
                    dsk_epoch,
                    dsk_labels,
                    sha,
                    body.principal_id,
                    note,
                ),
            )
            return {
                "approvals": approvals_of(
                    conn, body.subject_kind, body.subject_id, sha, body.principal_id, mine, space=space
                )
            }

    @router.post("/v1/desk-approvals/{desk_approval_id}/withdraw")
    def withdraw(desk_approval_id: str, body: WithdrawIn, _=EdgeOrCoreCaller) -> dict:
        with db.tx() as conn:
            row = conn.execute(
                "select * from desk_approval where desk_approval_id = %s for update", (desk_approval_id,)
            ).fetchone()
            if not row:
                raise HTTPException(404, "unknown approval")
            _subject(conn, row["subject_kind"], row["subject_id"], body.principal_id)
            if row["approved_by"] != body.principal_id:
                raise HTTPException(403, "only the person who approved this can take it back")
            conn.execute(
                """update desk_approval set withdrawn_at = now(), withdrawn_by = %s, withdrawn_reason = 'withdrawn'
                   where desk_approval_id = %s and withdrawn_at is null""",
                (body.principal_id, desk_approval_id),
            )
        return {"ok": True}

    @router.post("/v1/citation-reports", status_code=201)
    def report_citation(body: CitationReportIn, _=EdgeOrCoreCaller) -> dict:
        """Say that a citation in an answer is wrong. It is recorded against the run that made it."""
        reason = clean(body.reason)
        if len(reason) < 3:
            raise HTTPException(422, "say what is wrong with it")
        if body.claim_n is None and body.evidence is None:
            raise HTTPException(422, "say which citation is wrong")
        with db.tx() as conn:
            msg, space, mine = visible_message(conn, body.message_id, body.principal_id)
            if msg["kind"] != "agent":
                raise HTTPException(404, "unknown message")
            ev = body.evidence
            report_labels: set[int] = set(msg["label_ids"] or [])
            from session_svc.access.viewer_access.calculators import check_calculators_readable

            check = current_check(conn, "message", msg["message_id"])
            chk_ok = bool(
                check
                and label_set_readable(check["label_ids"], mine)
                and check_calculators_readable(conn, check["check_id"], body.principal_id)
            )
            task_row = (
                conn.execute("select epoch from task where task_id = %s", (msg["task_id"],)).fetchone()
                if msg.get("task_id")
                else None
            )
            can_see_sources = (
                viewer_can_see_verification_sources(conn, space, check, body.principal_id, task=task_row)
                if check is not None
                else None
            )
            if body.claim_n is not None:
                claim = (
                    chk_ok
                    and conn.execute(
                        "select evidence from content_claim where check_id = %s and n = %s",
                        (check["check_id"], body.claim_n),
                    ).fetchone()
                )
                if not claim:
                    raise HTTPException(404, "unknown claim")
                report_labels.update(check["label_ids"] or [])
                if ev is None and can_see_sources and claim["evidence"]:
                    ev = EvidenceRef(**claim["evidence"][0])
            elif ev is not None and chk_ok and _evidence_in_check(conn, check["check_id"], ev):
                report_labels.update(check["label_ids"] or [])
            from session_svc.access.viewer_access.threads import effective_thread_visibility
            from session_svc.governance.content_guard.checking import classify_and_check_room_content

            rpt_epoch, sorted_labels, _rid = effective_thread_visibility(
                conn, space, epoch=int(msg["epoch"]), label_ids=report_labels, source_message=msg
            )
            sorted_labels = classify_and_check_room_content(
                conn,
                space=space,
                actor=body.principal_id,
                texts=[reason],
                existing_label_ids=sorted_labels,
                epoch=rpt_epoch,
                enforce_actor=True,
                enforce_epoch=True,
                enforce_epoch_on_existing=False,
            )
            conn.execute(
                """insert into citation_report (report_id, message_id, task_id, space_id, epoch, label_ids, claim_n, server,
                                                object_ref, quote, reason, reported_by)
                   values (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)""",
                (
                    new_id("rpt"),
                    msg["message_id"],
                    msg["task_id"],
                    msg["space_id"],
                    rpt_epoch,
                    sorted_labels,
                    body.claim_n,
                    clean(ev.server) if ev else "",
                    clean(ev.object_ref) if ev else "",
                    clean(ev.quote) if ev else "",
                    reason,
                    body.principal_id,
                ),
            )
            asked = conn.execute(
                "select requested_by from task where task_id = %s", (msg["task_id"],)
            ).fetchone()
            if (
                asked
                and asked["requested_by"] != body.principal_id
                and label_set_readable(sorted_labels, viewer_permitted(conn, asked["requested_by"]))
                and (
                    body.claim_n is None
                    or check is None
                    or check_calculators_readable(conn, check["check_id"], asked["requested_by"])
                )
            ):
                notify(
                    conn,
                    [asked["requested_by"]],
                    kind="citation.reported",
                    title="A citation was reported as wrong",
                    safe_title="A citation was reported as wrong",
                    body=reason,
                    link=f"/spaces/{space['space_id']}/messages/{msg['message_id']}",
                    space_id=space["space_id"],
                    epoch=rpt_epoch,
                    label_ids=sorted_labels,
                    source={"message_id": msg["message_id"]},
                    group_key=f"citation:{msg['message_id']}",
                    group_title="{n} citations reported as wrong",
                )
            return {
                "reports": reports_of(
                    conn,
                    msg["message_id"],
                    mine,
                    viewer=body.principal_id,
                    space=space,
                    can_see_sources=can_see_sources,
                )
            }

    return router
