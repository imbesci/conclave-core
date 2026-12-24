"""People signing work off ("Desk-approved") and saying when a citation is wrong. Both are kept and audited."""

from __future__ import annotations

from typing import Literal

from conclave_contracts import EvidenceRef
from conclave_db import Database
from conclave_labels import label_set_readable
from conclave_service import EdgeOrCoreCaller, new_id
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from .notify import notify
from .verification import current_check, message_text, text_digest
from .viewer_access import visible_artifact, visible_message

Kind = Literal["message", "artifact"]


def clean(text: str) -> str:
    if "\x00" in text:
        raise HTTPException(400, "text contains an invalid character")
    return text.strip()


class DeskApprovalIn(BaseModel):
    principal_id: str = Field(min_length=1, max_length=120)
    subject_kind: Kind
    subject_id: str = Field(min_length=1, max_length=120)
    note: str = Field(default="", max_length=500)


class WithdrawIn(BaseModel):
    principal_id: str = Field(min_length=1, max_length=120)


class CitationReportIn(BaseModel):
    principal_id: str = Field(min_length=1, max_length=120)
    message_id: str = Field(min_length=1, max_length=120)
    reason: str = Field(min_length=3, max_length=1000)
    claim_n: int | None = Field(default=None, ge=1, le=1000)
    evidence: EvidenceRef | None = None


def _subject(conn, kind: Kind, subject_id: str, viewer: str) -> tuple[dict, dict, set[int], str]:
    if kind == "message":
        row, space, mine = visible_message(conn, subject_id, viewer)
        return row, space, mine, text_digest(message_text(row))
    row, space, mine = visible_artifact(conn, subject_id, viewer)
    return row, space, mine, str(row.get("content_sha256") or "")


def why_not_approve(conn, kind: Kind, row: dict, viewer: str) -> str | None:
    """Why ``viewer`` can't sign this off, or ``None``. Nobody signs off their own work; asking an agent for something
    doesn't make it yours."""
    if kind == "message":
        if row["kind"] != "agent":
            return "Only an agent's answer can be marked as desk-approved."
        if viewer in (row["author"], row["body"].get("edited_by")):
            return "You edited this answer, so someone else has to approve it."
        return None
    newer = conn.execute(
        "select 1 from artifact where series_id = %s and version > %s limit 1", (row["series_id"], row["version"])
    ).fetchone()
    if newer:
        return "There is a newer version of this file."
    mine = conn.execute(
        "select 1 from artifact where series_id = %s and version <= %s and uploaded_by = %s limit 1",
        (row["series_id"], row["version"], viewer),
    ).fetchone()
    return "You added or edited this file, so someone else has to approve it." if mine else None


def approvals_of(conn, kind: Kind, subject_id: str, sha: str, viewer: str, mine: set[int]) -> list[dict]:
    rows = conn.execute(
        """select d.desk_approval_id, d.approved_by, p.display_name as approved_by_name, d.note, d.created_at, d.label_ids
           from desk_approval d join principal p on p.principal_id = d.approved_by
           where d.subject_kind = %s and d.subject_id = %s and d.withdrawn_at is null and d.content_sha256 = %s
           order by d.created_at limit 50""",
        (kind, subject_id, sha),
    ).fetchall()
    return [
        {**{k: v for k, v in r.items() if k != "label_ids"}, "mine": r["approved_by"] == viewer}
        for r in rows
        if label_set_readable(r["label_ids"], mine)
    ]


def reports_of(conn, message_id: str) -> list[dict]:
    """Reports on an answer. They carry the answer's own labels, so whoever may see it may see these."""
    return conn.execute(
        """select r.report_id, r.claim_n, r.server, r.object_ref, r.quote, r.reason, r.reported_by,
                  p.display_name as reported_by_name, r.created_at
           from citation_report r join principal p on p.principal_id = r.reported_by
           where r.message_id = %s order by r.created_at limit 100""",
        (message_id,),
    ).fetchall()


def build_signoff_router(db: Database) -> APIRouter:
    router = APIRouter()

    @router.get("/v1/desk-approvals")
    def list_desk_approvals(viewer: str, subject_kind: Kind, subject_id: str, _=EdgeOrCoreCaller) -> dict:
        with db.tx() as conn:
            row, _space, mine, sha = _subject(conn, subject_kind, subject_id, viewer)
            why = why_not_approve(conn, subject_kind, row, viewer)
            return {
                "approvals": approvals_of(conn, subject_kind, subject_id, sha, viewer, mine),
                "can_approve": why is None,
                "why_not": why,
            }

    @router.post("/v1/desk-approvals", status_code=201)
    def desk_approve(body: DeskApprovalIn, _=EdgeOrCoreCaller) -> dict:
        note = clean(body.note)
        with db.tx() as conn:
            row, space, mine, sha = _subject(conn, body.subject_kind, body.subject_id, body.principal_id)
            if body.subject_kind == "artifact":
                # Hold the series so a new version can't arrive between the check and the approval.
                conn.execute("select 1 from artifact where series_id = %s for update", (row["series_id"],)).fetchall()
            why = why_not_approve(conn, body.subject_kind, row, body.principal_id)
            if why:
                raise HTTPException(403, why)
            conn.execute(
                """update desk_approval set withdrawn_at = now(), withdrawn_by = 'system', withdrawn_reason = 'changed'
                   where subject_kind = %s and subject_id = %s and withdrawn_at is null and content_sha256 <> %s""",
                (body.subject_kind, body.subject_id, sha),
            )
            conn.execute(
                """insert into desk_approval (desk_approval_id, subject_kind, subject_id, series_id, space_id, epoch,
                                              label_ids, content_sha256, approved_by, note)
                   values (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                   on conflict (subject_kind, subject_id, approved_by) where withdrawn_at is null do nothing""",
                (
                    new_id("dsk"), body.subject_kind, body.subject_id, row.get("series_id"), space["space_id"], row["epoch"],
                    row["label_ids"] or [], sha, body.principal_id, note,
                ),
            )  # fmt: skip
            return {"approvals": approvals_of(conn, body.subject_kind, body.subject_id, sha, body.principal_id, mine)}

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
            if body.claim_n is not None:
                check = current_check(conn, "message", msg["message_id"])
                claim = check and label_set_readable(check["label_ids"], mine) and conn.execute(
                    "select evidence from content_claim where check_id = %s and n = %s", (check["check_id"], body.claim_n)
                ).fetchone()
                if not claim:
                    raise HTTPException(404, "unknown claim")
                if ev is None and claim["evidence"]:
                    ev = EvidenceRef(**claim["evidence"][0])
            conn.execute(
                """insert into citation_report (report_id, message_id, task_id, space_id, epoch, label_ids, claim_n, server,
                                                object_ref, quote, reason, reported_by)
                   values (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)""",
                (
                    new_id("rpt"), msg["message_id"], msg["task_id"], msg["space_id"], msg["epoch"], msg["label_ids"] or [],
                    body.claim_n, clean(ev.server) if ev else "", clean(ev.object_ref) if ev else "",
                    clean(ev.quote) if ev else "", reason, body.principal_id,
                ),
            )  # fmt: skip
            asked = conn.execute("select requested_by from task where task_id = %s", (msg["task_id"],)).fetchone()
            if asked and asked["requested_by"] != body.principal_id:
                notify(
                    conn, [asked["requested_by"]], kind="citation.reported", title="A citation was reported as wrong",
                    safe_title="A citation was reported as wrong",
                    body=reason, link=f"/spaces/{space['space_id']}/messages/{msg['message_id']}",
                    space_id=space["space_id"], epoch=msg["epoch"], label_ids=msg["label_ids"] or [],
                    source={"message_id": msg["message_id"]},
                    group_key=f"citation:{msg['message_id']}",
                    group_title="{n} citations reported as wrong",
                )
            return {"reports": reports_of(conn, msg["message_id"])}

    return router
