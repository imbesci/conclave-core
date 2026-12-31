"""People signing work off ("Desk-approved") and saying when a citation is wrong. Both are kept and audited."""

from __future__ import annotations

from typing import Literal

from conclave_contracts import EvidenceRef
from conclave_db import Database
from conclave_labels import label_set_readable
from conclave_policy import viewer_permitted
from conclave_service import EdgeOrCoreCaller, new_id
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from session_svc.access.viewer_access import visible_artifact, visible_message
from session_svc.notifications.notify import notify
from session_svc.verification.verification import current_check, message_text, text_digest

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


def _min_epoch(conn, space: dict, viewer: str) -> int:
    if space["kind"] != "private":
        return 0
    mem = conn.execute(
        "select joined_epoch from space_member where space_id = %s and principal_id = %s",
        (space["space_id"], viewer),
    ).fetchone()
    return int(mem["joined_epoch"]) if mem else 0


def why_not_approve(
    conn, kind: Kind, row: dict, viewer: str, *, space: dict, mine: set[int] | None = None
) -> str | None:
    """Why ``viewer`` can't sign this off, or ``None``. Nobody signs off their own work; asking an agent for something
    doesn't make it yours."""
    if space.get("closed_by") is not None:
        return "This room is closed."
    from session_svc.features.features import is_feature_enabled

    if not is_feature_enabled(conn, "desk_signoff", viewer, space_id=space["space_id"]):
        return "Desk approval sign-off is disabled by feature flag policy."
    if kind == "message":
        if row["kind"] != "agent":
            return "Only an agent's answer can be marked as desk-approved."
        if viewer in (row["author"], row["body"].get("edited_by")):
            return "You edited this answer, so someone else has to approve it."
        return None
    permitted = sorted(mine if mine is not None else viewer_permitted(conn, viewer))
    min_ep = _min_epoch(conn, space, viewer)
    newer = conn.execute(
        """select 1 from artifact
           where series_id = %s and space_id = %s and version > %s
             and deleted_at is null
             and epoch >= %s and label_ids <@ %s::int[]
           limit 1""",
        (row["series_id"], row["space_id"], row["version"], min_ep, permitted),
    ).fetchone()
    if newer:
        return "There is a newer version of this file."
    mine_edit = conn.execute(
        "select 1 from artifact where series_id = %s and version <= %s and uploaded_by = %s limit 1",
        (row["series_id"], row["version"], viewer),
    ).fetchone()
    return "You added or edited this file, so someone else has to approve it." if mine_edit else None


def viewer_can_see_verification_sources(
    conn, space: dict, check: dict | None, viewer: str, *, task: dict | None = None
) -> bool:
    """True only if ``viewer`` may see underlying source quotes/refs for ``check`` in ``space`` (R3-H3, R4-N2)."""
    if not check:
        return False
    if space["kind"] != "private":
        return True
    mem = conn.execute(
        "select joined_epoch from space_member where space_id = %s and principal_id = %s",
        (space["space_id"], viewer),
    ).fetchone()
    if not mem:
        return False
    min_ep = int(mem["joined_epoch"])
    if int(check["epoch"]) < min_ep:
        return False
    if task and int(task["epoch"]) < min_ep:
        return False
    if check.get("root_task_id"):
        rt = conn.execute("select epoch from task where task_id = %s", (check["root_task_id"],)).fetchone()
        if rt and int(rt["epoch"]) < min_ep:
            return False
    return True


def approvals_of(
    conn,
    kind: Kind,
    subject_id: str,
    sha: str,
    viewer: str,
    mine: set[int],
    *,
    space: dict | None = None,
) -> list[dict]:
    rows = conn.execute(
        """select d.desk_approval_id, d.approved_by, p.display_name as approved_by_name, d.note, d.created_at,
                  d.label_ids, d.epoch, d.space_id
           from desk_approval d join principal p on p.principal_id = d.approved_by
           where d.subject_kind = %s and d.subject_id = %s and d.withdrawn_at is null and d.content_sha256 = %s
           order by d.created_at limit 50""",
        (kind, subject_id, sha),
    ).fetchall()
    min_ep = 0
    sp = space
    if sp is None and rows:
        sp = conn.execute(
            "select space_id, kind from space where space_id = %s", (rows[0]["space_id"],)
        ).fetchone()
    if sp and sp["kind"] == "private":
        mem = conn.execute(
            "select joined_epoch from space_member where space_id = %s and principal_id = %s",
            (sp["space_id"], viewer),
        ).fetchone()
        if not mem:
            return []
        min_ep = int(mem["joined_epoch"])
    return [
        {
            **{k: v for k, v in r.items() if k not in ("label_ids", "epoch", "space_id")},
            "mine": r["approved_by"] == viewer,
        }
        for r in rows
        if label_set_readable(r["label_ids"], mine) and int(r["epoch"]) >= min_ep
    ]


def reports_of(
    conn,
    message_id: str,
    mine: set[int] | None = None,
    *,
    viewer: str | None = None,
    space: dict | None = None,
    can_see_sources: bool | None = None,
) -> list[dict]:
    """Reports on an answer that ``mine`` (and ``viewer``'s calculator/epoch scopes) may read (R4-N2, R5-1, R5-6)."""
    from session_svc.access.viewer_access import check_calculators_readable

    rows = conn.execute(
        """select r.report_id, r.claim_n, r.server, r.object_ref, r.quote, r.reason, r.reported_by,
                  p.display_name as reported_by_name, r.created_at, r.label_ids, r.space_id, r.task_id, r.epoch
           from citation_report r join principal p on p.principal_id = r.reported_by
           where r.message_id = %s order by r.created_at limit 100""",
        (message_id,),
    ).fetchall()
    if mine is None:
        return [
            {k: v for k, v in r.items() if k not in ("label_ids", "space_id", "task_id", "epoch")}
            for r in rows
        ]
    chk = current_check(conn, "message", message_id)
    chk_readable = chk is None or (
        label_set_readable(chk["label_ids"], mine)
        and (viewer is None or check_calculators_readable(conn, chk["check_id"], viewer))
    )
    sp = space
    m_row = None
    if viewer is not None:
        if sp is None:
            m_row = conn.execute(
                "select space_id, task_id from message where message_id = %s", (message_id,)
            ).fetchone()
            if m_row:
                sp = conn.execute(
                    "select space_id, kind from space where space_id = %s", (m_row["space_id"],)
                ).fetchone()
        else:
            m_row = conn.execute(
                "select task_id from message where message_id = %s", (message_id,)
            ).fetchone()
    min_ep = 0
    if viewer is not None and sp and sp["kind"] == "private":
        mem = conn.execute(
            "select joined_epoch from space_member where space_id = %s and principal_id = %s",
            (sp["space_id"], viewer),
        ).fetchone()
        if not mem:
            return []
        min_ep = int(mem["joined_epoch"])
    if can_see_sources is None and viewer is not None:
        t_row = (
            conn.execute("select epoch from task where task_id = %s", (m_row["task_id"],)).fetchone()
            if m_row and m_row.get("task_id")
            else None
        )
        if sp and sp["kind"] == "private":
            if chk is not None:
                can_see_sources = viewer_can_see_verification_sources(conn, sp, chk, viewer, task=t_row)
            else:
                can_see_sources = bool(not t_row or int(t_row["epoch"]) >= min_ep)
        else:
            can_see_sources = True
    hide_sources = can_see_sources is False
    out = []
    for r in rows:
        if not label_set_readable(r["label_ids"], mine):
            continue
        if int(r["epoch"]) < min_ep:
            continue
        if r["claim_n"] is not None and not chk_readable:
            continue
        item = {k: v for k, v in r.items() if k not in ("label_ids", "space_id", "task_id", "epoch")}
        if hide_sources:
            item["quote"] = ""
            item["server"] = ""
            item["object_ref"] = ""
        out.append(item)
    return out


def _evidence_in_check(conn, check_id: str, ev: EvidenceRef) -> bool:
    rows = conn.execute(
        "select evidence, calculations from content_claim where check_id = %s", (check_id,)
    ).fetchall()
    for r in rows:
        for item in r["evidence"] or []:
            if (
                isinstance(item, dict)
                and item.get("server") == ev.server
                and item.get("object_ref") == ev.object_ref
            ):
                return True
        for calc in r["calculations"] or []:
            if isinstance(calc, dict):
                for inp in calc.get("inputs") or []:
                    iev = inp.get("evidence") if isinstance(inp, dict) else None
                    if (
                        isinstance(iev, dict)
                        and iev.get("server") == ev.server
                        and iev.get("object_ref") == ev.object_ref
                    ):
                        return True
    return False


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
            from session_svc.features.features import is_feature_enabled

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
            from session_svc.access.viewer_access import effective_thread_visibility
            from session_svc.governance.content_guard import classify_and_check_room_content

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
            from session_svc.access.viewer_access import check_calculators_readable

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
            from session_svc.access.viewer_access import effective_thread_visibility
            from session_svc.governance.content_guard import classify_and_check_room_content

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
