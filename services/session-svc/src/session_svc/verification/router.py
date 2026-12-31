"""Verified answers: check each claim in an answer against the passage behind it; settings, workbook checks, quality."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from typing import Literal

from conclave_db import Database
from conclave_labels import label_set_readable
from conclave_service import EdgeOrCoreCaller, new_id
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from session_svc.access.permissions import can, require_permission
from session_svc.access.viewer_access.calculators import check_calculators_readable
from session_svc.access.viewer_access.messages import visible_artifact, visible_message
from session_svc.access.viewer_access.rooms import room_scope
from session_svc.access.viewer_access.threads import hidden_thread_roots
from session_svc.agents.model_quality import PERIODS, model_quality
from session_svc.claims.model import PASSING
from session_svc.claims.splitting import split_claims
from session_svc.verification.checks.settings import (
    current_check,
    has_failed_batches,
    room_modes,
    text_digest,
)
from session_svc.verification.checks.starting import (
    answers_checked,
    check_message,
    message_run,
    message_text,
    wants_check,
)
from session_svc.verification.checks.summaries import check_summary, claims_of
from session_svc.verification.send_gate.viewing import accept_claim, check_again, gate_view
from session_svc.verification.signoff.approvals import approvals_of
from session_svc.verification.signoff.eligibility import viewer_can_see_verification_sources, why_not_approve
from session_svc.verification.signoff.reports import reports_of
from session_svc.verification.signoff.router import build_signoff_router
from session_svc.verification.signoff.schemas import clean

Gated = Literal["approval", "release"]


class PersonIn(BaseModel):
    principal_id: str = Field(min_length=1, max_length=120)


class SettingIn(PersonIn):
    mode: Literal["off", "on", "required"]


class AcceptIn(PersonIn):
    n: int = Field(ge=1, le=1000)
    reason: str = Field(min_length=3, max_length=1000)


class WorkbookFinding(BaseModel):
    kind: str = Field(min_length=1, max_length=40, pattern=r"^[a-z_]+$")
    severity: Literal["high", "medium", "low"]
    sheet: str = Field(max_length=200)
    cell: str = Field(default="", max_length=60)
    message: str = Field(min_length=1, max_length=500)


class WorkbookCheckIn(PersonIn):
    findings: list[WorkbookFinding] = Field(max_length=300)
    formulas: int = Field(ge=0, le=10_000_000)
    sheets: int = Field(ge=0, le=10_000)
    truncated: bool = False
    content_sha256: str = Field(min_length=8, max_length=100)


def may_change_setting(conn, space: dict, viewer: str) -> bool:
    """The person who made the room, or an admin of the division it belongs to."""
    if space["kind"] == "division":
        return bool(space["division_id"]) and can(conn, viewer, "policies.division", space["division_id"])
    return space["created_by"] == viewer


def answer_states(conn, space_id: str, message_ids: list[str], viewer: str) -> dict[str, dict]:
    """Check, sign-off and reports for each of these answers that ``viewer`` may see. Others are left out."""
    space, min_epoch, mine = room_scope(conn, space_id, viewer)
    out: dict[str, dict] = {}
    shown = answers_checked(conn, space_id, viewer)
    rows = conn.execute(
        """select * from message where message_id = any(%s) and space_id = %s and kind = 'agent' and epoch >= %s""",
        (message_ids, space_id, min_epoch),
    ).fetchall()
    hidden = hidden_thread_roots(conn, space, min_epoch, mine, (m.get("thread_root_id") for m in rows))
    for msg in rows:
        if label_set_readable(msg["label_ids"], mine) and (
            not msg.get("thread_root_id") or msg["thread_root_id"] not in hidden
        ):
            out[msg["message_id"]] = answer_state(conn, space, msg, viewer, mine, shown=shown)
    return out


def _unshown_state(
    conn, space: dict, msg: dict, viewer: str, mine: set[int], full: bool, signoff_on, sha
) -> dict:
    state: dict = {
        "status": "none",
        "total": 0,
        "passed": 0,
        "pending": 0,
        "error": None,
        "finished_at": None,
        "can_check": False,
        "flagged": [],
        "spans": [],
        "approvals": (
            approvals_of(conn, "message", msg["message_id"], sha, viewer, mine, space=space)
            if signoff_on
            else []
        ),
        "can_approve": (
            why_not_approve(conn, "message", msg, viewer, space=space, mine=mine) is None
            if signoff_on
            else False
        ),
        "reports": [],
    }
    if full:
        state["claims"] = []
    return state


def _add_marked_spans(state: dict, claims) -> None:
    state["spans"] = [
        {
            "n": c["n"],
            "start": c["start"],
            "end": c["end"],
            "verdict": c["verdict"],
            "method": c["method"],
            "passes": bool(c["passes"]),
            "waiting": bool(c["waiting"]),
            "has_calc": bool(c["calculations"]),
            "source_count": len(c["evidence"] or []),
            "text": c["text"],
        }
        for c in claims
        if state["status"] in ("done", "checking") and c["end"] > c["start"]
    ]


def answer_state(
    conn,
    space: dict,
    msg: dict,
    viewer: str,
    mine: set[int],
    *,
    full: bool = False,
    shown: bool | None = None,
) -> dict:
    """``shown`` is whether claim checks are on here for the viewer. Off, an answer looks like one nobody has checked, and
    only its approvals and reports are left."""
    from session_svc.features.evaluation import is_feature_enabled

    verif_on = is_feature_enabled(conn, "verification", viewer, space_id=space["space_id"])
    signoff_on = is_feature_enabled(conn, "desk_signoff", viewer, space_id=space["space_id"])
    if shown is None:
        shown = answers_checked(conn, space["space_id"], viewer) if verif_on else False
    text = message_text(msg)
    sha = text_digest(text)
    if not verif_on:
        return _unshown_state(conn, space, msg, viewer, mine, full, signoff_on, sha)
    check = current_check(conn, "message", msg["message_id"])
    if not shown:
        check, hidden = None, True
    elif check and (
        not label_set_readable(check["label_ids"], mine)
        or not check_calculators_readable(conn, check["check_id"], viewer)
    ):
        check, hidden = None, True
    else:
        hidden = False
    state = check_summary(check, sha)
    task = message_run(conn, msg)
    checkable = False
    can_retry_partial = bool(
        check and state["status"] == "done" and has_failed_batches(conn, check["check_id"])
    )
    if (state["status"] in ("none", "stale", "failed") or can_retry_partial) and task and not hidden:
        checkable = bool(split_claims(text))
        young = msg["created_at"] > datetime.now(UTC) - timedelta(minutes=2)
        if state["status"] == "none" and checkable and young and wants_check(conn, task):
            state["status"], checkable = "queued", False
    state["can_check"] = checkable and space["archived_at"] is None
    can_see_sources = viewer_can_see_verification_sources(conn, space, check, viewer, task=task)
    claims = (
        claims_of(conn, check["check_id"], with_sources=can_see_sources)
        if check and state["status"] in ("done", "failed", "checking")
        else []
    )
    if state["status"] == "checking":
        state["total"] = len(claims)
        state["passed"] = sum(1 for c in claims if c["passes"])
        state["pending"] = sum(1 for c in claims if c["waiting"])
    else:
        state["pending"] = 0
    if full:
        state["claims"] = claims
    state["flagged"] = [
        {"n": c["n"], "start": c["start"], "end": c["end"], "verdict": c["verdict"], "text": c["text"]}
        for c in claims
        if state["status"] == "done" and c["verdict"] not in PASSING
    ]
    _add_marked_spans(state, claims)
    state["approvals"] = (
        approvals_of(conn, "message", msg["message_id"], sha, viewer, mine, space=space) if signoff_on else []
    )
    state["can_approve"] = (
        why_not_approve(conn, "message", msg, viewer, space=space, mine=mine) is None if signoff_on else False
    )
    state["reports"] = reports_of(
        conn,
        msg["message_id"],
        mine,
        viewer=viewer,
        space=space,
        can_see_sources=can_see_sources if check else None,
    )
    return state


def _workbook(check: dict | None) -> dict:
    if not check:
        return {"status": "none", "findings": []}
    body = check["findings"] if isinstance(check["findings"], dict) else {}
    return {"status": "done", "finished_at": check["finished_at"], "findings": [], **body}


def _check_answer(message_id: str, body: PersonIn, db: Database) -> dict:
    with db.tx() as conn:
        msg, space, mine = visible_message(conn, message_id, body.principal_id)
        from session_svc.features.evaluation import is_feature_enabled

        if not is_feature_enabled(conn, "verification", body.principal_id, space_id=space["space_id"]):
            raise HTTPException(403, "Answer verification is disabled by feature flag policy.")
        if space["archived_at"] is not None:
            raise HTTPException(409, "this session is archived")
        if not answers_checked(conn, space["space_id"], body.principal_id):
            raise HTTPException(409, "checking answers is turned off")
        task = message_run(conn, msg)
        if not task:
            raise HTTPException(409, "this answer's sources aren't in this room, so it can't be checked here")
        cur = current_check(conn, "message", message_id)
        can_retry = bool(
            cur
            and (
                cur["status"] == "failed"
                or (cur["status"] == "done" and has_failed_batches(conn, cur["check_id"]))
            )
        )
        check_message(conn, msg, task, requested_by=body.principal_id, again=can_retry)
        out_state = answer_state(conn, space, msg, body.principal_id, mine, full=True)
    from session_svc.automation.jobs import wake_job

    wake_job("verify-run")
    return out_state


def _set_setting(space_id: str, body: SettingIn, db: Database) -> dict:
    with db.tx() as conn:
        space, _, _ = room_scope(conn, space_id, body.principal_id)
        from session_svc.features.evaluation import is_feature_enabled

        if not is_feature_enabled(conn, "verification", body.principal_id, space_id=space_id):
            raise HTTPException(403, "Answer verification is disabled by feature flag policy.")
        if not may_change_setting(conn, space, body.principal_id):
            raise HTTPException(403, "only the room's owner or its division's admin can change this")
        conn.execute(
            """update space set verification_mode = %s, verification_changed_by = %s, verification_changed_at = now()
                   where space_id = %s and verification_mode <> %s""",
            (body.mode, body.principal_id, space_id, body.mode),
        )
        return {**room_modes(conn, space_id), "can_change": True}


def _get_workbook_check(artifact_id: str, viewer: str, db: Database) -> dict:
    with db.tx() as conn:
        art, _space, mine = visible_artifact(conn, artifact_id, viewer)
        from session_svc.features.evaluation import is_feature_enabled

        if not is_feature_enabled(conn, "verification", viewer, space_id=art["space_id"]):
            raise HTTPException(403, "Answer verification is disabled by feature flag policy.")
        chk = current_check(conn, "workbook", artifact_id)
        if chk and not label_set_readable(chk["label_ids"], mine):
            chk = None
        return _workbook(chk)


def _save_workbook_check(artifact_id: str, body: WorkbookCheckIn, db: Database) -> dict:
    found = {
        "findings": [f.model_dump() for f in body.findings],
        "formulas": body.formulas,
        "sheets": body.sheets,
        "truncated": body.truncated,
    }
    raw = json.dumps(found)
    if "\\u0000" in raw:
        raise HTTPException(400, "text contains an invalid character")
    with db.tx() as conn:
        art, _, _ = visible_artifact(conn, artifact_id, body.principal_id)
        from session_svc.features.evaluation import is_feature_enabled

        if not is_feature_enabled(conn, "verification", body.principal_id, space_id=art["space_id"]):
            raise HTTPException(403, "Answer verification is disabled by feature flag policy.")
        conn.execute(
            "update content_check set current = false where subject_kind = 'workbook' and subject_id = %s and current",
            (artifact_id,),
        )
        row = conn.execute(
            """insert into content_check (check_id, subject_kind, subject_id, space_id, epoch, label_ids, content_sha256,
                                              requested_by, status, findings, claims_total, finished_at)
                   values (%s, 'workbook', %s, %s, %s, %s, %s, %s, 'done', %s, %s, now())
                   on conflict (subject_kind, subject_id) where current do nothing returning *""",
            (
                new_id("chk"),
                artifact_id,
                art["space_id"],
                art["epoch"],
                art["label_ids"] or [],
                body.content_sha256,
                body.principal_id,
                raw,
                len(body.findings),
            ),
        ).fetchone()
        return _workbook(row or current_check(conn, "workbook", artifact_id))


def _quality(viewer: str, days: int, db: Database) -> dict:
    if days not in PERIODS:
        raise HTTPException(400, f"choose one of {', '.join(map(str, PERIODS))} days")
    with db.tx() as conn:
        require_permission(conn, viewer, "models.manage")
        from session_svc.features.evaluation import is_feature_enabled

        if not is_feature_enabled(conn, "verification", viewer):
            raise HTTPException(403, "Answer verification is disabled by feature flag policy.")
        return model_quality(conn, days)


def build_verification_router(db: Database) -> APIRouter:
    router = APIRouter()
    router.include_router(build_signoff_router(db))

    @router.get("/v1/spaces/{space_id}/verification")
    def states(space_id: str, viewer: str, message_ids: str, _=EdgeOrCoreCaller) -> dict:
        ids = list(dict.fromkeys(i for i in message_ids.split(",") if i))
        if len(ids) > 100 or any(len(i) > 120 or "\x00" in i for i in ids):
            raise HTTPException(400, "ask for at most 100 answers at a time")
        with db.tx() as conn:
            return {"messages": answer_states(conn, space_id, ids, viewer)}

    @router.get("/v1/messages/{message_id}/verification")
    def answer(message_id: str, viewer: str, _=EdgeOrCoreCaller) -> dict:
        with db.tx() as conn:
            msg, space, mine = visible_message(conn, message_id, viewer)
            return answer_state(conn, space, msg, viewer, mine, full=True)

    @router.post("/v1/messages/{message_id}/verification", status_code=202)
    def check_answer(message_id: str, body: PersonIn, _=EdgeOrCoreCaller) -> dict:
        """Check this answer now, or again after it changed or a check failed. Asking twice starts one check."""
        return _check_answer(message_id, body, db)

    @router.get("/v1/spaces/{space_id}/verification-setting")
    def get_setting(space_id: str, viewer: str, _=EdgeOrCoreCaller) -> dict:
        with db.tx() as conn:
            space, _, _ = room_scope(conn, space_id, viewer)
            return {**room_modes(conn, space_id), "can_change": may_change_setting(conn, space, viewer)}

    @router.put("/v1/spaces/{space_id}/verification-setting")
    def set_setting(space_id: str, body: SettingIn, _=EdgeOrCoreCaller) -> dict:
        return _set_setting(space_id, body, db)

    @router.get("/v1/send-checks/{kind}/{subject_id}")
    def send_check_view(kind: Gated, subject_id: str, viewer: str, _=EdgeOrCoreCaller) -> dict:
        with db.tx() as conn:
            return gate_view(conn, kind, subject_id, viewer)

    @router.post("/v1/send-checks/{kind}/{subject_id}/accept")
    def accept(kind: Gated, subject_id: str, body: AcceptIn, _=EdgeOrCoreCaller) -> dict:
        reason = clean(body.reason)
        if len(reason) < 3:
            raise HTTPException(422, "give a reason")
        with db.tx() as conn:
            return accept_claim(conn, kind, subject_id, body.principal_id, body.n, reason)

    @router.post("/v1/send-checks/{kind}/{subject_id}/retry", status_code=202)
    def retry(kind: Gated, subject_id: str, body: PersonIn, _=EdgeOrCoreCaller) -> dict:
        with db.tx() as conn:
            return check_again(conn, kind, subject_id, body.principal_id)

    @router.get("/v1/artifacts/{artifact_id}/workbook-check")
    def get_workbook_check(artifact_id: str, viewer: str, _=EdgeOrCoreCaller) -> dict:
        return _get_workbook_check(artifact_id, viewer, db)

    @router.post("/v1/artifacts/{artifact_id}/workbook-check", status_code=201)
    def save_workbook_check(artifact_id: str, body: WorkbookCheckIn, _=EdgeOrCoreCaller) -> dict:
        """The edge read the workbook and says what it found. A file version never changes, so neither does its check."""
        return _save_workbook_check(artifact_id, body, db)

    @router.get("/v1/model-quality")
    def quality(viewer: str, days: int = 30, _=EdgeOrCoreCaller) -> dict:
        return _quality(viewer, days, db)

    return router
