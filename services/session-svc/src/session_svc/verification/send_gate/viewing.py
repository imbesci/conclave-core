from __future__ import annotations

from conclave_labels import label_set_readable
from conclave_policy import viewer_permitted
from fastapi import HTTPException

from session_svc.access.permissions import can
from session_svc.claims.model import PASSING
from session_svc.governance.compliance.wall_crossings import expire_wall_crossings
from session_svc.verification.checks.settings import current_check, text_digest
from session_svc.verification.checks.summaries import check_summary, claims_of
from session_svc.verification.send_gate.content import _outgoing, leaves_firm
from session_svc.verification.send_gate.enforcement import _problem
from session_svc.verification.send_gate.provenance import _release_required, check_release
from session_svc.verification.send_gate.requesting import _required, check_approval


def _can_open_sources(conn, check: dict, viewer: str) -> bool:
    """True only if ``viewer`` could open the check's sources in its room themselves (member, epoch, and labels)."""
    space = conn.execute("select kind from space where space_id = %s", (check["space_id"],)).fetchone()
    if not space:
        return False
    mem = conn.execute(
        "select joined_epoch from space_member where space_id = %s and principal_id = %s",
        (check["space_id"], viewer),
    ).fetchone()
    if not mem:
        return False
    if space["kind"] == "private":
        if check["epoch"] < mem["joined_epoch"]:
            return False
        if check.get("root_task_id"):
            rt = conn.execute(
                "select epoch from task where task_id = %s", (check["root_task_id"],)
            ).fetchone()
            if rt and int(rt["epoch"]) < int(mem["joined_epoch"]):
                return False
    from session_svc.access.viewer_access.calculators import check_calculators_readable

    return label_set_readable(
        check["label_ids"], viewer_permitted(conn, viewer)
    ) and check_calculators_readable(conn, check["check_id"], viewer)


def _load(
    conn, kind: str, subject_id: str, viewer: str, *, lock: bool = True
) -> tuple[dict, dict | None, str, str, bool]:
    """The approval or release, its task, its content hash, its space, and whether ``viewer`` may decide it now."""
    from session_svc.access.viewer_access.approvals import viewer_may_read_approval
    from session_svc.approvals.stages import can_decide_approval_stage

    person = conn.execute("select * from principal where principal_id = %s", (viewer,)).fetchone()
    if not person:
        raise HTTPException(404, f"unknown {kind}")
    if not person["active"] or person.get("is_service"):
        raise HTTPException(403, "account is inactive")
    expire_wall_crossings(conn, principal_id=viewer)

    held = " for update" if lock else ""
    if kind == "approval":
        meta = conn.execute(
            """select a.task_id, t.space_id from approval a
               join task t using (task_id) where a.approval_id = %s""",
            (subject_id,),
        ).fetchone()
        if not meta:
            raise HTTPException(404, "unknown approval")
        expire_wall_crossings(conn, space_id=meta["space_id"], principal_id=viewer)
        task = conn.execute(
            "select * from task where task_id = %s" + (" for share" if lock else ""),
            (meta["task_id"],),
        ).fetchone()
        row = conn.execute("select * from approval where approval_id = %s" + held, (subject_id,)).fetchone()
        if not row or not task:
            raise HTTPException(404, "unknown approval")
        if not viewer_may_read_approval(
            conn,
            row,
            viewer,
            person=person,
            include_future_stages=False,
            allow_division_compliance=False,
        ):
            raise HTTPException(404, "unknown approval")
        decides = row["status"] == "pending" and can_decide_approval_stage(conn, row, viewer)[0]
        return row, task, row["args_digest"], task["space_id"], decides
    row = conn.execute("select * from release_request where release_id = %s" + held, (subject_id,)).fetchone()
    officer = can(conn, viewer, "approvals.compliance")
    if not row or not (officer or row["requested_by"] == viewer):
        raise HTTPException(404, "unknown release request")
    decides = row["status"] == "pending" and officer and row["requested_by"] != viewer
    return row, None, text_digest(row["redacted_text"]), row["source_space_id"], decides


def gate_view(conn, kind: str, subject_id: str, viewer: str) -> dict:
    row, task, sha, space_id, decides = _load(conn, kind, subject_id, viewer, lock=False)
    if kind == "approval" and not leaves_firm(row["tool"]):
        return {"required": False, "state": "not_required", "can_decide": decides, "claims": []}
    is_req = (
        _required(conn, kind, subject_id, space_id, principal_id=task.get("requested_by") if task else None)
        if kind == "approval"
        else _release_required(conn, row)
    )
    if not is_req:
        return {"required": False, "state": "not_required", "can_decide": decides, "claims": []}
    if kind == "approval" and _outgoing(row) is None:
        problem = (
            "failed",
            "What would be sent isn't recorded with this request, so it can't be checked. Send it back.",
        )
    else:
        problem = _problem(conn, kind, subject_id, sha)
    check = current_check(conn, kind, subject_id)
    claims = []
    if check and check["content_sha256"] == sha:
        readable = _can_open_sources(conn, check, viewer)
        claims = claims_of(conn, check["check_id"], with_sources=readable)
    return {
        "required": True,
        "state": problem[0] if problem else "passed",
        "message": problem[1] if problem else "",
        "can_decide": decides,
        "check": check_summary(check, sha),
        "claims": claims,
    }


def accept_claim(conn, kind: str, subject_id: str, viewer: str, n: int, reason: str) -> dict:
    """Let one failing claim through, on the record, by someone who may decide this now."""
    _, _, sha, _, decides = _load(conn, kind, subject_id, viewer)
    if not decides:
        raise HTTPException(403, "only someone who can approve this now may accept a claim")
    check = current_check(conn, kind, subject_id, lock=True)
    if not check or check["content_sha256"] != sha or check["status"] != "done":
        raise HTTPException(409, "the check isn't finished")
    claim = conn.execute(
        "select verdict from content_claim where check_id = %s and n = %s", (check["check_id"], n)
    ).fetchone()
    if not claim:
        raise HTTPException(404, "unknown claim")
    if claim["verdict"] in PASSING:
        raise HTTPException(409, "this claim already passes")
    conn.execute(
        """update content_claim set accepted_by = %s, accepted_reason = %s, accepted_at = now()
           where check_id = %s and n = %s and accepted_at is null""",
        (viewer, reason, check["check_id"], n),
    )
    return gate_view(conn, kind, subject_id, viewer)


def check_again(conn, kind: str, subject_id: str, viewer: str) -> dict:
    row, task, _, space_id, _ = _load(conn, kind, subject_id, viewer)
    if row["status"] != "pending" or (kind == "approval" and not leaves_firm(row["tool"])):
        raise HTTPException(409, "this has already been decided")
    is_req = (
        _required(conn, kind, subject_id, space_id, principal_id=task.get("requested_by") if task else None)
        if kind == "approval"
        else _release_required(conn, row)
    )
    if is_req:
        if kind == "approval":
            check_approval(conn, row, task, again=True)
        else:
            check_release(conn, row, again=True)
    return gate_view(conn, kind, subject_id, viewer)
