"""Nothing leaves until it is checked, where the room or the firm asks for that.

Covers every tool that sends something out (``actions.*``) and releases of an answer into another room. The check is
bound to the approval's own digest, so it is about exactly the words that will be sent. The gate sits inside the one
function that records a decision, so the web app, Slack and Teams all pass through it.
"""

from __future__ import annotations

import json
from typing import Any

from conclave_contracts import server_of_tool
from conclave_labels import label_set_readable
from conclave_policy import viewer_permitted
from conclave_service import new_id
from fastapi import HTTPException

from .claims import split_claims
from .config_common import canonical_tool_args, has_role
from .helpers import _context_label_set, _task
from .jobs import periodic
from .verification import (
    _CONTENT,
    PASSING,
    check_message,
    check_summary,
    claims_of,
    content_reader,
    current_check,
    message_run,
    message_text,
    room_modes,
    start_check,
    text_digest,
)


def leaves_firm(tool: str) -> bool:
    return server_of_tool(tool) == "actions"


def _outgoing(approval: dict) -> tuple[str, list[str]] | None:
    """The words an approval would send, and the names of any files with them. ``None`` if the approval's digest isn't
    the digest of that content: then nobody can say what would be sent."""
    from .approval_engine import _args_digest

    summary = approval["summary"] if isinstance(approval["summary"], dict) else {}
    args = summary.get("args") if isinstance(summary.get("args"), dict) else summary
    canon = canonical_tool_args(approval["tool"], args)
    if _args_digest(canon) != approval["args_digest"]:
        return None
    files = canon.pop("attachments", None) or []
    names = [str(f.get("name") or f.get("artifact_id") or "file") if isinstance(f, dict) else str(f) for f in files]
    if approval["tool"] == "actions.email_send":
        return f"{canon['subject']}\n\n{canon['body']}", names
    return "\n\n".join(_strings(canon)), names


def _strings(value: Any) -> list[str]:
    if isinstance(value, dict):
        return [s for v in value.values() for s in _strings(v)]
    if isinstance(value, list):
        return [s for v in value for s in _strings(v)]
    return [str(value)] if value not in (None, "", True, False) else []


@content_reader("approval")
def _approval_content(conn, approval_id: str) -> tuple[str, str, list[str]] | None:
    row = conn.execute("select * from approval where approval_id = %s", (approval_id,)).fetchone()
    out = _outgoing(row) if row else None
    return (out[0], row["args_digest"], out[1]) if out else None


@content_reader("release")
def _release_content(conn, release_id: str) -> tuple[str, str, list[str]] | None:
    row = conn.execute("select redacted_text from release_request where release_id = %s", (release_id,)).fetchone()
    return (row["redacted_text"], text_digest(row["redacted_text"]), []) if row else None


# ---------------------------------------------------------------- starting checks


def approval_requested(conn, approval: dict, task: dict) -> dict:
    """Called when something asks to go out: start its check if the rule is on. An approval given before the rule was
    turned on doesn't cover it, so that one goes back to its approvers."""
    if not leaves_firm(approval["tool"]) or approval["status"] not in ("pending", "approved"):
        return approval
    if room_modes(conn, task["space_id"])["effective"] != "required":
        return approval
    check_approval(conn, approval, task)
    if approval["status"] == "approved" and _problem(conn, "approval", approval["approval_id"], approval["args_digest"]):
        stages = [
            {**s, "status": "pending", "decided_by": None, "decided_at": None} for s in approval.get("stages") or []
        ]
        return conn.execute(
            """update approval set status = 'pending', current_stage = 0, decided_at = null, stages = %s
               where approval_id = %s returning *""",
            (json.dumps(stages), approval["approval_id"]),
        ).fetchone()
    return approval


def check_approval(conn, approval: dict, task: dict, *, again: bool = False) -> dict:
    return start_check(
        conn, kind="approval", subject_id=approval["approval_id"], space_id=task["space_id"], epoch=task["epoch"],
        label_ids=_context_label_set(conn, task), sha=approval["args_digest"], root_task_id=task["root_task_id"],
        requested_by=approval["approver"], required=True, again=again,
    )  # fmt: skip


def check_release(conn, release: dict, *, again: bool = False) -> dict:
    src = conn.execute("select * from message where message_id = %s", (release["source_message_id"],)).fetchone()
    run = (
        conn.execute("select * from task where task_id = %s", (src["task_id"],)).fetchone() if src and src["task_id"] else None
    )
    ours = run and run["space_id"] == src["space_id"]
    return start_check(
        conn, kind="release", subject_id=release["release_id"], space_id=release["source_space_id"], epoch=src["epoch"],
        label_ids=release["original_label_ids"], sha=text_digest(release["redacted_text"]),
        root_task_id=run["root_task_id"] if ours else None, requested_by=release["requested_by"], required=True, again=again,
    )  # fmt: skip


def release_requested(conn, release: dict) -> None:
    if room_modes(conn, release["source_space_id"])["effective"] == "required":
        check_release(conn, release)


@periodic("verify-pending-sends", seconds=3)
def _check_pending_sends(conn) -> int:
    """Cover what was already waiting when a room or the firm turned the rule on."""
    n = 0
    rows = conn.execute(
        """select a.* from approval a join task t using (task_id)
           where a.status = 'pending' and t.status = 'running' and a.tool like 'actions.%%'
             and not exists (select 1 from content_check c where c.subject_kind = 'approval' and c.subject_id = a.approval_id
                             and c.current and c.required and c.content_sha256 = a.args_digest)
           order by a.created_at limit 50"""
    ).fetchall()
    for a in rows:
        task = _task(conn, a["task_id"])
        if room_modes(conn, task["space_id"])["effective"] == "required":
            check_approval(conn, a, task)
            n += 1
    releases = conn.execute(
        """select r.* from release_request r
           where r.status = 'pending' and not exists (
             select 1 from content_check c where c.subject_kind = 'release' and c.subject_id = r.release_id and c.current and c.required)
           order by r.created_at limit 50"""
    ).fetchall()
    for r in releases:
        release_requested(conn, r)
        n += 1
    return n


# ---------------------------------------------------------------- the gate


def _problem(conn, kind: str, subject_id: str, sha: str) -> tuple[str, str] | None:
    """Why this content may not go out yet, as a state and a sentence for the approver, or ``None`` if it passed."""
    check = current_check(conn, kind, subject_id)
    if not check or check["content_sha256"] != sha:
        return "waiting", "This hasn't been checked yet. The check starts by itself in a few seconds."
    if check["status"] in ("queued", "checking"):
        return "waiting", "This is still being checked against its sources."
    if check["status"] == "failed":
        return "failed", check["error"] or "The check couldn't be finished. Try again."
    open_ = conn.execute(
        """select count(*)::int as n from content_claim c
           where c.check_id = %s and c.verdict <> all(%s)
             and not exists (select 1 from claim_acceptance a where a.check_id = c.check_id and a.n = c.n)""",
        (check["check_id"], list(PASSING)),
    ).fetchone()["n"]
    if open_:
        what = "1 claim isn't" if open_ == 1 else f"{open_} claims aren't"
        return "needs_look", f"{what} backed by a source. Accept each one with a reason, or send it back."
    if kind in ("approval", "release") and check["claims_total"] == 0:
        # Guard existing pre-fix 0-claim checks (e.g. content wrapped in a markdown fence) from auto-passing.
        content = _CONTENT[kind](conn, subject_id)
        if content and split_claims(content[0], include_fenced=True):
            return "waiting", "The checking rules changed since this was checked. Check it again before approving."
    return None


def _required(conn, kind: str, subject_id: str, space_id: str) -> bool:
    """The rule applies now, or it applied when this was asked for. Turning it off frees nothing that is already waiting."""
    check = current_check(conn, kind, subject_id)
    return bool(check and check["required"]) or room_modes(conn, space_id)["effective"] == "required"


def require_passed_approval(conn, approval: dict, task: dict) -> None:
    if not leaves_firm(approval["tool"]) or not _required(conn, "approval", approval["approval_id"], task["space_id"]):
        return
    if _outgoing(approval) is None:
        raise _blocked("failed", "What would be sent isn't recorded with this request, so it can't be checked. Send it back.")
    problem = _problem(conn, "approval", approval["approval_id"], approval["args_digest"])
    if problem:
        raise _blocked(*problem)


def require_passed_release(conn, release: dict) -> None:
    if not _required(conn, "release", release["release_id"], release["source_space_id"]):
        return
    problem = _problem(conn, "release", release["release_id"], text_digest(release["redacted_text"]))
    if problem:
        raise _blocked(*problem)


def approval_requires_in_app_check(conn, approval: dict, space_id: str) -> bool:
    """True when an outgoing approval requires verification that hasn't passed yet."""
    if not leaves_firm(approval["tool"]) or not _required(conn, "approval", approval["approval_id"], space_id):
        return False
    if _outgoing(approval) is None:
        return True
    return _problem(conn, "approval", approval["approval_id"], approval["args_digest"]) is not None


def message_egress_block(conn, msg: dict, *, start_if_missing: bool = False) -> tuple[str, str] | None:
    """Why an agent answer may not leave its room (sharing or Teams/Slack bridge), or ``None`` if allowed."""
    if msg.get("kind") != "agent":
        return None
    if not _required(conn, "message", msg["message_id"], msg["space_id"]):
        return None
    sha = text_digest(message_text(msg))
    if start_if_missing:
        cur = current_check(conn, "message", msg["message_id"])
        if not cur or cur["content_sha256"] != sha:
            task = message_run(conn, msg)
            if task:
                check_message(conn, msg, task, requested_by=task["requested_by"])
    return _problem(conn, "message", msg["message_id"], sha)


def require_verified_message(conn, msg: dict) -> None:
    problem = message_egress_block(conn, msg, start_if_missing=True)
    if problem:
        raise _blocked(*problem)


def _blocked(state: str, why: str) -> HTTPException:
    return HTTPException(409, {"error": "check_required", "state": state, "reason": why})


def may_send(conn, approval_id: str, args_digest: str) -> tuple[bool, str]:
    """The relay's last look before sending: approved, exactly this content, and past its check if it needed one."""
    row = conn.execute("select * from approval where approval_id = %s", (approval_id,)).fetchone()
    if not row or row["status"] != "approved":
        return False, "blocked: this was not approved"
    if row["args_digest"] != args_digest:
        return False, "blocked: the content is not what was approved"
    check = current_check(conn, "approval", approval_id)
    if check and check["required"] and _problem(conn, "approval", approval_id, args_digest):
        return False, "blocked: the content has not passed its check"
    return True, ""


# ---------------------------------------------------------------- what an approver sees and does


def _load(conn, kind: str, subject_id: str, viewer: str, *, lock: bool = True) -> tuple[dict, dict | None, str, str, bool]:
    """The approval or release, its task, its content hash, its space, and whether ``viewer`` may decide it now."""
    from .approval_engine import can_decide_approval_stage

    held = " for update" if lock else ""
    if kind == "approval":
        row = conn.execute("select * from approval where approval_id = %s" + held, (subject_id,)).fetchone()
        if not row:
            raise HTTPException(404, "unknown approval")
        task = _task(conn, row["task_id"])
        decides = row["status"] == "pending" and can_decide_approval_stage(conn, row, viewer)[0]
        decided = any(isinstance(s, dict) and s.get("decided_by") == viewer for s in row.get("stages") or [])
        if not (decides or decided or row["approver"] == viewer or has_role(conn, viewer, "compliance_admin")):
            raise HTTPException(404, "unknown approval")
        return row, task, row["args_digest"], task["space_id"], decides
    row = conn.execute("select * from release_request where release_id = %s" + held, (subject_id,)).fetchone()
    officer = has_role(conn, viewer, "compliance_admin")
    if not row or not (officer or row["requested_by"] == viewer):
        raise HTTPException(404, "unknown release request")
    decides = row["status"] == "pending" and officer and row["requested_by"] != viewer
    return row, None, text_digest(row["redacted_text"]), row["source_space_id"], decides


def gate_view(conn, kind: str, subject_id: str, viewer: str) -> dict:
    row, _, sha, space_id, decides = _load(conn, kind, subject_id, viewer, lock=False)
    if kind == "approval" and not leaves_firm(row["tool"]):
        return {"required": False, "state": "not_required", "can_decide": decides, "claims": []}
    if not _required(conn, kind, subject_id, space_id):
        return {"required": False, "state": "not_required", "can_decide": decides, "claims": []}
    if kind == "approval" and _outgoing(row) is None:
        problem = ("failed", "What would be sent isn't recorded with this request, so it can't be checked. Send it back.")
    else:
        problem = _problem(conn, kind, subject_id, sha)
    check = current_check(conn, kind, subject_id)
    claims = []
    if check and check["content_sha256"] == sha:
        readable = label_set_readable(check["label_ids"], viewer_permitted(conn, viewer))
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
        """insert into claim_acceptance (acceptance_id, check_id, n, accepted_by, reason) values (%s, %s, %s, %s, %s)
           on conflict (check_id, n) do nothing""",
        (new_id("acc"), check["check_id"], n, viewer, reason),
    )
    return gate_view(conn, kind, subject_id, viewer)


def check_again(conn, kind: str, subject_id: str, viewer: str) -> dict:
    row, task, _, space_id, _ = _load(conn, kind, subject_id, viewer)
    if row["status"] != "pending" or (kind == "approval" and not leaves_firm(row["tool"])):
        raise HTTPException(409, "this has already been decided")
    if _required(conn, kind, subject_id, space_id):
        if kind == "approval":
            check_approval(conn, row, task, again=True)
        else:
            check_release(conn, row, again=True)
    return gate_view(conn, kind, subject_id, viewer)
