"""Nothing leaves until it is checked, where the room or the firm asks for that.

Covers every tool that sends something out (``actions.*``) and releases of an answer into another room. The check is
bound to the approval's own digest, so it is about exactly the words that will be sent. The gate sits inside the one
function that records a decision, so the web app and Teams both pass through it.
"""

from __future__ import annotations

import json
from collections import deque
from dataclasses import dataclass
from typing import Any

from conclave_contracts import server_of_tool
from conclave_labels import label_set_readable
from conclave_policy import flow_allowed, viewer_permitted
from fastapi import HTTPException

from .claims import split_claims
from .compliance import expire_wall_crossings
from .config_common import canonical_tool_args
from .epochs import epoch_info
from .helpers import _context_label_set, _task
from .jobs import periodic
from .permissions import can
from .verification import (
    _CONTENT,
    PASSING,
    approval_recipients,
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


def _effective_room_mode(conn, space_id: str, principal_id: str | None = None) -> str:
    from .verification import _verification_enabled_for_space

    if not _verification_enabled_for_space(conn, space_id, principal_id):
        return "off"
    return room_modes(conn, space_id)["effective"]


def approval_requested(conn, approval: dict, task: dict) -> dict:
    """Called when something asks to go out: start its check if the rule is on. An approval given before the rule was
    turned on doesn't cover it, so that one goes back to its approvers."""
    if not leaves_firm(approval["tool"]) or approval["status"] not in ("pending", "approved"):
        return approval
    if _effective_room_mode(conn, task["space_id"], task.get("requested_by")) != "required":
        return approval
    check_approval(conn, approval, task)
    if approval["status"] == "approved" and _problem(conn, "approval", approval["approval_id"], approval["args_digest"]):
        stages = [
            {**s, "status": "pending", "decided_by": None, "decided_at": None} for s in approval.get("stages") or []
        ]
        conn.execute(
            """delete from notification
               where source ->> 'approval_id' = %s and source ? 'approval_id' and kind = 'approval.waiting'""",
            (approval["approval_id"],),
        )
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
    prov = _message_provenance(conn, src) if src else None
    source_msg = next((m for m in reversed(prov.messages) if m.get("task_id")), src) if prov else src
    run = (
        conn.execute("select * from task where task_id = %s", (source_msg["task_id"],)).fetchone()
        if source_msg and source_msg.get("task_id")
        else None
    )
    ours = run and source_msg and run["space_id"] == source_msg["space_id"]
    labels = sorted(set(release["original_label_ids"] or ()) | (prov.check_labels if prov else set()))
    return start_check(
        conn, kind="release", subject_id=release["release_id"], space_id=release["source_space_id"], epoch=src["epoch"],
        label_ids=labels, sha=text_digest(release["redacted_text"]),
        root_task_id=run["root_task_id"] if ours else None, requested_by=release["requested_by"], required=True, again=again,
    )  # fmt: skip


def _release_required(conn, release: dict) -> bool:
    """True when the release's space OR any room in its source message's copy/fork/share provenance requires verification."""
    from .verification import _verification_enabled_for_space

    if not _verification_enabled_for_space(conn, release["source_space_id"], release.get("requested_by")):
        return False
    if _required(conn, "release", release["release_id"], release["source_space_id"], principal_id=release.get("requested_by")):
        return True
    src = conn.execute("select * from message where message_id = %s", (release["source_message_id"],)).fetchone()
    return bool(src and _message_provenance(conn, src).needs_verification)


def release_requested(conn, release: dict) -> None:
    if _release_required(conn, release):
        check_release(conn, release)


@periodic("verify-pending-sends", seconds=3)
def _check_pending_sends(conn) -> int:
    """Cover what was already waiting when a room or the firm turned the rule on."""
    from .features import is_firm_feature_enabled

    if not is_firm_feature_enabled(conn, "verification"):
        return 0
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
        if _effective_room_mode(conn, task["space_id"], task.get("requested_by")) == "required":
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


def _cited_source_labels(conn, check: dict) -> set[int]:
    """Return every read_log label_id cited by any passing claim in ``check``."""
    rows = conn.execute(
        """select evidence, calculations from content_claim
           where check_id = %s and verdict = any(%s)""",
        (check["check_id"], list(PASSING)),
    ).fetchall()
    refs: list[dict] = []
    for r in rows:
        for ev in r["evidence"] or []:
            if isinstance(ev, dict):
                refs.append(ev)
        for calc in r["calculations"] or []:
            if isinstance(calc, dict):
                for inp in calc.get("inputs") or []:
                    if isinstance(inp, dict) and isinstance(inp.get("evidence"), dict):
                        refs.append(inp["evidence"])
    if not refs:
        return set()
    task_ids = [t for t in (check.get("root_task_id"), check.get("agent_task_id")) if t]
    for ev in refs:
        if ev.get("task_id") and ev["task_id"] not in task_ids:
            task_ids.append(ev["task_id"])
    if not task_ids:
        return set()
    cited_labels: set[int] = set()
    for ev in refs:
        srv, obj, art = str(ev.get("server") or ""), str(ev.get("object_ref") or ""), ev.get("artifact_id")
        if not srv or not (obj or art):
            continue
        found = conn.execute(
            """select distinct label_id from read_log
               where (root_task_id = any(%s) or task_id = any(%s)) and server = %s
                 and (object_ref = %s or (%s::text is not null and evidence->>'artifact_id' = %s))""",
            (task_ids, task_ids, srv, obj, art, art),
        ).fetchall()
        cited_labels.update(int(x["label_id"]) for x in found)
    return cited_labels


def _claims_rest_on_unreadable_sources(conn, check: dict, recipients: list[str]) -> bool:
    """True if any passing claim in ``check`` cites a source whose read_log label is unreadable by ``recipients``."""
    cited_labels = _cited_source_labels(conn, check)
    return bool(cited_labels) and not flow_allowed(conn, cited_labels, recipients)


def _space_permitted_labels(conn, space_id: str) -> set[int] | None:
    target = conn.execute("select space_id, current_epoch from space where space_id = %s", (space_id,)).fetchone()
    if not target:
        return None
    info = epoch_info(conn, target["space_id"], target["current_epoch"])
    return set(info["permitted_label_ids"]) if info else set()


def _check_used_labels(conn, check: dict) -> set[int]:
    return _cited_source_labels(conn, check) | set(check.get("label_ids") or ())


def _claims_rest_on_unreadable_sources_for_space(conn, check: dict, target_space_id: str) -> bool:
    """True if ``check`` (or its passing claims' sources) rests on labels unreadable by ``target_space_id``'s current epoch."""
    permitted = _space_permitted_labels(conn, target_space_id)
    if permitted is None:
        return True
    used_labels = _check_used_labels(conn, check)
    return bool(used_labels) and not label_set_readable(used_labels, permitted)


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
           where c.check_id = %s and c.verdict <> all(%s) and c.accepted_at is null""",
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
    if kind == "approval":
        recipients = approval_recipients(conn, subject_id)
        if recipients and _claims_rest_on_unreadable_sources(conn, check, recipients):
            return "needs_look", "This relies on sources that not all recipients are allowed to read."
    return None


def _required(conn, kind: str, subject_id: str, space_id: str, *, principal_id: str | None = None) -> bool:
    """The rule applies now, or it applied when this was asked for — unless the verification feature flag itself is off."""
    from .verification import _verification_enabled_for_space

    if not _verification_enabled_for_space(conn, space_id, principal_id):
        return False
    check = current_check(conn, kind, subject_id)
    return bool(check and check["required"]) or _effective_room_mode(conn, space_id, principal_id) == "required"


def require_passed_approval(conn, approval: dict, task: dict) -> None:
    if not leaves_firm(approval["tool"]) or not _required(
        conn, "approval", approval["approval_id"], task["space_id"], principal_id=task.get("requested_by")
    ):
        return
    if _outgoing(approval) is None:
        raise _blocked("failed", "What would be sent isn't recorded with this request, so it can't be checked. Send it back.")
    problem = _problem(conn, "approval", approval["approval_id"], approval["args_digest"])
    if problem:
        raise _blocked(*problem)


def require_passed_release(conn, release: dict) -> None:
    if not _release_required(conn, release):
        return
    problem = _problem(conn, "release", release["release_id"], text_digest(release["redacted_text"]))
    if problem:
        raise _blocked(*problem)


def approval_requires_in_app_check(conn, approval: dict, space_id: str) -> bool:
    """True when an outgoing approval requires verification that hasn't passed yet."""
    if not leaves_firm(approval["tool"]):
        return False
    t_row = conn.execute("select requested_by from task where task_id = %s", (approval["task_id"],)).fetchone()
    req_by = t_row["requested_by"] if t_row else None
    if not _required(conn, "approval", approval["approval_id"], space_id, principal_id=req_by):
        return False
    if _outgoing(approval) is None:
        return True
    return _problem(conn, "approval", approval["approval_id"], approval["args_digest"]) is not None


_MAX_PROVENANCE_HOPS = 50


@dataclass
class _Provenance:
    """Full copy lineage of a message across forks, shares, releases, and personal-workspace redirects."""

    messages: list[dict]
    spaces: set[str]
    release_ids: list[str]
    needs_verification: bool
    check_labels: set[int]
    inherited_labels: set[int]
    unbounded: bool


def _message_provenance(conn, msg: dict) -> _Provenance:
    """Walk every kind of copy link (fork, share, release, personal-workspace redirect, and original task)
    in any mix or depth, collecting the strictest verification rule, check labels, and thread-root labels."""
    messages: list[dict] = []
    spaces: set[str] = set()
    release_ids: list[str] = []
    seen_msgs: set[str] = set()
    seen_releases: set[str] = set()
    needs = False
    check_labels: set[int] = set()
    inherited_labels: set[int] = set()
    unbounded = False

    queue: deque[dict] = deque([msg])
    queued_ids: set[str] = {msg["message_id"]}

    def enqueue_id(mid: Any) -> None:
        nonlocal unbounded
        if not isinstance(mid, str) or not mid or mid in seen_msgs or mid in queued_ids:
            return
        if len(seen_msgs) + len(queue) >= _MAX_PROVENANCE_HOPS:
            unbounded = True
            return
        row = conn.execute("select * from message where message_id = %s", (mid,)).fetchone()
        if not row:
            unbounded = True
            return
        queued_ids.add(mid)
        queue.append(row)

    while queue:
        cur = queue.popleft()
        mid = cur["message_id"]
        if mid in seen_msgs:
            continue
        seen_msgs.add(mid)
        messages.append(cur)

        cur_space = cur.get("space_id")
        if isinstance(cur_space, str) and cur_space:
            spaces.add(cur_space)
        inherited_labels.update(int(x) for x in (cur.get("label_ids") or []))
        if cur.get("thread_root_id") and isinstance(cur_space, str) and cur_space:
            troot = conn.execute(
                "select label_ids, thread_root_id from message where message_id = %s and space_id = %s",
                (cur["thread_root_id"], cur_space),
            ).fetchone()
            if troot and troot["thread_root_id"] is None:
                inherited_labels.update(int(x) for x in (troot["label_ids"] or []))
            else:
                unbounded = True
        body = cur["body"] if isinstance(cur.get("body"), dict) else {}

        if body.get("verification_required") or (
            isinstance(cur_space, str) and cur_space and _required(conn, "message", mid, cur_space)
        ):
            needs = True

        chk = current_check(conn, "message", mid)
        if chk:
            if chk["required"]:
                needs = True
            check_labels.update(_check_used_labels(conn, chk))

        # Every space pointer stamped on forks, shares, and personal-workspace redirects.
        for key in ("forked_from_space_id", "shared_from_space_id", "origin_space_id"):
            sid = body.get(key)
            if isinstance(sid, str) and sid:
                spaces.add(sid)

        # Follow task_id for old copies or personal-workspace redirects lacking explicit origin pointers.
        if cur.get("task_id"):
            task_row = conn.execute("select space_id from task where task_id = %s", (cur["task_id"],)).fetchone()
            if task_row and task_row["space_id"]:
                spaces.add(task_row["space_id"])
                if task_row["space_id"] != cur_space:
                    orig = conn.execute(
                        """select message_id from message
                           where task_id = %s and space_id = %s and kind = 'agent'
                           order by created_at limit 1""",
                        (cur["task_id"], task_row["space_id"]),
                    ).fetchone()
                    if orig:
                        enqueue_id(orig["message_id"])

        # Follow release_request linkage when traversing a compliance-released copy.
        rid = body.get("release_id")
        if isinstance(rid, str) and rid and rid not in seen_releases:
            seen_releases.add(rid)
            release_ids.append(rid)
            rr = conn.execute(
                "select release_id, source_message_id, source_space_id from release_request where release_id = %s",
                (rid,),
            ).fetchone()
            if rr:
                if rr["source_space_id"]:
                    spaces.add(rr["source_space_id"])
                rchk = current_check(conn, "release", rid)
                if rchk:
                    if rchk["required"]:
                        needs = True
                    check_labels.update(_check_used_labels(conn, rchk))
                enqueue_id(rr["source_message_id"])
            else:
                unbounded = True

        # Follow ALL copy pointers (a message that was forked then shared carries both).
        for key in ("forked_from_message_id", "shared_from_message_id", "source_message_id"):
            enqueue_id(body.get(key))

    for sid in spaces:
        if room_modes(conn, sid)["effective"] == "required":
            needs = True

    return _Provenance(messages, spaces, release_ids, needs, check_labels, inherited_labels, unbounded)


def message_provenance_details(conn, msg: dict) -> tuple[bool, set[int], set[int]]:
    """Return ``(needs_verification, check_labels, inherited_labels)`` across ``msg``'s copy & thread lineage."""
    if msg.get("kind") != "agent":
        return False, set(), set()
    prov = _message_provenance(conn, msg)
    return prov.needs_verification or prov.unbounded, prov.check_labels, prov.inherited_labels


def message_provenance_summary(conn, msg: dict) -> tuple[bool, set[int]]:
    """Return ``(needs_verification, all_provenance_labels)`` across ``msg``'s entire copy & thread lineage."""
    needs, check_labels, inherited_labels = message_provenance_details(conn, msg)
    return needs, check_labels | inherited_labels


def message_requires_verification(conn, msg: dict) -> bool:
    """True when ``msg`` or any room/copy in its provenance requires verification."""
    return message_provenance_summary(conn, msg)[0]


def message_egress_block(
    conn, msg: dict, *, start_if_missing: bool = False, target_space_id: str | None = None
) -> tuple[str, str] | None:
    """Why an agent answer may not leave its room (sharing, notifications or Teams bridge), or ``None`` if allowed."""
    if msg.get("kind") != "agent":
        return None
    prov = _message_provenance(conn, msg)
    is_released = bool((msg.get("body") or {}).get("released"))

    # Check-source labels follow every copy: if any check in the lineage rests on labels the destination can't read,
    # block even when the destination or intermediate room has verification turned off.
    if target_space_id:
        if prov.unbounded:
            return "needs_look", "This copied answer's original sources can no longer be verified."
        if prov.check_labels:
            permitted = _space_permitted_labels(conn, target_space_id)
            if permitted is None or not label_set_readable(prov.check_labels, permitted):
                return "needs_look", "This relies on sources that not everyone in the target room is allowed to read."
    elif not is_released:
        if prov.unbounded:
            return "needs_look", "This copied answer's original sources can no longer be verified."
        if prov.check_labels and msg.get("space_id"):
            permitted = _space_permitted_labels(conn, msg["space_id"])
            if permitted is None or not label_set_readable(prov.check_labels, permitted):
                return "needs_look", "This relies on sources that not everyone in this room is allowed to read."

    if not prov.needs_verification:
        return None

    sha = text_digest(message_text(msg))
    # Any intact check along the copy chain matching this exact text clears the verification requirement.
    matching: list[dict] = []
    for cand in prov.messages:
        if text_digest(message_text(cand)) == sha:
            matching.append(cand)
            if _problem(conn, "message", cand["message_id"], sha) is None:
                return None
    for rid in prov.release_ids:
        if _problem(conn, "release", rid, sha) is None:
            return None

    if prov.unbounded:
        return "waiting", "This copied answer hasn't been checked against its sources."

    # Start a check on the runnable message whose text matches, if requested.
    runnable = next((m for m in matching if message_run(conn, m) is not None), None)
    if runnable is not None:
        if start_if_missing:
            cur = current_check(conn, "message", runnable["message_id"])
            if not cur or cur["content_sha256"] != sha:
                task = message_run(conn, runnable)
                if task:
                    check_message(conn, runnable, task, requested_by=task["requested_by"])
        return _problem(conn, "message", runnable["message_id"], sha)
    return "waiting", "This copied answer hasn't been checked against its sources."


def require_verified_message(conn, msg: dict, *, target_space_id: str | None = None) -> None:
    problem = message_egress_block(conn, msg, start_if_missing=True, target_space_id=target_space_id)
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
    from .viewer_access import approval_still_authorized_to_send

    ok, why = approval_still_authorized_to_send(conn, row)
    if not ok:
        return False, why
    if leaves_firm(row["tool"]):
        task = conn.execute("select * from task where task_id = %s", (row["task_id"],)).fetchone()
        if not task:
            return False, "blocked: this was not approved"
        if _required(conn, "approval", approval_id, task["space_id"], principal_id=task.get("requested_by")) and (
            _outgoing(row) is None or _problem(conn, "approval", approval_id, args_digest)
        ):
            return False, "blocked: the content has not passed its check"
    return True, ""


# ---------------------------------------------------------------- what an approver sees and does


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
            rt = conn.execute("select epoch from task where task_id = %s", (check["root_task_id"],)).fetchone()
            if rt and int(rt["epoch"]) < int(mem["joined_epoch"]):
                return False
    from .viewer_access import check_calculators_readable

    return label_set_readable(check["label_ids"], viewer_permitted(conn, viewer)) and check_calculators_readable(
        conn, check["check_id"], viewer
    )


def _load(conn, kind: str, subject_id: str, viewer: str, *, lock: bool = True) -> tuple[dict, dict | None, str, str, bool]:
    """The approval or release, its task, its content hash, its space, and whether ``viewer`` may decide it now."""
    from .approval_engine import can_decide_approval_stage
    from .viewer_access import viewer_may_read_approval

    person = conn.execute("select * from principal where principal_id = %s", (viewer,)).fetchone()
    if not person:
        raise HTTPException(404, f"unknown {kind}")
    if not person["active"] or person.get("is_service"):
        raise HTTPException(403, "account is inactive")
    expire_wall_crossings(conn, principal_id=viewer)

    held = " for update" if lock else ""
    if kind == "approval":
        # Lock order: task -> approval, with wall-crossing expiry BEFORE taking row locks.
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
        problem = ("failed", "What would be sent isn't recorded with this request, so it can't be checked. Send it back.")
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
    # Once: whoever accepted it first stays on the record, and the database refuses any later change.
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
