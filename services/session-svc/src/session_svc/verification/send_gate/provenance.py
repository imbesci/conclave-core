from __future__ import annotations

from collections import deque
from dataclasses import dataclass
from typing import Any

from conclave_labels import label_set_readable

from session_svc.automation.jobs import periodic
from session_svc.spaces.membership.task_context import _task
from session_svc.verification.checks.settings import current_check, room_modes, text_digest
from session_svc.verification.checks.starting import check_message, message_run, message_text, start_check
from session_svc.verification.send_gate.content import _outgoing, leaves_firm
from session_svc.verification.send_gate.enforcement import _blocked, _problem
from session_svc.verification.send_gate.requesting import _effective_room_mode, _required, check_approval
from session_svc.verification.send_gate.source_labels import _check_used_labels, _space_permitted_labels


def check_release(conn, release: dict, *, again: bool = False) -> dict:
    src = conn.execute(
        "select * from message where message_id = %s", (release["source_message_id"],)
    ).fetchone()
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
        conn,
        kind="release",
        subject_id=release["release_id"],
        space_id=release["source_space_id"],
        epoch=src["epoch"],
        label_ids=labels,
        sha=text_digest(release["redacted_text"]),
        root_task_id=run["root_task_id"] if ours else None,
        requested_by=release["requested_by"],
        required=True,
        again=again,
    )


def _release_required(conn, release: dict) -> bool:
    """True when the release's space OR any room in its source message's copy/fork/share provenance requires verification."""
    from session_svc.verification.checks.settings import _verification_enabled_for_space

    if not _verification_enabled_for_space(conn, release["source_space_id"], release.get("requested_by")):
        return False
    if _required(
        conn,
        "release",
        release["release_id"],
        release["source_space_id"],
        principal_id=release.get("requested_by"),
    ):
        return True
    src = conn.execute(
        "select * from message where message_id = %s", (release["source_message_id"],)
    ).fetchone()
    return bool(src and _message_provenance(conn, src).needs_verification)


def release_requested(conn, release: dict) -> None:
    if _release_required(conn, release):
        check_release(conn, release)


@periodic("verify-pending-sends", seconds=3)
def _check_pending_sends(conn) -> int:
    """Cover what was already waiting when a room or the firm turned the rule on."""
    from session_svc.features.evaluation import is_firm_feature_enabled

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


def require_passed_release(conn, release: dict) -> None:
    if not _release_required(conn, release):
        return
    problem = _problem(conn, "release", release["release_id"], text_digest(release["redacted_text"]))
    if problem:
        raise _blocked(*problem)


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


def _add_origin_rooms(conn, spaces: set[str], cur, cur_space, body, enqueue_id) -> None:
    for key in ("forked_from_space_id", "shared_from_space_id", "origin_space_id"):
        sid = body.get(key)
        if isinstance(sid, str) and sid:
            spaces.add(sid)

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

        _add_origin_rooms(conn, spaces, cur, cur_space, body, enqueue_id)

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

    if target_space_id:
        if prov.unbounded:
            return "needs_look", "This copied answer's original sources can no longer be verified."
        if prov.check_labels:
            permitted = _space_permitted_labels(conn, target_space_id)
            if permitted is None or not label_set_readable(prov.check_labels, permitted):
                return (
                    "needs_look",
                    "This relies on sources that not everyone in the target room is allowed to read.",
                )
    elif not is_released:
        if prov.unbounded:
            return "needs_look", "This copied answer's original sources can no longer be verified."
        if prov.check_labels and msg.get("space_id"):
            permitted = _space_permitted_labels(conn, msg["space_id"])
            if permitted is None or not label_set_readable(prov.check_labels, permitted):
                return (
                    "needs_look",
                    "This relies on sources that not everyone in this room is allowed to read.",
                )

    if not prov.needs_verification:
        return None

    sha = text_digest(message_text(msg))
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


def may_send(conn, approval_id: str, args_digest: str) -> tuple[bool, str]:
    """The relay's last look before sending: approved, exactly this content, and past its check if it needed one."""
    row = conn.execute("select * from approval where approval_id = %s", (approval_id,)).fetchone()
    if not row or row["status"] != "approved":
        return False, "blocked: this was not approved"
    if row["args_digest"] != args_digest:
        return False, "blocked: the content is not what was approved"
    from session_svc.access.viewer_access.cancelling import approval_still_authorized_to_send

    ok, why = approval_still_authorized_to_send(conn, row)
    if not ok:
        return False, why
    if leaves_firm(row["tool"]):
        task = conn.execute("select * from task where task_id = %s", (row["task_id"],)).fetchone()
        if not task:
            return False, "blocked: this was not approved"
        if _required(
            conn, "approval", approval_id, task["space_id"], principal_id=task.get("requested_by")
        ) and (_outgoing(row) is None or _problem(conn, "approval", approval_id, args_digest)):
            return False, "blocked: the content has not passed its check"
    return True, ""
