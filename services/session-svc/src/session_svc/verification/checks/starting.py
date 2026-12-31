from __future__ import annotations

import logging
from collections.abc import Callable, Iterable

from conclave_service import new_id

from session_svc.automation.events import draining
from session_svc.automation.jobs import periodic
from session_svc.features.evaluation import is_feature_enabled
from session_svc.tasks.launches.queueing import cancel_runs
from session_svc.verification.checks.agent_results import _CONTENT, _fail
from session_svc.verification.checks.first_pass import _first_pass
from session_svc.verification.checks.settings import (
    ANSWER_CHECKS,
    MAX_INLINE_CHECKS_PER_TICK,
    Mode,
    current_check,
    room_modes,
    text_digest,
)

log = logging.getLogger("conclave.verification")


def start_check(
    conn,
    *,
    kind: str,
    subject_id: str,
    space_id: str,
    epoch: int,
    label_ids: Iterable[int],
    sha: str,
    root_task_id: str | None,
    requested_by: str | None,
    required: bool = False,
    again: bool = False,
) -> dict:
    """The check of exactly this content: the existing one, or a new one that replaces a check of older content.

    ``again`` replaces a finished check too. A check still running is never restarted.
    """
    cur = current_check(conn, kind, subject_id, lock=True)
    if cur and cur["content_sha256"] == sha and not (again and cur["status"] in ("done", "failed")):
        if required and not cur["required"]:
            cur = conn.execute(
                "update content_check set required = true where check_id = %s returning *", (cur["check_id"],)
            ).fetchone()
        return cur
    if cur:
        conn.execute("update content_check set current = false where check_id = %s", (cur["check_id"],))
        cancel_runs(conn, purpose_ref=cur["check_id"])
    from session_svc.access.viewer_access.threads import effective_thread_visibility

    eff_epoch, eff_labels = int(epoch), sorted(set(label_ids))
    space = conn.execute("select space_id, kind from space where space_id = %s", (space_id,)).fetchone()
    if space:
        src_msg = (
            conn.execute(
                "select epoch, label_ids, thread_root_id from message where message_id = %s and space_id = %s",
                (subject_id, space_id),
            ).fetchone()
            if kind == "message"
            else None
        )
        src_task = (
            conn.execute(
                "select task_id, root_task_id, thread_root_id from task where task_id = %s and space_id = %s",
                (root_task_id, space_id),
            ).fetchone()
            if root_task_id
            else None
        )
        eff_epoch, eff_labels, _rid = effective_thread_visibility(
            conn, space, epoch=eff_epoch, label_ids=eff_labels, task=src_task, source_message=src_msg
        )
    row = conn.execute(
        """insert into content_check (check_id, subject_kind, subject_id, space_id, epoch, label_ids, content_sha256,
                                      root_task_id, requested_by, required)
           values (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
           on conflict (subject_kind, subject_id) where current do nothing returning *""",
        (
            new_id("chk"),
            kind,
            subject_id,
            space_id,
            eff_epoch,
            eff_labels,
            sha,
            root_task_id,
            requested_by,
            required or bool(cur and cur["required"]),
        ),
    ).fetchone()
    return row or current_check(conn, kind, subject_id)


def message_run(conn, msg: dict) -> dict | None:
    """The finished run behind an answer, if its sources belong to the room the answer is in."""
    if msg["kind"] != "agent" or not msg["task_id"] or msg["body"].get("released"):
        return None
    task = conn.execute("select * from task where task_id = %s", (msg["task_id"],)).fetchone()
    if (
        not task
        or task["space_id"] != msg["space_id"]
        or task["status"] != "done"
        or not message_text(msg).strip()
    ):
        return None
    return task


def message_text(msg: dict) -> str:
    text = msg["body"].get("text")
    return text if isinstance(text, str) else ""


def check_message(conn, msg: dict, task: dict, *, requested_by: str, again: bool = False) -> dict:
    return start_check(
        conn,
        kind="message",
        subject_id=msg["message_id"],
        space_id=msg["space_id"],
        epoch=msg["epoch"],
        label_ids=msg["label_ids"] or [],
        sha=text_digest(message_text(msg)),
        root_task_id=task["root_task_id"],
        requested_by=requested_by,
        again=again,
    )


@periodic("verify-new-answers", seconds=1)
def _check_new_answers(conn) -> int:
    """Start a check for each new answer where the room, the firm or the person who asked wants one,
    and run fast deterministic Stage-1 immediately so verified answers settle in <1s without polling lag."""
    n = 0
    inlined = 0

    def _one(c, e: dict) -> None:
        nonlocal n, inlined
        if e["payload"].get("kind") != "agent":
            return
        msg = c.execute("select * from message where message_id = %s", (e["ref_id"],)).fetchone()
        task = message_run(c, msg) if msg else None
        if not task or not wants_check(c, task):
            return
        chk = check_message(c, msg, task, requested_by=task["requested_by"])
        if chk and chk["status"] == "queued" and inlined < MAX_INLINE_CHECKS_PER_TICK:
            inlined += 1
            try:
                with c.transaction():
                    _first_pass(c, chk)
            except Exception:
                log.exception("inline first pass for check %s failed", chk["check_id"])
                _fail(c, chk["check_id"], "Something went wrong while checking. Try again.")
        n += 1

    draining.consume(conn, "verification", _one, kinds={"message.posted"}, payload_eq={"kind": "agent"})
    return n


def wants_check(conn, task: dict) -> bool:
    if not is_feature_enabled(conn, "verification", task["requested_by"], space_id=task["space_id"]):
        return False
    mode = room_modes(conn, task["space_id"], principal_id=task["requested_by"])["effective"]
    if mode == "off" and not task["check_answer"]:
        return False
    return answers_checked(conn, task["space_id"], task["requested_by"], mode=mode)


def answers_checked(conn, space_id: str, viewer: str, *, mode: Mode | None = None) -> bool:
    """Whether answers in this room are checked claim by claim, as this person sees it. The feature is off unless an admin
    turns it on. A room that holds back what leaves it needs its answers checked all the same."""
    if not is_feature_enabled(conn, "verification", viewer, space_id=space_id):
        return False
    if (mode or room_modes(conn, space_id, principal_id=viewer)["effective"]) == "required":
        return True
    return is_feature_enabled(conn, ANSWER_CHECKS, viewer, space_id=space_id)


def content_reader(kind: str) -> Callable:
    """Register ``fn(conn, subject_id) -> (text, hash, attached file names)``, or ``None`` if it is gone."""

    def register(fn):
        _CONTENT[kind] = fn
        return fn

    return register


@content_reader("message")
def _message_content(conn, message_id: str) -> tuple[str, str, list[str]] | None:
    msg = conn.execute("select * from message where message_id = %s", (message_id,)).fetchone()
    return (message_text(msg), text_digest(message_text(msg)), []) if msg else None
