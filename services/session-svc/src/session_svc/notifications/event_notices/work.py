from __future__ import annotations

from typing import Any

from session_svc.automation.events import draining
from session_svc.automation.jobs import periodic
from session_svc.live.hub.live_hub import hub
from session_svc.notifications.event_notices.common import KINDS, _name, action_words
from session_svc.notifications.event_notices.content import _on_comment, _on_message
from session_svc.notifications.event_notices.settling import (
    _last_decider,
    deciders,
    load_approval,
    settle_approval,
)
from session_svc.notifications.notify import notify
from session_svc.spaces.membership.task_context import _context_label_set


def _on_approval(conn, e: dict) -> None:
    a = load_approval(conn, e["ref_id"])
    if not a:
        return
    from session_svc.access.viewer_access.threads import effective_thread_visibility

    root = conn.execute("select * from task where task_id = %s", (a["task_id"],)).fetchone()
    space_meta = {"space_id": a["space_id"], "kind": a["space_kind"]}
    eff_epoch, labels, _rid = effective_thread_visibility(
        conn,
        space_meta,
        epoch=int(a["epoch"]),
        label_ids=_context_label_set(conn, root) if root else [],
        task=root,
    )
    who = _last_decider(a)
    if a["status"] == "pending" and a["task_status"] == "running":
        stage = int(a["current_stage"] or 0)
        if stage:
            settle_approval(
                conn,
                a,
                f"{_name(conn, who)} approved this step" if who else "Already decided",
                before_stage=stage,
            )
        todo = action_words(a["tool"])
        members = {
            r["principal_id"]
            for r in conn.execute(
                "select principal_id from space_member where space_id = %s", (a["space_id"],)
            ).fetchall()
        }
        summary = a["summary"] or {}
        to = ", ".join(str(x) for x in summary.get("to") or [])[:200]
        about = " · ".join(
            x for x in (f"To: {to}" if to else "", str(summary.get("subject") or "")[:200]) if x
        )
        for pid in deciders(conn, a):
            inside = pid in members
            personal = a["space_kind"] == "personal"
            where = "" if personal or not inside else f" in {a['space_name']}"
            notify(
                conn,
                [pid],
                kind="approval.waiting",
                severity="action",
                title=f"The agent needs your approval to {todo}{where}"
                if inside
                else f"An approval is waiting for you: {todo}",
                body=about if inside else "",
                link=f"/inbox/{a['approval_id']}",
                space_id=a["space_id"] if inside else None,
                epoch=eff_epoch if inside else None,
                label_ids=labels if inside else [],
                dedupe_key=f"approval:{a['approval_id']}:{stage}",
                source={"approval_id": a["approval_id"], "stage": stage},
            )
        return
    words = {"approved": "Approved", "declined": "Declined", "expired": "Ran out of time"}.get(
        a["status"], "No longer needed"
    )
    settle_approval(
        conn,
        a,
        f"{words} by {_name(conn, who)}" if who and a["status"] in ("approved", "declined") else words,
    )
    if a["status"] not in ("approved", "declined", "expired") or who == a["approver"]:
        return
    todo, room = action_words(a["tool"]), "" if a["space_kind"] == "personal" else f" in {a['space_name']}"
    title = (
        f"Nobody approved the request to {todo}{room} in time"
        if a["status"] == "expired"
        else f"{_name(conn, who) if who else 'Someone'} {a['status']} the request to {todo}{room}"
    )
    notify(
        conn,
        [a["approver"]],
        kind="approval.decided",
        title=title,
        body=str(a.get("decision_reason") or "")[:400],
        link=f"/spaces/{a['space_id']}",
        space_id=a["space_id"],
        epoch=eff_epoch,
        label_ids=labels,
        dedupe_key=f"approval:{a['approval_id']}:{a['status']}",
        source={"approval_id": a["approval_id"], "actor": who},
    )


def _on_task(conn, e: dict) -> None:
    status = e["payload"].get("status")
    if e["payload"].get("purpose") != "chat" or status not in ("done", "failed"):
        return
    t = conn.execute(
        """select t.*, s.name as space_name, s.kind as space_kind
           from task t join space s using (space_id) where t.task_id = %s""",
        (e["ref_id"],),
    ).fetchone()
    if not t:
        return
    chat = (
        {
            "provider": t["chat_provider"],
            "conversation_id": t["chat_conversation_id"],
            "thread_ref": t["chat_thread_ref"],
            "binding_id": t["chat_binding_id"],
        }
        if t["chat_provider"]
        else None
    )
    direct_chat_bridge = bool(chat and not chat["binding_id"])
    m = conn.execute(
        """select m.message_id, m.space_id, m.epoch, m.label_ids, m.thread_root_id, s.name, s.kind
           from message m join space s using (space_id)
           where m.task_id = %s and m.kind = 'agent' order by m.created_at limit 1""",
        (t["task_id"],),
    ).fetchone()
    if status == "done" and not m:
        return
    redirected = bool(m and m["space_id"] != t["space_id"])
    in_thread = bool(m and m["thread_root_id"])
    if status == "done" and not direct_chat_bridge and not redirected and not in_thread:
        return
    watch_space = m["space_id"] if m else t["space_id"]
    looking = any(v["principal_id"] == t["requested_by"] for v in hub.active_presence(watch_space))
    if looking and not direct_chat_bridge:
        return
    asked = conn.execute(
        "select body ->> 'prompt' as prompt from message where task_id = %s and kind = 'task' order by created_at limit 1",
        (t["task_id"],),
    ).fetchone()
    from session_svc.access.viewer_access.threads import effective_thread_visibility

    space_id, epoch = (m["space_id"], m["epoch"]) if m else (t["space_id"], t["epoch"])
    name, kind = (m["name"], m["kind"]) if m else (t["space_name"], t["space_kind"])
    raw_labels = list(m["label_ids"]) if m else []
    if space_id == t["space_id"]:
        epoch, raw_labels, _rid = effective_thread_visibility(
            conn,
            {"space_id": space_id, "kind": kind},
            epoch=int(epoch),
            label_ids=raw_labels,
            task=t,
            source_message=m,
        )
    done = status == "done"
    plain = "Your answer is ready" if done else "Work you asked for didn’t finish"
    source: dict[str, Any] = {
        "task_id": t["task_id"],
        "message_id": m["message_id"] if m else None,
        "thread_root_id": m["thread_root_id"] if m else t.get("thread_root_id"),
    }
    if chat and not chat["binding_id"]:
        source["chat"] = {
            "provider": chat["provider"],
            "conversation_id": chat["conversation_id"],
            "thread_ref": chat["thread_ref"],
        }
    notify(
        conn,
        [t["requested_by"]],
        kind="task.finished" if done else "task.failed",
        title=f"{plain}: {name}" if kind == "personal" else f"{plain} in {name}",
        safe_title=plain if kind == "personal" else f"{plain} in {name}",
        body=f"You asked: {asked['prompt'][:300]}" if asked and asked["prompt"] else "",
        link=f"/spaces/{space_id}/messages/{m['message_id']}" if m else f"/spaces/{space_id}",
        space_id=space_id,
        epoch=epoch,
        label_ids=raw_labels,
        dedupe_key=f"task:{t['task_id']}",
        source=source,
    )


_HANDLERS = {
    "message.posted": _on_message,
    "comment.created": _on_comment,
    "approval.requested": _on_approval,
    "approval.advanced": _on_approval,
    "approval.decided": _on_approval,
    "task.finished": _on_task,
}


@periodic("notification-events", seconds=1)
def drain_notifications(conn) -> int:
    def _one(c, e: dict) -> None:
        fn = _HANDLERS.get(e["kind"])
        if fn:
            fn(c, e)

    return draining.consume(conn, "notifications", _one, kinds=KINDS)
