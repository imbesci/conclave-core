"""Turns what happened (``events.py``) into notifications: mentions, replies, comments, approvals and finished work.

Features with their own idea of news (monitors, grids, reviews) call ``notify`` themselves. Everything here re-reads the
thing it is about and checks each person against its labels before telling them; ``notify`` checks room and epoch.
"""

from __future__ import annotations

import logging
import re
from collections.abc import Iterable
from typing import Any

from conclave_labels import label_set_readable
from conclave_policy import viewer_permitted

from session_svc.approvals.approval_engine import can_decide_approval_stage, people_for
from session_svc.automation import events
from session_svc.automation.jobs import periodic
from session_svc.live.hub import hub
from session_svc.notifications.notify import notify, user_channel
from session_svc.spaces.membership import _context_label_set

log = logging.getLogger("conclave.notifications")

MAX_DECIDERS = 200
KINDS = {
    "message.posted",
    "comment.created",
    "approval.requested",
    "approval.advanced",
    "approval.decided",
    "task.finished",
}
_ACTIONS = {
    "actions.email_send": "send an email",
    "store1.export": "export records",
    "docs.export": "export a document",
    "conclave.start_session": "start a private session",
    "conclave.copy_to_room": "copy something to another room",
    "conclave.create_grid": "set up a review grid",
    "conclave.post_to_room": "post to another room",
    "conclave.save_draft": "save a draft",
}


def action_words(tool: str) -> str:
    """What the agent wants to do, in plain words. Never an argument: those may be confidential."""
    if tool in _ACTIONS:
        return _ACTIONS[tool]
    name = tool.rpartition(".")[2].replace("_", " ").strip()
    return f"use “{name}”" if name else "take an action"


def principal_name(conn, principal_id: str) -> str:
    row = conn.execute(
        "select display_name from principal where principal_id = %s", (principal_id,)
    ).fetchone()
    return row["display_name"] if row else "Someone"


_name = principal_name


def _can_read(conn, people: Iterable[str], label_ids: Iterable[int]) -> list[str]:
    ids = list(label_ids)
    return [p for p in dict.fromkeys(people) if not ids or label_set_readable(ids, viewer_permitted(conn, p))]


def mentioned(text: str, people: list[dict]) -> list[str]:
    """Who ``@name`` or ``@id`` in ``text`` means. Where two names fit the same spot, the longer one wins."""
    if "@" not in text:
        return []
    low = text.lower()
    hits: dict[int, tuple[int, set[str]]] = {}
    for p in people:
        for target in {p["principal_id"], (p["display_name"] or "").strip()}:
            if not target or f"@{target.lower()}" not in low:
                continue
            for m in re.finditer(
                rf"(?<![\w.+@-])@{re.escape(target)}(?![\w@]|[.+@-]\w)", text, re.IGNORECASE
            ):
                size, who = hits.get(m.start(), (0, set()))
                if len(target) > size:
                    hits[m.start()] = (len(target), {p["principal_id"]})
                elif len(target) == size:
                    who.add(p["principal_id"])
    return sorted({pid for _, who in hits.values() for pid in who})


def _on_message(conn, e: dict) -> None:
    m = conn.execute(
        """select m.*, s.name as space_name, s.kind as space_kind from message m join space s using (space_id)
           where m.message_id = %s""",
        (e["ref_id"],),
    ).fetchone()
    if not m or m["kind"] not in ("chat", "task") or m["space_kind"] == "personal":
        return
    from session_svc.access.viewer_access import effective_thread_visibility

    text = str(m["body"].get("text") or m["body"].get("prompt") or "")
    eff_epoch, eff_labels, _rid = effective_thread_visibility(
        conn,
        {"space_id": m["space_id"], "kind": m["space_kind"]},
        epoch=int(m["epoch"]),
        label_ids=m["label_ids"] or [],
        source_message=m,
    )
    author, room, link = (
        _name(conn, m["author"]),
        m["space_name"],
        f"/spaces/{m['space_id']}/messages/{m['message_id']}",
    )
    common: dict[str, Any] = {
        "body": text[:400],
        "link": link,
        "space_id": m["space_id"],
        "epoch": eff_epoch,
        "label_ids": eff_labels,
    }
    source = {"message_id": m["message_id"], "thread_root_id": m["thread_root_id"], "actor": m["author"]}
    people: list[dict] = []
    if "@" in text:
        people = conn.execute(
            """select p.principal_id, p.display_name from space_member m join principal p using (principal_id)
               join space s using (space_id)
               where m.space_id = %s and p.principal_id <> %s and p.active and not p.is_service
                 and (s.kind <> 'private' or m.joined_epoch <= %s)""",
            (m["space_id"], m["author"], eff_epoch),
        ).fetchall()
    named = _can_read(conn, mentioned(text, people), eff_labels)
    already_read: dict[str, Any] = {}
    if named:
        if m["thread_root_id"]:
            read_rows = conn.execute(
                """select principal_id, last_read_at from thread_read
                   where space_id = %s and thread_root_id = %s and principal_id = any(%s)
                     and last_read_at >= %s""",
                (m["space_id"], m["thread_root_id"], named, m["created_at"]),
            ).fetchall()
        else:
            read_rows = conn.execute(
                """select principal_id, last_read_at from space_read
                   where space_id = %s and principal_id = any(%s)
                     and not marked_unread and last_read_at >= %s""",
                (m["space_id"], named, m["created_at"]),
            ).fetchall()
        already_read = {r["principal_id"]: r["last_read_at"] for r in read_rows}
    for pid in named:
        conn.execute(
            """insert into message_mention (message_id, principal_id, space_id, epoch, label_ids, in_thread, created_at, read_at)
               values (%s, %s, %s, %s, %s, %s, %s, %s) on conflict do nothing""",
            (
                m["message_id"],
                pid,
                m["space_id"],
                eff_epoch,
                eff_labels,
                bool(m["thread_root_id"]),
                m["created_at"],
                already_read.get(pid),
            ),
        )
    notify(
        conn,
        named,
        kind="mention",
        title=f"{author} mentioned you in {room}",
        safe_title=f"{author} mentioned you in {room}",
        source=source,
        dedupe_key=f"mention:{m['message_id']}",
        **common,
    )
    for pid, seen_at in already_read.items():
        conn.execute(
            """update notification set read_at = coalesce(read_at, %s)
               where principal_id = %s and dedupe_key = %s and read_at is null""",
            (seen_at, pid, f"mention:{m['message_id']}"),
        )
    if m["kind"] == "chat" and m["thread_root_id"]:
        in_thread = [
            r["author"]
            for r in conn.execute(
                """select distinct author from message where space_id = %s and kind in ('chat', 'task')
                     and (message_id = %s or thread_root_id = %s)""",
                (m["space_id"], m["thread_root_id"], m["thread_root_id"]),
            ).fetchall()
        ]
        notify(
            conn,
            _can_read(conn, [p for p in in_thread if p not in (m["author"], *named)], eff_labels),
            kind="reply",
            title=f"{author} replied to you in {room}",
            safe_title=f"{author} replied to you in {room}",
            source=source,
            dedupe_key=f"reply:{m['message_id']}",
            group_key=f"reply:{m['thread_root_id']}",
            group_title=f"{{n}} new replies to you in {room}",
            **common,
        )


def _on_comment(conn, e: dict) -> None:
    c = conn.execute(
        """select c.*, s.name as space_name, s.kind as space_kind, a.name as file_name, a.uploaded_by, a.task_id,
                  a.epoch as file_epoch, a.label_ids as file_labels,
                  root.epoch as root_epoch, root.label_ids as root_labels
           from artifact_comment c join space s on s.space_id = c.space_id join artifact a on a.artifact_id = c.artifact_id
           left join artifact_comment root on root.comment_id = c.parent_comment_id
           where c.comment_id = %s and a.deleted_at is null""",
        (e["ref_id"],),
    ).fetchone()
    if not c:
        return
    owner = c["uploaded_by"]
    if not owner and c["task_id"]:
        t = conn.execute("select requested_by from task where task_id = %s", (c["task_id"],)).fetchone()
        owner = t["requested_by"] if t else None
    earlier = [
        r["author"]
        for r in conn.execute(
            "select distinct author from artifact_comment where series_id = %s and comment_id <> %s",
            (c["series_id"], c["comment_id"]),
        ).fetchall()
    ]
    told = {
        r["principal_id"]
        for r in conn.execute(
            """select principal_id from notification
               where space_id = %s and created_at > now() - interval '1 day'
                 and (source ->> 'comment_id' = %s or (source ->> 'feature' = 'comment' and source ->> 'ref' = %s))""",
            (c["space_id"], c["comment_id"], c["comment_id"]),
        ).fetchall()
    }
    eff_epoch = min(
        int(c["epoch"]),
        int(c["file_epoch"]),
        int(c["root_epoch"]) if c["root_epoch"] is not None else int(c["epoch"]),
    )
    labels = sorted(set(c["label_ids"] or []) | set(c["file_labels"] or []) | set(c["root_labels"] or []))
    author = _name(conn, c["author"])
    where = "" if c["space_kind"] == "personal" else f" in {c['space_name']}"
    to = [p for p in ([owner] if owner else []) + earlier if p != c["author"] and p not in told]
    notify(
        conn,
        _can_read(conn, to, labels),
        kind="comment",
        title=f"{author} commented on {c['file_name']}",
        safe_title=f"{author} commented on a file{where}",
        body=c["body"][:400],
        link=f"/spaces/{c['space_id']}/artifacts/{c['artifact_id']}?comment={c['parent_comment_id'] or c['comment_id']}",
        space_id=c["space_id"],
        epoch=eff_epoch,
        label_ids=labels,
        dedupe_key=f"comment:{c['comment_id']}",
        group_key=f"comment:{c['series_id']}",
        group_title=f"{{n}} new comments on {c['file_name']}",
        source={
            "comment_id": c["comment_id"],
            "artifact_id": c["artifact_id"],
            "series_id": c["series_id"],
            "actor": c["author"],
        },
    )


def load_approval(conn, approval_id: str) -> dict | None:
    return conn.execute(
        """select a.*, t.space_id, t.epoch, t.root_task_id, t.status as task_status, s.name as space_name,
                  s.kind as space_kind
           from approval a join task t using (task_id) join space s using (space_id) where a.approval_id = %s""",
        (approval_id,),
    ).fetchone()


def deciders(conn, a: dict) -> list[str]:
    """Everyone who may decide the approval's current stage."""
    stages, i = a["stages"] or [], int(a["current_stage"] or 0)
    stage = stages[i] if i < len(stages) else {}
    ids = (
        [a["approver"]]
        if stage.get("role", "requester") == "requester"
        else people_for(conn, stage, a["space_id"])
    )
    return [p for p in ids if can_decide_approval_stage(conn, a, p)[0]][:MAX_DECIDERS]


def _last_decider(a: dict) -> str | None:
    if not a["stages"]:
        return a["approver"] if a["status"] in ("approved", "declined") else None
    done = [s.get("decided_by") for s in a["stages"] if s.get("decided_by")]
    return done[-1] if done else None


def _publish_settled(conn, rows: list[dict], notify_users: Iterable[str] = ()) -> None:
    for pid in dict.fromkeys([*(r["principal_id"] for r in rows), *(p for p in notify_users if p)]):
        hub.publish_space_event(user_channel(pid), "notification", conn=conn)


def settle_approval(
    conn,
    a: dict,
    why: str,
    *,
    before_stage: int | None = None,
    notify_users: Iterable[str] = (),
) -> None:
    """Nothing is left to do here: mark everyone's "waiting" notification read and say why."""
    rows = conn.execute(
        """update notification set settled = %s, read_at = coalesce(read_at, now())
           where source ->> 'approval_id' = %s and source ? 'approval_id' and kind = 'approval.waiting' and settled = ''
             and (%s::int is null or coalesce((source ->> 'stage')::int, 0) < %s)
           returning principal_id""",
        (why[:200], a["approval_id"], before_stage, before_stage),
    ).fetchall()
    _publish_settled(conn, rows, notify_users)


def settle_feature_request(
    conn,
    request_id: str,
    why: str,
    *,
    up_to_stage: int | None = None,
    notify_users: Iterable[str] = (),
) -> None:
    """Mark waiting feature-approval notifications read and settled for completed stages (or all stages)."""
    rows = conn.execute(
        """update notification set settled = %s, read_at = coalesce(read_at, now())
           where kind = 'feature.approval_requested'
             and source ->> 'feature_request_id' = %s and source ? 'feature_request_id'
             and settled = ''
             and (%s::int is null or coalesce((source ->> 'stage')::int, 1) <= %s)
           returning principal_id""",
        (why[:200], request_id, up_to_stage, up_to_stage),
    ).fetchall()
    _publish_settled(conn, rows, notify_users)


def settle_calculator_promotion(
    conn,
    request_id: str,
    why: str,
    *,
    up_to_stage: int | None = None,
    notify_users: Iterable[str] = (),
) -> None:
    """Mark waiting calculator-promotion approval notifications read and settled for completed stages (or all stages)."""
    rows = conn.execute(
        """update notification set settled = %s, read_at = coalesce(read_at, now())
           where kind = 'calculator.approval_requested'
             and source ->> 'calculator_promotion_id' = %s and source ? 'calculator_promotion_id'
             and settled = ''
             and (%s::int is null or coalesce((source ->> 'stage')::int, 1) <= %s)
           returning principal_id""",
        (why[:200], request_id, up_to_stage, up_to_stage),
    ).fetchall()
    _publish_settled(conn, rows, notify_users)


def settle_page_share(conn, share_id: str, why: str, *, notify_users: Iterable[str] = ()) -> None:
    """A request to share a page was decided or ended: nobody has to look at it any more."""
    rows = conn.execute(
        """update notification set settled = %s, read_at = coalesce(read_at, now())
           where kind = 'page.approval_requested' and source ->> 'page_share_id' = %s and settled = ''
           returning principal_id""",
        (why[:200], share_id),
    ).fetchall()
    _publish_settled(conn, rows, notify_users)


def settle_widget_share(conn, share_id: str, why: str, *, notify_users: Iterable[str] = ()) -> None:
    """The same for a request to share a widget."""
    rows = conn.execute(
        """update notification set settled = %s, read_at = coalesce(read_at, now())
           where kind = 'widget.approval_requested' and source ->> 'widget_share_id' = %s and settled = ''
           returning principal_id""",
        (why[:200], share_id),
    ).fetchall()
    _publish_settled(conn, rows, notify_users)


def settle_monitor_attention(
    conn,
    monitor_id: str,
    why: str,
    *,
    notify_users: Iterable[str] = (),
) -> None:
    """Mark waiting monitor-attention notifications read and settled once the monitor is acted on."""
    rows = conn.execute(
        """update notification set settled = %s, read_at = coalesce(read_at, now())
           where kind = 'monitor.attention'
             and source ->> 'monitor_id' = %s and source ? 'monitor_id'
             and settled = ''
           returning principal_id""",
        (why[:200], monitor_id),
    ).fetchall()
    _publish_settled(conn, rows, notify_users)


def _on_approval(conn, e: dict) -> None:
    a = load_approval(conn, e["ref_id"])
    if not a:
        return
    from session_svc.access.viewer_access import effective_thread_visibility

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
    from session_svc.access.viewer_access import effective_thread_visibility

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

    return events.consume(conn, "notifications", _one, kinds=KINDS)
