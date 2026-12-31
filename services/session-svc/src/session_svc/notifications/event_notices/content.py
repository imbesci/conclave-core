from __future__ import annotations

from typing import Any

from session_svc.notifications.event_notices.common import _can_read, _name, mentioned
from session_svc.notifications.notify import notify


def _message_notices(conn, m, text, eff_epoch, eff_labels, author, room, link) -> None:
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


def _on_message(conn, e: dict) -> None:
    m = conn.execute(
        """select m.*, s.name as space_name, s.kind as space_kind from message m join space s using (space_id)
           where m.message_id = %s""",
        (e["ref_id"],),
    ).fetchone()
    if not m or m["kind"] not in ("chat", "task") or m["space_kind"] == "personal":
        return
    from session_svc.access.viewer_access.threads import effective_thread_visibility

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
    _message_notices(conn, m, text, eff_epoch, eff_labels, author, room, link)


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
