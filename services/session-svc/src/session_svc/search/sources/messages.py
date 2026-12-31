from __future__ import annotations

from collections.abc import Callable
from typing import Any

from session_svc.search.query import plain_text
from session_svc.search.sources.paging import _IS_MEMBER, Load, _collect, _exact_entries, _page, _want
from session_svc.search.sources.results import Ask, Found, Hit
from session_svc.search.sources.viewer import AGENT


def _text_source(kind: str, load: Load) -> Callable[[Any, Ask], Found]:
    def find(conn, ask: Ask) -> Found:
        by_time = ask.newest or not ask.query
        exact = [] if by_time else load(conn, ask, _exact_entries(conn, ask, kind))
        hits, more = _collect(conn, ask, kind, load, _want(ask), ask.key if by_time else None)
        unique = {h.id: h for h in [*exact, *hits]}
        return _page(ask, list(unique.values()), more)

    return find


def _load_messages(conn, ask: Ask, rows: list[dict]) -> list[Hit]:
    if not rows:
        return []
    found = conn.execute(
        f"""
        select x.message_id, x.space_id, x.epoch, x.author, x.kind, x.label_ids, x.thread_root_id, x.created_at,
               left(conclave_message_text(x.kind, x.body), 60000) as text,
               coalesce(p.display_name, x.body ->> 'author_name') as author_name,
               root.epoch as root_epoch, root.label_ids as root_labels
        from message x {_IS_MEMBER}
        left join principal p on p.principal_id = x.author
        left join message root on root.message_id = x.thread_root_id and root.space_id = x.space_id
        where x.message_id = any(%(ids)s)
        """,
        {"viewer": ask.viewer.principal_id, "ids": [r["ref_id"] for r in rows]},
    ).fetchall()
    out = []
    for r in found:
        if not ask.viewer.can_read(r["space_id"], r["epoch"], r["label_ids"]):
            continue
        if r["thread_root_id"] and (
            r["root_epoch"] is None
            or not ask.viewer.can_read(r["space_id"], r["root_epoch"], r["root_labels"])
        ):
            continue
        agent = r["kind"] == "agent"
        text = plain_text(r["text"])
        out.append(
            Hit(
                kind="answer" if agent else "message",
                id=r["message_id"],
                title="",
                text=text,
                link=f"/spaces/{r['space_id']}/messages/{r['message_id']}",
                space_id=r["space_id"],
                author_id=AGENT if agent else r["author"],
                author_name=None if agent else r["author_name"],
                created_at=r["created_at"],
                rank=ask.query.rank("", text),
                key=(r["created_at"], "", r["message_id"]),
                extra={"reply": bool(r["thread_root_id"]), "to_agent": r["kind"] == "task"},
                labels=frozenset([*(r["label_ids"] or []), *(r["root_labels"] or [])]),
            )
        )
    return out


def _load_notes(conn, ask: Ask, rows: list[dict]) -> list[Hit]:
    if not rows:
        return []
    found = conn.execute(
        f"""
        select x.memory_id, x.space_id, x.epoch, x.label_ids, x.title, x.body, x.created_by, x.created_at,
               p.display_name as author_name
        from memory x {_IS_MEMBER}
        join epoch e on e.space_id = x.space_id and e.epoch = sp.current_epoch and x.label_ids <@ e.permitted_label_ids
        left join principal p on p.principal_id = x.created_by
        where x.memory_id = any(%(ids)s)
        """,
        {"viewer": ask.viewer.principal_id, "ids": [r["ref_id"] for r in rows]},
    ).fetchall()
    out = []
    for r in found:
        if not ask.viewer.can_read(r["space_id"], r["epoch"], r["label_ids"]):
            continue
        title, text = r["title"] or "Pinned note", plain_text(r["body"])
        out.append(
            Hit(
                kind="note",
                id=r["memory_id"],
                title=title,
                text=text,
                link=f"/spaces/{r['space_id']}/notes/{r['memory_id']}",
                space_id=r["space_id"],
                author_id=r["created_by"],
                author_name=r["author_name"],
                created_at=r["created_at"],
                rank=ask.query.rank(title, text),
                key=(r["created_at"], "", r["memory_id"]),
                labels=frozenset(r["label_ids"] or []),
            )
        )
    return out
