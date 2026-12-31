"""How far each person has read each room, and what that leaves unread.

Counts are worked out when asked for, never stored: a count must not include a message the person can't open now, and
people join late, lose access and change groups. One query covers all of a person's rooms, and each room stops at
``CAP``, so 200 rooms cost 200 short index scans.
"""

from __future__ import annotations

from typing import Any

from conclave_policy import viewer_permitted
from fastapi import HTTPException

from session_svc.governance.compliance.wall_crossings import expire_wall_crossings
from session_svc.live.hub.live_hub import hub
from session_svc.notifications.notify import user_channel

CAP = 100
FEED_KINDS = ("chat", "task", "agent")

VISIBLE_SQL = """(n.space_id is null or exists (
  select 1 from space_member vm join space vs using (space_id)
  where vm.space_id = n.space_id and vm.principal_id = n.principal_id
    and (vs.kind <> 'private' or n.epoch is null or n.epoch >= vm.joined_epoch)))
  and n.label_ids <@ %(permitted)s::int[]"""


def member_floor(conn, space_id: str, principal_id: str) -> int:
    """The first epoch this member may see. 404 for everyone else: missing and hidden look the same."""
    expire_wall_crossings(conn, space_id=space_id)
    row = conn.execute(
        """select m.joined_epoch, s.kind from space_member m
             join space s using (space_id) join principal p using (principal_id)
           where m.space_id = %s and m.principal_id = %s and p.active""",
        (space_id, principal_id),
    ).fetchone()
    if not row:
        raise HTTPException(404, "unknown space")
    return int(row["joined_epoch"]) if row["kind"] == "private" else 0


def room_counts(
    conn, principal_id: str, permitted: frozenset[int], space_id: str | None = None
) -> list[dict]:
    return conn.execute(
        """
        select sm.space_id, coalesce(r.muted, false) as muted, coalesce(r.marked_unread, false) as marked_unread,
               coalesce(r.last_read_at, sm.joined_at) as last_read_at, u.n as unread, mn.n as mentions
        from space_member sm
        join space s using (space_id)
        left join space_read r on r.space_id = sm.space_id and r.principal_id = sm.principal_id
        cross join lateral (
          select count(*)::int as n from (
            select 1 from message m
            where m.space_id = sm.space_id and m.created_at > coalesce(r.last_read_at, sm.joined_at)
              and m.thread_root_id is null and m.kind in ('chat', 'task', 'agent') and m.author <> sm.principal_id
              and (s.kind <> 'private' or m.epoch >= sm.joined_epoch) and m.label_ids <@ %(permitted)s::int[]
            limit %(cap)s) x
        ) u
        cross join lateral (
          select count(*)::int as n from (
            select 1 from message_mention mm
            where mm.principal_id = sm.principal_id and mm.space_id = sm.space_id and mm.read_at is null
              and (s.kind <> 'private' or mm.epoch >= sm.joined_epoch) and mm.label_ids <@ %(permitted)s::int[]
            limit %(cap)s) x
        ) mn
        where sm.principal_id = %(pid)s and s.archived_at is null
          and (%(space)s::text is null or sm.space_id = %(space)s)
        order by sm.space_id
        """,
        {"pid": principal_id, "permitted": sorted(permitted), "cap": CAP, "space": space_id},
    ).fetchall()


def summary(conn, principal_id: str) -> dict[str, Any]:
    """Everything the badges need: unread per room, and unread notifications."""
    from session_svc.notifications.delivery.visibility import (
        APPROVAL_REQUEST_KINDS,
        approval_notification_visible,
    )

    expire_wall_crossings(conn, principal_id=principal_id)
    permitted = viewer_permitted(conn, principal_id)
    rooms = [
        r
        for r in room_counts(conn, principal_id, permitted)
        if r["unread"] or r["mentions"] or r["muted"] or r["marked_unread"]
    ]
    rows = conn.execute(
        f"""select n.notification_id, n.principal_id, n.kind, n.settled, n.source from notification n
            where n.principal_id = %(pid)s and n.cleared_at is null and n.read_at is null
              and {VISIBLE_SQL} order by n.updated_at desc limit %(lim)s""",
        {"pid": principal_id, "permitted": sorted(permitted), "lim": CAP * 2},
    ).fetchall()
    vis_cache: dict[tuple[Any, ...], bool] = {}
    visible_rows = [
        r for r in rows if approval_notification_visible(conn, r, for_delivery=False, cache=vis_cache)
    ]
    capped = visible_rows[:CAP]
    approval_n = sum(
        1 for r in capped if r["kind"] in APPROVAL_REQUEST_KINDS and not (r.get("settled") or "").strip()
    )
    return {"rooms": rooms, "notifications": len(capped), "approval_notifications": approval_n}


def mark_room(
    conn,
    principal_id: str,
    space_id: str,
    *,
    message_id: str | None = None,
    unread: bool = False,
    muted: bool | None = None,
    thread_root_id: str | None = None,
) -> dict:
    """Read up to ``message_id`` (or to now), mark unread from ``message_id`` (or from the last message), or mute."""
    floor = member_floor(conn, space_id, principal_id)
    permitted = sorted(viewer_permitted(conn, principal_id))
    conn.execute(
        """insert into space_read (principal_id, space_id, last_read_at)
           select principal_id, space_id, joined_at from space_member where space_id = %s and principal_id = %s
           on conflict do nothing""",
        (space_id, principal_id),
    )
    if thread_root_id:
        from session_svc.messages.threads import require_thread

        space = conn.execute("select * from space where space_id = %s", (space_id,)).fetchone()
        require_thread(conn, space, thread_root_id, principal_id)
        conn.execute(
            """insert into thread_read (principal_id, space_id, thread_root_id, last_read_at)
               values (%s, %s, %s, now())
               on conflict (principal_id, space_id, thread_root_id) do update
                 set last_read_at = greatest(thread_read.last_read_at, now())""",
            (principal_id, space_id, thread_root_id),
        )
        _read_mentions(conn, principal_id, space_id, thread_root_id=thread_root_id)
    elif muted is not None:
        conn.execute(
            "update space_read set muted = %s, updated_at = now() where principal_id = %s and space_id = %s",
            (muted, principal_id, space_id),
        )
    else:
        at = None
        if message_id or unread:
            row = conn.execute(
                """select created_at from message
                   where space_id = %s and epoch >= %s and label_ids <@ %s::int[] and thread_root_id is null
                     and ((%s::text is null and author <> %s and kind = any(%s)) or message_id = %s)
                   order by created_at desc limit 1""",
                (space_id, floor, permitted, message_id, principal_id, list(FEED_KINDS), message_id),
            ).fetchone()
            if message_id and not row:
                raise HTTPException(404, "unknown message")
            at = row["created_at"] if row else None
        if unread:
            conn.execute(
                """update space_read set marked_unread = true, updated_at = now(),
                          last_read_at = coalesce(least(last_read_at, %s::timestamptz - interval '1 microsecond'), last_read_at)
                   where principal_id = %s and space_id = %s""",
                (at, principal_id, space_id),
            )
        else:
            conn.execute(
                """update space_read set marked_unread = false, updated_at = now(),
                          last_read_at = greatest(last_read_at, coalesce(%s::timestamptz, now()))
                   where principal_id = %s and space_id = %s""",
                (at, principal_id, space_id),
            )
            _read_mentions(conn, principal_id, space_id, up_to=at)
    hub.publish_space_event(user_channel(principal_id), "read", conn=conn)
    rows = room_counts(conn, principal_id, frozenset(permitted), space_id)
    return rows[0] if rows else {"space_id": space_id, "unread": 0, "mentions": 0}


def _read_mentions(
    conn, principal_id: str, space_id: str, *, up_to=None, thread_root_id: str | None = None
) -> None:
    """Seeing the message also reads what told the person about it."""
    if thread_root_id:
        seen = conn.execute(
            "select message_id from message where space_id = %s and (thread_root_id = %s or message_id = %s)",
            (space_id, thread_root_id, thread_root_id),
        ).fetchall()
        ids = [r["message_id"] for r in seen]
        conn.execute(
            """update message_mention set read_at = now()
               where principal_id = %s and space_id = %s and read_at is null and message_id = any(%s)""",
            (principal_id, space_id, ids),
        )
        conn.execute(
            """update notification set read_at = now() where principal_id = %s and space_id = %s and read_at is null
               and (source ->> 'thread_root_id' = %s or source ->> 'message_id' = any(%s))
               and kind in ('mention', 'reply', 'task.finished', 'task.failed')""",
            (principal_id, space_id, thread_root_id, ids),
        )
        return
    conn.execute(
        """update message_mention set read_at = now()
           where principal_id = %s and space_id = %s and read_at is null and not in_thread
             and created_at <= coalesce(%s::timestamptz, now())""",
        (principal_id, space_id, up_to),
    )
    conn.execute(
        """update notification n set read_at = now() from message m
           where n.principal_id = %s and n.space_id = %s and n.read_at is null
             and n.kind in ('mention', 'task.finished', 'task.failed')
             and m.message_id = n.source ->> 'message_id' and m.thread_root_id is null
             and m.created_at <= coalesce(%s::timestamptz, now())""",
        (principal_id, space_id, up_to),
    )
