"""The morning brief: what is waiting, what happened and what is coming, for one person, as things stand right now.

Built by rule each time it is read or sent, so it only ever shows what the person can open at that moment; nothing of it
is stored. A feature can add its own section with ``@brief_section``.
"""

from __future__ import annotations

import logging
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, time, timedelta
from typing import Any
from zoneinfo import ZoneInfo

from conclave_db import after_commit
from conclave_labels import label_set_readable
from conclave_policy import viewer_permitted

from session_svc.access.permissions import can, permission_scopes
from session_svc.approvals.approval_engine import can_decide_approval_stage, expire_pending_approvals
from session_svc.automation.jobs import periodic, wake_job
from session_svc.config.common import can_view_playbook
from session_svc.governance.compliance import expire_wall_crossings
from session_svc.notifications.event_notices import action_words
from session_svc.notifications.notify import notify_one
from session_svc.notifications.preferences import PREF_COLUMNS, next_brief, preferences, public_url, zone

log = logging.getLogger("conclave.brief")

MAX_LINES = 8
LATE_HOURS = 4


@dataclass(frozen=True)
class Line:
    """One linked line. ``safe`` is what may leave the app; leave it empty when ``text`` itself is safe.

    ``labels`` are those of what ``text`` quotes. An agent gets a line without them in its safe wording only."""

    text: str
    link: str
    safe: str = ""
    at: datetime | None = None
    labels: frozenset[int] | None = None


@dataclass(frozen=True)
class Reader:
    principal_id: str
    permitted: frozenset[int]
    now: datetime
    since: datetime
    tz: ZoneInfo

    def can_read(self, label_ids) -> bool:
        return label_set_readable(label_ids or [], self.permitted)


Section = Callable[[Any, Reader], list[Line]]
_SECTIONS: dict[str, tuple[int, str, Section]] = {}


def brief_section(name: str, title: str, *, order: int) -> Callable[[Section], Section]:
    """Add ``fn(conn, reader) -> list[Line]`` to the brief. Return only what ``reader`` may see now."""

    def register(fn: Section) -> Section:
        _SECTIONS[name] = (order, title, fn)
        return fn

    return register


_MEMBER = """join space s on s.space_id = x.space_id
             join space_member sm on sm.space_id = x.space_id and sm.principal_id = %(pid)s
             and (s.kind <> 'private' or x.epoch >= sm.joined_epoch)"""


@brief_section("waiting", "Waiting for you", order=10)
def _waiting(conn, r: Reader) -> list[Line]:
    wide = can(conn, r.principal_id, "approvals.compliance") or bool(
        permission_scopes(conn, r.principal_id, "approvals.division")
    )
    rows = conn.execute(
        """select a.*, t.space_id, t.epoch, s.name as space_name, s.kind as space_kind, sm.principal_id is not null as inside
           from approval a join task t using (task_id) join space s using (space_id)
           left join space_member sm on sm.space_id = t.space_id and sm.principal_id = %s
           where a.status = 'pending' and t.status = 'running' and (a.approver = %s or sm.principal_id is not null or %s
               or exists (select 1 from role_holder h where h.principal_id = %s
                            and h.role_id = a.stages -> a.current_stage ->> 'role_id'
                            and h.scope_id in ('*', a.stages -> a.current_stage ->> 'division_id')))
           order by a.created_at limit 300""",
        (r.principal_id, r.principal_id, wide, r.principal_id),
    ).fetchall()
    out = []
    for a in rows:
        if not can_decide_approval_stage(conn, a, r.principal_id)[0]:
            continue
        where = f" in {a['space_name']}" if a["inside"] and a["space_kind"] != "personal" else ""
        out.append(
            Line(
                f"Approve or decline: {action_words(a['tool'])}{where}",
                f"/inbox/{a['approval_id']}",
                at=a["created_at"],
            )
        )
    asked = conn.execute(
        """select q.space_id, q.message_id, q.label_ids, q.created_at, s.name as space_name, s.kind as space_kind
           from agent_question q join task t using (task_id) join space s on s.space_id = q.space_id
           join space_member sm on sm.space_id = q.space_id and sm.principal_id = t.requested_by
             and (s.kind <> 'private' or q.epoch >= sm.joined_epoch)
           where q.status = 'pending' and t.requested_by = %s order by q.created_at limit 50""",
        (r.principal_id,),
    ).fetchall()
    for q in asked:
        if r.can_read(q["label_ids"]):
            where = f" in {q['space_name']}" if q["space_kind"] != "personal" else ""
            out.append(
                Line(
                    f"Answer the agent’s question{where}",
                    f"/spaces/{q['space_id']}/messages/{q['message_id']}",
                    at=q["created_at"],
                )
            )
    return out


@brief_section("alerts", "Alerts", order=20)
def _alerts(conn, r: Reader) -> list[Line]:
    from session_svc.notifications.delivery import safe_outside_title

    rows = conn.execute(
        """select x.* from notification x left join space s using (space_id)
           left join space_member sm on sm.space_id = x.space_id and sm.principal_id = x.principal_id
           where x.principal_id = %s and x.severity = 'alert' and x.created_at > %s and x.cleared_at is null
             and (x.space_id is null or (sm.principal_id is not null
                  and (s.kind <> 'private' or x.epoch is null or x.epoch >= sm.joined_epoch)))
           order by x.created_at desc limit 50""",
        (r.principal_id, r.since),
    ).fetchall()
    out = [
        Line(
            n["title"],
            n["link"] or "/notifications",
            safe=safe_outside_title(conn, n),
            at=n["created_at"],
            labels=frozenset(n["label_ids"] or []),
        )
        for n in rows
        if r.can_read(n["label_ids"])
    ]
    runs = conn.execute(
        f"""select p.name, x.label_ids, x.space_id, x.message_id, s.name as space_name, s.kind as space_kind, pr.completed_at
            from playbook_run pr join playbook p using (playbook_id) join message x on x.message_id = pr.delivered_message_id
            {_MEMBER} where pr.status = 'done' and pr.material_change and pr.completed_at > %(since)s
            order by pr.completed_at desc limit 50""",
        {"pid": r.principal_id, "since": r.since},
    ).fetchall()
    for x in runs:
        if not r.can_read(x["label_ids"]):
            continue
        where = "" if x["space_kind"] == "personal" else f" in {x['space_name']}"
        out.append(
            Line(
                f"“{x['name']}” found a notable change{where}",
                f"/spaces/{x['space_id']}/messages/{x['message_id']}",
                safe=f"A scheduled playbook found a notable change{where}",
                at=x["completed_at"],
                labels=frozenset(x["label_ids"] or []),
            )
        )
    return out


@brief_section("mentions", "Mentions you haven’t read", order=30)
def _mentions(conn, r: Reader) -> list[Line]:
    rows = conn.execute(
        f"""select x.label_ids, x.space_id, x.message_id, x.created_at, s.name as space_name, s.kind as space_kind, p.display_name
            from message_mention x join message m using (message_id) left join principal p on p.principal_id = m.author
            {_MEMBER} where x.principal_id = %(pid)s and x.read_at is null order by x.created_at desc limit 50""",
        {"pid": r.principal_id},
    ).fetchall()
    out: list[Line] = []
    for x in rows:
        if not r.can_read(x["label_ids"]):
            continue
        where = "" if x["space_kind"] == "personal" else f" in {x['space_name']}"
        out.append(
            Line(
                f"{x['display_name'] or 'Someone'} mentioned you{where}",
                f"/spaces/{x['space_id']}/messages/{x['message_id']}",
                at=x["created_at"],
            )
        )
    return out


@brief_section("finished", "Finished work", order=40)
def _finished(conn, r: Reader) -> list[Line]:
    rows = conn.execute(
        f"""select x.label_ids, x.space_id, x.message_id, x.created_at, s.name as space_name, s.kind as space_kind, t.status,
                   (select q.body ->> 'prompt' from message q where q.task_id = t.task_id and q.kind = 'task'
                    order by q.created_at limit 1) as prompt
            from task t join message x on x.task_id = t.task_id and x.kind = 'agent'
            {_MEMBER} where t.requested_by = %(pid)s and t.parent_task_id is null and t.purpose = 'chat'
              and t.status in ('done', 'failed') and t.ended_at > %(since)s
            order by t.ended_at desc limit 50""",
        {"pid": r.principal_id, "since": r.since},
    ).fetchall()
    out = []
    for x in rows:
        if not r.can_read(x["label_ids"]):
            continue
        where = "" if x["space_kind"] == "personal" else f" in {x['space_name']}"
        state = "An answer is ready" if x["status"] == "done" else "Work didn’t finish"
        asked = " ".join((x["prompt"] or "").split())
        text = (
            f"{state}{where}: “{asked[:90]}{'…' if len(asked) > 90 else ''}”" if asked else f"{state}{where}"
        )
        out.append(
            Line(
                text,
                f"/spaces/{x['space_id']}/messages/{x['message_id']}",
                safe=f"{state}{where}",
                at=x["created_at"],
                labels=frozenset(x["label_ids"] or []),
            )
        )
    more = conn.execute(
        """select * from notification where principal_id = %s and kind not like 'task.%%' and severity = 'info'
             and kind ~ '\\.(finished|failed|done|ready)$' and created_at > %s and cleared_at is null
           order by created_at desc limit 20""",
        (r.principal_id, r.since),
    ).fetchall()
    from session_svc.notifications.delivery import safe_outside_title, visible

    return out + [
        Line(
            n["title"],
            n["link"] or "/notifications",
            safe=safe_outside_title(conn, n),
            at=n["created_at"],
            labels=frozenset(n["label_ids"] or []),
        )
        for n in more
        if visible(conn, n)
    ]


def _monitors(conn, r: Reader, where: str, params: dict[str, Any]) -> list[dict]:
    """Monitors live in their own feature; without its table there is nothing to say."""
    if not conn.execute("select to_regclass('monitor') as t").fetchone()["t"]:
        return []
    rows = conn.execute(
        f"select x.monitor_id, x.name, x.state, x.label_ids, x.next_check_at from monitor x {_MEMBER} where {where} limit 50",
        {"pid": r.principal_id, **params},
    ).fetchall()
    return [x for x in rows if r.can_read(x["label_ids"])]


@brief_section("monitors", "Monitors that need attention", order=50)
def _monitor_attention(conn, r: Reader) -> list[Line]:
    return [
        Line(
            f"{x['name']}: {'waiting for you to confirm it' if x['state'] == 'confirm' else 'couldn’t check'}",
            f"/monitors/{x['monitor_id']}",
            safe="A monitor needs attention",
            labels=frozenset(x["label_ids"] or []),
        )
        for x in _monitors(conn, r, "x.state in ('attention', 'confirm')", {})
    ]


@brief_section("grids", "Data rooms", order=55)
def _grids(conn, r: Reader) -> list[Line]:
    if not conn.execute("select to_regclass('grid') as t").fetchone()["t"]:
        return []
    rows = conn.execute(
        f"""select x.grid_id, x.space_id, x.title, x.label_ids, x.updated_at, s.name as space_name,
                   s.kind as space_kind, sm.joined_epoch
            from grid x {_MEMBER}
            where x.updated_at > %(since)s
            order by x.updated_at desc limit 50""",
        {"pid": r.principal_id, "since": r.since},
    ).fetchall()
    permitted = sorted(r.permitted)
    out: list[Line] = []
    for g in rows:
        if not r.can_read(g["label_ids"]):
            continue
        floor = int(g["joined_epoch"]) if g["space_kind"] == "private" else 0
        counts = conn.execute(
            """select count(*) filter (where c.state = 'answered')::int as answered,
                      count(*) filter (where c.flag <> '')::int as flagged
               from grid_cell c
               join grid_row gr on gr.row_id = c.row_id
               join grid_column gc on gc.column_id = c.column_id
               join artifact a on a.artifact_id = gr.artifact_id
               left join grid_answer ans on ans.answer_id = coalesce(c.correction_id, c.answer_id)
               where c.grid_id = %s
                 and gr.epoch >= %s and gr.label_ids <@ %s::int[]
                 and gc.epoch >= %s and gc.label_ids <@ %s::int[]
                 and a.epoch >= %s and a.label_ids <@ %s::int[]
                 and c.label_ids <@ %s::int[]
                 and (ans.answer_id is null or (ans.epoch >= %s and ans.label_ids <@ %s::int[]))""",
            (g["grid_id"], floor, permitted, floor, permitted, floor, permitted, permitted, floor, permitted),
        ).fetchone()
        answered, flagged = int(counts["answered"] or 0), int(counts["flagged"] or 0)
        if not answered and not flagged:
            continue
        bits = [f"{answered} answered" if answered else "", f"{flagged} flagged" if flagged else ""]
        detail = ", ".join(b for b in bits if b)
        where = "" if g["space_kind"] == "personal" else f" in {g['space_name']}"
        text_where = "" if g["space_kind"] == "personal" else f" ({g['space_name']})"
        out.append(
            Line(
                f"{g['title']}{text_where}: {detail}",
                f"/grids/{g['grid_id']}",
                safe=f"Review grid updated{where}",
                at=g["updated_at"],
            )
        )
    return out


from session_svc.automation.cron import cron_times


@brief_section("today", "Scheduled today", order=60)
def _today(conn, r: Reader) -> list[Line]:
    midnight = datetime.combine(r.now.astimezone(r.tz).date() + timedelta(days=1), time(0), tzinfo=r.tz)
    out: list[Line] = []
    rows = conn.execute(
        """select distinct on (coalesce(p.division_id, ''), p.slug) p.*, s.name as space_name, s.kind as space_kind
           from playbook p join space s using (space_id) join space_member sm using (space_id)
           where sm.principal_id = %s order by coalesce(p.division_id, ''), p.slug, p.version desc limit 200""",
        (r.principal_id,),
    ).fetchall()
    for p in rows:
        if (
            not p["schedule_enabled"]
            or not (p["schedule_cron"] or "").strip()
            or not can_view_playbook(conn, p, r.principal_id)
        ):
            continue
        where = "" if p["space_kind"] == "personal" else f" in {p['space_name']}"
        for at in cron_times(
            p["schedule_cron"], ZoneInfo(p["schedule_timezone"] or "America/New_York"), r.now, midnight, 1
        ):
            out.append(
                Line(
                    f"{at.astimezone(r.tz):%H:%M} {p['name']}{where}",
                    f"/spaces/{p['space_id']}",
                    safe=f"{at.astimezone(r.tz):%H:%M} Scheduled playbook{where}",
                    at=at,
                )
            )
    for x in _monitors(
        conn,
        r,
        "x.state = 'watching' and x.next_check_at >= %(now)s and x.next_check_at < %(end)s",
        {"now": r.now, "end": midnight},
    ):
        out.append(
            Line(
                f"{x['next_check_at'].astimezone(r.tz):%H:%M} Monitor: {x['name']}",
                f"/monitors/{x['monitor_id']}",
                safe=f"{x['next_check_at'].astimezone(r.tz):%H:%M} A monitor checks",
                at=x["next_check_at"],
            )
        )
    return sorted(out, key=lambda x: x.at or r.now)


def _gather(
    conn, principal_id: str, now: datetime, only: tuple[str, ...] | None
) -> tuple[Reader, list[tuple[str, str, list[Line]]], bool]:
    """Who reads, (section, title, lines), and whether a section failed and is missing."""
    expire_wall_crossings(conn, principal_id=principal_id)
    expire_pending_approvals(conn)
    pref = preferences(conn, principal_id)
    half_a_day_ago = now - timedelta(hours=12)
    last = next(
        (at for at in (pref["brief_last_sent_at"], pref["brief_prev_sent_at"]) if at and at < half_a_day_ago),
        None,
    )
    since = last if last and last > now - timedelta(days=4) else now - timedelta(days=1)
    reader = Reader(principal_id, viewer_permitted(conn, principal_id), now, since, zone(pref))
    sections, failed = [], False
    for name, (_, title, fn) in sorted(_SECTIONS.items(), key=lambda kv: kv[1][0]):
        if only is not None and name not in only:
            continue
        try:
            with conn.transaction():
                lines = fn(conn, reader)
        except Exception:
            log.exception("brief section %s failed", name)
            failed = True
            continue
        if lines:
            sections.append((name, title, lines))
    return reader, sections, failed


def brief_lines(
    conn, principal_id: str, *, only: tuple[str, ...]
) -> tuple[datetime, list[tuple[str, str, list[Line]]], bool]:
    """Since when, and (section, title, lines) of the sections in ``only``, and whether one is missing."""
    reader, sections, failed = _gather(conn, principal_id, datetime.now(UTC), only)
    return reader.since, sections, failed


def build_brief(conn, principal_id: str, *, now: datetime | None = None) -> dict[str, Any]:
    now = now or datetime.now(UTC)
    reader, found, _ = _gather(conn, principal_id, now, None)
    sections = [
        {
            "id": name,
            "title": title,
            "total": len(lines),
            "lines": [
                {"text": x.text, "safe": x.safe or x.text, "link": x.link, "at": x.at}
                for x in lines[:MAX_LINES]
            ],
        }
        for name, title, lines in found
    ]
    local = now.astimezone(reader.tz)
    return {
        "date": local.date().isoformat(),
        "since": reader.since,
        "sections": sections,
        "headline": _headline(sections),
    }


def _headline(sections: list[dict]) -> str:
    if not sections:
        return "Nothing needs you this morning."
    words = {
        "waiting": ("approval waiting", "approvals waiting"),
        "alerts": ("alert", "alerts"),
        "mentions": ("unread mention", "unread mentions"),
        "finished": ("piece of finished work", "pieces of finished work"),
        "monitors": ("monitor that needs attention", "monitors that need attention"),
        "grids": ("data room with updates", "data rooms with updates"),
        "today": ("thing scheduled today", "things scheduled today"),
    }
    parts = []
    for s in sections:
        one, many = words.get(s["id"], (s["title"].lower(), s["title"].lower()))
        parts.append(f"{s['total']} {one if s['total'] == 1 else many}")
    return (", ".join(parts[:-1]) + " and " + parts[-1] if len(parts) > 1 else parts[0]) + "."


def outside_brief(conn, brief: dict, allow_body: bool) -> dict[str, Any]:
    """The brief as another app may show it: counts, and each line in its safe wording. ``allow_body`` changes nothing
    here, because a brief gathers from private rooms too."""
    return {
        "title": f"Your morning brief: {brief['headline']}",
        "body": "",
        "label": "Morning brief",
        "path": "/notifications/brief",
        "link": public_url("/notifications/brief"),
        "urgent": False,
        "kind": "brief",
        "source": {},
        "items": [
            {"title": x["safe"], "link": public_url(x["link"])} for s in brief["sections"] for x in s["lines"]
        ][:10],
        "sections": [
            {
                "title": s["title"],
                "items": [{"title": x["safe"], "link": public_url(x["link"])} for x in s["lines"]],
            }
            for s in brief["sections"]
        ],
    }


_DUE = """from user_preference up join principal p using (principal_id)
          where up.brief_enabled and up.next_brief_at <= now() and p.active and not p.is_service"""


@periodic("morning-brief", seconds=20)
def send_briefs(conn) -> int:
    """Start the next brief that is due: one person each time, and straight on to the next while any are waiting.

    One at a time because a job is one transaction. Writing a brief takes a while and its reader's row of
    ``user_preference`` stays locked until the job commits. With everyone who is due locked together, any of them saving
    a setting would wait for all the briefs before theirs.
    """
    from session_svc.features.features import is_firm_feature_enabled

    if not is_firm_feature_enabled(conn, "digest"):
        return 0
    now = datetime.now(UTC)
    pref = conn.execute(
        f"select {PREF_COLUMNS} {_DUE} order by up.next_brief_at limit 1 for update of up skip locked"
    ).fetchone()
    if not pref:
        return 0
    sent = _start_brief(conn, pref, now)
    if conn.execute(f"select 1 {_DUE} limit 1").fetchone():
        after_commit(conn, lambda: wake_job("morning-brief"))
    return sent


def _start_brief(conn, pref: dict, now: datetime) -> int:
    """One person's brief for the local date it was due on. ``brief_last_for_date`` only ever moves forward, which makes
    each date's brief happen once: after a clock change, a moved time zone, or on a second replica."""
    from session_svc.features.features import is_feature_enabled
    from session_svc.notifications.delivery import queue_brief

    pid = pref["principal_id"]
    for_date = pref["next_brief_at"].astimezone(zone(pref)).date()
    conn.execute(
        "update user_preference set next_brief_at = %s where principal_id = %s", (next_brief(pref, now), pid)
    )
    if not is_feature_enabled(conn, "digest", pid):
        return 0
    if pref["next_brief_at"] < now - timedelta(hours=LATE_HOURS):
        return 0
    if pref["brief_last_for_date"] is not None and pref["brief_last_for_date"] >= for_date:
        return 0
    conn.execute(
        """update user_preference set brief_last_for_date = %s, brief_prev_sent_at = brief_last_sent_at,
                  brief_last_sent_at = %s where principal_id = %s""",
        (for_date, now, pid),
    )
    try:
        with conn.transaction():
            brief = build_brief(conn, pid, now=now)
            if not brief["sections"] and pref["brief_when_empty"] == "none":
                return 0
            notification_id = notify_one(
                conn,
                pid,
                kind="brief",
                title=f"Your morning brief: {brief['headline']}",
                link="/notifications/brief",
                dedupe_key=f"brief:{for_date}",
                source={"for_date": for_date.isoformat()},
            )
            if notification_id:
                queue_brief(conn, notification_id, pid, pref["brief_channels"])
            return 1
    except Exception:
        log.exception("could not prepare the brief of %s for %s", pid, for_date)
    return 0
