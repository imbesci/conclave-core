from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from conclave_labels import label_set_readable
from fastapi import HTTPException

from session_svc.access.viewer_access.rooms import room_scope
from session_svc.access.viewer_access.threads import message_visible_in_scope
from session_svc.messages.schemas import ArtifactIn


def _same_run_file(conn, body: ArtifactIn, min_epoch: int) -> dict | None:
    """The latest file this very task already saved under the same name, if any.

    Not the whole run's: two subagents that each save a ``summary.xlsx`` made two files, not two versions of one. That is
    on purpose. To revise a file from another task, name it with ``series_id`` or ``parent_artifact_id``; a name in common
    never lets a subagent replace its lead's file or a sibling's.

    None too when somebody outside the run has saved a newer version of that file since: this one doesn't have their
    changes, so it starts a file of its own and theirs stays the newest."""
    task = conn.execute(
        "select root_task_id from task where task_id = %s and space_id = %s", (body.task_id, body.space_id)
    ).fetchone()
    if not task:
        return None
    conn.execute(
        "select pg_advisory_xact_lock(hashtextextended(%s, 0))",
        (f"artifact-name:{body.task_id}:{body.name}",),
    )
    mine = conn.execute(
        """
        select a.artifact_id, a.series_id, a.epoch, a.label_ids
        from artifact a
        where a.task_id = %s and a.space_id = %s and a.name = %s and a.kind = %s
          and a.uploaded_by is null and a.epoch between %s and %s
        order by a.created_at desc, a.version desc
        limit 1
        """,
        (body.task_id, body.space_id, body.name, body.kind, min_epoch, body.epoch),
    ).fetchone()
    if not mine:
        return None
    conn.execute("select artifact_id from artifact where series_id = %s for update", (mine["series_id"],))
    top = conn.execute(
        """select t.root_task_id from artifact a left join task t on t.task_id = a.task_id
           where a.series_id = %s order by a.version desc, a.created_at desc limit 1""",
        (mine["series_id"],),
    ).fetchone()
    return mine if top["root_task_id"] == task["root_task_id"] else None


def latest_versions(conn, artifact_ids: list) -> list:
    """The same list without files that a later version in the list replaces."""
    ids = [a for a in artifact_ids if isinstance(a, str)]
    if len(ids) < 2:
        return artifact_ids
    rows = conn.execute(
        "select artifact_id, series_id, version from artifact where artifact_id = any(%s)", (ids,)
    ).fetchall()
    top: dict[str, int] = {}
    for r in rows:
        top[r["series_id"]] = max(top.get(r["series_id"], 0), r["version"])
    replaced = {r["artifact_id"] for r in rows if r["version"] < top[r["series_id"]]}
    return [a for a in artifact_ids if not (isinstance(a, str) and a in replaced)]


def _viewer_message_scope(conn, space_id: str, viewer: str) -> tuple[dict, int, set[int]]:
    """Verify viewer access to a space and return ``(space, min_epoch, permitted_label_ids)``."""
    return room_scope(conn, space_id, viewer, not_member_status=403, not_member_detail="not a member")


Place = tuple[datetime, str]


def _place(row: dict) -> str:
    return f"{row['created_at'].isoformat()}|{row['message_id']}"


def _read_place(cursor: str) -> Place:
    at, _, message_id = cursor.partition("|")
    try:
        when = datetime.fromisoformat(at)
    except ValueError as exc:
        raise HTTPException(400, "that isn't a place in this conversation") from exc
    if when.tzinfo is None or not message_id:
        raise HTTPException(400, "that isn't a place in this conversation")
    return when, message_id


def _annotate_removed_artifacts(conn, space_id: str, rows: list[dict]) -> list[dict]:
    """Mark soft-removed scenario/artifact cards, agent answer artifacts, and calculation runs on messages."""
    ref_ids: set[str] = set()
    for r in rows:
        body = r.get("body")
        if not isinstance(body, dict):
            continue
        for att in body.get("attachments") or []:
            if isinstance(att, dict) and att.get("artifact_id"):
                ref_ids.add(str(att["artifact_id"]))
        for art in body.get("artifacts") or []:
            if isinstance(art, str) and art.strip():
                ref_ids.add(art.strip())
            elif isinstance(art, dict) and art.get("artifact_id"):
                ref_ids.add(str(art["artifact_id"]))
        for calc in body.get("calculations") or []:
            if isinstance(calc, dict) and calc.get("scenario_id"):
                ref_ids.add(str(calc["scenario_id"]))
    if not ref_ids:
        return rows
    removed_by_id = {
        row["artifact_id"]: row
        for row in conn.execute(
            """select artifact_id, title, name, kind, render_mode, version
               from artifact
               where space_id = %s and artifact_id = any(%s) and deleted_at is not null""",
            (space_id, sorted(ref_ids)),
        ).fetchall()
    }
    if not removed_by_id:
        return rows
    out: list[dict] = []
    for r in rows:
        body = r.get("body")
        if not isinstance(body, dict):
            out.append(r)
            continue
        changed = False
        next_body = dict(body)
        if isinstance(body.get("attachments"), list):
            att_changed = False
            new_atts = []
            for att in body["attachments"]:
                if isinstance(att, dict) and str(att.get("artifact_id") or "") in removed_by_id:
                    new_atts.append({**att, "removed": True})
                    att_changed = True
                else:
                    new_atts.append(att)
            if att_changed:
                next_body["attachments"] = new_atts
                changed = True
        if isinstance(body.get("artifacts"), list):
            art_changed = False
            new_arts = []
            for art in body["artifacts"]:
                aid = (
                    art.strip()
                    if isinstance(art, str)
                    else (str(art.get("artifact_id") or "") if isinstance(art, dict) else "")
                )
                info = removed_by_id.get(aid)
                if info is not None:
                    stub = {
                        "artifact_id": info["artifact_id"],
                        "title": info["title"] or info["name"],
                        "name": info["name"],
                        "kind": info["kind"],
                        "render_mode": info["render_mode"] or info["kind"],
                        "version": int(info["version"] or 1),
                        "removed": True,
                    }
                    new_arts.append({**art, **stub} if isinstance(art, dict) else stub)
                    art_changed = True
                else:
                    new_arts.append(art)
            if art_changed:
                next_body["artifacts"] = new_arts
                changed = True
        if isinstance(body.get("calculations"), list):
            calc_changed = False
            new_calcs = []
            for calc in body["calculations"]:
                if isinstance(calc, dict) and str(calc.get("scenario_id") or "") in removed_by_id:
                    new_calcs.append({**calc, "scenario_removed": True})
                    calc_changed = True
                else:
                    new_calcs.append(calc)
            if calc_changed:
                next_body["calculations"] = new_calcs
                changed = True
        out.append({**r, "body": next_body} if changed else r)
    return out


def _readable_message(conn, space: dict, min_epoch: int, mine: set[int], message_id: str) -> dict:
    row = conn.execute(
        """
        select message_id, space_id, epoch, author, kind, body, label_ids, task_id, thread_root_id, created_at
        from message
        where space_id = %s and message_id = %s
        """,
        (space["space_id"], message_id),
    ).fetchone()
    if not message_visible_in_scope(conn, space, min_epoch, mine, row):
        raise HTTPException(404, "unknown message")
    return _annotate_removed_artifacts(conn, space["space_id"], [row])[0]


def _feed(
    conn,
    space_id: str,
    scope: tuple[int, set[int]],
    *,
    limit: int,
    root: str | None = None,
    side: Literal["<", "<=", ">"] = "<",
    place: Place | None = None,
    include_reply_counts: bool = True,
) -> list[dict]:
    """Up to ``limit`` readable messages of a room (or of the thread under ``root``), oldest first: those nearest to
    ``place`` on one ``side`` of it, or the newest. Hidden rows are left out by the query itself, so a page is never
    short because of them, and only readable replies are counted."""
    p: dict[str, Any] = {
        "space": space_id,
        "since": scope[0],
        "labels": sorted(scope[1]),
        "root": root,
        "limit": limit,
    }
    where = "m.thread_root_id = %(root)s" if root else "m.thread_root_id is null"
    if place:
        where += f" and (m.created_at, m.message_id) {side} (%(at)s, %(id)s)"
        p |= {"at": place[0], "id": place[1]}
    way = "asc" if side == ">" else "desc"
    replies = (
        "0"
        if (root or not include_reply_counts)
        else """(select count(*)::int from message r where r.space_id = m.space_id and r.thread_root_id = m.message_id
                 and r.kind <> 'steer' and r.epoch >= %(since)s and r.label_ids <@ %(labels)s::int[])"""
    )
    rows = conn.execute(
        f"""
        select m.message_id, m.epoch, m.author, m.kind, m.body, m.label_ids, m.task_id, m.thread_root_id, m.created_at,
               {replies} as reply_count
        from message m
        where m.space_id = %(space)s and {where} and m.kind <> 'steer' and m.epoch >= %(since)s and m.label_ids <@ %(labels)s::int[]
        order by m.created_at {way}, m.message_id {way} limit %(limit)s
        """,
        p,
    ).fetchall()
    rows = [r for r in rows if label_set_readable(r["label_ids"], scope[1])]
    ordered = rows if side == ">" else rows[::-1]
    return _annotate_removed_artifacts(conn, space_id, ordered)
