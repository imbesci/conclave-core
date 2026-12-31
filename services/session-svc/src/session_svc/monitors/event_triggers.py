"""What happened elsewhere that a monitor should look at: files, library documents, warehouse and client records.

Most of it can't matter to most monitors and is dropped here. The rest makes one check a few minutes later, however many
changes come in a burst. A new upload that names a subject is reported at once, without a run, because core has its text.
"""

from __future__ import annotations

import json
import re
from typing import Any

from conclave_labels import label_set_readable

from session_svc.automation.events import draining
from session_svc.automation.jobs import periodic
from session_svc.files.uploads.router import _escape_ilike
from session_svc.monitors.checks.alerts import raise_alerts
from session_svc.monitors.checks.mentions import mentions, quote_naming
from session_svc.monitors.checks.watcher_run import BURST
from session_svc.monitors.readings.subjects import distinctive_words, names_subject
from session_svc.monitors.store import newest_member_epoch, reading_floor

MAX_PENDING = 50


_MONITOR_EVENT_KINDS = (
    "file.uploaded",
    "file.text_ready",
    "artifact.created",
    "artifact.revised",
    "document.added",
    "document.changed",
    "data.changed",
)


@periodic("monitor-events", seconds=5)
def _on_events(conn) -> int:
    seen_files: set[str] = set()
    noticed: dict[str, dict[str, Any]] = {}
    told_by: dict[str, list[int]] = {}

    def _one(c, e: dict) -> None:
        kind = e["kind"]
        if (
            kind in ("file.uploaded", "file.text_ready", "artifact.created", "artifact.revised")
            and e["ref_id"]
        ):
            if e["ref_id"] in seen_files:
                return
            mine: dict[str, dict[str, Any]] = {}
            if _file_event(c, e, mine):
                seen_files.add(e["ref_id"])
            for mid, n in mine.items():
                told_by.setdefault(mid, []).append(int(e["event_id"]))
                if (all_of := noticed.setdefault(mid, n)) is not n:
                    all_of["alerts"] += n["alerts"]
                    all_of["epoch"] = min(all_of["epoch"], n["epoch"])
                    all_of["by"] = n["by"] if n["by"] == all_of["by"] else None
        elif kind in ("document.added", "document.changed") and e["ref_id"]:
            _document_event(c, e)
        elif kind == "data.changed":
            _data_event(c, e)

    def _tell(c) -> dict[int, BaseException]:
        """One message per monitor, however many files came in together."""
        again: dict[int, BaseException] = {}
        for mid, n in noticed.items():
            try:
                with c.transaction():
                    raise_alerts(c, n["monitor"], n["space"], n["alerts"], epoch=n["epoch"], skip=n["by"])
            except Exception as exc:
                again |= dict.fromkeys(told_by[mid], exc)
        return again

    draining.consume(conn, "monitors", _one, kinds=_MONITOR_EVENT_KINDS, finish=_tell)
    return len(noticed)


def _look_soon(conn, monitor_ids: list[str]) -> None:
    if monitor_ids:
        conn.execute(
            "update monitor set event_due_at = coalesce(event_due_at, now() + %s) where monitor_id = any(%s)",
            (BURST, monitor_ids),
        )


def _file_event(conn, e: dict, noticed: dict[str, dict[str, Any]]) -> bool:
    """A file or output appeared, changed, or had its text read. Waits for ``file.text_ready`` while text is pending."""
    art = conn.execute(
        """select a.*, s.kind as space_kind, s.current_epoch, p.permitted_label_ids, ft.state as text_state
           from artifact a join space s using (space_id)
           join epoch p on p.space_id = s.space_id and p.epoch = s.current_epoch
           left join file_text ft on ft.artifact_id = a.artifact_id
           where a.artifact_id = %s and a.deleted_at is null""",
        (e["ref_id"],),
    ).fetchone()
    if not art or not label_set_readable(art["label_ids"], set(art["permitted_label_ids"])):
        return False
    if e["kind"] == "file.uploaded" and art["text_state"] is not None:
        return False
    if art["text_state"] in ("waiting", "reading", "failed"):
        return False
    if art["epoch"] < newest_member_epoch(conn, art["space_id"], art["space_kind"]):
        return False
    monitors = conn.execute(
        "select * from monitor where space_id = %s and state in ('watching', 'attention') and 'files' = any(on_changes) limit 200",
        (art["space_id"],),
    ).fetchall()
    if not monitors:
        return True
    series = {
        r["artifact_id"]
        for r in conn.execute(
            "select artifact_id from artifact where space_id = %s and series_id = %s and deleted_at is null",
            (art["space_id"], art["series_id"]),
        ).fetchall()
    }
    uploaded = art["uploaded_by"] is not None and art["task_id"] is None and art["version"] == 1
    due, seen = [], {}
    for m in monitors:
        if reading_floor(conn, m, art["space_kind"]) > art["epoch"]:
            continue
        named = []
        for s in m["subjects"]:
            if s["name"] not in seen:
                seen[s["name"]] = _where_named(conn, art, s["name"])
            if seen[s["name"]] is not None:
                named.append((s, seen[s["name"]]))
        known_source = any(src.get("artifact_id") in series for src in m["sources"])
        if m["figures"] and (named or known_source):
            due.append(m["monitor_id"])
        if not uploaded:
            continue
        labels = sorted(set(art["label_ids"]) | set(m["label_ids"]))
        alerts = [
            a
            for s, chunk in named
            for a in mentions(
                m,
                s,
                key=art["series_id"],
                title=art["title"] or art["name"],
                labels=labels,
                evidence={
                    "server": "room_files",
                    "object_ref": chunk.get("chunk_id") or art["artifact_id"],
                    "artifact_id": art["artifact_id"],
                    "quote": quote_naming(None, chunk.get("text", ""), s["name"]),
                    **({"page": chunk["page"]} if chunk.get("page") else {}),
                },
            )
        ]
        if alerts:
            noticed[m["monitor_id"]] = {
                "monitor": m,
                "epoch": art["epoch"],
                "alerts": alerts,
                "by": art["uploaded_by"],
                "space": conn.execute("select * from space where space_id = %s", (m["space_id"],)).fetchone(),
            }
    _look_soon(conn, due)
    return True


def _where_named(conn, art: dict, subject: str) -> dict | None:
    """The first passage of the file that names the subject, ``{}`` when only its name does, or ``None``."""
    word = max(distinctive_words(subject) or [subject], key=len)
    for c in conn.execute(
        """select chunk_id, page, heading, text from space_file_chunk
           where artifact_id = %s and (text ilike %s escape '\\' or heading ilike %s escape '\\') order by ord limit 8""",
        (art["artifact_id"], *[f"%{_escape_ilike(word)}%"] * 2),
    ).fetchall():
        if names_subject(subject, f"{c['heading']}\n{c['text']}"):
            return c
    title = re.sub(r"[_\-.]+", " ", f"{art['name']} {art['title']}")
    if names_subject(subject, title) or names_subject(subject, (art["inline_content"] or "")[:200_000]):
        return {}
    return None


_CAN_READ = """
    from monitor m join space s using (space_id) join epoch p on p.space_id = s.space_id and p.epoch = s.current_epoch
    where m.state in ('watching', 'attention') and %s = any(m.on_changes) and %s::int[] <@ p.permitted_label_ids
"""


def _document_event(conn, e: dict) -> None:
    """A library document arrived or changed. Core never sees its text, so a check opens it."""
    added, doc = e["kind"] == "document.added", e["ref_id"]
    watching = conn.execute(f"select m.* {_CAN_READ} limit 500", ("documents", e["label_ids"])).fetchall()
    due = []
    for m in watching:
        known = any(src.get("document") == doc for src in m["sources"])
        waiting = [d["doc_id"] for d in m["pending"]]
        if added and doc not in waiting and any(c["type"] == "new_document" for c in m["conditions"]):
            if len(waiting) < MAX_PENDING:
                conn.execute(
                    "update monitor set pending = pending || %s::jsonb where monitor_id = %s",
                    (json.dumps([{"doc_id": doc}]), m["monitor_id"]),
                )
            due.append(m["monitor_id"])
        elif m["figures"] and (added or known or not m["sources"]):
            due.append(m["monitor_id"])
    _look_soon(conn, due)


def _data_event(conn, e: dict) -> None:
    """A warehouse or client record changed: look again if a figure came from it, or from a total over its kind."""
    payload = e["payload"] or {}
    store, kind, op = str(payload.get("store") or ""), str(payload.get("kind") or ""), payload.get("op")
    due = []
    for m in conn.execute(f"select m.* {_CAN_READ} limit 500", ("data", e["label_ids"])).fetchall():
        if not m["figures"]:
            continue
        mine = [s for s in m["sources"] if s.get("server") == store]
        known = any(
            s.get("ref") == e["ref_id"] or str(s.get("ref", "")).startswith(f"agg:{kind}:") for s in mine
        )
        if known or not m["sources"] or (op == "added" and mine):
            due.append(m["monitor_id"])
    _look_soon(conn, due)
