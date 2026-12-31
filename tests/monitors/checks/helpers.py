"""Monitors: typed rules, checks that must be confirmed, who is told, and who can see what."""

from __future__ import annotations

import uuid

from tests.conftest import ok

WATCHER_TOOLS = ["store1.*", "docs.*", "room_files.*", "crm.*"]


HEADROOM = {
    "name": "Northwind headroom",
    "subjects": ["Northwind Logistics"],
    "figures": [{"name": "Covenant headroom"}],
    "conditions": [{"type": "below", "limit": "10%"}],
    "schedule": {"every": "weekday", "time": "08:00"},
    "on_changes": ["files", "documents", "data"],
}


NEWS = {
    "name": "Northwind papers",
    "subjects": ["Northwind Logistics", "Harbor Utilities"],
    "figures": [],
    "conditions": [{"type": "new_document"}],
    "on_changes": ["files", "documents"],
    "schedule": {"every": "none"},
}


def _job(name):
    from session_svc.app import db
    from session_svc.automation.jobs import run_job

    return run_job(db, name)


def _room(w, *members, kind="private"):
    return w["f"].space(w["ada"], list(members), name="Desk room", kind=kind)


def _add_member(w, room, who, by=None):
    ok(w["s"].post(f"/v1/spaces/{room}/members", json={"principal_id": who, "added_by": by or w["ada"]}))


def _create(w, room, by=None, **changes):
    return ok(
        w["s"].post(
            f"/v1/spaces/{room}/monitors", json={**HEADROOM, "created_by": by or w["ada"], **changes}
        ),
        201,
    )


def _get(w, mid, who=None):
    return ok(w["s"].get(f"/v1/monitors/{mid}", params={"viewer": who or w["ada"]}))


def _act(w, mid, action, who=None):
    return w["s"].post(f"/v1/monitors/{mid}/{action}", json={"actor": who or w["ada"]})


def _claim(w):
    return w["s"].post("/v1/launches/claim", json={"limit": 20}).json()


def _reads(w, task, server, *items):
    ok(
        w["s"].post(
            f"/v1/tasks/{task}/reads",
            json={"server": server, "items": [{"label_id": w["label"], **it} for it in items]},
        )
    )


def _read_record(w, task, headroom, record="exp-northwind", label=None, extra=None):
    ev = {
        "kind": "sql_row",
        "record_id": record,
        "title": "Northwind Logistics: term loan",
        "fields": {"issuer": "Northwind Logistics", "headroom": headroom, **(extra or {})},
    }
    _reads(w, task, "store1", {"label_id": label or w["label"], "object_ref": record, "evidence": ev})


def _finish(w, task, readings, **more):
    return ok(w["s"].post(f"/v1/tasks/{task}/result", json={"result": {"readings": readings, **more}}))


def _reading(m, **entry):
    return {
        "subject": m["subjects"][0]["id"],
        "figure": m["figures"][0]["id"],
        "status": "found",
        "server": "store1",
        "source_id": "exp-northwind",
        "field": "headroom",
        "unit": "%",
        **entry,
    }


def _check(w, m, headroom, *, claim=True, **kw):
    """Run one whole check that finds ``headroom`` in the warehouse."""
    if not claim:
        ok(_act(w, m["monitor_id"], "check"))
    (c,) = _claim(w)
    _read_record(w, c["task_id"], headroom, **kw)
    out = _finish(w, c["task_id"], [_reading(m)])
    assert out["status"] == "done", out
    return c


def _told(w, who, kind="monitor.alert"):
    return w["f"].sql(
        "select title, body, severity, link from notification where principal_id = %s and kind = %s order by created_at",
        who,
        kind,
    )


def _due(w, mid):
    return w["f"].sql("select event_due_at from monitor where monitor_id = %s", mid)[0]["event_due_at"]


def _upload(w, room, name, text, by=None):
    return ok(
        w["s"].post(
            f"/v1/spaces/{room}/uploads",
            json={
                "uploaded_by": by or w["ada"],
                "uri": f"file:///tmp/{uuid.uuid4().hex}",
                "name": name,
                "kind": "pdf",
                "size_bytes": 10,
                "chunks": [{"ord": 0, "page": 2, "text": text}],
            },
        )
    )["artifact_id"]


def _lead(w, room, who=None):
    return w["f"].task(room, who or w["ada"])["task_id"]
