"""Document co-review: anchored comments, applying them as a new version, direct edits, threads, and who a message is for."""

from __future__ import annotations

import threading

from tests.conftest import ok

NOTE = "# Q4 memo\n\nLeverage was 4.2x at close.\n\nCoverage is weak.\n"


CHART = {
    "type": "bar",
    "title": "Leverage",
    "xKey": "year",
    "valueSuffix": "x",
    "series": [{"key": "lev", "label": "Net leverage"}],
    "data": [{"year": "FY24", "lev": 4.2}, {"year": "FY25", "lev": 3.9}],
}


TEXT = {"kind": "text", "quote": "Leverage was 4.2x", "start": 11, "end": 28}


def _room(s, world, *names, kind="private"):
    return world["f"].space(world[names[0]], [world[n] for n in names[1:]], name="Co-review", kind=kind)


def _add_member(s, room, who, by):
    ok(s.post(f"/v1/spaces/{room}/members", json={"principal_id": who, "added_by": by}))


def _make(s, room, who, content=NOTE, mode="markdown", title="Q4 memo"):
    from session_svc.app import db
    from session_svc.documents.artifacts.content_validation import _sanitize_content
    from session_svc.files.stored_files import StoredFile, save_artifact

    with db.tx() as conn:
        space = conn.execute("select * from space where space_id = %s", (room,)).fetchone()
        content, _sha = _sanitize_content(conn, mode, content)
        file = StoredFile(uri="inline://", name=title, kind=mode, size_bytes=len(content))
        return save_artifact(conn, file, space=space, saved_by=who, title=title, inline_content=content)


def _stored(s, room, who, name, kind, labels=()):
    from session_svc.app import db
    from session_svc.files.stored_files import StoredFile, save_artifact

    with db.tx() as conn:
        space = conn.execute("select * from space where space_id = %s", (room,)).fetchone()
        return save_artifact(
            conn,
            StoredFile(uri=f"file:///nowhere/{name}", name=name, kind=kind, size_bytes=10),
            space=space,
            saved_by=who,
            label_ids=labels,
        )


def _comment(s, room, art, who, text, anchor=None, **kw):
    return s.post(
        f"/v1/spaces/{room}/artifacts/{art}/comments",
        json={"author": who, "body": text, "anchor": anchor or {}, **kw},
    )


def _comments(s, room, art, who):
    r = s.get(f"/v1/spaces/{room}/artifacts/{art}/comments", params={"viewer": who})
    return r.json() if r.status_code == 200 else r.status_code


def _apply(s, room, art, who, ids, **kw):
    return s.post(f"/v1/spaces/{room}/artifacts/{art}/reviews", json={"actor": who, "comment_ids": ids, **kw})


def _edit(s, room, art, actor, content, **kw):
    return s.post(f"/v1/spaces/{room}/artifacts/{art}/edits", json={"actor": actor, "content": content, **kw})


def _detail(s, room, art, who):
    return s.get(f"/v1/spaces/{room}/artifacts/{art}/detail", params={"viewer": who})


def _cancel(s, room, rid, who):
    return s.post(f"/v1/spaces/{room}/reviews/{rid}/cancel", json={"actor": who})


def _addr(s, room, author, text, **kw):
    return s.post(f"/v1/spaces/{room}/address", json={"author": author, "text": text, **kw})


def _claim(s, ref):
    for c in s.post("/v1/launches/claim", json={"limit": 20}).json():
        if s.get(f"/v1/tasks/{c['task_id']}").json()["purpose_ref"] == ref:
            return c
    raise AssertionError("the run was not queued")


def _claim_review(s, rid):
    return [j for j in s.post("/v1/reviews/claim", json={"limit": 10}).json() if j["review_id"] == rid]


def _answer(s, ref, comments):
    c = _claim(s, ref)
    ok(s.post(f"/v1/tasks/{c['task_id']}/result", json={"result": {"comments": comments}}))
    return c


def _review(s, room, rid, who):
    return s.get(f"/v1/spaces/{room}/reviews/{rid}", params={"viewer": who}).json()


def _race(fn1, fn2):
    barrier = threading.Barrier(2)
    t1, t2 = threading.Thread(target=fn1, args=(barrier,)), threading.Thread(target=fn2, args=(barrier,))
    t1.start()
    t2.start()
    t1.join()
    t2.join()
