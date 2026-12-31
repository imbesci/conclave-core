"""Files are stored first and read afterwards: the states a person sees, and who may read the text."""

from __future__ import annotations

import uuid

import pytest


@pytest.fixture(scope="module")
def world(apps):
    s = apps["session"]
    tag = uuid.uuid4().hex[:6]
    people = {n: f"{n}_{tag}" for n in ("ann", "ben", "cat", "out")}
    s.post("/v1/groups", json={"group_id": f"g_{tag}", "display_name": "Credit"}).raise_for_status()
    for n, pid in people.items():
        s.post(
            "/v1/principals",
            json={
                "principal_id": pid,
                "display_name": n.title(),
                "groups": [f"g_{tag}"] if n != "ben" else [],
            },
        ).raise_for_status()
    s.post(
        "/v1/agent-definitions",
        json={
            "role": "reader_t",
            "version": 1,
            "tools": ["room_files.read", "room_files.search"],
            "description": "test",
        },
    ).raise_for_status()
    room = _room(s, people["ann"], people["ann"], people["ben"])
    return {**people, "room": room, "tag": tag}


def _room(s, creator, *members):
    r = s.post(
        "/v1/spaces",
        json={"kind": "private", "name": "Data", "created_by": creator, "members": list(members)},
    )
    r.raise_for_status()
    return r.json()["space_id"]


def upload(s, room, who, name="Loan.pdf", sha=None, **kw):
    body = {
        "uploaded_by": who,
        "uri": f"file:///x/{uuid.uuid4().hex}",
        "name": name,
        "kind": kw.pop("kind", "pdf"),
        "size_bytes": 1000,
        "post_message": False,
        "meta": {"raw_sha256": sha or f"sha256:{uuid.uuid4().hex}"},
        **kw,
    }
    r = s.post(f"/v1/spaces/{room}/uploads", json=body)
    r.raise_for_status()
    return r.json()


def claim(s, artifact_id):
    """Claim files until ours comes up: other tests may have left some in the queue."""
    for _ in range(50):
        f = s.post("/v1/file-text/claim", json={}).json()["file"]
        assert f, "nothing left to read"
        if f["artifact_id"] == artifact_id:
            return f
        s.post(
            f"/v1/file-text/{f['artifact_id']}/fail", json={"claim": f["claim"], "error": "x"}
        ).raise_for_status()
    raise AssertionError("never came up")


def read_in(s, artifact_id, pages, **finish):
    f = claim(s, artifact_id)
    for i, text in enumerate(pages):
        s.post(
            f"/v1/file-text/{artifact_id}/sections",
            json={
                "claim": f["claim"],
                "from_ord": i,
                "sections": [{"page": i + 1, "text": text}],
                "pages_read": i + 1,
            },
        ).raise_for_status()
    s.post(
        f"/v1/file-text/{artifact_id}/finish", json={"claim": f["claim"], "page_count": len(pages), **finish}
    ).raise_for_status()


def task_in(s, room, who):
    r = s.post("/v1/tasks", json={"agent_role": "reader_t", "space_id": room, "requested_by": who})
    r.raise_for_status()
    return r.json()["task_id"]


def test_a_file_is_stored_first_then_read_in_batches(apps, world):
    from session_svc.app import db
    from session_svc.automation.events.draining import drain

    s, room, ann = apps["session"], world["room"], world["ann"]
    consumer = f"t_{uuid.uuid4().hex[:6]}"
    with db.tx() as conn:
        drain(conn, consumer)
    art = upload(s, room, ann, text_pending=True)
    aid = art["artifact_id"]
    assert art["text_state"] == "waiting"
    listed = s.get(f"/v1/spaces/{room}/files", params={"viewer": ann, "q": "loan"}).json()
    assert listed["files"][0]["text_state"] == "waiting" and listed["counts"]["waiting"] == 1

    f = claim(s, aid)
    first = {
        "claim": f["claim"],
        "from_ord": 0,
        "pages_read": 2,
        "sections": [
            {"page": 1, "text": "This loan agreement is dated 4 March 2024."},
            {"page": 2, "text": "Leverage may not exceed 4.50x."},
        ],
    }
    for _ in range(2):
        assert s.post(f"/v1/file-text/{aid}/sections", json=first).json() == {"sections": 2}
    gap = {**first, "from_ord": 9}
    assert s.post(f"/v1/file-text/{aid}/sections", json=gap).status_code == 409
    assert s.post(f"/v1/file-text/{aid}/sections", json={**first, "claim": "other"}).status_code == 409
    done = {
        "claim": f["claim"],
        "page_count": 1900,
        "notice": "Pages 1,901 to 2,100 were not read.",
        "meta": {"truncated": True},
    }
    assert s.post(f"/v1/file-text/{aid}/finish", json=done).json() == {"state": "ready"}
    assert s.post(f"/v1/file-text/{aid}/finish", json=done).status_code == 409

    text = s.get(f"/v1/spaces/{room}/uploads/{aid}/text", params={"viewer": ann, "page": 2}).json()
    assert (text["state"], text["page_count"], text["sections"]) == ("ready", 1900, 2)
    assert text["notice"].startswith("Pages 1,901") and [c["page"] for c in text["chunks"]] == [2]
    assert text["has_before"] is True and text["has_after"] is False
    with db.tx() as conn:
        kinds = [e["kind"] for e in drain(conn, consumer) if e["ref_id"] == aid]
    assert kinds == ["file.uploaded", "file.text_ready"]


def test_scans_failures_and_reading_again(apps, world):
    s, room, ann = apps["session"], world["room"], world["ann"]
    scan = upload(s, room, ann, name="Scan.pdf", text_pending=True)["artifact_id"]
    read_in(s, scan, [])
    assert (
        s.get(f"/v1/spaces/{room}/uploads/{scan}/text", params={"viewer": ann}).json()["state"] == "no_text"
    )

    bad = upload(s, room, ann, name="Bad.docx", kind="docx", text_pending=True)["artifact_id"]
    for attempt in range(3):
        f = claim(s, bad)
        out = s.post(
            f"/v1/file-text/{bad}/fail", json={"claim": f["claim"], "error": "Storage is down", "retry": True}
        ).json()
        assert out["state"] == ("failed" if attempt == 2 else "waiting")
    text = s.get(f"/v1/spaces/{room}/uploads/{bad}/text", params={"viewer": ann}).json()
    assert (text["state"], text["error"]) == ("failed", "Storage is down")
    assert (
        s.post(f"/v1/spaces/{room}/uploads/{bad}/read-again", json={"viewer": world["out"]}).status_code
        == 404
    )
    assert (
        s.post(f"/v1/spaces/{room}/uploads/{bad}/read-again", json={"viewer": ann}).json()["state"]
        == "waiting"
    )
    f = claim(s, bad)
    out = s.post(
        f"/v1/file-text/{bad}/fail", json={"claim": f["claim"], "error": "Not a Word file", "discard": True}
    ).json()
    assert out == {"state": "failed", "delete_bytes": True}
    refused = s.post(f"/v1/spaces/{room}/uploads/{bad}/read-again", json={"viewer": ann})
    assert refused.status_code == 409 and "Upload it again" in refused.json()["detail"]


def test_a_reader_that_stops_is_replaced_and_its_late_work_is_dropped(apps, world):
    from session_svc.app import db

    s, room, ann = apps["session"], world["room"], world["ann"]
    aid = upload(s, room, ann, text_pending=True)["artifact_id"]
    old = claim(s, aid)
    s.post(
        f"/v1/file-text/{aid}/sections",
        json={"claim": old["claim"], "from_ord": 0, "sections": [{"text": "half"}]},
    ).raise_for_status()
    with db.tx() as conn:
        conn.execute(
            "update file_text set claimed_at = now() - interval '1 hour' where artifact_id = %s", (aid,)
        )
    read_in(s, aid, ["whole"])
    late = s.post(
        f"/v1/file-text/{aid}/sections",
        json={"claim": old["claim"], "from_ord": 1, "sections": [{"text": "late"}]},
    )
    assert late.status_code == 409
    chunks = s.get(f"/v1/spaces/{room}/uploads/{aid}/text", params={"viewer": ann}).json()["chunks"]
    assert [c["text"] for c in chunks] == ["whole"]


def test_the_same_file_is_not_added_twice_unless_a_newcomer_needs_it(apps, world):
    s, ann, ben, cat = apps["session"], world["ann"], world["ben"], world["cat"]
    room = _room(s, ann, ann, ben)
    sha = f"sha256:{uuid.uuid4().hex}"
    first = upload(s, room, ann, sha=sha, skip_known=True, chunks=[{"page": 1, "text": "Terms"}])
    again = upload(s, room, ben, sha=sha, skip_known=True)
    assert again["already_here"] and again["artifact_id"] == first["artifact_id"]
    known = {"viewer": ben, "sha256s": [sha, "sha256:nope"]}
    assert [k["sha256"] for k in s.post(f"/v1/spaces/{room}/files/known", json=known).json()["known"]] == [
        sha
    ]
    assert s.post(f"/v1/spaces/{room}/files/known", json={**known, "viewer": world["out"]}).status_code == 404

    s.post(f"/v1/spaces/{room}/members", json={"principal_id": cat, "added_by": ann}).raise_for_status()
    assert s.post(f"/v1/spaces/{room}/files/known", json={**known, "viewer": cat}).json()["known"] == []
    fresh = upload(s, room, ann, sha=sha, skip_known=True, chunks=[{"page": 1, "text": "Terms"}])
    assert fresh["already_here"] is False
    listed = lambda who, **kw: s.get(f"/v1/spaces/{room}/files", params={"viewer": who, **kw}).json()
    assert listed(ann)["total"] == 2 and listed(ann, usable=True)["total"] == 1
    assert [f["artifact_id"] for f in listed(cat)["files"]] == [fresh["artifact_id"]]
    assert (
        s.get(f"/v1/spaces/{room}/uploads/{first['artifact_id']}/text", params={"viewer": cat}).status_code
        == 404
    )
    assert s.get(f"/v1/spaces/{room}/files", params={"viewer": world["out"]}).status_code == 404


def test_a_long_file_is_read_a_window_at_a_time(apps, world):
    s, room, ann = apps["session"], world["room"], world["ann"]
    pages = [
        {"page": p, "text": f"Page {p} text." + (" Change of control at 101%." if p in (300, 900) else "")}
        for p in range(1, 1001)
    ]
    aid = upload(s, room, ann, name="Indenture.pdf", chunks=pages, page_count=1000)["artifact_id"]

    def text(**kw):
        return s.get(f"/v1/spaces/{room}/uploads/{aid}/text", params={"viewer": ann, **kw}).json()

    w = text(page=900, limit=10)
    assert (w["chunks"][0]["page"], len(w["chunks"]), w["has_before"], w["has_after"]) == (
        900,
        10,
        True,
        True,
    )
    assert [c["page"] for c in text(before_ord=w["chunks"][0]["ord"], limit=3)["chunks"]] == [897, 898, 899]
    f = text(find="change of control at 101%")
    assert [m["page"] for m in f["matches"]] == [300, 900] and f["chunks"][1]["page"] == 300
    assert text(find="100_%")["matches"] == []
    table = upload(
        s,
        room,
        ann,
        name="Accounts.pdf",
        chunks=[{"page": 1, "text": "            FY23   FY24\nFees                (12.4)"}],
    )
    found = s.get(
        f"/v1/spaces/{room}/uploads/{table['artifact_id']}/text",
        params={"viewer": ann, "find": "Fees (12.4)"},
    ).json()
    assert [m["page"] for m in found["matches"]] == [1]

    t = task_in(s, room, ann)
    read = lambda **kw: s.post(f"/v1/tasks/{t}/room-files/read", json={"artifact_id": aid, **kw}).json()
    r = read()
    assert (len(r["chunks"]), r["total_sections"], r["next_section"], r["text_state"]) == (
        40,
        1000,
        40,
        "ready",
    )
    assert read(from_section=r["next_section"])["chunks"][0]["page"] == 41
    assert [c["page"] for c in read(page=898, to_page=901)["chunks"]] == [898, 899, 900, 901]
    hits = s.post(
        f"/v1/tasks/{t}/room-files/search", json={"query": "change of control", "artifact_id": aid}
    ).json()["items"]
    assert {h["page"] for h in hits} == {300, 900}
    from session_svc.app import db

    with db.tx() as conn:
        n = conn.execute(
            "select count(*) as n, count(distinct object_ref) as d from read_log where task_id = %s", (t,)
        ).fetchone()
    assert n["n"] == n["d"]


def test_a_diverged_session_keeps_the_text(apps, world):
    s, room, ann = apps["session"], world["room"], world["ann"]
    aid = upload(
        s,
        room,
        ann,
        name="Fork me.pdf",
        chunks=[{"page": 1, "text": "Pledged collateral"}],
        notice="One page was cut.",
    )["artifact_id"]
    mid = s.post(f"/v1/spaces/{room}/messages", json={"author": ann, "body": {"text": "here"}}).json()[
        "message_id"
    ]
    r = s.post(f"/v1/spaces/{room}/fork", json={"actor": ann, "up_to_message_id": mid})
    r.raise_for_status()
    copy = r.json()["space_id"]
    files = s.get(f"/v1/spaces/{copy}/files", params={"viewer": ann, "q": "Fork me"}).json()["files"]
    assert len(files) == 1 and files[0]["artifact_id"] != aid and files[0]["notice"] == "One page was cut."
    text = s.get(f"/v1/spaces/{copy}/uploads/{files[0]['artifact_id']}/text", params={"viewer": ann}).json()
    assert text["chunks"][0]["text"] == "Pledged collateral"


def test_stale_timeout_clears_partial_chunks_and_notifies_live_hub(apps, world, monkeypatch):
    from session_svc.app import db
    from session_svc.files.text import storage
    from session_svc.files.text.routes import reading_jobs

    s, room, ann = apps["session"], world["room"], world["ann"]
    aid = upload(s, room, ann, name="Broken.pdf", text_pending=True)["artifact_id"]
    first = claim(s, aid)
    s.post(
        f"/v1/file-text/{aid}/sections",
        json={
            "claim": first["claim"],
            "from_ord": 0,
            "pages_read": 3,
            "sections": [{"page": 1, "text": "HALF_PARSED_GARBAGE"}],
        },
    ).raise_for_status()
    with db.tx() as conn:
        conn.execute(
            "update file_text set attempts = %s, claimed_at = now() - make_interval(secs => %s) where artifact_id = %s",
            (storage.MAX_ATTEMPTS, storage.STALE_SECONDS + 60, aid),
        )

    published: list[tuple[str, str]] = []
    orig_pub = reading_jobs.hub.publish_space_event

    def _spy(space_id, event_type, **kw):
        published.append((space_id, event_type))
        return orig_pub(space_id, event_type, **kw)

    monkeypatch.setattr(reading_jobs.hub, "publish_space_event", _spy)
    s.post("/v1/file-text/claim", json={}).raise_for_status()

    with db.tx() as conn:
        row = conn.execute(
            "select state, sections, pages_read from file_text where artifact_id = %s", (aid,)
        ).fetchone()
        chunks = conn.execute(
            "select count(*)::int as n from space_file_chunk where artifact_id = %s", (aid,)
        ).fetchone()["n"]
    assert row == {"state": "failed", "sections": 0, "pages_read": 0}
    assert chunks == 0
    assert (room, "file_text") in published
