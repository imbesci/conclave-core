from __future__ import annotations

from tests.conftest import ok, settle
from tests.grids.review.helpers import (
    GOOD,
    LAW,
    LEVERAGE,
    add_member,
    answers_for,
    claim,
    get,
    ids,
    loan,
    make,
    rows,
    table,
    upload,
    work,
)


def test_outsiders_and_late_joiners_see_nothing_and_agents_stop(apps, world, room):
    s, ann, cat, out = apps["session"], world["ann"], world["cat"], world["out"]
    old = upload(s, room, ann, "Old.pdf")
    grid = make(s, room, ann, [old], [LAW])
    work(s)
    row, col = ids(s, grid, ann, "Old.pdf", "Law")

    def closed_to(who):
        assert s.get("/v1/grids", params={"viewer": who}).json() == []
        for method, path, kw in (
            ("GET", "", {"params": {"viewer": who}}),
            ("GET", "/rows", {"params": {"viewer": who}}),
            ("GET", f"/cells/{row}/{col}", {"params": {"viewer": who}}),
            ("POST", f"/cells/{row}/{col}", {"json": {"actor": who, "value": "x"}}),
            ("POST", "/ask-again", {"json": {"actor": who}}),
            ("POST", "/stop", {"json": {"actor": who}}),
            ("POST", "/export", {"json": {"viewer": who}}),
            ("PATCH", "", {"json": {"actor": who, "title": "x"}}),
            ("DELETE", "", {"params": {"actor": who}}),
        ):
            r = s.request(method, f"/v1/grids/{grid}{path}", **kw)
            assert r.status_code == 404, (method, path, r.status_code)

    closed_to(out)
    add_member(s, room, cat, ann)
    closed_to(cat)
    seen = get(s, grid, ann)
    assert seen["can_ask"] is False and "Someone joined" in seen["notice"]
    refused = s.post(f"/v1/grids/{grid}/ask-again", json={"actor": ann})
    assert refused.status_code == 409 and "Someone joined" in refused.json()["detail"]
    assert s.post(f"/v1/grids/{grid}/export", json={"viewer": ann}).json()["can_save"] is False
    fresh = s.post(
        f"/v1/spaces/{room}/grids",
        json={"created_by": ann, "title": "New", "questions": [LAW], "artifact_ids": [old]},
    ).json()
    assert fresh["files_too_old"] == 1
    assert get(s, fresh["grid_id"], cat)["progress"]["files"] == 0


def test_a_member_who_joins_mid_run_ends_the_work_with_a_reason(apps, world, room):
    from session_svc.app import db
    from session_svc.automation.jobs import run_job

    s, ann, cat = apps["session"], world["ann"], world["cat"]
    run_job(db, "launch-outcomes")
    grid = make(s, room, ann, [upload(s, room, ann, f"{i}.pdf") for i in range(10)], [LAW])
    out = claim(s)
    add_member(s, room, cat, ann)
    for c in out:
        assert s.post(f"/v1/tasks/{c['task_id']}/room-files/search", json={"query": "law"}).status_code == 409
        ok(s.post(f"/v1/tasks/{c['task_id']}/result", json={"error": "task is no longer active"}))
    run_job(db, "launch-outcomes")
    work(s)
    cells = [c["Law"] for c in table(s, grid, ann).values()]
    assert all(c["state"] == "failed" and "Someone joined" in c["error"] for c in cells)


def test_rows_someone_may_not_read_are_left_out_without_a_trace(cf, world):
    s, ann, dan, label = cf.s, world["ann"], world["dan"], world["falcon_label"]
    space = cf.space(ann, [dan], name="Mixed")
    open_file, secret = upload(s, space, ann, "Open.pdf"), upload(s, space, ann, "Falcon.pdf")
    grid = make(s, space, ann, [open_file, secret], [LAW])
    work(s)
    cf.sql("update artifact set label_ids = %s where artifact_id = %s", [label], secret)
    assert set(table(s, grid, ann)) == {"Open.pdf", "Falcon.pdf"}
    row, col = ids(s, grid, ann, "Falcon.pdf", "Law")
    theirs = rows(s, grid, dan)
    assert [r["name"] for r in theirs["rows"]] == ["Open.pdf"]
    assert (theirs["progress"]["files"], theirs["progress"]["answered"]) == (1, 1)
    (listed,) = [g for g in s.get("/v1/grids", params={"viewer": dan}).json() if g["grid_id"] == grid]
    assert listed["files"] == 1
    assert s.get(f"/v1/grids/{grid}/cells/{row}/{col}", params={"viewer": dan}).status_code == 404
    assert s.delete(f"/v1/grids/{grid}/rows/{row}", params={"actor": dan}).status_code == 404
    assert [r["name"] for r in s.post(f"/v1/grids/{grid}/export", json={"viewer": dan}).json()["rows"]] == [
        "Open.pdf"
    ]
    assert s.post(f"/v1/grids/{grid}/ask-again", json={"actor": dan}).json()["asked"] == 1
    work(s)
    with cf.tx() as conn:
        conn.execute("update artifact set label_ids = '{}' where artifact_id = %s", (secret,))
        conn.execute("update grid_row set label_ids = %s where row_id = %s", ([label], row))
    assert [r["name"] for r in rows(s, grid, dan)["rows"]] == ["Open.pdf"]


def test_a_run_reads_its_own_file_and_no_other(apps, world, room):
    s, ann = apps["session"], world["ann"]
    mine, other = upload(s, room, ann, "Mine.pdf"), upload(s, room, ann, "Other.pdf", **loan(law="Texas"))
    make(s, room, ann, [mine], [LAW])
    (c,) = claim(s)
    base = f"/v1/tasks/{c['task_id']}/room-files"
    assert s.post(f"{base}/read", json={"artifact_id": mine}).status_code == 200
    assert s.post(f"{base}/read", json={"artifact_id": other}).status_code == 404
    hits = s.post(f"{base}/search", json={"query": "laws of the State", "artifact_id": other}).json()["items"]
    assert {h["artifact_id"] for h in hits} == {mine}
    assert [f["artifact_id"] for f in s.get(base).json()] == [mine]
    ok(s.post(f"/v1/tasks/{c['task_id']}/result", json={"result": answers_for(c["prompt"], GOOD)}))


def test_only_its_maker_deletes_a_grid_and_files_stay(apps, world, room):
    s, ann, ben = apps["session"], world["ann"], world["ben"]
    a = upload(s, room, ann, "A.pdf")
    grid = make(s, room, ann, [a], [LAW, LEVERAGE])
    (c,) = claim(s)
    assert s.delete(f"/v1/grids/{grid}", params={"actor": ben}).status_code == 403
    _, col = ids(s, grid, ben, "A.pdf", "Law")
    ok(s.delete(f"/v1/grids/{grid}/columns/{col}", params={"actor": ben}))
    assert [q["title"] for q in get(s, grid, ann)["columns"]] == ["Leverage"]
    ok(s.delete(f"/v1/grids/{grid}", params={"actor": ann}))
    assert s.get(f"/v1/grids/{grid}", params={"viewer": ann}).status_code == 404
    assert s.get(f"/v1/tasks/{c['task_id']}").json()["status"] == "cancelled"
    assert s.get(f"/v1/spaces/{room}/uploads/{a}", params={"viewer": ann}).status_code == 200


def test_changes_since_a_cursor_bring_only_what_changed(cf, world, room):
    s, ann = cf.s, world["ann"]
    grid = make(s, room, ann, [upload(s, room, ann, f"{i}.pdf") for i in range(3)], [LAW])
    work(s)
    settle()
    page = rows(s, grid, ann, limit=2)
    assert len(page["rows"]) == 2 and len(rows(s, grid, ann, limit=2, offset=2)["rows"]) == 1
    cf.sql("update file_text set finished_at = now() - interval '1 hour' where space_id = %s", room)
    assert rows(s, grid, ann, since=page["cursor"])["rows"] == []
    row, col = ids(s, grid, ann, "1.pdf", "Law")
    ok(s.post(f"/v1/grids/{grid}/cells/{row}/{col}", json={"actor": ann, "value": "Texas"}))
    new = rows(s, grid, ann, since=page["cursor"])
    assert [r["name"] for r in new["rows"]] == ["1.pdf"] and new["rows_key"] == page["rows_key"]
    ok(s.delete(f"/v1/grids/{grid}/rows/{row}", params={"actor": ann}))
    assert rows(s, grid, ann, since=new["cursor"])["rows_key"] != page["rows_key"]
    assert s.get(f"/v1/grids/{grid}/rows", params={"viewer": ann, "since": "1;drop"}).status_code == 400


def test_whoever_asked_is_told_once_when_it_is_finished(cf, world, room):
    s, ann = cf.s, world["ann"]
    grid = make(s, room, ann, [upload(s, room, ann, f"{i}.pdf") for i in range(5)], [LAW])
    work(s)
    ok(
        s.post(
            f"/v1/grids/{grid}/ask-again",
            json={"actor": ann, "row_ids": [ids(s, grid, ann, "1.pdf", "Law")[0]]},
        )
    )
    work(s)
    told = cf.sql("select principal_id, body from notification where link = %s", f"/grids/{grid}")
    assert [(t["principal_id"], t["body"]) for t in told] == [
        (ann, "Loan review. Every file has been read: 5 in all.")
    ]
