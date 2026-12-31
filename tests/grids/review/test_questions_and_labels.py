from __future__ import annotations

from tests.conftest import ok
from tests.grids.review.helpers import LAW, LEVERAGE, add_member, loan, make, table, upload, work


def test_question_sets_are_private_until_shared_with_a_space(cf, world, room):
    s, ann, ben, cat = cf.s, world["ann"], world["ben"], world["cat"]
    mine = lambda who: {q["name"]: q for q in s.get("/v1/question-sets", params={"viewer": who}).json()}
    assert len([q for q in mine(world["out"]).values() if q["starter"]]) == 4
    body = {"actor": ann, "name": "My terms", "questions": [LAW, LEVERAGE]}
    made = s.post("/v1/question-sets", json=body).json()
    assert "My terms" in mine(ann) and "My terms" not in mine(ben)
    url = f"/v1/question-sets/{made['set_id']}"
    assert s.put(url, json={**body, "actor": ben}).status_code == 404
    assert s.put(url, json={**body, "space_id": cf.space(cat, name="Deal")}).status_code == 404
    ok(s.put(url, json={**body, "space_id": room}))
    assert mine(ben)["My terms"]["mine"] is False and mine(ben)["My terms"]["owner_name"] == "Ann"
    add_member(s, room, cat, ann)
    assert "My terms" not in mine(cat)
    used = s.post(
        f"/v1/spaces/{cf.space(cat, name='Deal')}/grids",
        json={"created_by": cat, "title": "T", "questions": [LAW], "from_set_ids": [made["set_id"]]},
    )
    assert used.status_code == 404
    assert s.delete(url, params={"actor": ben}).status_code == 404
    ok(s.delete(url, params={"actor": ann}))
    assert "My terms" not in mine(ann)


def test_bad_requests_are_refused(cf, world, room):
    s, ann = cf.s, world["ann"]
    a = upload(s, room, ann, "A.pdf")
    elsewhere = upload(s, cf.space(ann, name="Deal"), ann, "Elsewhere.pdf")
    post = lambda **kw: (
        s.post(
            f"/v1/spaces/{room}/grids",
            json={"created_by": ann, "title": "T", "questions": [LAW], "artifact_ids": [a], **kw},
        ).status_code
    )
    assert post(title="") == 422 and post(questions=[]) == 422 and post(title="a\x00b") == 400
    assert post(questions=[{**LAW, "title": "a\x00"}]) == 400
    assert post(questions=[LAW] * 41) == 422 and post(artifact_ids=[elsewhere]) == 404
    assert post(created_by=world["out"]) == 404


def test_an_export_keeps_the_labels_of_what_went_into_it(cf, world):
    s, ann, dan, label = cf.s, world["ann"], world["dan"], world["falcon_label"]
    space = cf.space(ann, [dan], name="Deal")
    falcon_doc = {
        "chunks": [
            {
                "page": 1,
                "text": "FALCON RESTRICTED CREDIT AGREEMENT. Governed by the laws of the State of New York.",
            },
            {
                "page": 2,
                "text": "Falcon Leverage Ratio shall not exceed 4.50 to 1.00. Maturity Date is June 30, 2029.",
            },
        ],
        "page_count": 2,
    }
    secret = upload(s, space, ann, "Falcon.pdf", **falcon_doc)
    grid = make(s, space, ann, [secret, upload(s, space, ann, "Open.pdf")])
    work(s)
    cf.sql("update artifact set label_ids = %s where artifact_id = %s", [label], secret)
    out = s.post(f"/v1/grids/{grid}/export", json={"viewer": ann}).json()
    cell = out["rows"][0]["cells"][out["columns"][0]["column_id"]]
    assert cell["value"] == 4.5 and cell["sources"][0]["page"] == 2 and out["can_save"] is True
    file = {
        "uri": "file:///x/e.xlsx",
        "name": "Loan review.xlsx",
        "kind": "xlsx",
        "size_bytes": 5,
        "chunks": [{"text": "x"}],
    }
    url = f"/v1/grids/{grid}/exports/{out['export_id']}/saved"
    assert s.post(url, json={"viewer": dan, "file": file}).status_code == 404
    saved = s.post(url, json={"viewer": ann, "file": file}).json()
    assert label in saved["label_ids"] and saved["version"] == 1
    assert s.post(url, json={"viewer": ann, "file": file}).status_code == 404
    assert (
        s.get(f"/v1/spaces/{space}/uploads/{saved['artifact_id']}", params={"viewer": dan}).status_code == 404
    )
    second = s.post(f"/v1/grids/{grid}/export", json={"viewer": ann}).json()["export_id"]
    again = s.post(f"/v1/grids/{grid}/exports/{second}/saved", json={"viewer": ann, "file": file}).json()
    assert (again["version"], again["series_id"]) == (2, saved["series_id"])


def test_agents_read_grids_with_citations_and_only_what_everyone_may_see(cf, world, room):
    s, ann, cat = cf.s, world["ann"], world["cat"]
    grid = make(s, room, ann, [upload(s, room, ann, f"{i}.pdf") for i in range(45)])
    work(s)

    t = cf.task(room, ann, role="gridder")["task_id"]
    (listed,) = s.post(f"/v1/tasks/{t}/grids/list", json={}).json()["items"]
    assert (listed["id"], listed["files"], listed["questions"]) == (grid, 45, ["Leverage", "Law"])
    page = s.post(f"/v1/tasks/{t}/grids/read", json={"grid_id": grid, "questions": ["law"]}).json()
    assert len(page["items"]) == 40 and page["next_file"] == 40 and page["files_matching"] == 45
    assert len(page["items"][0]["answers"]) == 1
    ans0 = page["items"][0]["answers"][0]
    assert ans0["column_id"].startswith("gcl_")
    assert {k: v for k, v in ans0.items() if k != "column_id"} == {
        "question": "Law",
        "answer": "New York",
        "where": "p. 1",
        "confidence": "high",
    }
    rest = s.post(f"/v1/tasks/{t}/grids/read", json={"grid_id": grid, "from_file": 40}).json()
    assert len(rest["items"]) == 5 and "next_file" not in rest
    cite = {"server": "grids", "object_ref": page["id"], "task_id": t}
    opened = s.get("/v1/citations", params={**cite, "viewer": ann}).json()
    assert opened["title"] == "Loan review" and "New York (p. 1)" in opened["evidence"]["text"]
    assert s.get("/v1/citations", params={**cite, "viewer": world["out"]}).status_code == 404
    assert (
        cf.sql("select count(*) as n from read_log where task_id = %s and server = 'grids'", t)[0]["n"] >= 3
    )

    add_member(s, room, cat, ann)
    later = cf.task(room, ann, role="gridder")["task_id"]
    assert s.post(f"/v1/tasks/{later}/grids/list", json={}).json()["items"] == []
    assert s.post(f"/v1/tasks/{later}/grids/read", json={"grid_id": grid}).status_code == 404
    assert s.post(f"/v1/tasks/{t}/grids/read", json={"grid_id": grid}).status_code == 409
    other = cf.task(cf.space(ann, name="Deal"), ann, role="gridder")["task_id"]
    assert s.post(f"/v1/tasks/{other}/grids/read", json={"grid_id": grid}).status_code == 404


def test_a_division_grid_carries_the_divisions_label(cf, world):
    s, ann, tag = cf.s, world["ann"], world["tag"]
    s.post(
        "/v1/divisions",
        json={
            "division_id": f"div_{tag}",
            "name": "Credit",
            "admission": [[f"credit_{tag}"]],
            "created_by": ann,
        },
    )
    space = cf.space(ann, [world["dan"]], name="Credit", kind="division", admission=[[f"credit_{tag}"]])
    grid = make(s, space, ann, [upload(s, space, ann, "A.pdf", **loan(leverage=f"4.{tag}"))], [LAW])
    work(s)
    with cf.tx() as conn:
        labels = [
            conn.execute(f"select label_ids from {t} where grid_id = %s", (grid,)).fetchone()["label_ids"]
            for t in ("grid", "grid_column", "grid_row", "grid_answer")
        ]
        n = conn.execute(
            "select count(*) as n from audit_event where stream = 'grid_answer' and record->>'grid_id' = %s",
            (grid,),
        ).fetchone()["n"]
    assert all(labels) and set(labels[0]) <= set(labels[3]) and n == 1
    assert table(s, grid, world["dan"])["A.pdf"]["Law"]["text"] == "New York"
