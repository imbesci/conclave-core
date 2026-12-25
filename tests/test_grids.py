"""Review grids end to end in core: asking, answering, correcting, exporting, and who may see what."""

from __future__ import annotations

import re
import uuid

import pytest

LEVERAGE = {"title": "Leverage", "question": "What is the maximum leverage ratio?", "answer_type": "number", "unit": "x",
            "flag_rule": {"when": "above", "value": "5"}}  # fmt: skip
LAW = {"title": "Law", "question": "Which law governs?", "answer_type": "text"}
MATURITY = {"title": "Maturity", "question": "When does it mature?", "answer_type": "date"}


@pytest.fixture(scope="module")
def world(apps):
    s = apps["session"]
    tag = uuid.uuid4().hex[:6]
    people = {n: f"{n}_{tag}" for n in ("ann", "ben", "cat", "dan", "out")}
    for g in ("credit", "falcon"):
        s.post("/v1/groups", json={"group_id": f"{g}_{tag}", "display_name": g.title()}).raise_for_status()
    for n, pid in people.items():
        groups = {"ann": ["credit", "falcon"], "dan": ["credit"], "out": []}.get(n, ["credit"])
        s.post(
            "/v1/principals", json={"principal_id": pid, "display_name": n.title(), "groups": [f"{g}_{tag}" for g in groups]}
        ).raise_for_status()
    for role, tools in {"extractor": ["room_files.search", "room_files.read"], "gridder": ["grids.list", "grids.read"]}.items():
        s.post(
            "/v1/agent-definitions", json={"role": role, "version": 1, "tools": tools, "description": "test"}
        ).raise_for_status()
    return {**people, "tag": tag}


@pytest.fixture()
def tx(apps):
    from session_svc.app import db

    return db.tx


@pytest.fixture()
def room(apps, world):
    """A fresh private room of Ann and Ben."""
    return new_room(apps["session"], world["ann"], world["ann"], world["ben"])


def new_room(s, creator, *members):
    r = s.post("/v1/spaces", json={"kind": "private", "name": "Deal", "created_by": creator, "members": list(members)})
    r.raise_for_status()
    return r.json()["space_id"]


def loan(leverage="4.50", law="New York", **kw):
    return {
        "chunks": [
            {"page": 1, "text": f"CREDIT AGREEMENT. This Agreement is governed by the laws of the State of {law}."},
            {"page": 2, "text": f"The Leverage Ratio shall not exceed {leverage} to 1.00. The Maturity Date is June 30, 2029."},
        ],
        "page_count": 2,
        **kw,
    }


def upload(s, space, who, name, **kw):
    body = {
        "uploaded_by": who, "uri": f"file:///x/{uuid.uuid4().hex}", "name": name, "kind": "pdf", "size_bytes": 9,
        "post_message": False, "meta": {"raw_sha256": uuid.uuid4().hex}, **(kw or loan()),
    }  # fmt: skip
    r = s.post(f"/v1/spaces/{space}/uploads", json=body)
    r.raise_for_status()
    return r.json()["artifact_id"]


def make(s, space, who, files, questions=(LEVERAGE, LAW), **kw):
    r = s.post(
        f"/v1/spaces/{space}/grids",
        json={"created_by": who, "title": "Loan review", "questions": list(questions), "artifact_ids": files, **kw},
    )
    r.raise_for_status()
    return r.json()["grid_id"]


def get(s, grid, who):
    return s.get(f"/v1/grids/{grid}", params={"viewer": who}).json()


def rows(s, grid, who, **kw):
    r = s.get(f"/v1/grids/{grid}/rows", params={"viewer": who, **kw})
    r.raise_for_status()
    return r.json()


def table(s, grid, who):
    """{file name: {question title: cell}}"""
    titles = {c["column_id"]: c["title"] for c in get(s, grid, who)["columns"]}
    return {r["name"]: {titles[c]: cell for c, cell in r["cells"].items()} for r in rows(s, grid, who)["rows"]}


def ids(s, grid, who, file, title):
    row = next(r for r in rows(s, grid, who)["rows"] if r["name"] == file)
    return row["row_id"], next(c["column_id"] for c in get(s, grid, who)["columns"] if c["title"] == title)


def claim(s):
    return s.post("/v1/launches/claim", json={"limit": 20}).json()


def answers_for(prompt, said):
    """What an agent would send back: one answer per question it was asked, taken from ``said`` by a word in the question."""
    out = []
    for qid, text in re.findall(r"^(q\d+)\. (.+)$", prompt, re.MULTILINE):
        for word, answer in said.items():
            if word in text:
                out.append({"question": qid, "stated": True, "confidence": "high", **answer})
    return {"answers": out}


GOOD = {
    "leverage": {"value": "4.50x", "sources": [{"quote": "The Leverage Ratio shall not exceed 4.50 to 1.00", "page": 2}]},
    "governs": {"value": "New York", "sources": [{"quote": "governed by the laws of the State of New York", "page": 1}]},
    "mature": {"value": "2029-06-30", "sources": [{"quote": "The Maturity Date is June 30, 2029", "page": 1}]},
}


def work(s, said=GOOD, *, rounds=200):
    """Answer everything that is queued, the way the agents service does."""
    done = []
    for _ in range(rounds):
        claimed = claim(s)
        if not claimed:
            return done
        for c in claimed:
            r = s.post(f"/v1/tasks/{c['task_id']}/result", json={"result": answers_for(c["prompt"], said)})
            r.raise_for_status()
            done.append(c)
    raise AssertionError("never finished")


# ------------------------------------------------------------------ the main path
def test_every_file_gets_a_checked_and_cited_answer(apps, world, room):
    s, ann = apps["session"], world["ann"]
    files = [upload(s, room, ann, f"Loan {i}.pdf") for i in range(3)]
    odd = upload(s, room, ann, "Odd.pdf", **loan(leverage="6.25"))
    grid = make(s, room, ann, [*files, odd])
    first = rows(s, grid, ann)
    assert first["progress"] == {"files": 4, "files_done": 0, "files_failed": 0, "open": 8, "answered": 0, "flagged": 0}
    prompts = [c["prompt"] for c in work(s)]
    assert len(prompts) == 4 and all("Everything in the file is material to report on" in p for p in prompts)

    got = table(s, grid, ann)
    lev = got["Loan 0.pdf"]["Leverage"]
    assert (lev["text"], lev["value"], lev["confidence"], lev["where"]) == ("4.5x", 4.5, "high", "p. 2")
    assert "flag" not in lev and got["Loan 0.pdf"]["Law"]["text"] == "New York"
    # The agent claimed 4.50 for the odd file too. Its words aren't there, so nobody is told it is right.
    wrong = got["Odd.pdf"]["Leverage"]
    assert (wrong["confidence"], wrong["flag"], wrong["flag_reason"]) == ("low", "check", "Couldn't find this in the document")

    row, col = ids(s, grid, ann, "Loan 0.pdf", "Leverage")
    cell = s.get(f"/v1/grids/{grid}/cells/{row}/{col}", params={"viewer": ann}).json()
    (source,) = cell["answer"]["evidence"]
    assert (source["server"], source["artifact_id"], source["page"]) == ("room_files", files[0], 2)
    assert "The quoted words are in the file." in cell["answer"]["reasons"]
    end = rows(s, grid, ann)["progress"]
    assert (end["files_done"], end["open"], end["answered"], end["flagged"]) == (4, 0, 8, 1)


def test_rules_flag_answers_and_change_with_the_question(apps, world, room):
    s, ann = apps["session"], world["ann"]
    grid = make(s, room, ann, [upload(s, room, ann, "High.pdf", **loan(leverage="6.25"))], [LEVERAGE])
    work(s, {"leverage": {"value": "6.25", "sources": [{"quote": "shall not exceed 6.25 to 1.00", "page": 2}], "flag": "Unusually high"}})
    cell = table(s, grid, ann)["High.pdf"]["Leverage"]
    assert cell["flag"] == "rule" and cell["flag_reason"] == "Above 5x · Unusually high"
    _, col = ids(s, grid, ann, "High.pdf", "Leverage")
    patch = {"actor": ann, "question": {**LEVERAGE, "flag_rule": {"when": "above", "value": "7"}}}
    out = s.patch(f"/v1/grids/{grid}/columns/{col}", json=patch).json()
    assert out["should_ask_again"] is False
    assert table(s, grid, ann)["High.pdf"]["Leverage"]["flag"] == "agent"
    kind = {"actor": ann, "question": {**LAW, "title": "Leverage"}}
    assert s.patch(f"/v1/grids/{grid}/columns/{col}", json=kind).status_code == 409


def test_a_new_question_is_the_only_one_asked_and_new_files_get_them_all(apps, world, room):
    s, ann = apps["session"], world["ann"]
    grid = make(s, room, ann, [upload(s, room, ann, "A.pdf")])
    work(s)
    s.post(f"/v1/grids/{grid}/columns", json={"actor": ann, "questions": [MATURITY]}).raise_for_status()
    (run,) = work(s)
    assert "mature" in run["prompt"] and "leverage" not in run["prompt"].casefold()
    b = upload(s, room, ann, "B.pdf")
    out = s.post(f"/v1/grids/{grid}/rows", json={"actor": ann, "artifact_ids": [b, b]}).json()
    assert (out["added"], out["already_there"]) == (1, 0)
    (run,) = work(s)
    assert run["prompt"].startswith("Answer 3 questions")
    again = s.post(f"/v1/grids/{grid}/rows", json={"actor": ann, "artifact_ids": [b]}).json()
    assert (again["added"], again["already_there"]) == (0, 1) and work(s) == []
    assert table(s, grid, ann)["B.pdf"]["Maturity"]["text"] == "30 Jun 2029"


def test_wide_grids_are_asked_in_batches_a_few_files_at_a_time(apps, world, room, tx):
    s, ann = apps["session"], world["ann"]
    questions = [{"title": f"Q{i}", "question": f"Which law governs, part {i}?"} for i in range(30)]
    grid = make(s, room, ann, [upload(s, room, ann, f"W{i}.pdf") for i in range(5)], questions)
    with tx() as conn:
        states = {
            r["state"]: r["n"]
            for r in conn.execute("select state, count(*)::int as n from grid_run where grid_id = %s group by 1", (grid,)).fetchall()
        }
    assert states == {"waiting": 7, "started": 8}  # 15 runs of at most 12 questions, a few started ahead
    first = claim(s)
    assert len(first) == 6 and claim(s) == []
    for c in first:
        s.post(f"/v1/tasks/{c['task_id']}/result", json={"result": answers_for(c["prompt"], GOOD)}).raise_for_status()
    assert len(work(s)) == 9
    assert rows(s, grid, ann)["progress"]["answered"] == 150


def test_a_file_still_being_read_waits_and_a_scan_says_so(apps, world, room, tx):
    from session_svc.app import db
    from session_svc.jobs import run_job

    s, ann = apps["session"], world["ann"]
    slow = upload(s, room, ann, "Slow.pdf", text_pending=True)
    scan = upload(s, room, ann, "Scan.pdf", chunks=[])
    grid = make(s, room, ann, [slow, scan], [LAW])
    got = table(s, grid, ann)
    assert got["Scan.pdf"]["Law"]["state"] == "failed" and "No words could be read" in got["Scan.pdf"]["Law"]["error"]
    assert got["Slow.pdf"]["Law"]["state"] == "queued" and claim(s) == []
    with tx() as conn:
        conn.execute("update file_text set state = 'ready', finished_at = now() where artifact_id = %s", (slow,))
        conn.execute(
            """insert into space_file_chunk (chunk_id, artifact_id, space_id, epoch, page, ord, text)
               values (%s, %s, %s, 1, 1, 0, 'governed by the laws of the State of New York')""",
            (f"{slow}#0", slow, room),
        )
    run_job(db, "grid-feed")
    work(s)
    assert table(s, grid, ann)["Slow.pdf"]["Law"]["confidence"] == "high"


# ------------------------------------------------------------------ late, repeated and failed work
def test_late_and_repeated_results_change_nothing(apps, world, room):
    s, ann = apps["session"], world["ann"]
    grid = make(s, room, ann, [upload(s, room, ann, "A.pdf")], [LAW])
    (old,) = claim(s)
    row, col = ids(s, grid, ann, "A.pdf", "Law")
    s.post(f"/v1/grids/{grid}/stop", json={"actor": ann}).raise_for_status()
    assert table(s, grid, ann)["A.pdf"]["Law"]["state"] == "cancelled"
    assert s.get(f"/v1/tasks/{old['task_id']}").json()["status"] == "cancelled"
    s.post(f"/v1/grids/{grid}/ask-again", json={"actor": ann, "row_ids": [row]}).raise_for_status()
    late = s.post(f"/v1/tasks/{old['task_id']}/result", json={"result": answers_for(old["prompt"], {"governs": {"value": "Delaware"}})})
    assert late.json()["ok"] is False
    (new,) = work(s)
    assert s.post(f"/v1/tasks/{new['task_id']}/result", json={"result": {"answers": []}}).json()["ok"] is False
    cell = s.get(f"/v1/grids/{grid}/cells/{row}/{col}", params={"viewer": ann}).json()
    assert cell["answer"]["display"] == "New York" and cell["answer"]["attempt"] == 2 and len(cell["history"]) == 1


def test_a_superseded_attempt_is_dropped_but_the_rest_of_its_run_counts(apps, world, room, tx):
    s, ann = apps["session"], world["ann"]
    grid = make(s, room, ann, [upload(s, room, ann, "A.pdf")])
    (run,) = claim(s)
    row, col = ids(s, grid, ann, "A.pdf", "Law")
    with tx() as conn:  # the question was asked again while this run was out
        conn.execute("update grid_cell set attempt = 2 where row_id = %s and column_id = %s", (row, col))
    s.post(f"/v1/tasks/{run['task_id']}/result", json={"result": answers_for(run["prompt"], GOOD)}).raise_for_status()
    got = table(s, grid, ann)["A.pdf"]
    assert got["Leverage"]["state"] == "answered" and "text" not in got["Law"]


def test_failures_say_why_after_one_more_try_and_can_be_asked_again(apps, world, room):
    from session_svc.app import db
    from session_svc.jobs import run_job

    s, ann = apps["session"], world["ann"]
    run_job(db, "launch-outcomes")
    grid = make(s, room, ann, [upload(s, room, ann, "A.pdf")])
    for _ in range(2):
        (c,) = claim(s)
        s.post(f"/v1/tasks/{c['task_id']}/result", json={"error": "Traceback: token budget exceeded"}).raise_for_status()
        run_job(db, "launch-outcomes")
    assert claim(s) == []
    cell = table(s, grid, ann)["A.pdf"]["Law"]
    assert cell["state"] == "failed" and "reading limit" in cell["error"] and "Traceback" not in cell["error"]
    out = s.post(f"/v1/grids/{grid}/ask-again", json={"actor": ann, "only": "failed"}).json()
    assert out["asked"] == 2
    work(s, {"governs": GOOD["governs"], "leverage": {"value": "no idea"}})
    got = table(s, grid, ann)["A.pdf"]
    assert got["Law"]["text"] == "New York" and got["Leverage"]["state"] == "failed" and "didn't fit" in got["Leverage"]["error"]
    # A failed second try keeps the answer that was there.
    s.post(f"/v1/grids/{grid}/ask-again", json={"actor": ann}).raise_for_status()
    work(s, {})
    law = table(s, grid, ann)["A.pdf"]["Law"]
    assert (law["state"], law["text"], law["error"]) == ("answered", "New York", "The agent skipped this question.")


def test_someone_who_left_cannot_have_work_done_for_them(apps, world, room, tx):
    s, ann, ben = apps["session"], world["ann"], world["ben"]
    grid = make(s, room, ben, [upload(s, room, ann, f"{i}.pdf") for i in range(12)], [LAW])
    with tx() as conn:
        conn.execute("delete from space_member where space_id = %s and principal_id = %s", (room, ben))
    assert claim(s) == []
    cells = [c["Law"] for c in table(s, grid, ann).values()]
    assert len(cells) == 12 and all(c["state"] == "failed" and "no longer in this space" in c["error"] for c in cells)


# ------------------------------------------------------------------ people's corrections
def test_corrections_keep_the_original_and_survive_asking_again(apps, world, room):
    s, ann, ben = apps["session"], world["ann"], world["ben"]
    grid = make(s, room, ann, [upload(s, room, ann, "A.pdf")])
    work(s)
    row, col = ids(s, grid, ann, "A.pdf", "Leverage")
    url = f"/v1/grids/{grid}/cells/{row}/{col}"
    bad = s.post(url, json={"actor": ben, "value": "a lot"})
    assert bad.status_code == 422 and "write a number" in bad.json()["detail"]
    out = s.post(url, json={"actor": ben, "value": "5.75x", "reason": "Amended in 2025"}).json()
    cell = out["rows"][0]["cells"][col]
    assert (cell["value"], cell["checked_by_person"], cell["flag"]) == (5.75, "correction", "rule")

    kept = s.post(f"/v1/grids/{grid}/ask-again", json={"actor": ann}).json()
    assert kept == {"asked": 1, "corrected_kept": 1}
    work(s)
    detail = s.get(url, params={"viewer": ann}).json()
    assert (detail["answer"]["display"], detail["agent_answer"]["display"]) == ("5.75x", "4.5x")
    assert (detail["answer"]["created_by_name"], detail["answer"]["reason"]) == ("Ben", "Amended in 2025")

    # A correction can say where in the file the right answer is.
    source = {"quote": " Amendment No. 2: not to exceed 5.75 to 1.00 ", "page": 2}
    s.post(url, json={"actor": ben, "value": "5.75x", "reason": "Amended in 2025", "source": source}).raise_for_status()
    detail = s.get(url, params={"viewer": ann}).json()
    assert [(e["quote"], e["page"], e["artifact_id"]) for e in detail["answer"]["evidence"]] == [
        ("Amendment No. 2: not to exceed 5.75 to 1.00", 2, detail["row"]["artifact_id"])
    ]
    assert s.post(url, json={"actor": ben, "value": "5", "source": {"quote": ""}}).status_code == 422

    s.post(url, json={"actor": ann, "action": "withdraw"}).raise_for_status()
    detail = s.get(url, params={"viewer": ann}).json()
    assert detail["answer"]["display"] == "4.5x" and [h["kind"] for h in detail["history"]] == ["withdrawal", "correction", "correction", "agent"]
    s.post(url, json={"actor": ann, "value": "5"}).raise_for_status()
    replaced = s.post(f"/v1/grids/{grid}/ask-again", json={"actor": ann, "column_ids": [col], "replace_corrections": True}).json()
    assert replaced["asked"] == 1
    assert table(s, grid, ann)["A.pdf"]["Leverage"]["text"] == "5x"  # still there until the new answer arrives
    work(s)
    assert table(s, grid, ann)["A.pdf"]["Leverage"]["text"] == "4.5x"


def test_confirming_clears_a_failed_check(apps, world, room):
    s, ann = apps["session"], world["ann"]
    grid = make(s, room, ann, [upload(s, room, ann, "A.pdf")], [LAW])
    work(s, {"governs": {"value": "Delaware", "sources": [{"quote": "laws of Delaware", "page": 1}]}})
    row, col = ids(s, grid, ann, "A.pdf", "Law")
    assert table(s, grid, ann)["A.pdf"]["Law"]["flag"] == "check"
    s.post(f"/v1/grids/{grid}/cells/{row}/{col}", json={"actor": ann, "action": "confirm"}).raise_for_status()
    cell = table(s, grid, ann)["A.pdf"]["Law"]
    assert "flag" not in cell and cell["checked_by_person"] == "confirmation"


# ------------------------------------------------------------------ who may see what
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
    s.post(f"/v1/spaces/{room}/members", json={"principal_id": cat, "added_by": ann}).raise_for_status()
    closed_to(cat)
    # Agents work with everyone's access, so they may no longer touch a grid the newcomer can't see.
    seen = get(s, grid, ann)
    assert seen["can_ask"] is False and "Someone joined" in seen["notice"]
    refused = s.post(f"/v1/grids/{grid}/ask-again", json={"actor": ann})
    assert refused.status_code == 409 and "Someone joined" in refused.json()["detail"]
    assert s.post(f"/v1/grids/{grid}/export", json={"viewer": ann}).json()["can_save"] is False
    fresh = s.post(
        f"/v1/spaces/{room}/grids", json={"created_by": ann, "title": "New", "questions": [LAW], "artifact_ids": [old]}
    ).json()
    assert fresh["files_too_old"] == 1
    assert get(s, fresh["grid_id"], cat)["progress"]["files"] == 0


def test_a_member_who_joins_mid_run_ends_the_work_with_a_reason(apps, world, room):
    from session_svc.app import db
    from session_svc.jobs import run_job

    s, ann, cat = apps["session"], world["ann"], world["cat"]
    run_job(db, "launch-outcomes")
    grid = make(s, room, ann, [upload(s, room, ann, f"{i}.pdf") for i in range(10)], [LAW])
    out = claim(s)
    s.post(f"/v1/spaces/{room}/members", json={"principal_id": cat, "added_by": ann}).raise_for_status()
    for c in out:
        read = s.post(f"/v1/tasks/{c['task_id']}/room-files/search", json={"query": "law"})
        assert read.status_code == 409
        s.post(f"/v1/tasks/{c['task_id']}/result", json={"error": "task is no longer active"}).raise_for_status()
    run_job(db, "launch-outcomes")
    work(s)
    cells = [c["Law"] for c in table(s, grid, ann).values()]
    assert all(c["state"] == "failed" and "Someone joined" in c["error"] for c in cells)


def test_rows_someone_may_not_read_are_left_out_without_a_trace(apps, world, tx):
    from conclave_labels import Label
    from conclave_policy import intern_label

    s, ann, dan, tag = apps["session"], world["ann"], world["dan"], world["tag"]
    space = s.post(
        "/v1/spaces", json={"kind": "private", "name": "Mixed", "created_by": ann, "members": [ann, dan]}
    ).json()["space_id"]
    open_file, secret = upload(s, space, ann, "Open.pdf"), upload(s, space, ann, "Falcon.pdf")
    grid = make(s, space, ann, [open_file, secret], [LAW])
    work(s)
    with tx() as conn:  # e.g. the file was labelled for a deal team afterwards
        label = int(intern_label(conn, Label.of([f"falcon_{tag}"], [])))
        conn.execute("update artifact set label_ids = %s where artifact_id = %s", ([label], secret))
    assert set(table(s, grid, ann)) == {"Open.pdf", "Falcon.pdf"}
    row, col = ids(s, grid, ann, "Falcon.pdf", "Law")
    theirs = rows(s, grid, dan)
    assert [r["name"] for r in theirs["rows"]] == ["Open.pdf"]
    assert (theirs["progress"]["files"], theirs["progress"]["answered"]) == (1, 1)
    (listed,) = [g for g in s.get("/v1/grids", params={"viewer": dan}).json() if g["grid_id"] == grid]
    assert listed["files"] == 1
    assert s.get(f"/v1/grids/{grid}/cells/{row}/{col}", params={"viewer": dan}).status_code == 404
    assert s.delete(f"/v1/grids/{grid}/rows/{row}", params={"actor": dan}).status_code == 404
    assert [r["name"] for r in s.post(f"/v1/grids/{grid}/export", json={"viewer": dan}).json()["rows"]] == ["Open.pdf"]
    assert s.post(f"/v1/grids/{grid}/ask-again", json={"actor": dan}).json()["asked"] == 1
    work(s)
    # A row also carries the labels of its answers, even if its file could still be read.
    with tx() as conn:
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
    s.post(f"/v1/tasks/{c['task_id']}/result", json={"result": answers_for(c["prompt"], GOOD)}).raise_for_status()


def test_only_its_maker_deletes_a_grid_and_files_stay(apps, world, room):
    s, ann, ben = apps["session"], world["ann"], world["ben"]
    a = upload(s, room, ann, "A.pdf")
    grid = make(s, room, ann, [a], [LAW, LEVERAGE])
    (c,) = claim(s)
    assert s.delete(f"/v1/grids/{grid}", params={"actor": ben}).status_code == 403
    _, col = ids(s, grid, ben, "A.pdf", "Law")
    s.delete(f"/v1/grids/{grid}/columns/{col}", params={"actor": ben}).raise_for_status()
    assert [q["title"] for q in get(s, grid, ann)["columns"]] == ["Leverage"]
    s.delete(f"/v1/grids/{grid}", params={"actor": ann}).raise_for_status()
    assert s.get(f"/v1/grids/{grid}", params={"viewer": ann}).status_code == 404
    assert s.get(f"/v1/tasks/{c['task_id']}").json()["status"] == "cancelled"
    assert s.get(f"/v1/spaces/{room}/uploads/{a}", params={"viewer": ann}).status_code == 200


# ------------------------------------------------------------------ keeping a page up to date
def test_changes_since_a_cursor_bring_only_what_changed(apps, world, room):
    s, ann = apps["session"], world["ann"]
    grid = make(s, room, ann, [upload(s, room, ann, f"{i}.pdf") for i in range(3)], [LAW])
    work(s)
    page = rows(s, grid, ann, limit=2)
    assert len(page["rows"]) == 2 and len(rows(s, grid, ann, limit=2, offset=2)["rows"]) == 1
    from session_svc.app import db

    with db.tx() as conn:  # the files stop counting as just read
        conn.execute("update file_text set finished_at = now() - interval '1 hour' where space_id = %s", (room,))
    assert rows(s, grid, ann, since=page["cursor"])["rows"] == []
    row, col = ids(s, grid, ann, "1.pdf", "Law")
    s.post(f"/v1/grids/{grid}/cells/{row}/{col}", json={"actor": ann, "value": "Texas"}).raise_for_status()
    new = rows(s, grid, ann, since=page["cursor"])
    assert [r["name"] for r in new["rows"]] == ["1.pdf"] and new["rows_key"] == page["rows_key"]
    s.delete(f"/v1/grids/{grid}/rows/{row}", params={"actor": ann}).raise_for_status()
    assert rows(s, grid, ann, since=new["cursor"])["rows_key"] != page["rows_key"]
    assert s.get(f"/v1/grids/{grid}/rows", params={"viewer": ann, "since": "1;drop"}).status_code == 400


def test_whoever_asked_is_told_once_when_it_is_finished(apps, world, room, tx):
    s, ann = apps["session"], world["ann"]
    grid = make(s, room, ann, [upload(s, room, ann, f"{i}.pdf") for i in range(5)], [LAW])
    work(s)
    s.post(f"/v1/grids/{grid}/ask-again", json={"actor": ann, "row_ids": [ids(s, grid, ann, "1.pdf", "Law")[0]]}).raise_for_status()
    work(s)
    with tx() as conn:
        told = conn.execute("select principal_id, body from notification where link = %s", (f"/grids/{grid}",)).fetchall()
    assert [(t["principal_id"], t["body"]) for t in told] == [(ann, "Loan review. Every file has been read: 5 in all.")]


# ------------------------------------------------------------------ question sets, export, agents
def test_question_sets_are_private_until_shared_with_a_space(apps, world, room):
    s, ann, ben, cat = apps["session"], world["ann"], world["ben"], world["cat"]
    mine = lambda who: {q["name"]: q for q in s.get("/v1/question-sets", params={"viewer": who}).json()}
    assert len([q for q in mine(world["out"]).values() if q["starter"]]) == 4
    body = {"actor": ann, "name": "My terms", "questions": [LAW, LEVERAGE]}
    made = s.post("/v1/question-sets", json=body).json()
    assert "My terms" in mine(ann) and "My terms" not in mine(ben)
    url = f"/v1/question-sets/{made['set_id']}"
    assert s.put(url, json={**body, "actor": ben}).status_code == 404
    assert s.put(url, json={**body, "space_id": new_room(s, cat, cat)}).status_code == 404
    s.put(url, json={**body, "space_id": room}).raise_for_status()
    assert mine(ben)["My terms"]["mine"] is False and mine(ben)["My terms"]["owner_name"] == "Ann"
    s.post(f"/v1/spaces/{room}/members", json={"principal_id": cat, "added_by": ann}).raise_for_status()
    assert "My terms" not in mine(cat)  # it was shared before Cat came
    used = s.post(
        f"/v1/spaces/{new_room(s, cat, cat)}/grids",
        json={"created_by": cat, "title": "T", "questions": [LAW], "from_set_ids": [made["set_id"]]},
    )
    assert used.status_code == 404
    assert s.delete(url, params={"actor": ben}).status_code == 404
    s.delete(url, params={"actor": ann}).raise_for_status()
    assert "My terms" not in mine(ann)


def test_bad_requests_are_refused(apps, world, room):
    s, ann = apps["session"], world["ann"]
    a = upload(s, room, ann, "A.pdf")
    elsewhere = upload(s, new_room(s, ann, ann), ann, "Elsewhere.pdf")
    post = lambda **kw: s.post(
        f"/v1/spaces/{room}/grids", json={"created_by": ann, "title": "T", "questions": [LAW], "artifact_ids": [a], **kw}
    ).status_code
    assert post(title="") == 422 and post(questions=[]) == 422 and post(title="a\x00b") == 400
    assert post(questions=[{**LAW, "title": "a\x00"}]) == 400
    assert post(questions=[LAW] * 41) == 422 and post(artifact_ids=[elsewhere]) == 404
    assert post(created_by=world["out"]) == 404


def test_an_export_keeps_the_labels_of_what_went_into_it(apps, world, tx):
    from conclave_labels import Label
    from conclave_policy import intern_label

    s, ann, dan, tag = apps["session"], world["ann"], world["dan"], world["tag"]
    space = new_room(s, ann, ann, dan)
    secret = upload(s, space, ann, "Falcon.pdf")
    grid = make(s, space, ann, [secret, upload(s, space, ann, "Open.pdf")])
    work(s)
    with tx() as conn:
        label = int(intern_label(conn, Label.of([f"falcon_{tag}"], [])))
        conn.execute("update artifact set label_ids = %s where artifact_id = %s", ([label], secret))
    out = s.post(f"/v1/grids/{grid}/export", json={"viewer": ann}).json()
    cell = out["rows"][0]["cells"][out["columns"][0]["column_id"]]
    assert cell["value"] == 4.5 and cell["sources"][0]["page"] == 2 and out["can_save"] is True
    file = {"uri": "file:///x/e.xlsx", "name": "Loan review.xlsx", "kind": "xlsx", "size_bytes": 5, "chunks": [{"text": "x"}]}
    url = f"/v1/grids/{grid}/exports/{out['export_id']}/saved"
    assert s.post(url, json={"viewer": dan, "file": file}).status_code == 404
    saved = s.post(url, json={"viewer": ann, "file": file}).json()
    assert label in saved["label_ids"] and saved["version"] == 1
    assert s.post(url, json={"viewer": ann, "file": file}).status_code == 404  # once only
    assert s.get(f"/v1/spaces/{space}/uploads/{saved['artifact_id']}", params={"viewer": dan}).status_code == 404
    second = s.post(f"/v1/grids/{grid}/export", json={"viewer": ann}).json()["export_id"]
    again = s.post(f"/v1/grids/{grid}/exports/{second}/saved", json={"viewer": ann, "file": file}).json()
    assert (again["version"], again["series_id"]) == (2, saved["series_id"])


def test_agents_read_grids_with_citations_and_only_what_everyone_may_see(apps, world, room, tx):
    s, ann, cat = apps["session"], world["ann"], world["cat"]
    grid = make(s, room, ann, [upload(s, room, ann, f"{i}.pdf") for i in range(45)])
    work(s)

    def task(space=room, who=ann):
        return s.post("/v1/tasks", json={"agent_role": "gridder", "space_id": space, "requested_by": who}).json()["task_id"]

    t = task()
    (listed,) = s.post(f"/v1/tasks/{t}/grids/list", json={}).json()["items"]
    assert (listed["id"], listed["files"], listed["questions"]) == (grid, 45, ["Leverage", "Law"])
    page = s.post(f"/v1/tasks/{t}/grids/read", json={"grid_id": grid, "questions": ["law"]}).json()
    assert len(page["items"]) == 40 and page["next_file"] == 40 and page["files_matching"] == 45
    assert page["items"][0]["answers"] == [{"question": "Law", "answer": "New York", "where": "p. 1", "confidence": "high"}]
    rest = s.post(f"/v1/tasks/{t}/grids/read", json={"grid_id": grid, "from_file": 40}).json()
    assert len(rest["items"]) == 5 and "next_file" not in rest
    cite = {"server": "grids", "object_ref": page["id"], "task_id": t}
    opened = s.get("/v1/citations", params={**cite, "viewer": ann}).json()
    assert opened["title"] == "Loan review" and "New York (p. 1)" in opened["evidence"]["text"]
    assert s.get("/v1/citations", params={**cite, "viewer": world["out"]}).status_code == 404
    with tx() as conn:
        n = conn.execute("select count(*) as n from read_log where task_id = %s and server = 'grids'", (t,)).fetchone()["n"]
    assert n >= 3

    s.post(f"/v1/spaces/{room}/members", json={"principal_id": cat, "added_by": ann}).raise_for_status()
    later = task()
    assert s.post(f"/v1/tasks/{later}/grids/list", json={}).json()["items"] == []
    assert s.post(f"/v1/tasks/{later}/grids/read", json={"grid_id": grid}).status_code == 404
    assert s.post(f"/v1/tasks/{t}/grids/read", json={"grid_id": grid}).status_code == 409
    other = task(new_room(s, ann, ann))
    assert s.post(f"/v1/tasks/{other}/grids/read", json={"grid_id": grid}).status_code == 404


def test_a_division_grid_carries_the_divisions_label(apps, world, tx):
    s, ann, tag = apps["session"], world["ann"], world["tag"]
    s.post(
        "/v1/divisions",
        json={"division_id": f"div_{tag}", "name": "Credit", "admission": [[f"credit_{tag}"]], "created_by": ann},
    )
    space = s.post(
        "/v1/spaces",
        json={"kind": "division", "name": "Credit", "created_by": ann, "admission": [[f"credit_{tag}"]], "members": [ann, world["dan"]]},
    )
    space.raise_for_status()
    space = space.json()["space_id"]
    grid = make(s, space, ann, [upload(s, space, ann, "A.pdf")], [LAW])
    work(s)
    with tx() as conn:
        labels = [
            conn.execute(f"select label_ids from {t} where grid_id = %s", (grid,)).fetchone()["label_ids"]
            for t in ("grid", "grid_column", "grid_row", "grid_answer")
        ]
        n = conn.execute(
            "select count(*) as n from audit_event where stream = 'grid_answer' and record->>'grid_id' = %s", (grid,)
        ).fetchone()["n"]
    assert all(labels) and set(labels[0]) <= set(labels[3]) and n == 1
    assert table(s, grid, world["dan"])["A.pdf"]["Law"]["text"] == "New York"


def test_hidden_rows_and_columns_cannot_be_changed_counted_or_dropped_from_taint(apps, world, tx):
    import uuid

    s, p = apps["session"], apps["policy"]
    t = uuid.uuid4().hex[:6]
    g_sec = f"gsec_{t}"
    s.post("/v1/groups", json={"group_id": g_sec, "display_name": g_sec, "allow_release": True}).raise_for_status()
    lbl_sec = p.post("/v1/labels:intern", json={"all_of": [g_sec], "any_of": []}).json()["label_id"]

    alice, bob = f"alice_{t}", f"bob_{t}"
    s.post("/v1/principals", json={"principal_id": alice, "display_name": "Alice", "groups": [g_sec]}).raise_for_status()
    s.post("/v1/principals", json={"principal_id": bob, "display_name": "Bob", "groups": []}).raise_for_status()

    rm = new_room(s, alice, alice, bob)
    art_pub1 = upload(s, rm, alice, "pub1.pdf")
    art_sec = upload(s, rm, alice, "sec.pdf")
    art_pub2 = upload(s, rm, alice, "pub2.pdf")
    art_new = upload(s, rm, alice, "new.pdf")
    grid = make(
        s, rm, alice, [art_pub1, art_sec, art_pub2],
        [
            {"title": "PublicQ", "question": "Public?", "answer_type": "text"},
            {"title": "SecretQ", "question": "Secret?", "answer_type": "text"},
        ],
    )
    g_alice = s.get(f"/v1/grids/{grid}", params={"viewer": alice}).json()
    _col_pub, col_sec = g_alice["columns"][0]["column_id"], g_alice["columns"][1]["column_id"]
    rows_alice = rows(s, grid, alice)["rows"]
    row_pub1 = next(r["row_id"] for r in rows_alice if r["artifact_id"] == art_pub1)
    row_sec = next(r["row_id"] for r in rows_alice if r["artifact_id"] == art_sec)
    row_pub2 = next(r["row_id"] for r in rows_alice if r["artifact_id"] == art_pub2)

    with tx() as conn:
        conn.execute("update grid_column set label_ids = %s where column_id = %s", ([lbl_sec], col_sec))
        conn.execute("update artifact set label_ids = %s where artifact_id = %s", ([lbl_sec], art_sec))
        conn.execute("update grid_row set label_ids = %s where row_id = %s", ([lbl_sec], row_sec))
        conn.execute(
            "update grid_cell set state = 'answered' where row_id = %s and column_id = %s",
            (row_pub1, col_sec),
        )
        conn.execute(
            "update grid_run set state = 'waiting' where grid_id = %s and row_id = %s",
            (grid, row_sec),
        )

    # Dense visible positions: Bob must not see a position gap [1, 3] revealing hidden row 2
    bob_rows = rows(s, grid, bob)["rows"]
    assert [r["row_id"] for r in bob_rows] == [row_pub1, row_pub2]
    assert [r["position"] for r in bob_rows] == [1, 2]

    # (a) ask_again targeting hidden col_sec asks and counts 0
    r_ask = s.post(f"/v1/grids/{grid}/ask-again", json={"actor": bob, "column_ids": [col_sec]})
    assert r_ask.status_code == 200 and r_ask.json() == {"asked": 0, "corrected_kept": 0}

    # (b) stop_work with row_ids=None does not cancel hidden row_sec runs or hidden col_sec cells
    r_stop = s.post(f"/v1/grids/{grid}/stop", json={"actor": bob})
    assert r_stop.status_code == 200
    with tx() as conn:
        sec_states = [
            r["state"] for r in conn.execute("select state from grid_run where grid_id = %s and row_id = %s", (grid, row_sec)).fetchall()
        ]
        assert all(st != "cancelled" for st in sec_states)

    # (c) add_questions only creates cells & runs on visible rows, never hidden row_sec
    r_addq = s.post(
        f"/v1/grids/{grid}/columns",
        json={"actor": bob, "questions": [{"title": "NewQ", "question": "New?", "answer_type": "text"}]},
    )
    assert r_addq.status_code == 200
    new_col_id = r_addq.json()["column_ids"][0]
    with tx() as conn:
        hidden_runs = conn.execute(
            "select count(*)::int as n from grid_run where grid_id = %s and row_id = %s and %s = any(column_ids)",
            (grid, row_sec, new_col_id),
        ).fetchone()["n"]
        assert hidden_runs == 0

    # (d) add_files only queues runs for visible columns (not col_sec)
    r_addf = s.post(f"/v1/grids/{grid}/rows", json={"actor": bob, "artifact_ids": [art_new]})
    assert r_addf.status_code == 200 and r_addf.json()["added"] == 1
    with tx() as conn:
        new_row_id = conn.execute("select row_id from grid_row where grid_id = %s and artifact_id = %s", (grid, art_new)).fetchone()["row_id"]
        sec_col_cells = conn.execute(
            "select count(*)::int as n from grid_cell where row_id = %s and column_id = %s", (new_row_id, col_sec)
        ).fetchone()["n"]
        assert sec_col_cells == 0

    # (e) grids.list and grids.read taint read_log with visible rows' restricted labels
    rm2 = new_room(s, alice, alice)
    art_r2_pub = upload(s, rm2, alice, "pub.pdf")
    art_r2_sec = upload(s, rm2, alice, "sec.pdf")
    g2 = make(s, rm2, alice, [art_r2_pub, art_r2_sec], [{"title": "Q", "question": "Q?", "answer_type": "text"}])
    with tx() as conn:
        conn.execute("update artifact set label_ids = %s where artifact_id = %s", ([lbl_sec], art_r2_sec))
        conn.execute("update grid_row set label_ids = %s where grid_id = %s and artifact_id = %s", ([lbl_sec], g2, art_r2_sec))
    tid_list = s.post("/v1/tasks", json={"space_id": rm2, "requested_by": alice, "agent_role": "gridder"}).json()["task_id"]
    res_list = s.post(f"/v1/tasks/{tid_list}/grids/list", json={})
    assert res_list.status_code == 200 and res_list.json()["items"][0]["files"] == 2
    with tx() as conn:
        logged_list = {r["label_id"] for r in conn.execute("select label_id from read_log where root_task_id = %s", (tid_list,)).fetchall()}
    assert lbl_sec in logged_list

    # Even when grids.read returns only pub.pdf, still_running / files_matching inspect the grid so lbl_sec is logged
    tid_read = s.post("/v1/tasks", json={"space_id": rm2, "requested_by": alice, "agent_role": "gridder"}).json()["task_id"]
    res_read = s.post(f"/v1/tasks/{tid_read}/grids/read", json={"grid_id": g2, "file": "pub.pdf"})
    assert res_read.status_code == 200
    with tx() as conn:
        logged_read = {r["label_id"] for r in conn.execute("select label_id from read_log where root_task_id = %s", (tid_read,)).fetchall()}
    assert lbl_sec in logged_read


def test_hidden_column_edits_do_not_change_columns_key_or_since_poll_and_future_answers_are_bounded(apps, world, tx):
    import uuid

    from session_svc.grid_read import Reader, read_rows

    s, p = apps["session"], apps["policy"]
    t = uuid.uuid4().hex[:6]
    g_sec = f"l1sec_{t}"
    s.post("/v1/groups", json={"group_id": g_sec, "display_name": g_sec, "allow_release": True}).raise_for_status()
    lbl_sec = p.post("/v1/labels:intern", json={"all_of": [g_sec], "any_of": []}).json()["label_id"]

    alice, bob = f"alice_l1_{t}", f"bob_l1_{t}"
    s.post("/v1/principals", json={"principal_id": alice, "display_name": "Alice", "groups": [g_sec]}).raise_for_status()
    s.post("/v1/principals", json={"principal_id": bob, "display_name": "Bob", "groups": []}).raise_for_status()

    rm = new_room(s, alice, alice, bob)
    art = upload(s, rm, alice, "pub.pdf")
    grid = make(
        s, rm, alice, [art],
        [
            {"title": "PublicQ", "question": "Public?", "answer_type": "text"},
            {"title": "SecretQ", "question": "Secret?", "answer_type": "text"},
        ],
    )
    g = s.get(f"/v1/grids/{grid}", params={"viewer": alice}).json()
    col_pub, col_sec = g["columns"][0]["column_id"], g["columns"][1]["column_id"]
    with tx() as conn:
        conn.execute("update grid_column set label_ids = %s where column_id = %s", ([lbl_sec], col_sec))
        conn.execute("update file_text set finished_at = now() - interval '1 hour' where artifact_id = %s", (art,))

    before_bob = rows(s, grid, bob)
    before_alice = rows(s, grid, alice)
    row_id = before_bob["rows"][0]["row_id"]

    # Editing hidden col_sec and changing its cell must NOT change Bob's columns_key or trigger Bob's since poll
    s.patch(
        f"/v1/grids/{grid}/columns/{col_sec}",
        json={"actor": alice, "question": {"title": "SecretQ Renamed", "question": "Secret?", "answer_type": "text"}},
    ).raise_for_status()
    with tx() as conn:
        conn.execute("update grid_cell set flag = 'agent', flag_reason = 'secret' where row_id = %s and column_id = %s", (row_id, col_sec))

    after_bob = rows(s, grid, bob, since=before_bob["cursor"])
    after_alice = rows(s, grid, alice, since=before_alice["cursor"])
    assert after_bob["columns_key"] == before_bob["columns_key"]
    assert after_bob["rows"] == []
    assert after_alice["columns_key"] != before_alice["columns_key"]
    assert len(after_alice["rows"]) == 1

    # A reader with ceiling=1 must not read an answer stamped at epoch 2
    s.post(
        f"/v1/grids/{grid}/cells/{row_id}/{col_pub}",
        json={"actor": alice, "action": "correct", "stated": True, "value": "Epoch 2 answer"},
    ).raise_for_status()
    with tx() as conn:
        conn.execute("update grid_answer set epoch = 2 where row_id = %s and column_id = %s", (row_id, col_pub))
        bounded = read_rows(conn, grid, Reader(floor=0, labels=[], ceiling=1))
        unbounded = read_rows(conn, grid, Reader(floor=0, labels=[], ceiling=2))
    assert "text" not in bounded[0]["cells"][col_pub]
    assert unbounded[0]["cells"][col_pub]["text"] == "Epoch 2 answer"


def test_feed_waiting_does_not_overwrite_newly_completed_run_and_advances_truly_stuck_runs(apps, world, room, tx):
    import os
    import threading

    import psycopg
    from psycopg.rows import dict_row
    from session_svc import grid_runs

    s, ann = apps["session"], world["ann"]
    grid = make(s, room, ann, [upload(s, room, ann, "Race.pdf")], [LAW])
    with tx() as conn:
        row_id = conn.execute("select row_id from grid_row where grid_id = %s", (grid,)).fetchone()["row_id"]
        run_id = f"grn_{uuid.uuid4().hex[:8]}"
        conn.execute(
            """insert into grid_run (run_id, grid_id, batch_id, row_id, space_id, column_ids, requested_by, state, launch_id, attempts)
               values (%s, %s, %s, %s, %s, '{}', %s, 'started', null, '{1}')""",
            (run_id, grid, f"bat_{uuid.uuid4().hex[:8]}", row_id, room, ann),
        )

    url = os.environ["CONCLAVE_APP_DB_URL"]
    selected = threading.Event()
    proceed = threading.Event()
    orig_lock = grid_runs.lock_grid

    def _delayed_lock(conn, gid):
        if gid == grid:
            selected.set()
            proceed.wait(timeout=5)
        return orig_lock(conn, gid)

    grid_runs.lock_grid = _delayed_lock
    try:
        def _run_feed():
            with psycopg.connect(url, row_factory=dict_row) as c, c.transaction():
                grid_runs.feed_waiting(c)

        t = threading.Thread(target=_run_feed)
        t.start()
        assert selected.wait(timeout=5)
        with tx() as conn:
            conn.execute("update grid_run set state = 'done', finished_at = now() where run_id = %s", (run_id,))
        proceed.set()
        t.join(timeout=5)
    finally:
        grid_runs.lock_grid = orig_lock

    with tx() as conn:
        final_state = conn.execute("select state from grid_run where run_id = %s", (run_id,)).fetchone()["state"]
    assert final_state == "done"

    # A truly stuck run IS marked failed and triggers grid touch / feed progression
    stuck_id = f"grn_{uuid.uuid4().hex[:8]}"
    with tx() as conn:
        col_id = conn.execute("select column_id from grid_column where grid_id = %s", (grid,)).fetchone()["column_id"]
        conn.execute("update grid set updated_at = now() - interval '1 hour' where grid_id = %s", (grid,))
        before_ts = conn.execute("select updated_at from grid where grid_id = %s", (grid,)).fetchone()["updated_at"]
        conn.execute(
            "update grid_cell set state = 'running', attempt = 9 where row_id = %s and column_id = %s",
            (row_id, col_id),
        )
        conn.execute(
            """insert into grid_run (run_id, grid_id, batch_id, row_id, space_id, column_ids, requested_by, state, launch_id, attempts)
               values (%s, %s, %s, %s, %s, %s, %s, 'started', null, '{9}')""",
            (stuck_id, grid, f"bat_{uuid.uuid4().hex[:8]}", row_id, room, [col_id], ann),
        )
        grid_runs.feed_waiting(conn)
        st = conn.execute("select state from grid_run where run_id = %s", (stuck_id,)).fetchone()["state"]
        after_ts = conn.execute("select updated_at from grid where grid_id = %s", (grid,)).fetchone()["updated_at"]
    assert st == "failed" and after_ts > before_ts


def test_questions_reject_excel_control_characters_while_legacy_stored_questions_load_and_export(apps, world, room, tx):
    import json

    s, ann = apps["session"], world["ann"]
    # Saving a question with illegal Excel/XML control characters is refused across grid, column, and question-set endpoints.
    for bad_q in (
        {"title": "Margin", "question": "What is the margin?", "answer_type": "number", "unit": "$m\x07"},
        {"title": "Margin", "question": "What is the margin?", "answer_type": "number", "unit": "\x0b$m"},
        {"title": "Title\x01", "question": "What is the title?", "answer_type": "text"},
        {"title": "Law", "question": "Which\x1f law?", "answer_type": "text"},
        {"title": "Notes", "question": "Any notes?", "answer_type": "text", "guidance": "Look\x0c here"},
    ):
        r = s.post(f"/v1/spaces/{room}/grids", json={"created_by": ann, "title": "Bad Q", "questions": [bad_q]})
        assert r.status_code == 422 and "control characters" in str(r.json()["detail"]).lower()
        rs = s.post("/v1/question-sets", json={"actor": ann, "name": "Bad Set", "questions": [bad_q]})
        assert rs.status_code == 422 and "control characters" in str(rs.json()["detail"]).lower()

    # Legacy questions already stored in Postgres with control characters still load and export cleanly.
    file_id = upload(s, room, ann, "Legacy.pdf")
    grid = make(s, room, ann, [file_id], [{"title": "Size", "question": "Facility size?", "answer_type": "number", "unit": "$m"}])
    col_id = s.get(f"/v1/grids/{grid}", params={"viewer": ann}).json()["columns"][0]["column_id"]
    row_id = rows(s, grid, ann)["rows"][0]["row_id"]
    s.post(
        f"/v1/grids/{grid}/cells/{row_id}/{col_id}",
        json={"actor": ann, "action": "correct", "stated": True, "value": "125"},
    ).raise_for_status()
    qset = s.post(
        "/v1/question-sets",
        json={"actor": ann, "name": "Legacy Set", "questions": [{"title": "Size", "question": "Size?", "answer_type": "number", "unit": "$m"}]},
    ).json()["set_id"]

    with tx() as conn:
        conn.execute(
            "update grid_column set title = %s, question = %s, unit = %s, guidance = %s where column_id = %s",
            ("Size\x01", "Facility\x02 size?", "$m\x07", "Check\x0b table", col_id),
        )
        conn.execute(
            "update question_set set questions = %s where set_id = %s",
            (json.dumps([{"title": "Size\x01", "question": "Size\x1f?", "answer_type": "number", "unit": "$m\x0c", "options": [], "guidance": "", "flag_rule": None}]), qset),
        )

    loaded = s.get(f"/v1/grids/{grid}", params={"viewer": ann})
    assert loaded.status_code == 200 and loaded.json()["columns"][0]["column_id"] == col_id
    sets_loaded = s.get("/v1/question-sets", params={"viewer": ann})
    assert sets_loaded.status_code == 200 and any(x["set_id"] == qset for x in sets_loaded.json())

    # Export strips illegal control characters from stored columns so Excel workbook generation succeeds.
    exported = s.post(f"/v1/grids/{grid}/export", json={"viewer": ann})
    assert exported.status_code == 200
    exp_col = exported.json()["columns"][0]
    assert exp_col["title"] == "Size"
    assert exp_col["question"] == "Facility size?"
    assert exp_col["unit"] == "$m"
    assert exp_col["guidance"] == "Check table"
    # Editing that column with a new control char is still rejected.
    bad_edit = s.patch(
        f"/v1/grids/{grid}/columns/{col_id}",
        json={"actor": ann, "question": {"title": "Size", "question": "Size?", "answer_type": "number", "unit": "$m\x07"}},
    )
    assert bad_edit.status_code == 422 and "control characters" in str(bad_edit.json()["detail"]).lower()


def test_grid_export_save_reason_audit_and_archived_rooms(apps, world, room, tx):
    """Grid detail and export report one plain sentence before/during download when late joiners or archival
    prevent saving in the room, and download-only exports still record a grid_export audit entry."""
    s, ann, cat = apps["session"], world["ann"], world["cat"]
    art = upload(s, room, ann, "Loan.pdf")
    grid = make(s, room, ann, [art], [LAW])
    work(s)

    initial = get(s, grid, ann)
    assert initial["archived"] is False and initial["can_save_export"] is True and initial["export_save_reason"] == ""

    # Late joiner joins private room -> pre-click reason shown and download-only export is audited
    s.post(f"/v1/spaces/{room}/members", json={"principal_id": cat, "added_by": ann}).raise_for_status()
    after_join = get(s, grid, ann)
    assert after_join["can_save_export"] is False
    assert after_join["export_save_reason"] == (
        "Someone joined this room after this grid was created, so the Excel file can't be saved in the room."
    )
    exp = s.post(f"/v1/grids/{grid}/export", json={"viewer": ann})
    assert exp.status_code == 200, exp.text
    ed = exp.json()
    assert ed["can_save"] is False and ed["save_reason"] == after_join["export_save_reason"]
    with tx() as conn:
        audit_rows = conn.execute(
            "select op, record from audit_event where stream = 'grid_export' and record_id = %s",
            (ed["export_id"],),
        ).fetchall()
    assert len(audit_rows) == 1
    assert audit_rows[0]["record"]["exported_by"] == ann
    assert audit_rows[0]["record"]["artifact_id"] is None

    # Archived personal room -> grid remains readable & downloadable with archived plain reason and audit entry
    s.post("/v1/spaces", json={"kind": "personal", "name": "Keep Active", "created_by": ann}).raise_for_status()
    p2 = s.post("/v1/spaces", json={"kind": "personal", "name": "Archive Grid Room", "created_by": ann}).json()["space_id"]
    p_art = upload(s, p2, ann, "ArchivedLoan.pdf")
    p_grid = make(s, p2, ann, [p_art], [LAW])
    work(s)
    s.patch(f"/v1/spaces/{p2}", json={"actor": ann, "archived": True}).raise_for_status()

    arch = get(s, p_grid, ann)
    assert arch["archived"] is True and arch["can_edit"] is False and arch["can_ask"] is False
    assert arch["can_save_export"] is False
    assert arch["export_save_reason"] == "This room is archived, so the Excel file can't be saved in the room."

    arch_exp = s.post(f"/v1/grids/{p_grid}/export", json={"viewer": ann})
    assert arch_exp.status_code == 200, arch_exp.text
    aed = arch_exp.json()
    assert aed["can_save"] is False and aed["save_reason"] == arch["export_save_reason"]
    with tx() as conn:
        cnt = conn.execute(
            "select count(*)::int as n from audit_event where stream = 'grid_export' and record_id = %s",
            (aed["export_id"],),
        ).fetchone()["n"]
    assert cnt == 1
