"""Review grids end to end in core: asking, answering, correcting, exporting, and who may see what."""

from __future__ import annotations

import json
import re
import threading
import uuid

import pytest
from conftest import CoreFactory, ok, settle

LEVERAGE = {
    "title": "Leverage",
    "question": "What is the maximum leverage ratio?",
    "answer_type": "number",
    "unit": "x",
    "flag_rule": {"when": "above", "value": "5"},
}
LAW = {"title": "Law", "question": "Which law governs?", "answer_type": "text"}
MATURITY = {"title": "Maturity", "question": "When does it mature?", "answer_type": "date"}


@pytest.fixture(scope="module")
def world(apps):
    f = CoreFactory(apps)
    g_credit = f.group("credit", "Credit")
    g_falcon = f.group("falcon", "Falcon")
    groups_by = {
        "ann": [g_credit, g_falcon],
        "ben": [g_credit],
        "cat": [g_credit],
        "dan": [g_credit],
        "out": [],
    }
    people = {n: f.principal(n, n.title(), groups=gs) for n, gs in groups_by.items()}
    for role, tools in {
        "extractor": ["room_files.search", "room_files.read"],
        "gridder": ["grids.list", "grids.read"],
    }.items():
        ok(
            f.s.post(
                "/v1/agent-definitions",
                json={"role": role, "version": 1, "tools": tools, "description": "test"},
            )
        )
    return {**people, "tag": f.tag, "falcon_label": f.label([g_falcon])}


@pytest.fixture()
def tx(apps):
    from session_svc.app import db

    return db.tx


@pytest.fixture()
def room(cf, world):
    """A fresh private room of Ann and Ben."""
    return cf.space(world["ann"], [world["ben"]], name="Deal")


def new_room(s, creator, *members):
    return ok(
        s.post(
            "/v1/spaces",
            json={"kind": "private", "name": "Deal", "created_by": creator, "members": list(members)},
        )
    )["space_id"]


def add_member(s, space, who, by):
    ok(s.post(f"/v1/spaces/{space}/members", json={"principal_id": who, "added_by": by}))


def loan(leverage="4.50", law="New York", **kw):
    return {
        "chunks": [
            {
                "page": 1,
                "text": f"CREDIT AGREEMENT. This Agreement is governed by the laws of the State of {law}.",
            },
            {
                "page": 2,
                "text": f"The Leverage Ratio shall not exceed {leverage} to 1.00. The Maturity Date is June 30, 2029.",
            },
        ],
        "page_count": 2,
        **kw,
    }


def upload(s, space, who, name, **kw):
    body = {
        "uploaded_by": who,
        "uri": f"file:///x/{uuid.uuid4().hex}",
        "name": name,
        "kind": "pdf",
        "size_bytes": 9,
        "post_message": False,
        "meta": {"raw_sha256": uuid.uuid4().hex},
        **(kw or loan()),
    }
    return ok(s.post(f"/v1/spaces/{space}/uploads", json=body))["artifact_id"]


def make(s, space, who, files, questions=(LEVERAGE, LAW), **kw):
    body = {
        "created_by": who,
        "title": "Loan review",
        "questions": list(questions),
        "artifact_ids": files,
        **kw,
    }
    return ok(s.post(f"/v1/spaces/{space}/grids", json=body))["grid_id"]


def get(s, grid, who):
    return s.get(f"/v1/grids/{grid}", params={"viewer": who}).json()


def rows(s, grid, who, **kw):
    return ok(s.get(f"/v1/grids/{grid}/rows", params={"viewer": who, **kw}))


def table(s, grid, who):
    """{file name: {question title: cell}}"""
    titles = {c["column_id"]: c["title"] for c in get(s, grid, who)["columns"]}
    return {
        r["name"]: {titles[c]: cell for c, cell in r["cells"].items()} for r in rows(s, grid, who)["rows"]
    }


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
    "leverage": {
        "value": "4.50x",
        "sources": [{"quote": "The Leverage Ratio shall not exceed 4.50 to 1.00", "page": 2}],
    },
    "governs": {
        "value": "New York",
        "sources": [{"quote": "governed by the laws of the State of New York", "page": 1}],
    },
    "mature": {
        "value": "2029-06-30",
        "sources": [{"quote": "The Maturity Date is June 30, 2029", "page": 1}],
    },
}


def work(s, said=GOOD, *, rounds=200):
    """Answer everything that is queued, the way the agents service does."""
    done = []
    for _ in range(rounds):
        claimed = claim(s)
        if not claimed:
            return done
        for c in claimed:
            ok(s.post(f"/v1/tasks/{c['task_id']}/result", json={"result": answers_for(c["prompt"], said)}))
            done.append(c)
    raise AssertionError("never finished")


def _secret_pair(cf):
    g_sec = cf.group("gsec")
    lbl_sec = cf.label([g_sec])
    alice = cf.principal("alice", "Alice", groups=[g_sec])
    bob = cf.principal("bob", "Bob", groups=[])
    rm = cf.space(alice, [bob], name="Deal")
    return g_sec, lbl_sec, alice, bob, rm


def test_every_file_gets_a_checked_and_cited_answer(apps, world, room):
    s, ann = apps["session"], world["ann"]
    files = [upload(s, room, ann, f"Loan {i}.pdf") for i in range(3)]
    odd = upload(s, room, ann, "Odd.pdf", **loan(leverage="6.25"))
    grid = make(s, room, ann, [*files, odd])
    assert rows(s, grid, ann)["progress"] == {
        "files": 4,
        "files_done": 0,
        "files_failed": 0,
        "open": 8,
        "answered": 0,
        "flagged": 0,
    }
    prompts = [c["prompt"] for c in work(s)]
    assert len(prompts) == 4 and all("Everything in the file is material to report on" in p for p in prompts)

    got = table(s, grid, ann)
    lev = got["Loan 0.pdf"]["Leverage"]
    assert (lev["text"], lev["value"], lev["confidence"], lev["where"]) == ("4.5x", 4.5, "high", "p. 2")
    assert "flag" not in lev and got["Loan 0.pdf"]["Law"]["text"] == "New York"
    wrong = got["Odd.pdf"]["Leverage"]
    assert (wrong["confidence"], wrong["flag"], wrong["flag_reason"]) == (
        "low",
        "check",
        "Couldn't find this in the document",
    )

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
    work(
        s,
        {
            "leverage": {
                "value": "6.25",
                "sources": [{"quote": "shall not exceed 6.25 to 1.00", "page": 2}],
                "flag": "Unusually high",
            }
        },
    )
    cell = table(s, grid, ann)["High.pdf"]["Leverage"]
    assert cell["flag"] == "rule" and cell["flag_reason"] == "Above 5x · Unusually high"
    _, col = ids(s, grid, ann, "High.pdf", "Leverage")
    out = s.patch(
        f"/v1/grids/{grid}/columns/{col}",
        json={"actor": ann, "question": {**LEVERAGE, "flag_rule": {"when": "above", "value": "7"}}},
    ).json()
    assert out["should_ask_again"] is False
    assert table(s, grid, ann)["High.pdf"]["Leverage"]["flag"] == "agent"
    assert (
        s.patch(
            f"/v1/grids/{grid}/columns/{col}", json={"actor": ann, "question": {**LAW, "title": "Leverage"}}
        ).status_code
        == 409
    )


def test_a_new_question_is_the_only_one_asked_and_new_files_get_them_all(apps, world, room):
    s, ann = apps["session"], world["ann"]
    grid = make(s, room, ann, [upload(s, room, ann, "A.pdf")])
    work(s)
    ok(s.post(f"/v1/grids/{grid}/columns", json={"actor": ann, "questions": [MATURITY]}))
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


def test_wide_grids_are_asked_in_batches_a_few_files_at_a_time(cf, world, room):
    s, ann = cf.s, world["ann"]
    questions = [{"title": f"Q{i}", "question": f"Which law governs, part {i}?"} for i in range(30)]
    grid = make(s, room, ann, [upload(s, room, ann, f"W{i}.pdf") for i in range(5)], questions)
    states = {
        r["state"]: r["n"]
        for r in cf.sql("select state, count(*)::int as n from grid_run where grid_id = %s group by 1", grid)
    }
    assert states == {"waiting": 7, "started": 8}
    first = claim(s)
    assert len(first) == 6 and claim(s) == []
    for c in first:
        ok(s.post(f"/v1/tasks/{c['task_id']}/result", json={"result": answers_for(c["prompt"], GOOD)}))
    assert len(work(s)) == 9
    assert rows(s, grid, ann)["progress"]["answered"] == 150


def test_a_file_still_being_read_waits_and_a_scan_says_so(cf, world, room):
    from session_svc.app import db
    from session_svc.automation.jobs import run_job

    s, ann = cf.s, world["ann"]
    slow = upload(s, room, ann, "Slow.pdf", text_pending=True)
    scan = upload(s, room, ann, "Scan.pdf", chunks=[])
    grid = make(s, room, ann, [slow, scan], [LAW])
    got = table(s, grid, ann)
    assert (
        got["Scan.pdf"]["Law"]["state"] == "failed"
        and "No words could be read" in got["Scan.pdf"]["Law"]["error"]
    )
    assert got["Slow.pdf"]["Law"]["state"] == "queued" and claim(s) == []
    with cf.tx() as conn:
        conn.execute(
            "update file_text set state = 'ready', finished_at = now() where artifact_id = %s", (slow,)
        )
        conn.execute(
            """insert into space_file_chunk (chunk_id, artifact_id, space_id, epoch, page, ord, text)
               values (%s, %s, %s, 1, 1, 0, 'governed by the laws of the State of New York')""",
            (f"{slow}#0", slow, room),
        )
    run_job(db, "grid-feed")
    work(s)
    assert table(s, grid, ann)["Slow.pdf"]["Law"]["confidence"] == "high"


def test_late_and_repeated_results_change_nothing(apps, world, room):
    s, ann = apps["session"], world["ann"]
    grid = make(s, room, ann, [upload(s, room, ann, "A.pdf")], [LAW])
    (old,) = claim(s)
    row, col = ids(s, grid, ann, "A.pdf", "Law")
    ok(s.post(f"/v1/grids/{grid}/stop", json={"actor": ann}))
    assert table(s, grid, ann)["A.pdf"]["Law"]["state"] == "cancelled"
    assert s.get(f"/v1/tasks/{old['task_id']}").json()["status"] == "cancelled"
    ok(s.post(f"/v1/grids/{grid}/ask-again", json={"actor": ann, "row_ids": [row]}))
    late = s.post(
        f"/v1/tasks/{old['task_id']}/result",
        json={"result": answers_for(old["prompt"], {"governs": {"value": "Delaware"}})},
    )
    assert late.json()["ok"] is False
    (new,) = work(s)
    assert (
        s.post(f"/v1/tasks/{new['task_id']}/result", json={"result": {"answers": []}}).json()["ok"] is False
    )
    cell = s.get(f"/v1/grids/{grid}/cells/{row}/{col}", params={"viewer": ann}).json()
    assert (
        cell["answer"]["display"] == "New York"
        and cell["answer"]["attempt"] == 2
        and len(cell["history"]) == 1
    )


def test_a_superseded_attempt_is_dropped_but_the_rest_of_its_run_counts(cf, world, room):
    s, ann = cf.s, world["ann"]
    grid = make(s, room, ann, [upload(s, room, ann, "A.pdf")])
    (run,) = claim(s)
    row, col = ids(s, grid, ann, "A.pdf", "Law")
    cf.sql("update grid_cell set attempt = 2 where row_id = %s and column_id = %s", row, col)
    ok(s.post(f"/v1/tasks/{run['task_id']}/result", json={"result": answers_for(run["prompt"], GOOD)}))
    got = table(s, grid, ann)["A.pdf"]
    assert got["Leverage"]["state"] == "answered" and "text" not in got["Law"]


def test_failures_say_why_after_one_more_try_and_can_be_asked_again(apps, world, room):
    from session_svc.app import db
    from session_svc.automation.jobs import run_job

    s, ann = apps["session"], world["ann"]
    run_job(db, "launch-outcomes")
    grid = make(s, room, ann, [upload(s, room, ann, "A.pdf")])
    for _ in range(2):
        (c,) = claim(s)
        ok(s.post(f"/v1/tasks/{c['task_id']}/result", json={"error": "Traceback: token budget exceeded"}))
        run_job(db, "launch-outcomes")
    assert claim(s) == []
    cell = table(s, grid, ann)["A.pdf"]["Law"]
    assert cell["state"] == "failed" and "reading limit" in cell["error"] and "Traceback" not in cell["error"]
    assert s.post(f"/v1/grids/{grid}/ask-again", json={"actor": ann, "only": "failed"}).json()["asked"] == 2
    work(s, {"governs": GOOD["governs"], "leverage": {"value": "no idea"}})
    got = table(s, grid, ann)["A.pdf"]
    assert (
        got["Law"]["text"] == "New York"
        and got["Leverage"]["state"] == "failed"
        and "didn't fit" in got["Leverage"]["error"]
    )
    ok(s.post(f"/v1/grids/{grid}/ask-again", json={"actor": ann}))
    work(s, {})
    law = table(s, grid, ann)["A.pdf"]["Law"]
    assert (law["state"], law["text"], law["error"]) == (
        "answered",
        "New York",
        "The agent skipped this question.",
    )


def test_someone_who_left_cannot_have_work_done_for_them(cf, world, room):
    s, ann, ben = cf.s, world["ann"], world["ben"]
    grid = make(s, room, ben, [upload(s, room, ann, f"{i}.pdf") for i in range(12)], [LAW])
    cf.sql("delete from space_member where space_id = %s and principal_id = %s", room, ben)
    assert claim(s) == []
    cells = [c["Law"] for c in table(s, grid, ann).values()]
    assert len(cells) == 12 and all(
        c["state"] == "failed" and "no longer in this space" in c["error"] for c in cells
    )


def test_corrections_keep_the_original_and_survive_asking_again(apps, world, room):
    s, ann, ben = apps["session"], world["ann"], world["ben"]
    grid = make(s, room, ann, [upload(s, room, ann, "A.pdf")])
    work(s)
    row, col = ids(s, grid, ann, "A.pdf", "Leverage")
    url = f"/v1/grids/{grid}/cells/{row}/{col}"
    bad = s.post(url, json={"actor": ben, "value": "a lot"})
    assert bad.status_code == 422 and "write a number" in bad.json()["detail"]
    cell = s.post(url, json={"actor": ben, "value": "5.75x", "reason": "Amended in 2025"}).json()["rows"][0][
        "cells"
    ][col]
    assert (cell["value"], cell["checked_by_person"], cell["flag"]) == (5.75, "correction", "rule")

    assert s.post(f"/v1/grids/{grid}/ask-again", json={"actor": ann}).json() == {
        "asked": 1,
        "corrected_kept": 1,
    }
    work(s)
    detail = s.get(url, params={"viewer": ann}).json()
    assert (detail["answer"]["display"], detail["agent_answer"]["display"]) == ("5.75x", "4.5x")
    assert (detail["answer"]["created_by_name"], detail["answer"]["reason"]) == ("Ben", "Amended in 2025")

    source = {"quote": " Amendment No. 2: not to exceed 5.75 to 1.00 ", "page": 2}
    ok(s.post(url, json={"actor": ben, "value": "5.75x", "reason": "Amended in 2025", "source": source}))
    detail = s.get(url, params={"viewer": ann}).json()
    assert [(e["quote"], e["page"], e["artifact_id"]) for e in detail["answer"]["evidence"]] == [
        ("Amendment No. 2: not to exceed 5.75 to 1.00", 2, detail["row"]["artifact_id"])
    ]
    assert s.post(url, json={"actor": ben, "value": "5", "source": {"quote": ""}}).status_code == 422

    ok(s.post(url, json={"actor": ann, "action": "withdraw"}))
    detail = s.get(url, params={"viewer": ann}).json()
    assert detail["answer"]["display"] == "4.5x" and [h["kind"] for h in detail["history"]] == [
        "withdrawal",
        "correction",
        "correction",
        "agent",
    ]
    ok(s.post(url, json={"actor": ann, "value": "5"}))
    assert (
        s.post(
            f"/v1/grids/{grid}/ask-again",
            json={"actor": ann, "column_ids": [col], "replace_corrections": True},
        ).json()["asked"]
        == 1
    )
    assert table(s, grid, ann)["A.pdf"]["Leverage"]["text"] == "5x"
    work(s)
    assert table(s, grid, ann)["A.pdf"]["Leverage"]["text"] == "4.5x"


def test_confirming_clears_a_failed_check(apps, world, room):
    s, ann = apps["session"], world["ann"]
    grid = make(s, room, ann, [upload(s, room, ann, "A.pdf")], [LAW])
    work(s, {"governs": {"value": "Delaware", "sources": [{"quote": "laws of Delaware", "page": 1}]}})
    row, col = ids(s, grid, ann, "A.pdf", "Law")
    assert table(s, grid, ann)["A.pdf"]["Law"]["flag"] == "check"
    ok(s.post(f"/v1/grids/{grid}/cells/{row}/{col}", json={"actor": ann, "action": "confirm"}))
    cell = table(s, grid, ann)["A.pdf"]["Law"]
    assert "flag" not in cell and cell["checked_by_person"] == "confirmation"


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


def test_hidden_rows_and_columns_cannot_be_changed_counted_or_dropped_from_taint(cf, world):
    s = cf.s
    _, lbl_sec, alice, bob, rm = _secret_pair(cf)
    art_pub1 = upload(s, rm, alice, "pub1.pdf")
    art_sec = upload(s, rm, alice, "sec.pdf", **loan(leverage=f"9.{uuid.uuid4().hex[:4]}"))
    art_pub2 = upload(s, rm, alice, "pub2.pdf")
    art_new = upload(s, rm, alice, "new.pdf")
    grid = make(
        s,
        rm,
        alice,
        [art_pub1, art_sec, art_pub2],
        [
            {"title": "PublicQ", "question": "Public?", "answer_type": "text"},
            {"title": "SecretQ", "question": "Secret?", "answer_type": "text"},
        ],
    )
    col_sec = get(s, grid, alice)["columns"][1]["column_id"]
    by_art = {r["artifact_id"]: r["row_id"] for r in rows(s, grid, alice)["rows"]}
    row_pub1, row_sec, row_pub2 = by_art[art_pub1], by_art[art_sec], by_art[art_pub2]

    with cf.tx() as conn:
        conn.execute("update grid_column set label_ids = %s where column_id = %s", ([lbl_sec], col_sec))
        conn.execute("update artifact set label_ids = %s where artifact_id = %s", ([lbl_sec], art_sec))
        conn.execute("update grid_row set label_ids = %s where row_id = %s", ([lbl_sec], row_sec))
        conn.execute(
            "update grid_cell set state = 'answered' where row_id = %s and column_id = %s",
            (row_pub1, col_sec),
        )
        conn.execute(
            "update grid_run set state = 'waiting' where grid_id = %s and row_id = %s", (grid, row_sec)
        )

    bob_rows = rows(s, grid, bob)["rows"]
    assert [r["row_id"] for r in bob_rows] == [row_pub1, row_pub2]
    assert [r["position"] for r in bob_rows] == [1, 2]

    assert ok(s.post(f"/v1/grids/{grid}/ask-again", json={"actor": bob, "column_ids": [col_sec]}), 200) == {
        "asked": 0,
        "corrected_kept": 0,
    }

    ok(s.post(f"/v1/grids/{grid}/stop", json={"actor": bob}), 200)
    sec_states = [
        r["state"]
        for r in cf.sql("select state from grid_run where grid_id = %s and row_id = %s", grid, row_sec)
    ]
    assert all(st != "cancelled" for st in sec_states)

    new_col_id = ok(
        s.post(
            f"/v1/grids/{grid}/columns",
            json={"actor": bob, "questions": [{"title": "NewQ", "question": "New?", "answer_type": "text"}]},
        ),
        200,
    )["column_ids"][0]
    assert (
        cf.sql(
            "select count(*)::int as n from grid_run where grid_id = %s and row_id = %s and %s = any(column_ids)",
            grid,
            row_sec,
            new_col_id,
        )[0]["n"]
        == 0
    )

    assert (
        ok(s.post(f"/v1/grids/{grid}/rows", json={"actor": bob, "artifact_ids": [art_new]}), 200)["added"]
        == 1
    )
    new_row_id = cf.sql("select row_id from grid_row where grid_id = %s and artifact_id = %s", grid, art_new)[
        0
    ]["row_id"]
    assert (
        cf.sql(
            "select count(*)::int as n from grid_cell where row_id = %s and column_id = %s",
            new_row_id,
            col_sec,
        )[0]["n"]
        == 0
    )

    rm2 = cf.space(alice, name="Deal")
    art_r2_pub, art_r2_sec = (
        upload(s, rm2, alice, "pub.pdf"),
        upload(s, rm2, alice, "sec.pdf", **loan(leverage=f"8.{uuid.uuid4().hex[:4]}")),
    )
    g2 = make(
        s, rm2, alice, [art_r2_pub, art_r2_sec], [{"title": "Q", "question": "Q?", "answer_type": "text"}]
    )
    with cf.tx() as conn:
        conn.execute("update artifact set label_ids = %s where artifact_id = %s", ([lbl_sec], art_r2_sec))
        conn.execute(
            "update grid_row set label_ids = %s where grid_id = %s and artifact_id = %s",
            ([lbl_sec], g2, art_r2_sec),
        )
    tid_list = cf.task(rm2, alice, role="gridder")["task_id"]
    assert ok(s.post(f"/v1/tasks/{tid_list}/grids/list", json={}), 200)["items"][0]["files"] == 2
    assert lbl_sec in {
        r["label_id"] for r in cf.sql("select label_id from read_log where root_task_id = %s", tid_list)
    }

    tid_read = cf.task(rm2, alice, role="gridder")["task_id"]
    ok(s.post(f"/v1/tasks/{tid_read}/grids/read", json={"grid_id": g2, "file": "pub.pdf"}), 200)
    assert lbl_sec in {
        r["label_id"] for r in cf.sql("select label_id from read_log where root_task_id = %s", tid_read)
    }


def test_hidden_column_edits_do_not_change_columns_key_or_since_poll_and_future_answers_are_bounded(
    cf, world
):
    from session_svc.grids.reading import Reader, read_rows

    s = cf.s
    _, lbl_sec, alice, bob, rm = _secret_pair(cf)
    art = upload(s, rm, alice, "pub.pdf")
    grid = make(
        s,
        rm,
        alice,
        [art],
        [
            {"title": "PublicQ", "question": "Public?", "answer_type": "text"},
            {"title": "SecretQ", "question": "Secret?", "answer_type": "text"},
        ],
    )
    cols = get(s, grid, alice)["columns"]
    col_pub, col_sec = cols[0]["column_id"], cols[1]["column_id"]
    with cf.tx() as conn:
        conn.execute("update grid_column set label_ids = %s where column_id = %s", ([lbl_sec], col_sec))
        conn.execute(
            "update file_text set finished_at = now() - interval '1 hour' where artifact_id = %s", (art,)
        )

    settle()
    before_bob, before_alice = rows(s, grid, bob), rows(s, grid, alice)
    row_id = before_bob["rows"][0]["row_id"]

    ok(
        s.patch(
            f"/v1/grids/{grid}/columns/{col_sec}",
            json={
                "actor": alice,
                "question": {"title": "SecretQ Renamed", "question": "Secret?", "answer_type": "text"},
            },
        )
    )
    cf.sql(
        "update grid_cell set flag = 'agent', flag_reason = 'secret' where row_id = %s and column_id = %s",
        row_id,
        col_sec,
    )

    after_bob = rows(s, grid, bob, since=before_bob["cursor"])
    after_alice = rows(s, grid, alice, since=before_alice["cursor"])
    assert after_bob["columns_key"] == before_bob["columns_key"] and after_bob["rows"] == []
    assert after_alice["columns_key"] != before_alice["columns_key"] and len(after_alice["rows"]) == 1

    ok(
        s.post(
            f"/v1/grids/{grid}/cells/{row_id}/{col_pub}",
            json={"actor": alice, "action": "correct", "stated": True, "value": "Epoch 2 answer"},
        )
    )
    with cf.tx() as conn:
        conn.execute(
            "update grid_answer set epoch = 2 where row_id = %s and column_id = %s", (row_id, col_pub)
        )
        bounded = read_rows(conn, grid, Reader(floor=0, labels=[], ceiling=1))
        unbounded = read_rows(conn, grid, Reader(floor=0, labels=[], ceiling=2))
    assert "text" not in bounded[0]["cells"][col_pub]
    assert unbounded[0]["cells"][col_pub]["text"] == "Epoch 2 answer"


def test_tending_a_grid_does_not_overwrite_newly_completed_run_and_advances_truly_stuck_runs(cf, world, room):
    from session_svc.grids import runs as grid_runs

    s, ann = cf.s, world["ann"]
    grid = make(s, room, ann, [upload(s, room, ann, "Race.pdf")], [LAW])
    row_id = cf.sql("select row_id from grid_row where grid_id = %s", grid)[0]["row_id"]
    run_id = f"grn_{uuid.uuid4().hex[:8]}"
    cf.sql(
        """insert into grid_run (run_id, grid_id, batch_id, row_id, space_id, column_ids, requested_by, state, launch_id, attempts)
           values (%s, %s, %s, %s, %s, '{}', %s, 'started', null, '{1}')""",
        run_id,
        grid,
        f"bat_{uuid.uuid4().hex[:8]}",
        row_id,
        room,
        ann,
    )

    selected, proceed = threading.Event(), threading.Event()
    orig_lock = grid_runs.lock_grid

    def _delayed_lock(conn, gid):
        if gid == grid:
            selected.set()
            proceed.wait(timeout=5)
        return orig_lock(conn, gid)

    grid_runs.lock_grid = _delayed_lock
    try:

        def _tend():
            with cf.tx() as c:
                grid_runs.tend_grid(c, grid)

        t = threading.Thread(target=_tend)
        t.start()
        assert selected.wait(timeout=5)
        cf.sql("update grid_run set state = 'done', finished_at = now() where run_id = %s", run_id)
        proceed.set()
        t.join(timeout=5)
    finally:
        grid_runs.lock_grid = orig_lock

    assert cf.sql("select state from grid_run where run_id = %s", run_id)[0]["state"] == "done"

    stuck_id = f"grn_{uuid.uuid4().hex[:8]}"
    with cf.tx() as conn:
        col_id = conn.execute("select column_id from grid_column where grid_id = %s", (grid,)).fetchone()[
            "column_id"
        ]
        conn.execute("update grid set updated_at = now() - interval '1 hour' where grid_id = %s", (grid,))
        before_ts = conn.execute("select updated_at from grid where grid_id = %s", (grid,)).fetchone()[
            "updated_at"
        ]
        conn.execute(
            "update grid_cell set state = 'running', attempt = 9 where row_id = %s and column_id = %s",
            (row_id, col_id),
        )
        conn.execute(
            """insert into grid_run (run_id, grid_id, batch_id, row_id, space_id, column_ids, requested_by, state, launch_id, attempts)
               values (%s, %s, %s, %s, %s, %s, %s, 'started', null, '{9}')""",
            (stuck_id, grid, f"bat_{uuid.uuid4().hex[:8]}", row_id, room, [col_id], ann),
        )
        assert grid_runs.tend_grid(conn, grid) == 60
        st = conn.execute("select state from grid_run where run_id = %s", (stuck_id,)).fetchone()["state"]
        after_ts = conn.execute("select updated_at from grid where grid_id = %s", (grid,)).fetchone()[
            "updated_at"
        ]
    assert st == "failed" and after_ts > before_ts


def test_questions_reject_excel_control_characters_while_legacy_stored_questions_load_and_export(
    cf, world, room
):
    s, ann = cf.s, world["ann"]
    for bad_q in (
        {"title": "Margin", "question": "What is the margin?", "answer_type": "number", "unit": "$m\x07"},
        {"title": "Margin", "question": "What is the margin?", "answer_type": "number", "unit": "\x0b$m"},
        {"title": "Title\x01", "question": "What is the title?", "answer_type": "text"},
        {"title": "Law", "question": "Which\x1f law?", "answer_type": "text"},
        {"title": "Notes", "question": "Any notes?", "answer_type": "text", "guidance": "Look\x0c here"},
    ):
        r = s.post(
            f"/v1/spaces/{room}/grids", json={"created_by": ann, "title": "Bad Q", "questions": [bad_q]}
        )
        assert r.status_code == 422 and "control characters" in str(r.json()["detail"]).lower()
        rs = s.post("/v1/question-sets", json={"actor": ann, "name": "Bad Set", "questions": [bad_q]})
        assert rs.status_code == 422 and "control characters" in str(rs.json()["detail"]).lower()

    file_id = upload(s, room, ann, "Legacy.pdf")
    grid = make(
        s,
        room,
        ann,
        [file_id],
        [{"title": "Size", "question": "Facility size?", "answer_type": "number", "unit": "$m"}],
    )
    col_id = get(s, grid, ann)["columns"][0]["column_id"]
    row_id = rows(s, grid, ann)["rows"][0]["row_id"]
    ok(
        s.post(
            f"/v1/grids/{grid}/cells/{row_id}/{col_id}",
            json={"actor": ann, "action": "correct", "stated": True, "value": "125"},
        )
    )
    qset = s.post(
        "/v1/question-sets",
        json={
            "actor": ann,
            "name": "Legacy Set",
            "questions": [{"title": "Size", "question": "Size?", "answer_type": "number", "unit": "$m"}],
        },
    ).json()["set_id"]

    with cf.tx() as conn:
        conn.execute(
            "update grid_column set title = %s, question = %s, unit = %s, guidance = %s where column_id = %s",
            ("Size\x01", "Facility\x02 size?", "$m\x07", "Check\x0b table", col_id),
        )
        conn.execute(
            "update question_set set questions = %s where set_id = %s",
            (
                json.dumps(
                    [
                        {
                            "title": "Size\x01",
                            "question": "Size\x1f?",
                            "answer_type": "number",
                            "unit": "$m\x0c",
                            "options": [],
                            "guidance": "",
                            "flag_rule": None,
                        }
                    ]
                ),
                qset,
            ),
        )

    assert ok(s.get(f"/v1/grids/{grid}", params={"viewer": ann}), 200)["columns"][0]["column_id"] == col_id
    assert any(x["set_id"] == qset for x in ok(s.get("/v1/question-sets", params={"viewer": ann}), 200))

    exp_col = ok(s.post(f"/v1/grids/{grid}/export", json={"viewer": ann}), 200)["columns"][0]
    assert (exp_col["title"], exp_col["question"], exp_col["unit"], exp_col["guidance"]) == (
        "Size",
        "Facility size?",
        "$m",
        "Check table",
    )
    bad_edit = s.patch(
        f"/v1/grids/{grid}/columns/{col_id}",
        json={
            "actor": ann,
            "question": {"title": "Size", "question": "Size?", "answer_type": "number", "unit": "$m\x07"},
        },
    )
    assert bad_edit.status_code == 422 and "control characters" in str(bad_edit.json()["detail"]).lower()


def test_grid_export_save_reason_audit_and_archived_rooms(cf, world, room):
    """Grid detail and export report one plain sentence before/during download when late joiners or archival
    prevent saving in the room, and download-only exports still record a grid_export audit entry."""
    s, ann, cat = cf.s, world["ann"], world["cat"]
    grid = make(s, room, ann, [upload(s, room, ann, "Loan.pdf")], [LAW])
    work(s)

    initial = get(s, grid, ann)
    assert (
        initial["archived"] is False
        and initial["can_save_export"] is True
        and initial["export_save_reason"] == ""
    )

    add_member(s, room, cat, ann)
    after_join = get(s, grid, ann)
    assert after_join["can_save_export"] is False
    assert after_join["export_save_reason"] == (
        "Someone joined this room after this grid was created, so the Excel file can't be saved in the room."
    )
    ed = ok(s.post(f"/v1/grids/{grid}/export", json={"viewer": ann}), 200)
    assert ed["can_save"] is False and ed["save_reason"] == after_join["export_save_reason"]
    audit_rows = cf.sql(
        "select op, record from audit_event where stream = 'grid_export' and record_id = %s", ed["export_id"]
    )
    assert (
        len(audit_rows) == 1
        and audit_rows[0]["record"]["exported_by"] == ann
        and audit_rows[0]["record"]["artifact_id"] is None
    )

    cf.space(ann, name="Keep Active", kind="personal")
    p2 = cf.space(ann, name="Archive Grid Room", kind="personal")
    p_grid = make(s, p2, ann, [upload(s, p2, ann, "ArchivedLoan.pdf")], [LAW])
    work(s)
    ok(s.patch(f"/v1/spaces/{p2}", json={"actor": ann, "archived": True}))

    arch = get(s, p_grid, ann)
    assert arch["archived"] is True and arch["can_edit"] is False and arch["can_ask"] is False
    assert arch["can_save_export"] is False
    assert (
        arch["export_save_reason"] == "This room is archived, so the Excel file can't be saved in the room."
    )

    aed = ok(s.post(f"/v1/grids/{p_grid}/export", json={"viewer": ann}), 200)
    assert aed["can_save"] is False and aed["save_reason"] == arch["export_save_reason"]
    assert (
        cf.sql(
            "select count(*)::int as n from audit_event where stream = 'grid_export' and record_id = %s",
            aed["export_id"],
        )[0]["n"]
        == 1
    )
