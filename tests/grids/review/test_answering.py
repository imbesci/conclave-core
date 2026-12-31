from __future__ import annotations

from tests.conftest import ok
from tests.grids.review.helpers import (
    GOOD,
    LAW,
    LEVERAGE,
    answers_for,
    claim,
    ids,
    loan,
    make,
    rows,
    table,
    upload,
    work,
)

MATURITY = {"title": "Maturity", "question": "When does it mature?", "answer_type": "date"}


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
