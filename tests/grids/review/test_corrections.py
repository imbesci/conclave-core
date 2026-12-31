from __future__ import annotations

from tests.conftest import ok
from tests.grids.review.helpers import LAW, claim, ids, make, table, upload, work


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
