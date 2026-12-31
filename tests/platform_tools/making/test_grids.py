from __future__ import annotations

from tests.conftest import ok
from tests.platform_tools.making.helpers import GRID, LAW


def test_a_grid_asks_exactly_the_files_and_questions_on_the_card(m):
    room = m.make_room("Contracts", "ivy", "joe")
    for name in ("North agreement.pdf", "South agreement.pdf", "Budget.xlsx"):
        m.f.upload(room, m.id("ivy"), name)
    task = m.run()
    kind = {
        "title": "Kind",
        "question": "Which kind?",
        "answer_type": "choice",
        "options": ["A", "B"],
        "guidance": "See page 1",
    }
    args = {"title": "Contracts review", "questions": [LAW, kind], "files": ["*AGREEMENT*"], "room": room}
    aid = m.ask(task, GRID, args)["approval_id"]
    shown = m.card(aid)
    assert (shown["Files"], shown["Questions"], shown["What happens"]) == (
        "2",
        "2",
        "Agents work out 4 answers",
    )
    for words in (
        "1. Law: Which law governs it?",
        "one of: A, B",
        "See page 1",
        "- North agreement.pdf",
        "- South agreement.pdf",
    ):
        assert words in shown["text"], words
    assert "Budget" not in shown["text"] and m.grids(room, "ivy") == []
    m.f.upload(room, m.id("ivy"), "East agreement.pdf")
    m.decide(aid)
    out = m.make(task, GRID, args)
    assert m.make(task, GRID, args) == out
    [grid] = m.grids(room, "joe")
    assert (
        grid["title"] == "Contracts review"
        and out["link"] == f"/grids/{grid['grid_id']}"
        and grid["created_by"] == m.id("ivy")
    )
    assert (
        ok(m.s.get(f"/v1/grids/{grid['grid_id']}", params={"viewer": m.id("joe")}))["agent_made_for"]
        == f"Ivy Marsh {m.tag}"
    )
    rows = ok(m.s.get(f"/v1/grids/{grid['grid_id']}/rows", params={"viewer": m.id("joe")}))["rows"]
    assert {r["name"] for r in rows} == {"North agreement.pdf", "South agreement.pdf"}
    m.done(task)


def test_a_grid_for_this_room_is_shown_to_everyone_here(m):
    room = m.make_room("Here", "ivy", "joe")
    file = m.f.upload(room, m.id("ivy"), "Lease.pdf")
    task = m.run(room)
    gate = m.ask(task, GRID, {"title": "Lease terms", "questions": [LAW]})
    card = next(c for c in m.cards(room, "joe") if c["approval_id"] == gate["approval_id"])
    assert (
        dict(card["confirm"]["fields"])["Title"] == "Lease terms"
        and "args_preview" not in card
        and "plan" not in card
    )
    m.decide(gate["approval_id"], "joe", status=403)
    m.decide(gate["approval_id"])
    out = m.make(task, GRID, {"title": "Lease terms", "questions": [LAW]})
    assert out["title"] == "Lease terms"
    m.done(task)
    m.f.sql("update artifact set label_ids = %s where artifact_id = %s", [m.label], file)
    task = m.run(room)
    gate = m.ask(task, GRID, {"title": "Lease terms", "questions": [LAW]})
    card = next(c for c in m.cards(room, "joe") if c["approval_id"] == gate["approval_id"])
    assert card == {"approval_id": gate["approval_id"], "scoped": True, "waiting_for": f"Ivy Marsh {m.tag}"}
    m.done(task)


def test_a_grid_that_cannot_be_made_is_refused_with_the_reason(m):
    room, empty = m.make_room("Partly", "ivy", "joe"), m.make_room("Empty", "ivy")
    m.f.upload(room, m.id("ivy"), "Old.pdf")
    m.add_member(room, "kim")
    task = m.run()
    base = {"title": "T", "questions": [LAW]}
    for n, (args, why) in enumerate(
        (
            ({**base, "room": empty}, "no files"),
            ({**base, "room": room}, "no files"),
            ({**base, "room": room, "files": ["Old.pdf"]}, "can't read Old.pdf, uploaded before"),
            ({**base, "room": room, "files": ["Gone.pdf"]}, "Gone.pdf"),
            ({"title": "T", "questions": [], "room": room}, "questions"),
            (
                {"title": "T", "questions": [{**LAW, "answer_type": "choice"}], "room": room},
                "at least two choices",
            ),
        )
    ):
        if "choices" in why:
            m.f.upload(room, m.id("ivy"), "New.pdf")
        out = m.ask(task, GRID, args, f"n{n}")
        assert out["status"] == "declined" and why in out["reason"], out
    m.read_run(task)
    out = m.ask(task, GRID, {**base, "room": room})
    assert out["status"] == "declined" and "not everyone" in out["reason"]
    m.done(task)
