from __future__ import annotations

from datetime import UTC, datetime

from session_svc.search.query import Query, Term

from tests.conftest import ok
from tests.search.helpers import START


def marked(hit: dict) -> list[str]:
    return [hit["snippet"][a:b] for a, b in hit["ranges"]]


def test_finds_each_kind_and_says_where_it_is(w):
    said = w.say("The **mezzanine** tranche prices [today](https://example.com/zz)")
    asked = w.say("What is the mezzanine coupon?", kind="task")
    answered = w.say("The mezzanine coupon is 9.5%.", kind="agent")
    file = w.upload("Mezz terms.pdf", ["Cover page", "The mezzanine lender may accelerate.", "Nothing"])
    note = w.note("Pricing", "Mezzanine at 9.5%")
    skill = w.skill(f"mezz-{w.tag}", "Mezzanine review", "Check the terms.")
    by_kind = {g["kind"]: g["items"] for g in w.search("mezzanine")["groups"]}
    assert {h["id"] for h in by_kind["message"]} == {said, asked}
    first = next(h for h in by_kind["message"] if h["id"] == said)
    assert first["snippet"] == "The mezzanine tranche prices today" and marked(first) == ["mezzanine"]
    assert first["link"] == f"/spaces/{w.room}/messages/{said}"
    assert first["author"] == {"id": w.id("ivy"), "name": f"Ivy Marsh {w.tag}", "agent": False}
    assert first["space"]["name"] == f"Harbor Deal {w.tag}"
    assert [h["id"] for h in by_kind["answer"]] == [answered] and by_kind["answer"][0]["author"]["agent"]
    [f] = by_kind["file"]
    assert (f["id"], f["page"], f["link"]) == (file, 2, f"/spaces/{w.room}/artifacts/{file}?page=2")
    assert f["mark"] == "mezzanine" and "accelerate" in f["snippet"]
    assert [h["id"] for h in by_kind["note"]] == [note]
    assert [h["id"] for h in by_kind["skill"]] == [skill]
    assert skill not in w.ids("mezzanine", "joe")
    assert w.ids(f"harbor {w.tag}", kind="room") == [w.room]
    assert w.ids("quill", kind="person") == [w.id("joe")] and w.ids("ortega") == []


def test_words_phrases_minus_or_and_codes(w):
    a = w.say("Invoice NW-2031 covers the turbine order")
    b = w.say("Order the turbine blades, invoice to follow")
    c = w.say("Turbines were inspected, see NW-2032_v1.2.pdf")
    assert set(w.ids("turbine")) == {a, b, c}
    assert w.ids("NW-2031") == [a] == w.ids("nw 2031") == w.ids("nw2031 OR NW-2031")
    assert set(w.ids("nw-20")) == {a, c}
    assert w.ids('"turbine order"') == [a] and w.ids('"order the turbine"') == [b]
    assert set(w.ids("turbine -invoice")) == {c} and set(w.ids('turbine -"turbine order"')) == {b, c}
    assert set(w.ids("blades OR inspected")) == {b, c}
    assert w.ids("turbine order")[0] == a
    assert w.ids("tu") == [] and set(w.ids("tur")) == {a, b, c}
    for odd in (
        "",
        "   ",
        "-",
        '"',
        "'; drop table message; --",
        "a & b | !c:*",
        "%",
        "\\",
        "((",
        "in:",
        "🙂",
        "-turbine",
        "x" * 300,
    ):
        w.search(odd)
    w.search("x" * 301, status=422)


def test_a_code_that_reads_as_a_number_then_a_word(w):
    said = w.say("Payment ref 7e3abc cleared today")
    spaced = w.say("Lots 7e3 abc and others")
    w.say("The abc desk quoted 7e3")
    file = w.upload("Wire_7e3abc.pdf", ["Cover page", "x " * 400 + "Beneficiary for 7e3abc is Quill"])
    assert set(w.ids("7e3abc", kind="message")) == {said, spaced}
    hits = {h["id"]: h for h in w.hits("7E3ABC", kind="message")}
    assert marked(hits[said]) == ["7e3abc"] and marked(hits[spaced]) == ["7e3 abc"]
    [by_name] = w.hits("wire_7e3abc", kind="file")
    assert by_name["id"] == file and by_name["title_ranges"] == [[0, 11]]
    [inside] = w.hits("beneficiary for 7e3abc", kind="file")
    assert (inside["page"], inside["mark"]) == (2, "Beneficiary for 7e3abc")
    assert marked(inside) == ["Beneficiary for 7e3abc"]
    assert said in w.ids("7e3ab", kind="message")
    room = w.make_room("Desk 7e3abc", "ivy")
    assert w.ids("desk 7e3abc", kind="room") == [room] == w.ids('"desk 7e3abc"', kind="room")
    assert room not in w.ids("desk -7e3abc", kind="room")


def test_a_code_ranks_like_any_other_code():
    def term(text, *words):
        return Query([[Term(text, words=words)]])

    for q, text in (
        (term("7e3abc", "7e3", "abc"), "Ref 7e3abc cleared"),
        (term("nw-2031", "nw", "2031"), "Ref NW-2031 cleared"),
    ):
        assert (q.rank("", text), q.rank(text, ""), q.coverage(text)) == (2.0, 4.0, 1)
    assert term("nw-2031", "nw", "2031").ranges("nw2031") == []
    assert term("7e3abc", "7e3", "abc").ranges("17e3abc 7e3abcd") == [(8, 15)]


def test_ranking_prefers_titles_then_exact_then_recent(w):
    old = w.say("Zirconia pricing schedule", at=START)
    loose = w.say("The schedule for zirconia changed its pricing")
    file = w.upload("Zirconia pricing.pdf", ["Index"])
    assert w.ids("zirconia pricing", kind="message") == [old, loose]
    assert w.ids("zirconia pricing", kind="message", sort="newest") == [loose, old]
    [f] = w.hits("zirconia", kind="file")
    assert f["id"] == file and f["title_ranges"] == [[0, 8]] and f["page"] is None


def test_typed_filters_and_what_cannot_be_resolved(w):
    other = w.make_room("Quarry Loan", "ivy", "joe")
    here = w.say("ferrite supply", "ivy", at=datetime(2026, 2, 10, 23, 30, tzinfo=UTC))
    there = w.say("ferrite demand", "joe", other, at=datetime(2026, 3, 1, 12, tzinfo=UTC))
    bot = w.say("ferrite summary", kind="agent", room=other, at=datetime(2026, 3, 2, 12, tzinfo=UTC))
    assert w.ids("ferrite in:quarry", sort="newest") == [bot, there] or set(w.ids("ferrite in:quarry")) == {
        there,
        bot,
    }
    assert w.ids(f'ferrite in:"Harbor Deal {w.tag}"') == [here]
    assert w.ids("ferrite from:me") == [here] and w.ids("ferrite from:joe") == [there]
    assert w.ids("ferrite from:agent") == [bot] == w.ids("ferrite type:answer")
    assert w.ids("ferrite before:2026-02-11") == [here] and w.ids("ferrite after:2026-03-02") == [bot]
    assert set(w.ids("ferrite after:2026-03")) == {there, bot} and w.ids("ferrite on:2026-03-01") == [there]
    assert w.ids("ferrite before:2026-02-11", tz="Asia/Tokyo") == []
    assert w.ids("ferrite", space_id=other, person_id="agent") == [bot]
    assert w.ids("from:joe", space_id=other, kind="message")[0] == there
    assert [f["label"] for f in w.search("ferrite in:quarry from:me")["filters"]] == [
        f"Quarry Loan {w.tag}",
        "You",
    ]

    secret = w.make_room("Obsidian Merger", "kim")
    w.say("ferrite", "kim", secret)
    for q_real, q_fake, r_tok, f_tok in (
        ("ferrite in:obsidian", "ferrite in:nothing", "obsidian", "nothing"),
        ("ferrite from:kim", "ferrite from:zed", "kim", "zed"),
    ):
        real, made_up = w.search(q_real), w.search(q_fake)
        assert real["groups"] == made_up["groups"] == []
        assert real["problems"][0].replace(r_tok, "x") == made_up["problems"][0].replace(f_tok, "x")
    w.search("ferrite", space_id=secret, status=404)
    w.search("ferrite", space_id="spc_none", status=404)
    assert w.search("ferrite before:soon")["problems"]


def test_an_outsider_finds_nothing_and_is_told_nothing(w):
    w.say("palladium hedge")
    w.upload("Palladium.pdf", ["palladium text"])
    assert w.search("palladium", "kim") == {"groups": [], "filters": [], "problems": [], "incomplete": False}
    assert w.s.post("/v1/search", params={"viewer": "nobody"}, json={"q": "x"}).status_code == 404


def test_joining_late_leaves_the_earlier_part_out(w):
    room = w.make_room("Late", "ivy")
    before = w.say("rhodium before", room=room)
    old_file = w.upload("Rhodium old.pdf", ["rhodium page"], room=room)
    w.add_member(room, "lee")
    after = w.say("rhodium after", room=room)
    reply = w.say("rhodium reply to the old one", room=room, root=before)
    assert w.ids("rhodium", "lee") == [after] == w.ids("rhodium", "lee", person_id=w.id("ivy"))
    assert {before, after, reply, old_file} <= set(w.ids("rhodium", "ivy"))

    assert [m["message_id"] for m in w.page("lee", room)["messages"] if m["kind"] == "chat"] == [after]
    assert w.page("lee", room)["older"] is None
    w.page("lee", room, around=before, status=404)
    w.page("lee", room, around=reply, status=404)
    theirs = w.page("ivy", room, limit=1)["older"]
    assert {m["kind"] for m in w.page("lee", room, before=theirs)["messages"]} <= {"event"}


def test_labels_are_checked_on_every_kind(w):
    secret = w.say("osmium yield is 7%", kind="agent", labels=[w.label])
    root = w.say("osmium question", kind="agent", labels=[w.label])
    reply = w.say("osmium reply", root=root)
    file = w.upload("Osmium book.pdf", ["osmium inside"])
    with w.tx() as conn:
        conn.execute("update artifact set label_ids = %s where artifact_id = %s", ([w.label], file))
        conn.execute("update message set label_ids = %s where body::text like %s", ([w.label], f"%{file}%"))
    assert {secret, root, reply, file} <= set(w.ids("osmium"))
    assert w.search("osmium", "joe")["groups"] == []

    seen = [m["message_id"] for m in w.page("joe", limit=200)["messages"]]
    assert secret not in seen and root not in seen
    w.page("joe", around=secret, status=404)
    w.page("joe", around=reply, status=404)
    assert w.page("ivy", around=reply)["thread_root_id"] == root

    w.f.sql("delete from principal_group where principal_id = %s and group_id = %s", w.id("ivy"), w.group)
    try:
        assert w.search("osmium")["groups"] == []
    finally:
        w.f.sql("insert into principal_group (principal_id, group_id) values (%s, %s)", w.id("ivy"), w.group)


def test_what_is_deleted_or_left_is_gone_at_once(w):
    note = w.note("Iridium", "iridium fact")
    assert w.ids("iridium") == [note]
    ok(w.s.delete(f"/v1/spaces/{w.room}/memories/{note}", params={"actor": w.id("ivy")}))
    assert w.ids("iridium") == []

    room = w.make_room("Brief", "ivy", "lee")
    said = w.say("iridium talk", room=room)
    assert w.ids("iridium", "lee") == [said]
    w.remove_member(room, "lee")
    assert w.ids("iridium", "lee") == []
    w.page("lee", room, status=404)
    w.f.sql('update message set body = \'{"text": "edited away"}\' where message_id = %s', said)
    assert w.ids("iridium") == [] and w.ids("edited away") == [said]


def test_an_expired_wall_crossing_ends_search_in_the_same_call(w):
    room = w.make_room("Walled", "ivy", "kim")
    made = ok(
        w.s.post(
            "/v1/wall-crossings",
            json={
                "principal_id": w.id("dan"),
                "space_id": room,
                "requested_by": w.id("ivy"),
                "purpose": "Diligence",
                "duration_hours": 1,
            },
        )
    )
    ok(
        w.s.post(
            f"/v1/wall-crossings/{made['crossing_id']}/decide", json={"approver": w.id("eve"), "allow": True}
        )
    )
    said = w.say("ruthenium offtake", room=room)
    assert w.ids("ruthenium", "dan") == [said]
    w.f.sql(
        "update wall_crossing set expires_at = now() - interval '1 second' where crossing_id = %s",
        made["crossing_id"],
    )
    assert w.ids("ruthenium", "dan") == []
    w.page("dan", room, status=404)
