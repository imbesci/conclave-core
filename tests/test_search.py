"""Search across messages, answers, files, notes, skills, rooms and people, and paging back through a conversation.

Most of these ask the same thing: can anyone learn something here that they couldn't by opening the room themselves?
"""

from __future__ import annotations

import json
import uuid
from datetime import UTC, datetime, timedelta

import pytest
from conftest import CoreFactory, ok
from session_svc.search.query import Query, Term

START = datetime(2026, 1, 5, 9, 0, tzinfo=UTC)


class World:
    def __init__(self, apps) -> None:
        self.f = CoreFactory(apps, prefix="t" + uuid.uuid4().hex[:5])
        self.s, self.tag, self.id, self.tx = self.f.s, self.f.tag, self.f.uid, self.f.tx
        self.group = self.f.group("sg", "Search desk")
        for n, name, groups, barrier in (
            ("ivy", "Ivy Marsh", [self.group], "public"),
            ("joe", "Joe Quill", [], "public"),
            ("kim", "Kim Ortega", [self.group], "public"),
            ("lee", "Lee Park", [], "public"),
            ("dan", "Dan Frost", [self.group], "private"),
            ("eve", "Eve Novak", [], "public"),
        ):
            self.f.principal(
                n, f"{name} {self.tag}", groups=groups, barrier=barrier, is_compliance=n == "eve"
            )
        self.label = self.f.label([self.group])
        self.room = self.make_room("Harbor Deal", "ivy", "joe")

    def make_room(self, name: str, owner: str, *others: str) -> str:
        return self.f.space(self.id(owner), [self.id(o) for o in others], name=f"{name} {self.tag}")

    def add_member(self, room: str, who: str, by: str = "ivy") -> None:
        ok(
            self.s.post(
                f"/v1/spaces/{room}/members", json={"principal_id": self.id(who), "added_by": self.id(by)}
            )
        )

    def remove_member(self, room: str, who: str, by: str = "ivy") -> None:
        ok(self.s.delete(f"/v1/spaces/{room}/members/{self.id(who)}", params={"removed_by": self.id(by)}))

    def note(self, title: str, body: str, who: str = "ivy", room: str | None = None) -> str:
        return ok(
            self.s.post(
                f"/v1/spaces/{room or self.room}/memories",
                json={"created_by": self.id(who), "title": title, "body": body},
            )
        )["memory_id"]

    def skill(self, slug: str, name: str, instructions: str, who: str = "ivy") -> str:
        return ok(
            self.s.post(
                "/v1/skills",
                json={"actor": self.id(who), "slug": slug, "name": name, "instructions": instructions},
            )
        )["skill_id"]

    def say(
        self,
        text: str,
        who: str = "ivy",
        room: str | None = None,
        *,
        kind: str = "chat",
        labels=(),
        root=None,
        at: datetime | None = None,
        body: dict | None = None,
    ) -> str:
        """Write a message straight to the table, for the parts (labels, times) the endpoints decide themselves."""
        mid = f"msg_{uuid.uuid4().hex[:12]}"
        with self.tx() as conn:
            conn.execute(
                """insert into message (message_id, space_id, epoch, author, kind, body, label_ids, thread_root_id, created_at)
                   select %s, space_id, current_epoch, %s, %s, %s, %s, %s, coalesce(%s, now()) from space where space_id = %s""",
                (
                    mid,
                    "agent:lead" if kind == "agent" else self.id(who),
                    kind,
                    json.dumps(body or {("prompt" if kind == "task" else "text"): text}),
                    list(labels),
                    root,
                    at,
                    room or self.room,
                ),
            )
        return mid

    def upload(
        self, name: str, pages: list[str], who: str = "ivy", room: str | None = None, caption=None
    ) -> str:
        return ok(
            self.s.post(
                f"/v1/spaces/{room or self.room}/uploads",
                json={
                    "uploaded_by": self.id(who),
                    "uri": f"s3://t/{name}",
                    "name": name,
                    "kind": "pdf",
                    "size_bytes": 10,
                    "page_count": len(pages),
                    "caption": caption,
                    "chunks": [
                        {"page": i + 1, "ord": i, "heading": "", "text": t} for i, t in enumerate(pages)
                    ],
                },
            ),
            201,
        )["artifact_id"]

    def search(self, q: str = "", who: str = "ivy", *, status: int = 200, **body):
        return ok(self.s.post("/v1/search", params={"viewer": self.id(who)}, json={"q": q, **body}), status)

    def hits(self, q: str = "", who: str = "ivy", kind: str | None = None, **body) -> list[dict]:
        return [
            i for g in self.search(q, who, **body)["groups"] if kind in (None, g["kind"]) for i in g["items"]
        ]

    def ids(self, q: str = "", who: str = "ivy", kind: str | None = None, **body) -> list[str]:
        return [h["id"] for h in self.hits(q, who, kind, **body)]

    def page(self, who: str = "ivy", room: str | None = None, status: int = 200, **params):
        return ok(
            self.s.get(
                f"/v1/spaces/{room or self.room}/messages/page", params={"viewer": self.id(who), **params}
            ),
            status,
        )


@pytest.fixture(scope="module")
def w(apps) -> World:
    return World(apps)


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


def test_archived_rooms_are_marked_and_past_members_are_found_only_by_what_they_left(w):
    room = w.make_room("Closed", "ivy", "lee")
    said = w.say("tantalum wrap-up", "lee", room)
    w.remove_member(room, "lee")
    w.f.sql("update space set archived_at = now() where space_id = %s", room)
    [hit] = w.hits("tantalum")
    assert hit["id"] == said and hit["space"]["archived"]
    assert w.ids("tantalum from:lee") == [said]
    assert w.search("tantalum from:lee", "kim")["problems"]
    people = ok(w.s.post("/v1/search/people", params={"viewer": w.id("ivy")}, json={"q": "jo"}))
    assert [p["principal_id"] for p in people] == [w.id("joe")]


def test_files_group_pages_and_keep_to_the_version_that_matches(w):
    one = w.upload(
        "Cobalt memo.pdf", ["cobalt covenant package", "other", "covenant and cobalt again", "cobalt"]
    )
    [hit] = w.hits("cobalt covenant", kind="file")
    assert (
        hit["page"] == 1
        and hit["pages"] == [3]
        and hit["mark"] == "cobalt covenant"
        and not hit["older_version"]
    )
    assert w.hits("memo offsets", kind="file") == []
    w.f.sql(
        """insert into artifact (artifact_id, space_id, epoch, label_ids, uri, kind, name, title, series_id, version, inline_content, render_mode)
           select artifact_id || 'v2', space_id, epoch, '{}', 'inline', 'markdown', name, title, series_id, 2, 'only cobalt here', 'markdown'
           from artifact where artifact_id = %s""",
        one,
    )
    [hit] = w.hits("cobalt covenant", kind="file")
    assert hit["id"] == one and hit["older_version"]
    [hit] = w.hits("only cobalt here", kind="file")
    assert hit["id"] == f"{one}v2" and hit["version"] == 2 and hit["author"]["agent"]
    assert w.hits("memo again", kind="file")[0]["page"] == 3


def test_text_inside_charts_and_web_pages(w):
    with w.tx() as conn:
        for aid, mode, content in (
            ("c", "chart", '{"title": "Niobium by quarter", "series": [{"name": "Spot"}]}'),
            ("h", "html", "<style>.vanadium{}</style><script>var vanadium</script><p>Niobium page</p>"),
        ):
            conn.execute(
                """insert into artifact (artifact_id, space_id, epoch, label_ids, uri, kind, name, title, series_id, version, inline_content, render_mode)
                   select %s, space_id, current_epoch, '{}', 'inline', %s, 'x', 'Untitled', %s, 1, %s, %s from space where space_id = %s""",
                (f"art_{aid}{w.tag}", mode, f"art_{aid}{w.tag}", content, mode, w.room),
            )
    assert set(w.ids("niobium", kind="file")) == {f"art_c{w.tag}", f"art_h{w.tag}"}
    assert w.ids("vanadium") == [] and all("{" not in h["snippet"] for h in w.hits("niobium"))


def test_paging_through_results_gives_each_once(w):
    same = datetime(2026, 4, 1, tzinfo=UTC)
    made = {w.say(f"gallium {i}", at=same + timedelta(minutes=i // 3)) for i in range(23)}
    for sort in ("best", "newest"):
        seen, cursor = [], None
        for _ in range(10):
            [g] = w.search("gallium", kinds=["message"], limit=5, sort=sort, cursor=cursor)["groups"]
            seen += [i["id"] for i in g["items"]]
            cursor = g["next"]
            if not cursor:
                break
        assert len(seen) == len(set(seen)) == 23 and set(seen) == made
    w.search("gallium", kinds=["message"], cursor="nonsense", status=400)
    w.search("gallium", cursor="nonsense", status=400)


def test_another_feature_can_add_its_rows(w):
    from session_svc.search.sources import results, rooms_and_people

    with w.tx() as conn:
        conn.execute(
            """create table if not exists test_grid (grid_id text primary key, space_id text, epoch int, label_ids int[],
               title text, note text, made_by text, created_at timestamptz default now())"""
        )
        conn.execute(
            "insert into test_grid values ('g1', %s, 1, '{}', 'Selenium grid', 'loan tape', %s)",
            (w.room, w.id("ivy")),
        )
        conn.execute(
            "insert into test_grid values ('g2', %s, 1, %s, 'Selenium two', '', %s)",
            (w.room, [w.label], w.id("ivy")),
        )
    prev_grid = results.SOURCES.get("grid")
    results.register(
        rooms_and_people.room_records(
            "grid",
            "Data rooms",
            "/grids/{id}",
            "select grid_id as id, space_id, epoch, label_ids, title, note as text, made_by as author, created_at from test_grid",
        )
    )
    try:
        assert (
            set(w.ids("selenium")) == {"g1", "g2"}
            and w.ids("selenium", "joe") == ["g1"]
            and w.ids("selenium", "kim") == []
        )
        assert w.hits("selenium tape")[0]["link"] == "/grids/g1" and w.ids("selenium type:grid -two") == [
            "g1"
        ]
    finally:
        if prev_grid is not None:
            results.SOURCES["grid"] = prev_grid
        else:
            results.SOURCES.pop("grid", None)
        w.f.sql("drop table test_grid")


def test_every_message_appears_once_on_the_way_back_and_forward(w):
    room = w.make_room("Pages", "ivy", "joe")
    made = [w.say(f"line {i}", room=room, at=START + timedelta(minutes=i // 4)) for i in range(45)]
    hidden = w.say("hidden", room=room, labels=[w.label], at=START + timedelta(minutes=3))
    pages, cursor = [], None
    while True:
        p = w.page("joe", room, limit=10, **({"before": cursor} if cursor else {}))
        pages.insert(0, [m["message_id"] for m in p["messages"]])
        assert (p["newer"] is None) == (cursor is None)
        cursor = p["older"]
        if not cursor:
            break
    back = [m for p in pages for m in p]
    events = [m for m in back if m not in made]
    assert set(back) - set(events) == set(made) and len(back) == len(set(back)) and hidden not in back
    assert all(len(p) == 10 for p in pages[1:])

    around = w.page("joe", room, around=made[20], limit=11)
    got = [m["message_id"] for m in around["messages"]]
    assert made[20] in got and around["focus_id"] == made[20] and around["thread_root_id"] is None
    assert got == back[back.index(got[0]) : back.index(got[0]) + 11]
    onward = [m["message_id"] for m in w.page("joe", room, after=around["newer"], limit=200)["messages"]]
    assert back == [*back[: back.index(got[0])], *got, *onward]

    reply = w.say("in the thread", room=room, root=made[7])
    p = w.page("joe", room, around=reply)
    assert (p["focus_id"], p["thread_root_id"]) == (reply, made[7])
    assert reply not in [m["message_id"] for m in p["messages"]]
    assert next(m for m in p["messages"] if m["message_id"] == made[7])["reply_count"] == 1
    assert [m["message_id"] for m in w.page("joe", room, thread_root_id=made[7])["messages"]] == [reply]

    for bad in (
        {"before": "x"},
        {"before": "2026-01-01|m"},
        {"after": "2026-01-01T00:00:00+00:00"},
        {"before": "a", "after": "b"},
    ):
        w.page("joe", room, status=400, **bad)
    w.page("joe", room, status=422, limit=1000)
    w.page("joe", room, status=404, around="msg_none")
    w.page("kim", room, status=404)
    assert w.page("kim", room, status=404) == w.page("kim", "spc_none", status=404)


def test_the_plain_message_list_keeps_its_shape(w):
    room = w.make_room("List", "ivy", "joe")
    made = [w.say(f"m{i}", room=room, at=START) for i in range(5)]
    w.say("hidden", room=room, labels=[w.label])
    got = ok(w.s.get(f"/v1/spaces/{room}/messages", params={"viewer": w.id("joe"), "limit": 3}))
    assert isinstance(got, list) and len(got) == 3
    assert {m["message_id"] for m in got} & set(made)


def test_filter_only_kinds_and_nul_rejection(w):
    assert w.room in w.ids("type:room") and w.id("joe") in w.ids("type:person")
    assert w.id("eve") not in w.ids("type:person") and w.id("dan") not in w.ids("type:person")
    personal_skill = w.skill(f"only-ivy-{w.tag}", "Ivy private check", "Private.")
    assert personal_skill in w.ids("type:skill", limit=50)
    assert personal_skill not in w.ids("type:skill", "joe", limit=50)
    w.search("bad\x00query", status=400)
    w.page("ivy", status=400, before="a\x00b")


def test_older_scenarios_grids_and_monitors_are_found_behind_many_newer_rows(w):
    room = w.make_room("Deep History", "ivy", "joe")
    old_at, newer_base = datetime(2025, 1, 1, 9, 0, tzinfo=UTC), datetime(2026, 6, 1, 9, 0, tzinfo=UTC)

    old_sc, old_grd, old_mon = f"art_sc_old_{w.tag}", f"grd_old_{w.tag}", f"mon_old_{w.tag}"
    old_sc_lbl, many_v_series = f"art_sc_sec_{w.tag}", f"art_sc_many_{w.tag}"
    ivy = w.id("ivy")

    sc_sql = """insert into artifact
                  (artifact_id, space_id, epoch, label_ids, uri, kind, name, title, series_id, version,
                   uploaded_by, render_mode, inline_content, meta, created_at)
                values (%s, %s, 1, %s, %s, 'scenario', %s, %s, %s, %s, %s, 'scenario', '{}', %s, %s)"""
    sc_rows = [
        (
            old_sc,
            room,
            [],
            "inline://old",
            "antimony.scenario.json",
            "Antimony Rate Shock",
            old_sc,
            1,
            ivy,
            '{"description": "Senior facility test"}',
            old_at,
        ),
        (
            old_sc_lbl,
            room,
            [w.label],
            "inline://sec",
            "antimony-sec.scenario.json",
            "Antimony Secret Model",
            old_sc_lbl,
            1,
            ivy,
            "{}",
            old_at + timedelta(seconds=1),
        ),
        *[
            (
                many_v_series if v == 1 else f"{many_v_series}_v{v}",
                room,
                [],
                "inline://mv",
                "antimony-v.scenario.json",
                "Antimony Many Versions",
                many_v_series,
                v,
                ivy,
                "{}",
                newer_base + timedelta(minutes=v),
            )
            for v in range(1, 31)
        ],
        *[
            (
                f"art_sc_noise_{w.tag}_{i:03d}",
                room,
                [],
                "inline://n",
                "other.scenario.json",
                f"Noise Calculator {i}",
                f"art_sc_noise_{w.tag}_{i:03d}",
                1,
                ivy,
                "{}",
                newer_base + timedelta(hours=2, minutes=i),
            )
            for i in range(130)
        ],
    ]
    grid_rows = [
        (old_grd, room, "Legacy Data Room", ivy, old_at),
        *[
            (f"grd_n_{w.tag}_{i:03d}", room, f"Noise Grid {i}", ivy, newer_base + timedelta(minutes=i))
            for i in range(130)
        ],
    ]
    mon_rows = [
        (
            old_mon,
            room,
            "Old Watchlist",
            ivy,
            ivy,
            json.dumps([{"id": "s1", "name": "Antimony Corp"}]),
            json.dumps([{"id": "f1", "name": "Leverage"}]),
            old_at,
        ),
        *[
            (
                f"mon_n_{w.tag}_{i:03d}",
                room,
                f"Noise Monitor {i}",
                ivy,
                ivy,
                '[{"id":"s1","name":"Other"}]',
                "[]",
                newer_base + timedelta(minutes=i),
            )
            for i in range(130)
        ],
    ]
    with w.tx() as conn, conn.cursor() as cur:
        cur.executemany(sc_sql, sc_rows)
        conn.execute(
            "insert into space_file_chunk (chunk_id, artifact_id, space_id, epoch, page, ord, heading, text) values (%s, %s, %s, 1, null, 0, 'Inputs', 'covenant headroom stress')",
            (f"{old_sc}#0", old_sc, room),
        )
        cur.executemany(
            "insert into grid (grid_id, space_id, epoch, label_ids, title, created_by, created_at) values (%s, %s, 1, '{}', %s, %s, %s)",
            grid_rows,
        )
        conn.execute(
            """insert into grid_column
                 (column_id, grid_id, space_id, epoch, label_ids, position, title, question, answer_type, created_by)
               values (%s, %s, %s, 1, '{}', 0, 'Antimony cap', 'What is the antimony cap?', 'text', %s),
                      (%s, %s, %s, 1, %s, 1, 'Secret col', 'Bismuth restricted term', 'text', %s)""",
            (f"col_a_{w.tag}", old_grd, room, ivy, f"col_s_{w.tag}", old_grd, room, [w.label], ivy),
        )
        cur.executemany(
            """insert into monitor
                 (monitor_id, space_id, epoch, label_ids, name, created_by, run_as, subjects, figures, conditions, created_at)
               values (%s, %s, 1, '{}', %s, %s, %s, %s, %s, '[]', %s)""",
            mon_rows,
        )

    for sort in ("best", "newest"):
        sc_ids = w.ids("antimony", "ivy", kind="scenario", sort=sort, limit=6)
        assert old_sc in sc_ids and f"{many_v_series}_v30" in sc_ids and old_sc_lbl in sc_ids, (sort, sc_ids)
        assert w.ids("antimony headroom", "ivy", kind="scenario", sort=sort, limit=6) == [old_sc]
        joe_sc = w.ids("antimony", "joe", kind="scenario", sort=sort, limit=6)
        assert old_sc in joe_sc and old_sc_lbl not in joe_sc

        assert w.ids("antimony", "ivy", kind="grid", sort=sort, limit=6) == [old_grd]
        assert w.ids("bismuth", "ivy", kind="grid", sort=sort, limit=6) == [old_grd]
        assert w.ids("bismuth", "joe", kind="grid", sort=sort, limit=6) == []

        assert w.ids("antimony", "ivy", kind="monitor", sort=sort, limit=6) == [old_mon]
        assert w.ids("antimony leverage", "ivy", kind="monitor", sort=sort, limit=6) == [old_mon]


def test_an_answer_deep_in_a_grid_and_a_colleague_far_down_the_alphabet_are_found(w):
    room = w.make_room("Wide Room", "ivy", "joe")
    gid, tag, ivy = f"grd_deep_{w.tag}", w.tag, w.id("ivy")
    file = w.upload("lease.pdf", ["Nothing"], room=room)
    with w.tx() as conn, conn.cursor() as cur:
        conn.execute(
            "insert into grid (grid_id, space_id, epoch, label_ids, title, created_by) values (%s, %s, 1, '{}', 'Leases', %s)",
            (gid, room, ivy),
        )
        conn.execute(
            "insert into grid_column (column_id, grid_id, space_id, epoch, label_ids, position, title, question, answer_type, created_by) values (%s, %s, %s, 1, '{}', 0, 'Landlord', 'Who is the landlord?', 'text', %s)",
            (f"col_{tag}", gid, room, ivy),
        )
        n = 200
        cur.executemany(
            "insert into artifact (artifact_id, space_id, epoch, label_ids, uri, kind, name, title, series_id, version, uploaded_by, created_at) select %s, space_id, epoch, label_ids, uri, kind, name, title, %s, 1, uploaded_by, created_at from artifact where artifact_id = %s",
            [(f"art_deep_{tag}_{i}", f"art_deep_{tag}_{i}", file) for i in range(n)],
        )
        cur.executemany(
            "insert into grid_row (row_id, grid_id, space_id, epoch, label_ids, artifact_id, position, added_by) values (%s, %s, %s, 1, '{}', %s, %s, %s)",
            [(f"row_{tag}_{i}", gid, room, f"art_deep_{tag}_{i}", i, ivy) for i in range(n)],
        )
        cur.executemany(
            "insert into grid_answer (answer_id, grid_id, row_id, column_id, space_id, epoch, label_ids, attempt, kind, display, created_by) values (%s, %s, %s, %s, %s, 1, %s, 1, 'agent', %s, 'agent:lead')",
            [
                (
                    f"ans_{tag}_{i}",
                    gid,
                    f"row_{tag}_{i}",
                    f"col_{tag}",
                    room,
                    [w.label] if i == 180 else [],
                    "Tellurium Estates" if i == 150 else "Rhodium Holdings" if i == 180 else f"Landlord {i}",
                )
                for i in range(n)
            ],
        )
        cur.executemany(
            "insert into grid_cell (row_id, column_id, grid_id, space_id, epoch, state, answer_id) values (%s, %s, %s, %s, 1, 'answered', %s)",
            [(f"row_{tag}_{i}", f"col_{tag}", gid, room, f"ans_{tag}_{i}") for i in range(n)],
        )
        crowd = [(f"crowd_{tag}_{i:04d}", f"Aaron Crowd {i:04d}") for i in range(2100)] + [
            (f"zz_{tag}", "Zenobia Zwicky")
        ]
        cur.executemany(
            "insert into principal (principal_id, display_name, barrier) values (%s, %s, 'public')", crowd
        )
        cur.executemany(
            "insert into space_member (space_id, principal_id, joined_epoch) values (%s, %s, 1)",
            [(room, p) for p, _ in crowd],
        )
    (hit,) = w.hits("tellurium", kind="grid")
    assert hit["id"] == gid and "Tellurium Estates" in hit["snippet"]
    assert w.ids("landlord -tellurium", kind="grid") == []
    assert w.ids("rhodium", kind="grid") == [gid] and w.ids("rhodium", "joe", kind="grid") == []

    assert w.ids("zenobia", kind="person") == [f"zz_{tag}"]
    for typed in ("zwi", "Zenobia", f"zz_{tag}", "zenobia  zw"):
        found = w.search(f'from:"{typed}"')
        assert not found["problems"], (typed, found["problems"])
    assert w.ids("100% zwicky", kind="person") == []


def test_hidden_prompts_and_answers_sent_to_a_channel_stay_hidden(w):
    """The task list and the channel log say that something happened, not what it said, to people who can't read it."""
    task, binding, ivy = f"tsk_h_{w.tag}", f"chb_{w.tag}", w.id("ivy")
    answer = w.say("Zirconium price is 41", kind="agent", labels=[w.label])
    open_answer = w.say("Lunch is at noon", kind="agent")
    ok(w.s.post("/v1/agent-definitions", json={"role": "sr_lead", "version": 1, "tools": []}))
    with w.tx() as conn:
        conn.execute(
            "insert into task (task_id, root_task_id, space_id, epoch, requested_by, agent_role, agent_version, status, purpose, scope) values (%s, %s, %s, 1, %s, 'sr_lead', 1, 'done', 'chat', '{}')",
            (task, task, w.room, ivy),
        )
        conn.execute(
            "insert into message (message_id, space_id, epoch, author, kind, body, label_ids, task_id) values (%s, %s, 1, %s, 'task', '{\"prompt\": \"zirconium?\"}', %s, %s)",
            (f"msg_h_{w.tag}", w.room, ivy, [w.label], task),
        )
        conn.execute(
            "insert into channel_binding (binding_id, space_id, provider, external_channel_id, external_channel_name, signing_secret, created_by) values (%s, %s, 'teams', %s, 'deal', 'x', %s)",
            (binding, w.room, f"C{w.tag}", ivy),
        )
        for mid, text in ((answer, "Zirconium price is 41"), (open_answer, "Lunch is at noon")):
            conn.execute(
                "insert into channel_delivery (delivery_id, binding_id, space_id, epoch, provider, kind, reference_id, card_payload) values (%s, %s, %s, 1, 'teams', 'agent_answer', %s, %s)",
                (f"cbd_{mid}", binding, w.room, mid, json.dumps({"text": text})),
            )

    def prompt(who: str):
        rows = ok(w.s.get(f"/v1/spaces/{w.room}/tasks", params={"viewer": w.id(who)}))
        detail = ok(w.s.get(f"/v1/tasks/{task}/details", params={"viewer": w.id(who)}))
        return next(r["prompt"] for r in rows if r["task_id"] == task), detail["prompt"]

    def sent(who: str) -> dict:
        rows = ok(w.s.get(f"/v1/channel-bindings/{binding}/deliveries", params={"viewer": w.id(who)}))
        return {r["reference_id"]: r["card_payload"].get("text") for r in rows}

    assert prompt("ivy") == ("zirconium?", "zirconium?") and prompt("joe") == (None, None)
    assert sent("ivy") == {answer: "Zirconium price is 41", open_answer: "Lunch is at noon"}
    assert sent("joe") == {answer: None, open_answer: "Lunch is at noon"}
