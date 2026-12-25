"""Search across messages, answers, files, notes, skills, rooms and people, and paging back through a conversation.

Most of these ask the same thing: can anyone learn something here that they couldn't by opening the room themselves?
"""

from __future__ import annotations

import json
import uuid
from datetime import UTC, datetime, timedelta

import pytest

START = datetime(2026, 1, 5, 9, 0, tzinfo=UTC)


class World:
    def __init__(self, apps) -> None:
        self.s, self.p, self.tag = apps["session"], apps["policy"], "t" + uuid.uuid4().hex[:5]  # a tag like 5e26aa would read as a number
        self.group = f"sg_{self.tag}"
        self.s.post("/v1/groups", json={"group_id": self.group, "display_name": "Search desk"}).raise_for_status()
        for n, name, groups, barrier in (
            ("ivy", "Ivy Marsh", [self.group], "public"),
            ("joe", "Joe Quill", [], "public"),
            ("kim", "Kim Ortega", [self.group], "public"),
            ("lee", "Lee Park", [], "public"),
            ("dan", "Dan Frost", [self.group], "private"),
            ("eve", "Eve Novak", [], "public"),
        ):
            self.s.post(
                "/v1/principals",
                json={"principal_id": self.id(n), "display_name": f"{name} {self.tag}", "groups": groups,
                      "barrier": barrier, "is_compliance": n == "eve"},
            ).raise_for_status()
        self.label = self.p.post("/v1/labels:intern", json={"all_of": [self.group]}).json()["label_id"]
        self.room = self.make_room("Harbor Deal", "ivy", "joe")

    def id(self, name: str) -> str:
        return f"{name}_{self.tag}"

    def make_room(self, name: str, owner: str, *others: str) -> str:
        r = self.s.post(
            "/v1/spaces",
            json={"kind": "private", "name": f"{name} {self.tag}", "created_by": self.id(owner),
                  "members": [self.id(o) for o in others]},
        )
        assert r.status_code == 200, r.text
        return r.json()["space_id"]

    def tx(self):
        from session_svc.app import db

        return db.tx()

    def say(self, text: str, who: str = "ivy", room: str | None = None, *, kind: str = "chat", labels=(), root=None,
            at: datetime | None = None, body: dict | None = None) -> str:
        """Write a message straight to the table, for the parts (labels, times) the endpoints decide themselves."""
        mid = f"msg_{uuid.uuid4().hex[:12]}"
        with self.tx() as conn:
            conn.execute(
                """insert into message (message_id, space_id, epoch, author, kind, body, label_ids, thread_root_id, created_at)
                   select %s, space_id, current_epoch, %s, %s, %s, %s, %s, coalesce(%s, now()) from space where space_id = %s""",
                (mid, "agent:lead" if kind == "agent" else self.id(who), kind,
                 json.dumps(body or {("prompt" if kind == "task" else "text"): text}), list(labels), root, at,
                 room or self.room),
            )
        return mid

    def upload(self, name: str, pages: list[str], who: str = "ivy", room: str | None = None, caption=None) -> str:
        r = self.s.post(
            f"/v1/spaces/{room or self.room}/uploads",
            json={"uploaded_by": self.id(who), "uri": f"s3://t/{name}", "name": name, "kind": "pdf", "size_bytes": 10,
                  "page_count": len(pages), "caption": caption,
                  "chunks": [{"page": i + 1, "ord": i, "heading": "", "text": t} for i, t in enumerate(pages)]},
        )
        assert r.status_code == 201, r.text
        return r.json()["artifact_id"]

    def search(self, q: str = "", who: str = "ivy", *, status: int = 200, **body):
        r = self.s.post("/v1/search", params={"viewer": self.id(who)}, json={"q": q, **body})
        assert r.status_code == status, r.text
        return r.json()

    def hits(self, q: str = "", who: str = "ivy", kind: str | None = None, **body) -> list[dict]:
        groups = self.search(q, who, **body)["groups"]
        return [i for g in groups if kind in (None, g["kind"]) for i in g["items"]]

    def ids(self, q: str = "", who: str = "ivy", kind: str | None = None, **body) -> list[str]:
        return [h["id"] for h in self.hits(q, who, kind, **body)]

    def page(self, who: str = "ivy", room: str | None = None, status: int = 200, **params):
        r = self.s.get(f"/v1/spaces/{room or self.room}/messages/page", params={"viewer": self.id(who), **params})
        assert r.status_code == status, r.text
        return r.json()


@pytest.fixture(scope="module")
def w(apps) -> World:
    return World(apps)


def marked(hit: dict) -> list[str]:
    return [hit["snippet"][a:b] for a, b in hit["ranges"]]


# ---------------------------------------------------------------- what is found

def test_finds_each_kind_and_says_where_it_is(w):
    said = w.say("The **mezzanine** tranche prices [today](https://example.com/zz)")
    asked = w.say("What is the mezzanine coupon?", kind="task")
    answered = w.say("The mezzanine coupon is 9.5%.", kind="agent")
    file = w.upload("Mezz terms.pdf", ["Cover page", "The mezzanine lender may accelerate.", "Nothing"])
    note = w.s.post(
        f"/v1/spaces/{w.room}/memories", json={"created_by": w.id("ivy"), "title": "Pricing", "body": "Mezzanine at 9.5%"}
    ).json()["memory_id"]
    skill = w.s.post(
        "/v1/skills",
        json={"actor": w.id("ivy"), "slug": f"mezz-{w.tag}", "name": "Mezzanine review", "instructions": "Check the terms."},
    ).json()["skill_id"]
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
    assert skill not in w.ids("mezzanine", "joe")  # personal to Ivy
    assert w.ids(f"harbor {w.tag}", kind="room") == [w.room]
    assert w.ids("quill", kind="person") == [w.id("joe")] and w.ids("ortega") == []  # Kim shares no room with Ivy


def test_words_phrases_minus_or_and_codes(w):
    a = w.say("Invoice NW-2031 covers the turbine order")
    b = w.say("Order the turbine blades, invoice to follow")
    c = w.say("Turbines were inspected, see NW-2032_v1.2.pdf")
    assert set(w.ids("turbine")) == {a, b, c}
    assert w.ids("NW-2031") == [a] == w.ids("nw 2031") == w.ids("nw2031 OR NW-2031")
    assert set(w.ids("nw-20")) == {a, c}  # as it is being typed
    assert w.ids('"turbine order"') == [a]
    assert w.ids('"order the turbine"') == [b]
    assert set(w.ids("turbine -invoice")) == {c}
    assert set(w.ids('turbine -"turbine order"')) == {b, c}
    assert set(w.ids("blades OR inspected")) == {b, c}
    assert w.ids("turbine order")[0] == a  # the exact phrase comes first though it is older
    assert w.ids("tu") == [] and set(w.ids("tur")) == {a, b, c}
    for odd in ("", "   ", "-", '"', "'; drop table message; --", "a & b | !c:*", "%", "\\", "((", "in:", "🙂", "-turbine", "x" * 300):
        w.search(odd)
    assert w.s.post("/v1/search", params={"viewer": w.id("ivy")}, json={"q": "x" * 301}).status_code == 422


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
    assert w.ids("ferrite in:quarry", sort="newest") == [bot, there] or set(w.ids("ferrite in:quarry")) == {there, bot}
    assert w.ids(f'ferrite in:"Harbor Deal {w.tag}"') == [here]
    assert w.ids("ferrite from:me") == [here] and w.ids("ferrite from:joe") == [there]
    assert w.ids("ferrite from:agent") == [bot] == w.ids("ferrite type:answer")
    assert w.ids("ferrite before:2026-02-11") == [here] and w.ids("ferrite after:2026-03-02") == [bot]
    assert set(w.ids("ferrite after:2026-03")) == {there, bot} and w.ids("ferrite on:2026-03-01") == [there]
    assert w.ids("ferrite before:2026-02-11", tz="Asia/Tokyo") == []  # it was already the 11th there
    assert w.ids("ferrite", space_id=other, person_id="agent") == [bot]
    assert w.ids("from:joe", space_id=other, kind="message")[0] == there  # filters alone list what there is
    applied = w.search("ferrite in:quarry from:me")["filters"]
    assert [f["label"] for f in applied] == [f"Quarry Loan {w.tag}", "You"]

    # A room or person the viewer doesn't share answers exactly like one that doesn't exist.
    secret = w.make_room("Obsidian Merger", "kim")
    w.say("ferrite", "kim", secret)
    real, made_up = w.search("ferrite in:obsidian"), w.search("ferrite in:nothing")
    assert real["groups"] == made_up["groups"] == []
    assert real["problems"][0].replace("obsidian", "x") == made_up["problems"][0].replace("nothing", "x")
    real, made_up = w.search("ferrite from:kim"), w.search("ferrite from:zed")
    assert real["groups"] == made_up["groups"] == []
    assert real["problems"][0].replace("kim", "x") == made_up["problems"][0].replace("zed", "x")
    w.search("ferrite", space_id=secret, status=404)
    w.search("ferrite", space_id="spc_none", status=404)
    assert w.search("ferrite before:soon")["problems"]


# ---------------------------------------------------------------- who may find it

def test_an_outsider_finds_nothing_and_is_told_nothing(w):
    w.say("palladium hedge")
    w.upload("Palladium.pdf", ["palladium text"])
    got = w.search("palladium", "kim")
    assert got == {"groups": [], "filters": [], "problems": [], "incomplete": False}
    assert w.s.post("/v1/search", params={"viewer": "nobody"}, json={"q": "x"}).status_code == 404


def test_joining_late_leaves_the_earlier_part_out(w):
    room = w.make_room("Late", "ivy")
    before = w.say("rhodium before", room=room)
    old_file = w.upload("Rhodium old.pdf", ["rhodium page"], room=room)
    w.s.post(f"/v1/spaces/{room}/members", json={"principal_id": w.id("lee"), "added_by": w.id("ivy")}).raise_for_status()
    after = w.say("rhodium after", room=room)
    reply = w.say("rhodium reply to the old one", room=room, root=before)
    assert w.ids("rhodium", "lee") == [after]
    assert w.ids("rhodium", "lee", person_id=w.id("ivy")) == [after]
    assert {before, after, reply, old_file} <= set(w.ids("rhodium", "ivy"))

    page = w.page("lee", room)["messages"]
    assert [m["message_id"] for m in page if m["kind"] == "chat"] == [after]
    assert w.page("lee", room)["older"] is None
    w.page("lee", room, around=before, status=404)
    w.page("lee", room, around=reply, status=404)  # its thread starts before Lee joined
    # A cursor from someone else's page gives nothing earlier either.
    theirs = w.page("ivy", room, limit=1)["older"]
    assert {m["kind"] for m in w.page("lee", room, before=theirs)["messages"]} <= {"event"}  # only "Lee was added"


def test_labels_are_checked_on_every_kind(w):
    secret = w.say("osmium yield is 7%", kind="agent", labels=[w.label])
    root = w.say("osmium question", kind="agent", labels=[w.label])
    reply = w.say("osmium reply", root=root)
    file = w.upload("Osmium book.pdf", ["osmium inside"])
    with w.tx() as conn:
        conn.execute("update artifact set label_ids = %s where artifact_id = %s", ([w.label], file))
        conn.execute("update message set label_ids = %s where body::text like %s", ([w.label], f"%{file}%"))
    assert {secret, root, reply, file} <= set(w.ids("osmium"))
    assert w.search("osmium", "joe")["groups"] == []  # Joe is in the room, but not in the group

    seen = [m["message_id"] for m in w.page("joe", limit=200)["messages"]]
    assert secret not in seen and root not in seen
    w.page("joe", around=secret, status=404)
    w.page("joe", around=reply, status=404)
    assert w.page("ivy", around=reply)["thread_root_id"] == root

    # Losing the group takes effect on the next search.
    with w.tx() as conn:
        conn.execute("delete from principal_group where principal_id = %s and group_id = %s", (w.id("ivy"), w.group))
    try:
        assert w.search("osmium")["groups"] == []
    finally:
        with w.tx() as conn:
            conn.execute("insert into principal_group (principal_id, group_id) values (%s, %s)", (w.id("ivy"), w.group))


def test_what_is_deleted_or_left_is_gone_at_once(w):
    note = w.s.post(
        f"/v1/spaces/{w.room}/memories", json={"created_by": w.id("ivy"), "title": "Iridium", "body": "iridium fact"}
    ).json()["memory_id"]
    assert w.ids("iridium") == [note]
    w.s.delete(f"/v1/spaces/{w.room}/memories/{note}", params={"actor": w.id("ivy")}).raise_for_status()
    assert w.ids("iridium") == []

    room = w.make_room("Brief", "ivy", "lee")
    said = w.say("iridium talk", room=room)
    assert w.ids("iridium", "lee") == [said]
    w.s.delete(f"/v1/spaces/{room}/members/{w.id('lee')}", params={"removed_by": w.id("ivy")}).raise_for_status()
    assert w.ids("iridium", "lee") == []
    w.page("lee", room, status=404)
    with w.tx() as conn:
        conn.execute("update message set body = '{\"text\": \"edited away\"}' where message_id = %s", (said,))
    assert w.ids("iridium") == [] and w.ids("edited away") == [said]


def test_an_expired_wall_crossing_ends_search_in_the_same_call(w):
    room = w.make_room("Walled", "ivy", "kim")
    made = w.s.post(
        "/v1/wall-crossings",
        json={"principal_id": w.id("dan"), "space_id": room, "requested_by": w.id("ivy"), "purpose": "Diligence",
              "duration_hours": 1},
    ).json()
    w.s.post(
        f"/v1/wall-crossings/{made['crossing_id']}/decide", json={"approver": w.id("eve"), "allow": True}
    ).raise_for_status()
    said = w.say("ruthenium offtake", room=room)
    assert w.ids("ruthenium", "dan") == [said]
    with w.tx() as conn:
        conn.execute(
            "update wall_crossing set expires_at = now() - interval '1 second' where crossing_id = %s", (made["crossing_id"],)
        )
    assert w.ids("ruthenium", "dan") == []
    w.page("dan", room, status=404)


def test_archived_rooms_are_marked_and_past_members_are_found_only_by_what_they_left(w):
    room = w.make_room("Closed", "ivy", "lee")
    said = w.say("tantalum wrap-up", "lee", room)
    w.s.delete(f"/v1/spaces/{room}/members/{w.id('lee')}", params={"removed_by": w.id("ivy")}).raise_for_status()
    with w.tx() as conn:
        conn.execute("update space set archived_at = now() where space_id = %s", (room,))
    [hit] = w.hits("tantalum")
    assert hit["id"] == said and hit["space"]["archived"]
    assert w.ids("tantalum from:lee") == [said]
    assert w.search("tantalum from:lee", "kim")["problems"]
    people = w.s.post("/v1/search/people", params={"viewer": w.id("ivy")}, json={"q": "jo"}).json()
    assert [p["principal_id"] for p in people] == [w.id("joe")]


# ---------------------------------------------------------------- files

def test_files_group_pages_and_keep_to_the_version_that_matches(w):
    one = w.upload("Cobalt memo.pdf", ["cobalt covenant package", "other", "covenant and cobalt again", "cobalt"])
    [hit] = w.hits("cobalt covenant", kind="file")
    assert hit["page"] == 1 and hit["pages"] == [3] and hit["mark"] == "cobalt covenant" and not hit["older_version"]
    assert w.hits("memo offsets", kind="file") == []
    with w.tx() as conn:
        conn.execute(
            """insert into artifact (artifact_id, space_id, epoch, label_ids, uri, kind, name, title, series_id, version, inline_content, render_mode)
               select artifact_id || 'v2', space_id, epoch, '{}', 'inline', 'markdown', name, title, series_id, 2, 'only cobalt here', 'markdown'
               from artifact where artifact_id = %s""",
            (one,),
        )
    [hit] = w.hits("cobalt covenant", kind="file")
    assert hit["id"] == one and hit["older_version"]
    [hit] = w.hits("only cobalt here", kind="file")
    assert hit["id"] == f"{one}v2" and hit["version"] == 2 and hit["author"]["agent"]
    # One word in the name and another on a page still finds the page.
    [hit] = w.hits("memo again", kind="file")
    assert hit["page"] == 3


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


# ---------------------------------------------------------------- pages of results

def test_paging_through_results_gives_each_once(w):
    same = datetime(2026, 4, 1, tzinfo=UTC)
    made = {w.say(f"gallium {i}", at=same + timedelta(minutes=i // 3)) for i in range(23)}
    for sort in ("best", "newest"):
        seen: list[str] = []
        cursor = None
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
    from session_svc import search_sources as src

    with w.tx() as conn:
        conn.execute(
            """create table if not exists test_grid (grid_id text primary key, space_id text, epoch int, label_ids int[],
               title text, note text, made_by text, created_at timestamptz default now())"""
        )
        conn.execute("insert into test_grid values ('g1', %s, 1, '{}', 'Selenium grid', 'loan tape', %s)", (w.room, w.id("ivy")))
        conn.execute("insert into test_grid values ('g2', %s, 1, %s, 'Selenium two', '', %s)", (w.room, [w.label], w.id("ivy")))
    prev_grid = src.SOURCES.get("grid")
    src.register(src.room_records(
        "grid", "Data rooms", "/grids/{id}",
        "select grid_id as id, space_id, epoch, label_ids, title, note as text, made_by as author, created_at from test_grid",
    ))
    try:
        assert set(w.ids("selenium")) == {"g1", "g2"} and w.ids("selenium", "joe") == ["g1"] and w.ids("selenium", "kim") == []
        assert w.hits("selenium tape")[0]["link"] == "/grids/g1" and w.ids("selenium type:grid -two") == ["g1"]
    finally:
        if prev_grid is not None:
            src.SOURCES["grid"] = prev_grid
        else:
            src.SOURCES.pop("grid", None)
        with w.tx() as conn:
            conn.execute("drop table test_grid")


# ---------------------------------------------------------------- paging back through a conversation

def test_every_message_appears_once_on_the_way_back_and_forward(w):
    room = w.make_room("Pages", "ivy", "joe")
    # Groups of four share one timestamp, as rows written in one transaction do.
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
    assert all(len(p) == 10 for p in pages[1:])  # a hidden message leaves no gap to notice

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

    for bad in ({"before": "x"}, {"before": "2026-01-01|m"}, {"after": "2026-01-01T00:00:00+00:00"}, {"before": "a", "after": "b"}):
        w.page("joe", room, status=400, **bad)
    w.page("joe", room, status=422, limit=1000)
    w.page("joe", room, status=404, around="msg_none")
    w.page("kim", room, status=404)
    assert w.page("kim", room, status=404) == w.page("kim", "spc_none", status=404)


def test_the_plain_message_list_keeps_its_shape(w):
    room = w.make_room("List", "ivy", "joe")
    made = [w.say(f"m{i}", room=room, at=START) for i in range(5)]
    w.say("hidden", room=room, labels=[w.label])
    got = w.s.get(f"/v1/spaces/{room}/messages", params={"viewer": w.id("joe"), "limit": 3}).json()
    assert isinstance(got, list) and len(got) == 3  # the hidden one doesn't use up a place
    assert {m["message_id"] for m in got} & set(made)


def test_filter_only_kinds_and_nul_rejection(w):
    assert w.room in w.ids("type:room")
    assert w.id("joe") in w.ids("type:person")
    assert w.id("eve") not in w.ids("type:person") and w.id("dan") not in w.ids("type:person")
    personal_skill = w.s.post(
        "/v1/skills",
        json={"actor": w.id("ivy"), "slug": f"only-ivy-{w.tag}", "name": "Ivy private check", "instructions": "Private."},
    ).json()["skill_id"]
    assert personal_skill in w.ids("type:skill", limit=50)
    assert personal_skill not in w.ids("type:skill", "joe", limit=50)
    assert w.s.post("/v1/search", params={"viewer": w.id("ivy")}, json={"q": "bad\x00query"}).status_code == 400
    assert w.s.get(f"/v1/spaces/{w.room}/messages/page", params={"viewer": w.id("ivy"), "before": "a\x00b"}).status_code == 400


def test_older_scenarios_grids_and_monitors_are_found_behind_many_newer_rows(w):
    room = w.make_room("Deep History", "ivy", "joe")
    old_at = datetime(2025, 1, 1, 9, 0, tzinfo=UTC)
    newer_base = datetime(2026, 6, 1, 9, 0, tzinfo=UTC)

    # Create one old matching scenario, grid (with readable + hidden columns), and monitor;
    # plus 130 newer non-matching rows of each kind (past best-mode 80/120 and newest-mode 14/21 windows).
    old_sc = f"art_sc_old_{w.tag}"
    old_grd = f"grd_old_{w.tag}"
    old_mon = f"mon_old_{w.tag}"
    old_sc_lbl = f"art_sc_sec_{w.tag}"
    many_v_series = f"art_sc_many_{w.tag}"
    with w.tx() as conn:
        # Old matching scenario (with chunk text matching a second word too)
        conn.execute(
            """insert into artifact
                 (artifact_id, space_id, epoch, label_ids, uri, kind, name, title, series_id, version,
                  uploaded_by, render_mode, inline_content, meta, created_at)
               values (%s, %s, 1, '{}', 'inline://old', 'scenario', 'antimony.scenario.json',
                       'Antimony Rate Shock', %s, 1, %s, 'scenario', '{}',
                       '{"description": "Senior facility test"}', %s)""",
            (old_sc, room, old_sc, w.id("ivy"), old_at),
        )
        conn.execute(
            """insert into space_file_chunk (chunk_id, artifact_id, space_id, epoch, page, ord, heading, text)
               values (%s, %s, %s, 1, null, 0, 'Inputs', 'covenant headroom stress')""",
            (f"{old_sc}#0", old_sc, room),
        )
        # Old labeled scenario (Joe must NOT find it)
        conn.execute(
            """insert into artifact
                 (artifact_id, space_id, epoch, label_ids, uri, kind, name, title, series_id, version,
                  uploaded_by, render_mode, inline_content, meta, created_at)
               values (%s, %s, 1, %s, 'inline://sec', 'scenario', 'antimony-sec.scenario.json',
                       'Antimony Secret Model', %s, 1, %s, 'scenario', '{}', '{}', %s)""",
            (old_sc_lbl, room, [w.label], old_sc_lbl, w.id("ivy"), old_at + timedelta(seconds=1)),
        )
        # One newer matching scenario series with 30 versions (tests batching past duplicate versions of one series)
        for v in range(1, 31):
            aid = many_v_series if v == 1 else f"{many_v_series}_v{v}"
            conn.execute(
                """insert into artifact
                     (artifact_id, space_id, epoch, label_ids, uri, kind, name, title, series_id, version,
                      uploaded_by, render_mode, inline_content, meta, created_at)
                   values (%s, %s, 1, '{}', 'inline://mv', 'scenario', 'antimony-v.scenario.json',
                           'Antimony Many Versions', %s, %s, %s, 'scenario', '{}', '{}', %s)""",
                (aid, room, many_v_series, v, w.id("ivy"), newer_base + timedelta(minutes=v)),
            )
        # 130 newer non-matching scenarios
        for i in range(130):
            aid = f"art_sc_noise_{w.tag}_{i:03d}"
            conn.execute(
                """insert into artifact
                     (artifact_id, space_id, epoch, label_ids, uri, kind, name, title, series_id, version,
                      uploaded_by, render_mode, inline_content, meta, created_at)
                   values (%s, %s, 1, '{}', 'inline://n', 'scenario', 'other.scenario.json',
                           %s, %s, 1, %s, 'scenario', '{}', '{}', %s)""",
                (aid, room, f"Noise Calculator {i}", aid, w.id("ivy"), newer_base + timedelta(hours=2, minutes=i)),
            )

        # Old matching grid (matched by a column question, plus a labeled column Joe may not read)
        conn.execute(
            """insert into grid (grid_id, space_id, epoch, label_ids, title, created_by, created_at)
               values (%s, %s, 1, '{}', 'Legacy Data Room', %s, %s)""",
            (old_grd, room, w.id("ivy"), old_at),
        )
        conn.execute(
            """insert into grid_column
                 (column_id, grid_id, space_id, epoch, label_ids, position, title, question, answer_type, created_by)
               values (%s, %s, %s, 1, '{}', 0, 'Antimony cap', 'What is the antimony cap?', 'text', %s),
                      (%s, %s, %s, 1, %s, 1, 'Secret col', 'Bismuth restricted term', 'text', %s)""",
            (f"col_a_{w.tag}", old_grd, room, w.id("ivy"), f"col_s_{w.tag}", old_grd, room, [w.label], w.id("ivy")),
        )
        # 130 newer non-matching grids
        for i in range(130):
            conn.execute(
                """insert into grid (grid_id, space_id, epoch, label_ids, title, created_by, created_at)
                   values (%s, %s, 1, '{}', %s, %s, %s)""",
                (f"grd_n_{w.tag}_{i:03d}", room, f"Noise Grid {i}", w.id("ivy"), newer_base + timedelta(minutes=i)),
            )

        # Old matching monitor (matched by subject name)
        conn.execute(
            """insert into monitor
                 (monitor_id, space_id, epoch, label_ids, name, created_by, run_as, subjects, figures, conditions, created_at)
               values (%s, %s, 1, '{}', 'Old Watchlist', %s, %s, %s, %s, '[]', %s)""",
            (
                old_mon, room, w.id("ivy"), w.id("ivy"),
                json.dumps([{"id": "s1", "name": "Antimony Corp"}]),
                json.dumps([{"id": "f1", "name": "Leverage"}]),
                old_at,
            ),
        )
        # 130 newer non-matching monitors
        for i in range(130):
            conn.execute(
                """insert into monitor
                     (monitor_id, space_id, epoch, label_ids, name, created_by, run_as, subjects, figures, conditions, created_at)
                   values (%s, %s, 1, '{}', %s, %s, %s, '[{"id":"s1","name":"Other"}]', '[]', '[]', %s)""",
                (f"mon_n_{w.tag}_{i:03d}", room, f"Noise Monitor {i}", w.id("ivy"), w.id("ivy"), newer_base + timedelta(minutes=i)),
            )

    for sort in ("best", "newest"):
        # Older scenario, grid, and monitor MUST all be found in both sort modes!
        sc_ids = w.ids("antimony", "ivy", kind="scenario", sort=sort, limit=6)
        assert old_sc in sc_ids, (sort, sc_ids)
        assert f"{many_v_series}_v30" in sc_ids, (sort, sc_ids)
        assert old_sc_lbl in sc_ids, (sort, sc_ids)
        # Multi-word match across title + chunk works
        assert w.ids("antimony headroom", "ivy", kind="scenario", sort=sort, limit=6) == [old_sc]
        # Joe cannot see the labeled scenario
        joe_sc = w.ids("antimony", "joe", kind="scenario", sort=sort, limit=6)
        assert old_sc in joe_sc and old_sc_lbl not in joe_sc

        assert w.ids("antimony", "ivy", kind="grid", sort=sort, limit=6) == [old_grd]
        # Labeled column must not make the grid match for Joe
        assert w.ids("bismuth", "ivy", kind="grid", sort=sort, limit=6) == [old_grd]
        assert w.ids("bismuth", "joe", kind="grid", sort=sort, limit=6) == []

        assert w.ids("antimony", "ivy", kind="monitor", sort=sort, limit=6) == [old_mon]
        assert w.ids("antimony leverage", "ivy", kind="monitor", sort=sort, limit=6) == [old_mon]


def test_an_answer_deep_in_a_grid_and_a_colleague_far_down_the_alphabet_are_found(w):
    room = w.make_room("Wide Room", "ivy", "joe")
    gid, tag = f"grd_deep_{w.tag}", w.tag
    file = w.upload("lease.pdf", ["Nothing"], room=room)
    with w.tx() as conn, conn.cursor() as cur:
        conn.execute(
            "insert into grid (grid_id, space_id, epoch, label_ids, title, created_by) values (%s, %s, 1, '{}', 'Leases', %s)",
            (gid, room, w.id("ivy")),
        )
        conn.execute(
            """insert into grid_column (column_id, grid_id, space_id, epoch, label_ids, position, title, question, answer_type, created_by)
               values (%s, %s, %s, 1, '{}', 0, 'Landlord', 'Who is the landlord?', 'text', %s)""",
            (f"col_{tag}", gid, room, w.id("ivy")),
        )
        n = 200
        cur.executemany(
            """insert into artifact (artifact_id, space_id, epoch, label_ids, uri, kind, name, title, series_id, version, uploaded_by, created_at)
               select %s, space_id, epoch, label_ids, uri, kind, name, title, %s, 1, uploaded_by, created_at from artifact where artifact_id = %s""",
            [(f"art_deep_{tag}_{i}", f"art_deep_{tag}_{i}", file) for i in range(n)],
        )
        cur.executemany(
            """insert into grid_row (row_id, grid_id, space_id, epoch, label_ids, artifact_id, position, added_by)
               values (%s, %s, %s, 1, '{}', %s, %s, %s)""",
            [(f"row_{tag}_{i}", gid, room, f"art_deep_{tag}_{i}", i, w.id("ivy")) for i in range(n)],
        )
        cur.executemany(
            """insert into grid_answer (answer_id, grid_id, row_id, column_id, space_id, epoch, label_ids, attempt, kind, display, created_by)
               values (%s, %s, %s, %s, %s, 1, %s, 1, 'agent', %s, 'agent:lead')""",
            [(f"ans_{tag}_{i}", gid, f"row_{tag}_{i}", f"col_{tag}", room, [w.label] if i == 180 else [],
              "Tellurium Estates" if i == 150 else "Rhodium Holdings" if i == 180 else f"Landlord {i}") for i in range(n)],
        )  # fmt: skip
        cur.executemany(
            """insert into grid_cell (row_id, column_id, grid_id, space_id, epoch, state, answer_id)
               values (%s, %s, %s, %s, 1, 'answered', %s)""",
            [(f"row_{tag}_{i}", f"col_{tag}", gid, room, f"ans_{tag}_{i}") for i in range(n)],
        )
        crowd = [(f"crowd_{tag}_{i:04d}", f"Aaron Crowd {i:04d}") for i in range(2100)] + [(f"zz_{tag}", "Zenobia Zwicky")]
        cur.executemany("insert into principal (principal_id, display_name, barrier) values (%s, %s, 'public')", crowd)
        cur.executemany(
            "insert into space_member (space_id, principal_id, joined_epoch) values (%s, %s, 1)", [(room, p) for p, _ in crowd]
        )
    (hit,) = w.hits("tellurium", kind="grid")
    assert hit["id"] == gid and "Tellurium Estates" in hit["snippet"]
    assert w.ids("landlord -tellurium", kind="grid") == []
    assert w.ids("rhodium", kind="grid") == [gid] and w.ids("rhodium", "joe", kind="grid") == []

    assert w.ids("zenobia", kind="person") == [f"zz_{tag}"]
    for typed in ("zwi", "Zenobia", f"zz_{tag}", "zenobia  zw"):
        found = w.s.post("/v1/search", params={"viewer": w.id("ivy")}, json={"q": f'from:"{typed}"'}).json()
        assert not found["problems"], (typed, found["problems"])
    assert w.ids("100% zwicky", kind="person") == []


def test_hidden_prompts_and_answers_sent_to_a_channel_stay_hidden(w):
    """The task list and the channel log say that something happened, not what it said, to people who can't read it."""
    task, binding = f"tsk_h_{w.tag}", f"chb_{w.tag}"
    answer = w.say("Zirconium price is 41", kind="agent", labels=[w.label])
    open_answer = w.say("Lunch is at noon", kind="agent")
    w.s.post("/v1/agent-definitions", json={"role": "sr_lead", "version": 1, "tools": []}).raise_for_status()
    with w.tx() as conn:
        conn.execute(
            """insert into task (task_id, root_task_id, space_id, epoch, requested_by, agent_role, agent_version, status, purpose, scope)
               values (%s, %s, %s, 1, %s, 'sr_lead', 1, 'done', 'chat', '{}')""",
            (task, task, w.room, w.id("ivy")),
        )
        conn.execute(
            """insert into message (message_id, space_id, epoch, author, kind, body, label_ids, task_id)
               values (%s, %s, 1, %s, 'task', '{"prompt": "zirconium?"}', %s, %s)""",
            (f"msg_h_{w.tag}", w.room, w.id("ivy"), [w.label], task),
        )
        conn.execute(
            """insert into channel_binding (binding_id, space_id, provider, external_channel_id, external_channel_name, signing_secret, created_by)
               values (%s, %s, 'slack', %s, 'deal', 'x', %s)""",
            (binding, w.room, f"C{w.tag}", w.id("ivy")),
        )
        for mid, text in ((answer, "Zirconium price is 41"), (open_answer, "Lunch is at noon")):
            conn.execute(
                """insert into channel_delivery (delivery_id, binding_id, space_id, epoch, provider, kind, reference_id, card_payload)
                   values (%s, %s, %s, 1, 'slack', 'agent_answer', %s, %s)""",
                (f"cbd_{mid}", binding, w.room, mid, json.dumps({"text": text})),
            )

    def prompt(who: str):
        rows = w.s.get(f"/v1/spaces/{w.room}/tasks", params={"viewer": w.id(who)}).json()
        detail = w.s.get(f"/v1/tasks/{task}/details", params={"viewer": w.id(who)}).json()
        return next(r["prompt"] for r in rows if r["task_id"] == task), detail["prompt"]

    def sent(who: str) -> dict:
        rows = w.s.get(f"/v1/channel-bindings/{binding}/deliveries", params={"viewer": w.id(who)}).json()
        return {r["reference_id"]: r["card_payload"].get("text") for r in rows}

    assert prompt("ivy") == ("zirconium?", "zirconium?") and prompt("joe") == (None, None)
    assert sent("ivy") == {answer: "Zirconium price is 41", open_answer: "Lunch is at noon"}
    assert sent("joe") == {answer: None, open_answer: "Lunch is at noon"}
