from __future__ import annotations

from datetime import UTC, datetime, timedelta

from tests.conftest import ok
from tests.search.helpers import START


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
