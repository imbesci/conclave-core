"""Agents using Conclave for a person: what they find, and what nobody else in the room can learn from it."""

from __future__ import annotations

import uuid

import pytest

from tests.conftest import ok
from tests.search.helpers import World

TOOLS = [
    "conclave.find_work",
    "conclave.needs_me",
    "room_files.search",
    "scenarios.read",
    "diagrams.read",
    "grids.read",
]


class Desk(World):
    def __init__(self, apps) -> None:
        super().__init__(apps)
        self.role = f"helper{uuid.uuid4().hex[:6]}"
        ok(
            self.s.post(
                "/v1/agent-definitions",
                json={"role": self.role, "version": 1, "tools": TOOLS, "description": "t"},
            )
        )
        self.mine = self.f.space(self.id("ivy"), name="Ivy alone", kind="personal")

    def run(self, room: str, who: str = "ivy", **kw) -> str:
        return self.f.task(room, self.id(who), role=self.role, **kw)["task_id"]

    def call(
        self, tool: str, room: str, who: str = "ivy", *, task: str | None = None, status: int = 200, **body
    ):
        ran = task or self.run(room, who)
        reply = self.s.post(f"/v1/tasks/{ran}/conclave/{tool}", json=body)
        if not task:
            self.f.sql("update task set status = 'done' where task_id = %s", ran)
        return ok(reply, status)

    def find(self, query: str, room: str | None = None, who: str = "ivy", **kw) -> dict:
        return self.call("find-work", room or self.mine, who, query=query, **kw)

    def found(self, *a, **kw) -> set[str]:
        return {i["id"] for i in self.find(*a, **kw)["items"]}

    def labels_read(self, task: str) -> set[int]:
        return {
            r["label_id"]
            for r in self.f.sql(
                "select label_id from read_log where task_id = %s and server = 'conclave'", task
            )
        }


@pytest.fixture(scope="module")
def d(apps) -> Desk:
    return Desk(apps)


def test_alone_it_finds_what_the_persons_own_search_finds(d):
    msg = d.say("The marmalade covenant resets in June")
    answer = d.say("Marmalade leverage is 4.4x", kind="agent")
    note, file = d.note("Marmalade", "Reset dates"), d.upload("marmalade.pdf", ["Marmalade terms"])
    d.say("Marmalade behind a wall", "kim", d.make_room("Kim only", "kim"))
    out = d.find("marmalade")
    ids = {i["id"] for i in out["items"]}
    assert ids == {msg, answer, note, file} == set(d.ids("marmalade"))
    one = next(i for i in out["items"] if i["id"] == msg)
    assert (
        one["link"] == f"/spaces/{d.room}/messages/{msg}"
        and one["room"].startswith("Harbor Deal")
        and "covenant" in one["excerpt"]
    )
    assert "everything" in out["scope"] and out["problems"] == []
    assert d.found('marmalade type:file in:"Harbor Deal"') == {file}
    assert d.found("marmalade type:room") == d.found("marmalade type:person") == set()


def test_the_question_itself_and_other_peoples_names_change_nothing(d):
    d.say("quokka figures", "kim", d.make_room("Kim quokka", "kim"))
    task = d.run(d.mine)
    d.f.message(d.mine, d.id("ivy"), "find my quokka work", kind="task", task_id=task)
    asked = {"query": "quokka", "person_id": d.id("kim"), "viewer": d.id("kim"), "requested_by": d.id("kim")}
    assert d.call("find-work", d.mine, task=task, **asked)["items"] == []


def test_in_a_shared_room_only_what_everyone_there_may_open(d):
    here = d.make_room("Shared", "ivy", "joe")
    both, only_ivy = d.make_room("Both", "ivy", "joe", "kim"), d.make_room("Ivy and Kim", "ivy", "kim")
    seen = [d.say("pangolin here", room=here), d.say("pangolin both", room=both)]
    hidden = [
        d.say("pangolin elsewhere", room=only_ivy),
        d.say("pangolin alone", room=d.mine),
        d.say("pangolin restricted", room=both, labels=[d.label]),
    ]
    assert d.found("pangolin", here) == set(seen)
    assert d.found("pangolin", limit=8) == {*seen, *hidden}


def test_a_shared_room_hears_the_same_whether_or_not_more_exists(d):
    d.f.principal("pam", f"Pam Hidden {d.tag}")
    here, other = d.make_room("Plain", "ivy", "joe"), d.make_room("Walrus Project", "ivy", "pam")
    d.say("walrus price is 12", room=other)
    d.say("walrus restricted", room=here, labels=[d.label])
    for real, made_up in (
        ("walrus", "wombatty"),
        (f'price in:"Walrus Project {d.tag}"', 'price in:"No Such Project"'),
        (f"price from:{d.id('pam')}", "price from:nobody-at-all"),
    ):
        assert d.find(real, here) == d.find(made_up, here), real
    out = d.find("walrus", here)
    assert out["items"] == [] and "private session" in out["scope"]


def test_joining_late_hides_the_earlier_part_from_the_whole_room(d):
    source, here = d.make_room("Source", "ivy", "kim"), d.make_room("Asking", "ivy", "joe")
    early = d.say("ocelot early", room=source)
    d.add_member(source, "joe")
    late = d.say("ocelot late", room=source)
    assert d.found("ocelot", here) == {late}
    assert d.found("ocelot") == {early, late}
    before = d.say("ocelot before", room=here)
    d.add_member(here, "lee")
    assert before not in d.found("ocelot", here)


def test_an_exception_that_ran_out_for_somebody_else_counts_at_once(d):
    source, here = d.make_room("Walled source", "ivy", "kim"), d.make_room("Walled asking", "ivy", "kim")
    crossings = {}
    for room in (source, here):
        made = ok(
            d.s.post(
                "/v1/wall-crossings",
                json={
                    "principal_id": d.id("dan"),
                    "space_id": room,
                    "requested_by": d.id("ivy"),
                    "purpose": "Diligence",
                    "duration_hours": 1,
                },
            )
        )
        ok(
            d.s.post(
                f"/v1/wall-crossings/{made['crossing_id']}/decide",
                json={"approver": d.id("eve"), "allow": True},
            )
        )
        crossings[room] = made["crossing_id"]
    said = d.say("ibex terms", room=source)
    assert d.found("ibex", here) == {said}
    d.f.sql(
        "update wall_crossing set expires_at = now() - interval '1 second' where crossing_id = %s",
        crossings[source],
    )
    assert d.found("ibex", here) == set()


def test_a_linked_channel_gets_this_room_only(d):
    here, both = d.make_room("Linked", "ivy", "joe"), d.make_room("Not linked", "ivy", "joe")
    a, b = d.say("lemur here", room=here), d.say("lemur there", room=both)
    assert d.found("lemur", here) == {a, b}
    for provider, found in (("slack", {a, b}), ("teams", {a})):
        d.f.sql(
            """insert into channel_binding (binding_id, space_id, provider, external_channel_id, external_channel_name,
                                            signing_secret, created_by) values (%s, %s, %s, %s, 'c', 'x', %s)""",
            f"b{uuid.uuid4().hex[:8]}",
            here,
            provider,
            uuid.uuid4().hex,
            d.id("ivy"),
        )
        assert d.found("lemur", here) == found


def test_a_division_room_hears_only_from_rooms_its_later_members_could_join(d):
    def division_room(name: str, admission: list) -> str:
        sid = d.f.space(d.id("ivy"), [d.id("kim")], name=name, kind="division", admission=admission)
        d.f.sql("update space set barriers = '{public}' where space_id = %s", sid)
        return sid

    extra = d.f.group("xg", "Extra")
    for p in ("ivy", "kim"):
        d.f.sql(
            "insert into principal_group (principal_id, group_id) values (%s, %s) on conflict do nothing",
            d.id(p),
            extra,
        )
    here, open_, tight = (
        division_room("Open A", [[d.group]]),
        division_room("Open B", [[d.group]]),
        division_room("Tight", [[d.group, extra]]),
    )
    private = d.make_room("Two of us", "ivy", "kim")
    a, b = d.say("tapir a", room=here), d.say("tapir b", room=open_)
    d.say("tapir tight", room=tight)
    d.say("tapir private", room=private)
    assert d.found("tapir", here) == {a, b}
    assert d.found("tapir", tight) >= {a, b}


def test_a_division_room_hears_nothing_from_behind_a_wall_a_later_member_may_be_on_the_other_side_of(d):
    for who, side in (("nia", "neutral"), ("pat", "public"), ("pia", "private")):
        d.f.principal(who, f"{who.title()} {d.tag}", groups=[d.group], barrier=side)
    here = d.f.space(d.id("nia"), [], name="Neutral", kind="division", admission=[[d.group]])
    walled = d.f.space(d.id("nia"), [d.id("pat")], name="Public side", kind="division", admission=[[d.group]])
    open_ = d.f.space(d.id("nia"), [], name="Also neutral", kind="division", admission=[[d.group]])
    d.say("okapi terms", "pat", walled)
    fine = d.say("okapi neutral", "nia", open_)
    assert d.found("okapi", here, "nia") == {fine}
    d.add_member(here, "pia", by="nia")
    refused = d.s.post(
        f"/v1/spaces/{walled}/members", json={"principal_id": d.id("pia"), "added_by": d.id("nia")}
    )
    assert refused.status_code == 403


def test_a_kind_is_found_only_where_agents_may_read_it(d):
    div = "dv" + uuid.uuid4().hex[:6]
    ok(
        d.s.post(
            "/v1/divisions",
            json={
                "division_id": div,
                "display_name": div,
                "group_ids": [d.group],
                "enabled_tools": ["conclave.*", "grids.*"],
            },
        )
    )
    room = d.f.space(
        d.id("ivy"), [d.id("kim")], name="Listed", kind="division", admission=[[d.group]], division_id=div
    )
    d.upload("zebra.pdf", ["Zebra terms"], room=room)
    said = d.say("zebra said", room=room)
    assert d.found("zebra", room) == {said}
    d.f.sql(
        "update division set enabled_tools = array_append(enabled_tools, 'room_files.*') where division_id = %s",
        div,
    )
    assert len(d.found("zebra", room)) == 2


def test_what_was_found_marks_the_run(d):
    d.say("axolotl secret", labels=[d.label])
    task = d.run(d.mine)
    d.call("find-work", d.mine, task=task, query="axolotl")
    assert d.label in d.labels_read(task)


def test_limits_and_newest_first(d):
    room = d.make_room("Many", "ivy")
    ids = [d.say(f"narwhal {i}", room=room) for i in range(5)]
    out = d.find("narwhal", limit=2, newest=True)
    assert [i["id"] for i in out["items"]] == ids[::-1][:2] and out["more"]
    d.call("find-work", d.mine, query="narwhal", limit=50, status=422)


def test_what_needs_me_is_private_and_only_reads(d):
    room = d.make_room("Mentions", "ivy", "joe")
    d.f.message(room, d.id("joe"), f"@{d.id('ivy')} please look")
    d.f.sql(
        """insert into message_mention (message_id, space_id, epoch, principal_id, label_ids, created_at)
           select message_id, space_id, epoch, %s, '{}', now() from message where space_id = %s on conflict do nothing""",
        d.id("ivy"),
        room,
    )
    done = d.run(room)
    d.f.message(room, d.id("ivy"), "size the bond", kind="task", task_id=done)
    d.f.sql(
        "update message set body = '{\"prompt\": \"size the bond\"}' where task_id = %s and kind = 'task'",
        done,
    )
    ok(d.s.post(f"/v1/tasks/{done}/deliver", json={"body": {"text": "Sized."}}))
    d.f.sql("update message set label_ids = %s where task_id = %s and kind = 'agent'", [d.label], done)
    task = d.run(d.mine)
    out = d.call("needs-me", d.mine, task=task)
    lines = {i["text"]: i for s in out["sections"] for i in s["items"]}
    assert any("mentioned you" in t for t in lines) and any("size the bond" in t for t in lines)
    assert all(i["link"].startswith("/") for i in lines.values())
    assert d.label in d.labels_read(task)
    refused = d.call("needs-me", room, status=403)
    assert refused == d.call("needs-me", d.make_room("Nothing here", "lee", "joe"), "lee", status=403)
    assert "private" in refused["detail"]


def test_it_says_so_when_something_could_not_be_checked(d, monkeypatch):
    from session_svc.notifications.morning_brief import sections

    def broken(conn, reader):
        raise RuntimeError("no database")

    assert d.call("needs-me", d.mine)["incomplete"] is False
    order, title, _ = sections._SECTIONS["waiting"]
    monkeypatch.setitem(sections._SECTIONS, "waiting", (order, title, broken))
    out = d.call("needs-me", d.mine)
    assert out["incomplete"] is True and "couldn't be checked" in out["note"]


def test_only_a_run_somebody_asked_for_in_a_conversation(d):
    for tool in ("find-work", "needs-me"):
        background = d.run(d.mine)
        d.f.sql("update task set purpose = 'monitor.check' where task_id = %s", background)
        assert "conversation" in d.call(tool, d.mine, task=background, status=403)["detail"]
        task = d.run(d.mine)
        d.f.sql(
            "update principal set is_service = true, can_act = false where principal_id = %s", d.id("ivy")
        )
        try:
            d.call(tool, d.mine, task=task, status=403)
        finally:
            d.f.sql(
                "update principal set is_service = false, can_act = true where principal_id = %s", d.id("ivy")
            )
        d.f.sql("update task set status = 'done' where task_id = %s", task)
        d.call(tool, d.mine, task=task, status=409)


def test_each_can_be_turned_off_and_so_can_what_it_finds(d):
    def turn(key: str, on: bool) -> None:
        d.f.sql("update feature_flag set default_enabled = %s where feature_key = %s", on, key)

    with d.tx() as conn:
        from session_svc.features.evaluation import ensure_feature_catalog

        ensure_feature_catalog(conn)
    for key, blocked, allowed in (("platform_tools", ["find-work", "needs-me"], []),):
        turn(key, False)
        try:
            for t in blocked:
                d.call(t, d.mine, status=403)
            for t in allowed:
                d.call(t, d.mine)
        finally:
            turn(key, True)
    d.f.sql(
        """insert into artifact (artifact_id, series_id, version, space_id, epoch, title, name, kind, uri, size_bytes, uploaded_by, label_ids)
           select %s, %s, 1, space_id, current_epoch, 'Gecko model', 'gecko', 'scenario', '', 1, %s, '{}' from space where space_id = %s""",
        "art_gecko" + d.tag,
        "ser_gecko" + d.tag,
        d.id("ivy"),
        d.room,
    )
    assert [i["kind"] for i in d.find("gecko")["items"]] == ["calculator"]
    turn("calculators", False)
    try:
        assert d.found("gecko") == set()
    finally:
        turn("calculators", True)
