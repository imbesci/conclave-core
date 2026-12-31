"""Pages: who may open one, how a second person lets it out of its session, and what no approval opens."""

from __future__ import annotations

import pytest

from tests.conftest import CoreFactory, ok

HTML = "<!doctype html><title>Book</title><h1>Loan book</h1><script>document.title='x'</script>"


class World:
    """Ana and Ben share a room and may read `credit`; Cat checks pages and may too; Dan and Eve may not."""

    def __init__(self, cf: CoreFactory) -> None:
        self.cf, self.s = cf, cf.s
        self.credit = cf.group("credit")
        self.team = cf.group("team")
        both = [self.credit, self.team]
        self.ana, self.ben = cf.principal("ana", groups=both), cf.principal("ben", groups=both)
        self.cat = cf.principal("cat", groups=[self.credit])
        self.dan, self.eve = cf.principal("dan", groups=[self.team]), cf.principal("eve")
        cf.role(self.cat, "platform_admin")
        self.label = cf.label([self.credit])
        self.room = cf.space(self.ana, [self.ben])

    def publish(self, *, labels: list[int] | None = None, who: str | None = None, **extra):
        page = ok(
            self.s.post(
                f"/v1/spaces/{self.room}/pages",
                json={"actor": who or self.ana, "title": "Loan book", "html": HTML, **extra},
            ),
            201,
        )
        self.cf.sql(
            "update shared_page_version set label_ids = %s where page_id = %s",
            [self.label] if labels is None else labels,
            page["page_id"],
        )
        return page["page_id"]

    def get(self, page: str, who: str, **params):
        return self.s.get(f"/v1/pages/{page}", params={"viewer": who, **params})

    def open(self, page: str, who: str, **body):
        return self.s.post(f"/v1/pages/{page}/open", json={"viewer": who, **body})

    def ask(self, page: str, *targets: str, version: int = 1, who: str | None = None):
        return self.s.post(
            f"/v1/pages/{page}/shares",
            json={
                "actor": who or self.ana,
                "version": version,
                "targets": list(targets),
                "reason": "For Monday",
            },
        )

    def decide(self, share: dict, who: str, allow: bool = True, sha: str | None = None):
        return self.s.post(
            f"/v1/page-shares/{share['share_id']}/decide",
            json={"principal_id": who, "allow": allow, "reviewed_sha256": sha or share["content_sha256"]},
        )

    def shared(self, page: str, *targets: str, version: int = 1) -> dict:
        share = ok(self.ask(page, *targets, version=version), 201)
        return ok(self.decide(share, self.cat))


@pytest.fixture
def w(cf) -> World:
    return World(cf)


def test_a_page_starts_with_its_session_and_opens_by_ticket(w):
    page = w.publish()
    assert ok(w.get(page, w.ana))["via"] == "owner"
    assert ok(w.get(page, w.ben))["via"] == "session"
    for outsider in (w.cat, w.dan, w.eve):
        assert w.get(page, outsider).status_code == 404
        assert w.open(page, outsider).status_code == 404
    ticket = ok(w.open(page, w.ben))["ticket"]
    assert ok(w.s.get(f"/v1/page-content/{ticket}"))["html"] == HTML
    assert w.s.get("/v1/page-content/not-a-ticket").status_code == 404
    w.cf.sql("update ephemeral_token set expires_at = now() - interval '1 second' where kind = 'page_open'")
    assert w.s.get(f"/v1/page-content/{ticket}").status_code == 404
    assert [p["page_id"] for p in ok(w.s.get("/v1/pages", params={"viewer": w.ben}))] == [page]
    assert ok(w.s.get("/v1/pages", params={"viewer": w.dan})) == []


def test_someone_in_the_session_without_the_data_cannot_open_it(w):
    room = w.cf.space(w.ana, [w.dan])
    page = ok(w.s.post(f"/v1/spaces/{room}/pages", json={"actor": w.ana, "title": "T", "html": HTML}), 201)[
        "page_id"
    ]
    assert w.get(page, w.dan).status_code == 200
    w.cf.sql("update shared_page_version set label_ids = %s where page_id = %s", [w.label], page)
    assert w.get(page, w.dan).status_code == 404


def test_an_owner_can_keep_a_page_to_themselves(w):
    page = w.publish(audience="owner")
    assert w.get(page, w.ben).status_code == 404
    assert w.s.patch(f"/v1/pages/{page}", json={"actor": w.ben, "audience": "session"}).status_code == 404
    ok(w.s.patch(f"/v1/pages/{page}", json={"actor": w.ana, "audience": "session"}))
    assert w.get(page, w.ben).status_code == 200


def test_an_approved_share_opens_data_the_viewer_could_not_read(w):
    page = w.publish()
    share = ok(w.ask(page, f"user:{w.dan}"), 201)
    assert w.get(page, w.dan).status_code == 404, "asking opens nothing"
    waiting = ok(w.s.get("/v1/page-shares", params={"viewer": w.cat}))
    assert [x["share_id"] for x in waiting] == [share["share_id"]]
    assert [
        x["share_id"] for x in ok(w.s.get("/v1/inbox", params={"principal_id": w.cat}))["page_shares"]
    ] == [share["share_id"]]
    assert ok(w.open(page, w.cat, share_id=share["share_id"]))["version"] == 1, (
        "whoever checks it can look at it"
    )
    ok(w.decide(share, w.cat))
    seen = ok(w.get(page, w.dan))
    assert (
        seen["via"] == "shared"
        and "space_name" not in seen
        and "current_version" not in seen
        and "shares" not in seen
    )
    assert ok(w.open(page, w.dan))["ticket"]
    assert w.get(page, w.eve).status_code == 404
    assert w.open(page, w.cat, share_id=share["share_id"]).status_code == 404, "the check is over"


def test_only_a_second_person_with_the_right_and_the_data_decides(w):
    page = w.publish()
    share = ok(w.ask(page, f"user:{w.dan}"), 201)
    w.cf.role(w.ana, "platform_admin")
    w.cf.role(w.eve, "platform_admin")
    assert w.decide(share, w.ana).status_code == 403, "never the owner"
    assert w.decide(share, w.ben).status_code == 403, "needs pages.approve"
    assert w.decide(share, w.eve).status_code == 403, "must be able to read the data"
    assert w.get(page, w.eve, share_id=share["share_id"]).status_code == 404
    assert w.decide(share, w.cat, sha="0" * 64).status_code == 409, "must have seen this version"
    ok(w.decide(share, w.cat, allow=False))
    assert w.get(page, w.dan).status_code == 404
    assert w.decide(share, w.cat).status_code == 409, "decided once"


def test_a_new_version_is_not_shared_until_it_is_checked_too(w):
    page = w.publish()
    w.shared(page, f"user:{w.dan}")
    v2 = ok(
        w.s.post(
            f"/v1/spaces/{w.room}/pages",
            json={"actor": w.ana, "title": "New", "html": HTML + "2", "page_id": page},
        ),
        201,
    )
    assert v2["version"] == 2 and v2["label_ids"] == [w.label], "what v1 was made from stays attached"
    assert ok(w.get(page, w.ben))["version"] == 2
    seen = ok(w.get(page, w.dan))
    assert (seen["version"], seen["title"]) == (1, "Loan book")
    assert w.open(page, w.dan, version=2).status_code == 404
    w.shared(page, f"user:{w.dan}", version=2)
    assert ok(w.get(page, w.dan))["version"] == 2


def test_teams_and_the_firm(w):
    page = w.publish()
    w.shared(page, f"group:{w.team}")
    assert w.get(page, w.dan).status_code == 200
    assert w.get(page, w.eve).status_code == 404
    w.cf.sql("delete from principal_group where principal_id = %s and group_id = %s", w.dan, w.team)
    assert w.get(page, w.dan).status_code == 404, "membership counts when the page is opened"
    w.shared(page, "firm")
    assert w.get(page, w.eve).status_code == 200
    other = w.cf.group("secret-deal")
    assert w.ask(page, f"group:{other}").status_code == 422
    names = ok(w.s.get("/v1/pages/share-targets", params={"viewer": w.ana}))["targets"]
    assert other not in str(names) and f"group:{w.team}" in str(names)


def test_a_share_can_be_taken_back(w):
    page = w.publish()
    for who in (w.ana, w.cat):
        share = w.shared(page, f"user:{w.dan}")
        assert w.get(page, w.dan).status_code == 200
        assert w.s.post(f"/v1/page-shares/{share['share_id']}/end", json={"actor": w.dan}).status_code == 404
        ok(w.s.post(f"/v1/page-shares/{share['share_id']}/end", json={"actor": who}))
        assert w.get(page, w.dan).status_code == 404
    w.shared(page, f"user:{w.dan}")
    ok(w.s.patch(f"/v1/pages/{page}", json={"actor": w.ana, "archived": True}))
    ok(w.s.patch(f"/v1/pages/{page}", json={"actor": w.ana, "archived": False}))
    assert w.get(page, w.dan).status_code == 404, "putting a page back doesn't share it again"
    assert w.get(page, w.ben).status_code == 200


def test_content_that_is_never_released_stays_with_those_who_may_read_it(w):
    wall = w.cf.group("deal", allow_release=False)
    for person in (w.ana, w.cat, w.dan):
        w.cf.sql("insert into principal_group values (%s, %s)", person, wall)
    page = w.publish(labels=[w.cf.label([wall])])
    w.shared(page, "firm")
    assert w.get(page, w.dan).status_code == 200, "may read it anyway"
    assert w.get(page, w.eve).status_code == 404
    assert ok(w.get(page, w.ana))["never_widens"] is True


def test_a_share_never_crosses_an_ethical_wall(w):
    page = w.publish()
    w.shared(page, "firm")
    assert w.get(page, w.eve).status_code == 200
    w.cf.sql(
        "insert into principal_barrier (principal_id, barrier, source) values (%s, 'private', 'manual')",
        w.ana,
    )
    w.cf.sql(
        "insert into principal_barrier (principal_id, barrier, source) values (%s, 'public', 'manual')", w.eve
    )
    assert w.get(page, w.eve).status_code == 404
    assert w.ask(page, f"user:{w.eve}").status_code == 422


def test_it_cannot_be_asked_when_nobody_could_check_it(w):
    page = w.publish(labels=[w.cf.label([], [f"user:{w.ana}"])])
    res = w.ask(page, f"user:{w.dan}")
    assert res.status_code == 409 and "Nobody else" in res.text
    assert w.cf.sql("select 1 from shared_page_share where page_id = %s", page) == []


def test_content_compliance_released_to_one_room_goes_no_further(w):
    w.cf.sql(
        """insert into message (message_id, space_id, epoch, author, kind, body)
           values (%s, %s, 1, 'agent:release', 'agent', '{"text": "x", "released": true, "no_reshare": true}')""",
        w.cf.uid("msg"),
        w.room,
    )
    assert w.ask(w.publish(), f"user:{w.dan}").status_code == 403


def test_temporal_reminds_and_then_ends_it(w):
    page = w.publish()
    share = ok(w.ask(page, f"user:{w.dan}"), 201)
    sid = share["share_id"]
    assert {"kind": "page_share", "id": sid, "rev": "pending"} in ok(w.s.get("/v1/supervised"))
    tend = lambda: ok(w.s.post(f"/v1/supervised/page_share/{sid}/tend"))["again_in"]
    told = lambda: w.cf.sql(
        "select title from notification where principal_id = %s and source->>'page_share_id' = %s", w.cat, sid
    )
    assert 23 * 3600 < tend() <= 24 * 3600 + 1 and len(told()) == 1
    w.cf.sql("update shared_page_share set created_at = now() - interval '25 hours' where share_id = %s", sid)
    assert tend() > 0 and len(told()) == 2
    w.cf.sql(
        "update shared_page_share set created_at = now() - interval '169 hours' where share_id = %s", sid
    )
    assert w.decide(share, w.cat).status_code == 409
    assert w.cf.sql("select status from shared_page_share where share_id = %s", sid)[0]["status"] == "expired"
    assert tend() is None and w.get(page, w.dan).status_code == 404


def test_an_agent_publishes_for_who_asked_and_cannot_share(w):
    ok(
        w.s.post(
            "/v1/agent-definitions",
            json={"role": "pager", "version": 1, "tools": ["pages.*"], "description": "t"},
        )
    )
    task = w.cf.task(w.room, w.ana, role="pager")["task_id"]
    w.cf.sql(
        "insert into read_log (task_id, root_task_id, label_id, server, object_ref) values (%s, %s, %s, 'store1', 'r1')",
        task,
        task,
        w.label,
    )
    made = ok(w.s.post(f"/v1/tasks/{task}/pages", json={"title": "Book", "html": HTML}), 201)
    assert made["url"] == f"/a/{made['page_id']}" and w.label in made["label_ids"]
    assert ok(w.get(made["page_id"], w.ben))["owner_id"] == w.ana
    assert ok(w.s.get(f"/v1/tasks/{task}/pages/{made['page_id']}"))["html"] == HTML
    again = ok(
        w.s.post(f"/v1/tasks/{task}/pages", json={"title": "Book", "html": HTML, "page_id": made["page_id"]}),
        201,
    )
    assert again["version"] == 2
    bens = w.cf.task(w.room, w.ben, role="pager")["task_id"]
    res = w.s.post(
        f"/v1/tasks/{bens}/pages", json={"title": "Book", "html": HTML, "page_id": made["page_id"]}
    )
    assert res.status_code == 404, "only its owner's agent changes a page"


def test_a_file_in_the_session_becomes_a_page_with_its_labels(w):
    art = w.cf.uid("art").replace("_", "")
    w.cf.sql(
        """insert into artifact (artifact_id, space_id, epoch, uri, kind, name, render_mode, inline_content, label_ids)
           values (%s, %s, 1, 'inline://x', 'html', 'a.html', 'html', %s, %s)""",
        art,
        w.room,
        HTML,
        [w.label],
    )
    made = ok(
        w.s.post(f"/v1/spaces/{w.room}/pages", json={"actor": w.ben, "title": "A", "artifact_id": art}), 201
    )
    assert w.label in made["label_ids"]
    assert (
        w.s.post(
            f"/v1/spaces/{w.room}/pages", json={"actor": w.dan, "title": "A", "artifact_id": art}
        ).status_code
        == 404
    )


def test_the_feature_can_be_turned_off(w, db_sql):
    page = w.publish()
    db_sql("update feature_flag set kill_switched = true where feature_key = 'pages'")
    try:
        assert w.open(page, w.ana).status_code == 403
        assert w.s.get("/v1/page-shares", params={"viewer": w.cat}).json() == []
    finally:
        db_sql("update feature_flag set kill_switched = false where feature_key = 'pages'")


def test_an_agent_is_told_when_a_script_will_not_load(w, db_sql):
    ok(
        w.s.post(
            "/v1/agent-definitions",
            json={"role": "pager", "version": 1, "tools": ["pages.*"], "description": "t"},
        )
    )
    task = w.cf.task(w.room, w.ana, role="pager")["task_id"]
    put = lambda src: w.s.post(
        f"/v1/tasks/{task}/pages", json={"title": "T", "html": f"<p>x</p><script defer src='{src}'></script>"}
    )
    ok(put("conclave:three@0.188.0"), 201)
    for src in (
        "https://cdn.example/three.js",
        "conclave:three",
        "conclave:three@0.1.0",
        "three@0.188.0",
        "/assets/index.js",
    ):
        res = put(src)
        assert res.status_code == 422 and src in res.text and "conclave:d3@" in res.text
    db_sql("update feature_flag set kill_switched = true where feature_key = 'pages.libraries'")
    try:
        res = put("conclave:three@0.188.0")
        assert res.status_code == 422 and "The libraries are" not in res.text
    finally:
        db_sql("update feature_flag set kill_switched = false where feature_key = 'pages.libraries'")


def test_agents_are_told_the_libraries_there_are():
    import re

    from session_svc.agents.agent_tools_api import AGENT_TOOLS_MANIFEST
    from session_svc.pages.libraries import LIBRARIES

    tool = next(t for t in AGENT_TOOLS_MANIFEST if t["name"] == "pages.publish")
    text = next(d["text"] for d in tool["description_if"] if d["tool"] == "pages.libraries")
    assert set(re.findall(r"\b[a-z0-9]+@[0-9.]+[0-9]", text)) == set(LIBRARIES)
    assert "conclave:" not in tool["description"] and "three" not in tool["description"]


def test_an_answer_says_which_pages_its_run_published(w):
    ok(
        w.s.post(
            "/v1/agent-definitions",
            json={"role": "pager", "version": 1, "tools": ["pages.*"], "description": "t"},
        )
    )
    publish = lambda task, **more: ok(
        w.s.post(f"/v1/tasks/{task}/pages", json={"title": "Book", "html": HTML, **more}), 201
    )["page_id"]
    answer = lambda task, **more: ok(
        w.s.post(f"/v1/tasks/{task}/deliver", json={"body": {"text": "Done", **more}})
    )["message_id"]
    body = lambda msg: w.cf.sql("select body from message where message_id = %s", msg)[0]["body"]

    task = w.cf.task(w.room, w.ana, role="pager")["task_id"]
    first, second = publish(task), publish(task)
    publish(task, page_id=first)
    gone = publish(task)
    ok(w.s.patch(f"/v1/pages/{gone}", json={"actor": w.ana, "archived": True}))
    assert body(answer(task))["pages"] == [{"page_id": first}, {"page_id": second}]

    later = w.cf.task(w.room, w.ana, role="pager")["task_id"]
    publish(later, page_id=second)
    assert body(answer(later, pages=[{"page_id": first}]))["pages"] == [{"page_id": second}]
    nothing = w.cf.task(w.room, w.ana, role="pager")["task_id"]
    assert "pages" not in body(answer(nothing, pages=[{"page_id": first}])), "an answer can't claim a page"
