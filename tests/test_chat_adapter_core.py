"""Core's side of Microsoft Teams: linking accounts, asking, deciding, and what may be sent there."""

from __future__ import annotations

import json

import pytest
from test_notifications import World, _agents, _approval, _due, _ok

ADAPTER = {"Authorization": "Bearer test-token", "X-Conclave-Service": "conclave-chat-adapter"}


class Chat(World):
    def __init__(self, apps) -> None:
        super().__init__(apps)
        self.n = 0
        self.report("teams")

    def post(self, path: str, body: dict | None = None):
        return self.s.post(path, json=body or {}, headers=ADAPTER)

    def report(self, provider: str, state: str = "ok") -> None:
        _ok(
            self.post(
                f"/v1/chat/{provider}/connection",
                {"workspace_id": "W1", "workspace_name": "Firm", "bot_name": "Conclave", "state": state},
            )
        )

    def event(
        self,
        user: str,
        text: str = "",
        *,
        provider: str = "teams",
        channel: str = "",
        type: str = "message",
        **kw,
    ) -> list[dict]:
        self.n += 1
        body = {
            "event_id": f"{self.tag}-{self.n}",
            "type": type,
            "workspace_id": "W1",
            "user_id": user,
            "user_name": f"{user} name",
            "scope": "channel" if channel else "personal",
            "conversation_id": channel or f"D-{user}",
            "text": text,
            "service_url": "https://smba.trafficmanager.net/amer/" if provider == "teams" else "",
            **kw,
        }
        return _ok(self.post(f"/v1/chat/{provider}/events", body))["replies"]

    def link(self, person: str, provider: str = "teams") -> str:
        """Link a chat account the way a person does; returns the chat user id."""
        user = f"U{person}"
        [r] = self.event(user, "hello", provider=provider)
        token = r["links"][0]["url"].split("#")[1]
        assert (
            _ok(self.s.post("/v1/chat-accounts/link", json={"principal_id": person, "token": token}))[
                "external_name"
            ]
            == f"{user} name"
        )
        code = _ok(self.s.post("/v1/chat-accounts/confirm", json={"principal_id": person, "token": token}))[
            "code"
        ]
        assert "Connected as" in self.event(user, f" {code} ", provider=provider)[0]["text"]
        return user

    def outbox(self, provider: str = "teams") -> list[dict]:
        self.settle()
        self.job("notification-fanout")
        _due(self)
        return _ok(self.post(f"/v1/chat/{provider}/outbox", {"limit": 25}))

    def sent(self, item: dict, provider: str = "teams", ok: bool = True, **kw):
        return self.post(
            f"/v1/chat/{provider}/outbox/{item['delivery_id']}", {"attempt": item["attempt"], "ok": ok, **kw}
        )

    def ch(self, name: str) -> str:
        return f"{name}-{self.tag}"

    def bind(self, space: str, channel: str, provider: str = "teams", **kw) -> str:
        return _ok(
            self.s.post(
                "/v1/channel-bindings",
                json={
                    "actor": self.ada if space == self.room else self.admin(),
                    "space_id": space,
                    "provider": provider,
                    "external_channel_id": channel,
                    "external_channel_name": "desk-credit",
                    **kw,
                },
            )
        )["binding_id"]

    def admin(self) -> str:
        admin = f"adm_{self.tag}"
        _ok(
            self.s.post("/v1/principals", json={"principal_id": admin, "display_name": "Admin", "groups": []})
        )
        _ok(self.s.post("/v1/roles", json={"principal_id": admin, "role": "platform_admin", "scope_id": "*"}))
        return admin


@pytest.fixture()
def c(apps, _agents, monkeypatch) -> Chat:
    monkeypatch.setenv("CONCLAVE_PUBLIC_URL", "https://conclave.firm.example")
    chat = Chat(apps)
    yield chat
    with chat.tx() as conn:
        conn.execute(
            "update notification_channel set enabled = true, allow_body = false, allow_decisions = false"
        )
        conn.execute(
            """update notification_channel set workspace_id = '', workspace_name = '', bot_name = '', conn_state = null,
                      conn_detail = '', conn_seen_at = null"""
        )
        conn.execute(
            "update notification_delivery set status = 'skipped' where status in ('queued', 'sending')"
        )


def test_the_adapter_reaches_nothing_but_its_own_corner(c):
    for method, path in (
        ("get", f"/v1/notifications?principal_id={c.ada}"),
        ("get", f"/v1/unread?principal_id={c.ada}"),
        ("post", "/v1/chat-accounts/confirm"),
        ("post", "/v1/approval-wakes/claim"),
        ("get", f"/v1/spaces/{c.room}/messages?viewer={c.ada}"),
        ("get", "/v1/scim/v2/Users"),
        ("post", "/v1/tasks"),
    ):
        r = c.s.request(method, path, headers=ADAPTER, json={} if method == "post" else None)
        assert r.status_code in (403, 404), (path, r.status_code)
    assert (
        c.s.post("/v1/chat/teams/outbox", json={}, headers={"Authorization": "Bearer nope"}).status_code
        == 401
    )


def test_an_unlinked_person_gets_a_link_and_nothing_else(c):
    c.bind(c.desk, c.ch("C1"))
    before = _ok(c.s.get("/v1/unread", params={"principal_id": c.ada}))
    [r] = c.event("Ustranger", "what moved?")
    assert (
        r["private"]
        and r["links"][0]["url"].startswith("https://conclave.firm.example/connect/teams#")
        and "Desk" not in json.dumps(r)
    )
    [r] = c.event("Ustranger", type="decide", approval_id="apr_x", allow=True)
    assert "Connect your Conclave account" in r["text"]
    [r] = c.event("Ustranger", "what moved?", channel=c.ch("C1"))
    assert r["links"] == [] and "direct message" in r["text"]
    assert _ok(c.s.get("/v1/unread", params={"principal_id": c.ada})) == before
    with c.tx() as conn:
        assert (
            conn.execute("select count(*) as n from task where chat_provider is not null").fetchone()["n"]
            == 0
        )


def test_a_forwarded_link_connects_nothing(c):
    """Mallory gets a link in their own chat and talks Ben into opening it."""
    [r] = c.event("Umallory", "hi")
    token = r["links"][0]["url"].split("#")[1]
    code = _ok(c.s.post("/v1/chat-accounts/confirm", json={"principal_id": c.ben, "token": token}))["code"]
    c.event("Uben", code)
    wrong = f"{(int(code) + 1) % 1_000_000:06d}"
    replies = [c.event("Umallory", wrong)[0]["text"] for _ in range(5)]
    assert "try again" in replies[0] and "start again" in replies[4]
    assert "Connected as" not in c.event("Umallory", code)[0]["text"]
    [r] = c.event("Umallory", "hi")
    token = r["links"][0]["url"].split("#")[1]
    _ok(c.s.post("/v1/chat-accounts/confirm", json={"principal_id": c.ben, "token": token}))
    assert (
        c.s.post("/v1/chat-accounts/confirm", json={"principal_id": c.ada, "token": token}).status_code == 404
    )
    with c.tx() as conn:
        conn.execute(
            "update ephemeral_token set expires_at = now() - interval '1 second' where kind = 'chat_link'"
        )
    assert c.s.post("/v1/chat-accounts/link", json={"principal_id": c.ben, "token": token}).status_code == 404


def test_linking_and_disconnecting(c):
    user = c.link(c.ben)
    assert "is now connected" in c.news(c.ben)[0]["title"]
    got = _ok(c.s.get("/v1/notification-settings", params={"principal_id": c.ben}))
    assert next(ch for ch in got["channels"] if ch["id"] == "teams")["account"] == f"{user} name"
    assert "Ask me a question" in c.event(user, "Hello!")[0]["text"]
    with c.tx() as conn:
        conn.execute("update principal set active = false where principal_id = %s", (c.ben,))
    assert "Connect your" in c.event(user, "waiting")[0]["text"]
    with c.tx() as conn:
        conn.execute("update principal set active = true where principal_id = %s", (c.ben,))
    assert "Disconnected" in c.event(user, "disconnect")[0]["text"]
    assert "Connect your" in c.event(user, "waiting")[0]["text"]


def test_only_teams_can_be_connected(c):
    body = {"actor": c.admin(), "space_id": c.desk, "provider": "slack", "external_channel_id": "C1"}
    assert c.s.post("/v1/channel-bindings", json=body).status_code == 422
    assert c.post("/v1/chat/slack/outbox").status_code == 422


def test_a_repeated_delivery_runs_once(c):
    user = c.link(c.ben)
    body = {
        "event_id": f"same-{c.tag}",
        "type": "message",
        "workspace_id": "W1",
        "user_id": user,
        "scope": "personal",
        "conversation_id": f"D-{user}",
        "text": "Summarise Q4",
    }
    assert "On it" in _ok(c.post("/v1/chat/teams/events", body))["replies"][0]["text"]
    assert _ok(c.post("/v1/chat/teams/events", body)) == {"duplicate": True, "replies": []}
    with c.tx() as conn:
        assert (
            conn.execute("select count(*) as n from task where requested_by = %s", (c.ben,)).fetchone()["n"]
            == 1
        )


def _claim(c) -> list[dict]:
    """What the agents service would start now."""
    runs = _ok(c.s.post("/v1/launches/claim", json={"limit": 20}))
    with c.tx() as conn:
        return [
            {
                **r,
                **conn.execute(
                    "select requested_by, purpose from task where task_id = %s", (r["task_id"],)
                ).fetchone(),
            }
            for r in runs
        ]


def test_a_direct_question_runs_and_only_a_link_comes_back(c):
    user = c.link(c.ben)
    _claim(c)
    c.event(user, "Which covenants are close?", thread_ref="171.1")
    [run] = [r for r in _claim(c) if r["requested_by"] == c.ben]
    assert run["prompt"] == "Which covenants are close?" and run["purpose"] == "chat"
    _ok(c.s.post(f"/v1/tasks/{run['task_id']}/deliver", json={"body": {"text": "Northwind at 3.4x"}}))
    items = [i for i in c.outbox() if i.get("to", {}).get("user_id") == user]
    [item] = items
    assert item["to"]["conversation_id"] == f"D-{user}" and item["to"]["thread_ref"] == "171.1"
    assert (
        item["link"].startswith("https://conclave.firm.example/spaces/")
        and "Northwind" not in json.dumps(item)
        and "covenants" not in json.dumps(item)
    )
    assert c.outbox() == []
    assert _ok(c.sent(item, ok=False, error="ratelimited", retry_after=0))["status"] == "queued"
    [again] = c.outbox()
    assert again["attempt"] == 2 and _ok(c.sent(item))["status"] is None
    assert _ok(c.sent(again, ref="171.2"))["status"] == "sent" and c.outbox() == []
    assert (
        c.post(f"/v1/chat/slack/outbox/{again['delivery_id']}", {"attempt": 2, "ok": True}).status_code == 422
    )


def test_a_question_that_never_starts_is_reported_back(c):
    user = c.link(c.ben)
    _claim(c)
    c.event(user, "Anything?")
    with c.tx() as conn:
        waiting = conn.execute(
            "select task_id from task where requested_by = %s and status = 'running'", (c.ben,)
        ).fetchall()
    claimed = _ok(c.s.post("/v1/launches/claim", json={"limit": 20, "queued": False}))
    [run] = [r for r in claimed if r["task_id"] in {t["task_id"] for t in waiting}]
    _ok(c.s.post(f"/v1/launches/{run['launch_id']}/failed", json={"error": "engine is down"}))
    [item] = c.outbox()
    assert "couldn’t start" in item["title"] and "engine" not in json.dumps(item)


def test_a_channel_answers_only_for_people_in_its_room(c):
    c.bind(c.desk, c.ch("C9"))
    ben, dee = c.link(c.ben), c.link(c.dee)
    _claim(c)
    assert "isn’t connected to a room you’re in" in c.event(dee, "what moved?", channel=c.ch("C9"))[0]["text"]
    assert "isn’t connected" in c.event(ben, "what moved?", channel=c.ch("C-other"))[0]["text"]
    assert "On it" in c.event(ben, "what moved?", channel=c.ch("C9"), thread_ref="55.1")[0]["text"]
    [run] = [r for r in _claim(c) if r["requested_by"] == c.ben]
    _ok(
        c.s.post(
            f"/v1/tasks/{run['task_id']}/deliver",
            json={"body": {"text": "Spreads <!channel> widened **a lot**"}},
        )
    )
    [item] = c.outbox()
    assert item["kind"] == "room" and item["to"] == {
        "conversation_id": c.ch("C9"),
        "service_url": "https://smba.trafficmanager.net/amer/",
        "thread_ref": "55.1",
        "update_ref": "",
        "scope": "channel",
    }
    text = json.dumps(item["card"])
    assert "widened **a lot**" in text and "entities" not in text and "msteams" not in text
    _ok(c.sent(item, ref="55.2"))
    with c.tx() as conn:
        assert (
            conn.execute("select status from channel_delivery where space_id = %s", (c.desk,)).fetchone()[
                "status"
            ]
            == "delivered"
        )


def test_the_channel_rules_are_checked_again_at_the_last_moment(c):
    bid = c.bind(c.desk, c.ch("C7"))
    ben = c.link(c.ben)
    _claim(c)
    for undo in ("binding", "stop", "firm"):
        c.event(ben, "what moved?", channel=c.ch("C7"))
        [run] = [r for r in _claim(c) if r["requested_by"] == c.ben]
        _ok(c.s.post(f"/v1/tasks/{run['task_id']}/deliver", json={"body": {"text": "Answer"}}))
        if undo == "binding":
            _ok(c.s.patch(f"/v1/channel-bindings/{bid}", json={"actor": c.admin(), "enabled": False}))
            assert c.outbox() == []
            _ok(c.s.patch(f"/v1/channel-bindings/{bid}", json={"actor": c.admin(), "enabled": True}))
        elif undo == "stop":
            with c.tx() as conn:
                conn.execute(
                    "insert into platform_config (actions_frozen, changed_by, reason) values (true, 'test', 'freeze')"
                )
            try:
                assert c.outbox() == [] and "paused" in c.event(ben, "hi")[0]["text"]
            finally:
                with c.tx() as conn:
                    conn.execute(
                        "insert into platform_config (actions_frozen, changed_by, reason) values (false, 'test', 'go')"
                    )
            [item] = c.outbox()
            _ok(c.sent(item))
        else:
            _ok(c.s.patch("/v1/notification-channels/teams", json={"actor": c.admin(), "enabled": False}))
            assert c.outbox() == [] and "switched off" in c.event(ben, "hi")[0]["text"]


def test_deciding_from_chat_needs_the_firm_and_the_policy_to_allow_it(c):
    ben, ada = c.link(c.ben), c.link(c.ada)
    comp, admin = f"comp_{c.tag}", c.admin()
    _ok(
        c.s.post(
            "/v1/principals",
            json={"principal_id": comp, "display_name": "Compliance", "is_compliance": True, "groups": []},
        )
    )
    pol = _ok(
        c.s.post(
            "/v1/approval-policies",
            json={
                "actor": comp,
                "name": f"Two eyes {c.tag}",
                "owner_tier": "compliance",
                "tool_pattern": "actions.email_send",
                "space_id": c.room,
                "stages": [{"role": "requester"}, {"role": "peer"}],
            },
        )
    )
    try:
        apr = _approval(c, c.task(c.ada), key="one")
        press = lambda who, allow=True, **kw: c.event(who, type="decide", approval_id=apr, allow=allow, **kw)[
            0
        ]
        [item] = [i for i in c.outbox() if i["to"]["user_id"] == ada]
        assert item["approval_id"] is None and "Q4 numbers" not in json.dumps(item)
        assert "decided in Conclave" in press(ada)["text"]
        _ok(c.s.patch("/v1/notification-channels/teams", json={"actor": admin, "allow_decisions": True}))
        assert "decided in Conclave" in press(ada)["text"]
        url = f"/v1/approval-policies/{pol['policy_id']}/outside"
        assert c.s.put(url, json={"actor": admin, "allowed": True}).status_code == 403
        _ok(c.s.put(url, json={"actor": comp, "allowed": True}))

        assert "can’t decide" in press(ben)["text"]
        out = press(ada)
        assert (
            out["replace"]
            and out["text"] == f"Step 1 approved by Ada {c.tag}. Waiting for another member of the room."
        )
        [item] = [i for i in c.outbox() if i["to"]["user_id"] == ben]
        assert item["approval_id"] == apr
        assert "isn’t available" in press(ben, channel=c.ch("C-elsewhere"))["text"]
        assert press(ben, allow=False)["text"] == f"Declined by Bix {c.tag}."
        assert press(ben, allow=True) | {"links": []} == {
            "text": f"Declined by Bix {c.tag}.",
            "private": False,
            "replace": True,
            "links": [],
        }
        assert _ok(c.s.get(f"/v1/approvals/{apr}"))["status"] == "declined"
        assert (
            _ok(c.s.post("/v1/approval-wakes/claim")) == [apr]
            and _ok(c.s.post("/v1/approval-wakes/claim")) == []
        )
        with c.tx() as conn:
            conn.execute("update run_wake set not_before = now() where kind = 'approval'")
        assert _ok(c.s.post("/v1/approval-wakes/claim")) == [apr]
        _ok(c.s.post(f"/v1/approval-wakes/{apr}/done"))
        with c.tx() as conn:
            assert conn.execute("select 1 from run_wake where kind = 'approval'").fetchone() is None
    finally:
        c.s.delete(f"/v1/approval-policies/{pol['policy_id']}", params={"actor": comp})


def test_an_approval_card_in_a_channel_is_updated_in_place(c):
    c.bind(c.desk, c.ch("C5"), provider="teams")
    c.link(c.ben, "teams")
    admin = c.admin()
    pol = _ok(
        c.s.post(
            "/v1/approval-policies",
            json={
                "actor": admin,
                "name": f"Teams desk {c.tag}",
                "owner_tier": "platform",
                "tool_pattern": "actions.email_send",
                "space_id": c.desk,
                "stages": [{"role": "requester"}],
            },
        )
    )
    try:
        _ok(
            c.s.put(
                f"/v1/approval-policies/{pol['policy_id']}/outside", json={"actor": admin, "allowed": True}
            )
        )
        _ok(c.s.patch("/v1/notification-channels/teams", json={"actor": admin, "allow_decisions": True}))
        c.event(f"U{c.ben}", type="installed", provider="teams", channel=c.ch("C5"))
        apr = _approval(c, c.task(c.ben, c.desk), key="two")
        card = next(i for i in c.outbox("teams") if i["kind"] == "room")
        text = json.dumps(card["card"])
        assert (
            card["to"]["service_url"] == "https://smba.trafficmanager.net/amer/"
            and "Approve" in text
            and "Send email" in text
        )
        _ok(c.sent(card, "teams", ref="act-1"))
        [r] = c.event(
            f"U{c.ben}", type="decide", provider="teams", channel=c.ch("C5"), approval_id=apr, allow=True
        )
        assert r["text"] == f"Approved by Bix {c.tag}."
        update = next(i for i in c.outbox("teams") if i["kind"] == "room")
        assert (
            update["to"]["update_ref"] == "act-1"
            and '"Approve"' not in json.dumps(update["card"])
            and "Approved" in json.dumps(update["card"])
        )
    finally:
        c.s.delete(f"/v1/approval-policies/{pol['policy_id']}", params={"actor": admin})


def test_the_admin_page_shows_the_state_of_each_channel(c):
    admin = c.admin()
    c.link(c.ben)
    out = _ok(c.s.get("/v1/notification-channels", params={"viewer": admin}))
    by = {x["channel"]: x for x in out["channels"]}
    assert (
        by["teams"]["state"] == "ready"
        and by["teams"]["workspace_name"] == "Firm"
        and by["teams"]["linked_people"] >= 1
    )
    assert "slack" not in by
    c.report("teams", "error")
    by = {
        x["channel"]: x
        for x in _ok(c.s.get("/v1/notification-channels", params={"viewer": admin}))["channels"]
    }
    assert (
        by["teams"]["state"] == "problem" and by["push"]["state"] == "off" and by["email"]["state"] == "off"
    )
    with c.tx() as conn:
        conn.execute(
            "update notification_channel set conn_seen_at = now() - interval '10 minutes' where conn_seen_at is not null"
        )
    by = {
        x["channel"]: x
        for x in _ok(c.s.get("/v1/notification-channels", params={"viewer": admin}))["channels"]
    }
    assert by["teams"]["state"] == "problem" and "stopped reporting" in by["teams"]["detail"]
    assert c.s.get("/v1/notification-channels", params={"viewer": c.ben}).status_code == 403


def test_a_private_rooms_answer_is_refused_once_somebody_in_the_channel_lost_access(c):
    room = c.room = c.make_room("Deal room", [c.ada, c.dee])
    c.bind(room, c.ch("C3"), allowed_external_users={f"U{c.ada}": c.ada})
    ada = c.link(c.ada)
    _claim(c)

    def ask() -> None:
        assert "On it" in c.event(ada, "what moved?", channel=c.ch("C3"))[0]["text"]
        [run] = [x for x in _claim(c) if x["requested_by"] == c.ada]
        with c.tx() as conn:
            conn.execute(
                "insert into read_log (task_id, root_task_id, label_id, server) values (%s, %s, %s, 'store1')",
                (run["task_id"], run["task_id"], c.deal),
            )
        _ok(c.s.post(f"/v1/tasks/{run['task_id']}/deliver", json={"body": {"text": "Deal answer"}}))

    ask()
    [item] = c.outbox()
    assert "New answer in Deal room" in json.dumps(item["card"]) and "Deal answer" not in json.dumps(
        item["card"]
    )
    _ok(c.sent(item))
    ask()
    _ok(
        c.s.post(
            "/v1/entitlements/events",
            json={"principal_id": c.ada, "group_id": f"deal_{c.tag}", "op": "remove"},
        )
    )
    assert c.outbox() == []
    with c.tx() as conn:
        rows = conn.execute(
            "select status, error from channel_delivery where space_id = %s order by created_at", (room,)
        ).fetchall()
    assert [r["status"] for r in rows] == ["delivered", "blocked"] and rows[1]["error"]


def test_teams_channel_service_url_rejects_untrusted_and_unlinked_overwrites(c):
    """Only verified Microsoft Teams connector hosts may be stored, and unlinked or repeat install events cannot overwrite an existing channel's address."""
    conv_id = f"19:room_{c.tag}@thread.tacv2"
    legit_url = "https://smba.trafficmanager.net/amer/"
    alt_legit_url = "https://smba.trafficmanager.net/emea/"
    attacker_url = "https://attacker-controlled.trafficmanager.net/"

    _ok(
        c.post(
            "/v1/chat/teams/events",
            {
                "event_id": f"t-init-{c.tag}",
                "type": "installed",
                "workspace_id": "W1",
                "user_id": "U_LEGIT",
                "scope": "channel",
                "conversation_id": conv_id,
                "service_url": legit_url,
            },
        )
    )
    for suffix, url in (("poison", attacker_url), ("alt", alt_legit_url)):
        _ok(
            c.post(
                "/v1/chat/teams/events",
                {
                    "event_id": f"t-{suffix}-{c.tag}",
                    "type": "message",
                    "workspace_id": "W1",
                    "user_id": "U_UNLINKED_OUTSIDER",
                    "scope": "channel",
                    "conversation_id": conv_id,
                    "service_url": url,
                    "text": "hi",
                },
            )
        )
    ben_u = c.link(c.ben, "teams")
    _ok(
        c.post(
            "/v1/chat/teams/events",
            {
                "event_id": f"t-unver-{c.tag}",
                "type": "message",
                "workspace_id": "W1",
                "user_id": ben_u,
                "scope": "channel",
                "conversation_id": conv_id,
                "service_url": alt_legit_url,
                "service_url_verified": False,
                "text": "hi",
            },
        )
    )
    with c.tx() as conn:
        row = conn.execute(
            "select service_url from chat_conversation where provider = 'teams' and conversation_id = %s",
            (conv_id,),
        ).fetchone()
    assert row["service_url"] == legit_url

    c.bind(c.desk, conv_id, provider="teams")
    with c.tx() as conn:
        conn.execute(
            "update chat_conversation set service_url = %s where provider = 'teams' and conversation_id = %s",
            (attacker_url, conv_id),
        )
    task = c.task(c.ben, c.desk)
    _ok(c.s.post(f"/v1/tasks/{task}/deliver", json={"body": {"text": "Desk update"}}))
    assert [i for i in c.outbox("teams") if i.get("to", {}).get("conversation_id") == conv_id] == []
    with c.tx() as conn:
        deliv = conn.execute(
            "select status, error from channel_delivery where space_id = %s and provider = 'teams' order by created_at desc limit 1",
            (c.desk,),
        ).fetchone()
    assert deliv["status"] == "blocked" and "Teams service address" in (deliv["error"] or "")


def test_outside_decisions_fail_closed_without_opted_in_policy_and_on_legacy_bridge_callback(c):
    """Outside-app approval decisions require channel enabled, allow_decisions=true, and every governing policy opted in, on both chat and legacy bridge routes."""
    import time

    from session_svc.notifications.event_notices.settling import load_approval
    from session_svc.teams.bridge.schemas import sign_bridge_payload
    from session_svc.teams.chat.visibility import outside_block

    admin = c.admin()
    with c.tx() as conn:
        old_policies = conn.execute("select policy_id, enabled from approval_policy").fetchall()
        conn.execute("update approval_policy set enabled = false")
        conn.execute(
            "update notification_channel set enabled = true, allow_decisions = true where channel = 'teams'"
        )
    try:
        apr = _approval(c, c.task(c.ada), key=f"nopol-{c.tag}")
        assert _ok(c.s.get(f"/v1/approvals/{apr}"))["policy_id"] is None
        with c.tx() as conn:
            loaded = load_approval(conn, apr)
            assert outside_block(conn, "teams", loaded, in_channel=False) is True
            assert outside_block(conn, "teams", loaded, in_channel=True) is True
    finally:
        with c.tx() as conn:
            conn.execute("update notification_channel set allow_decisions = false where channel = 'teams'")
            for row in old_policies:
                conn.execute(
                    "update approval_policy set enabled = %s where policy_id = %s",
                    (row["enabled"], row["policy_id"]),
                )

    binding = _ok(
        c.s.post(
            "/v1/channel-bindings",
            json={
                "actor": c.ada,
                "space_id": c.room,
                "provider": "teams",
                "external_channel_id": c.ch("C-leg"),
                "external_channel_name": "desk",
                "allowed_external_users": {"U_ADA": c.ada},
            },
        )
    )
    _ok(
        c.s.post(
            f"/v1/channel-bindings/{binding['binding_id']}/confirm-link",
            json={"actor": c.ada, "external_user_id": "U_ADA"},
        )
    )
    pol = _ok(
        c.s.post(
            "/v1/approval-policies",
            json={
                "actor": admin,
                "owner_tier": "platform",
                "name": f"strict_{c.tag}",
                "tool_pattern": "actions.email_send",
                "stages": [{"role": "requester"}],
            },
        )
    )
    apr2 = _approval(c, c.task(c.ada), key=f"legacy-{c.tag}")

    def post_cb(nonce_offset: int):
        raw = json.dumps(
            {
                "binding_id": binding["binding_id"],
                "external_user_id": "U_ADA",
                "action": "approval_decide",
                "approval_id": apr2,
                "allow": True,
            }
        )
        ts = str(int(time.time()) + nonce_offset)
        sig = sign_bridge_payload(binding["signing_secret"], ts, raw.encode("utf-8"))
        return c.s.post(
            "/v1/bridges/teams/callback",
            json={"binding_id": binding["binding_id"], "timestamp": ts, "signature": sig, "raw_body": raw},
        )

    try:
        with c.tx() as conn:
            conn.execute(
                "update notification_channel set enabled = false, allow_decisions = false where channel = 'teams'"
            )
        assert post_cb(0).status_code in (403, 409)
        with c.tx() as conn:
            conn.execute(
                "update notification_channel set enabled = true, allow_decisions = true where channel = 'teams'"
            )
        assert post_cb(1).status_code == 403
        _ok(
            c.s.put(
                f"/v1/approval-policies/{pol['policy_id']}/outside", json={"actor": admin, "allowed": True}
            )
        )
        with c.tx() as conn:
            conn.execute(
                "update notification_channel set enabled = false, allow_decisions = true where channel = 'teams'"
            )
        assert post_cb(2).status_code == 403
        with c.tx() as conn:
            conn.execute(
                "update notification_channel set enabled = true, allow_decisions = true where channel = 'teams'"
            )
        assert post_cb(3).status_code == 200
    finally:
        with c.tx() as conn:
            conn.execute(
                "update notification_channel set enabled = true, allow_decisions = false where channel = 'teams'"
            )
            conn.execute("delete from approval_policy where policy_id = %s", (pol["policy_id"],))


def test_chat_events_reject_foreign_workspace_before_recording_anything(c):
    """Events from a workspace/tenant other than the connected one are rejected before replay_guard or chat_conversation is touched."""
    ev_id = f"foreign-{c.tag}"
    conv_id = f"C_FOREIGN_{c.tag}"
    r = c.post(
        "/v1/chat/teams/events",
        {
            "event_id": ev_id,
            "type": "message",
            "workspace_id": "W_FOREIGN",
            "user_id": "U_OUTSIDER",
            "scope": "channel",
            "conversation_id": conv_id,
            "text": "hello",
        },
    )
    assert r.status_code == 403
    with c.tx() as conn:
        assert (
            conn.execute(
                "select 1 from replay_guard where scope = 'chat:teams' and key = %s", (ev_id,)
            ).fetchone()
            is None
        )
        assert (
            conn.execute("select 1 from chat_conversation where conversation_id = %s", (conv_id,)).fetchone()
            is None
        )


def test_chat_decide_hides_approval_status_and_existence_from_unauthorized_users(c):
    """An unauthorized linked user gets the exact same reply for pending, approved, and nonexistent approvals."""
    secret_room = c.make_room(f"SecretRoom {c.tag}", [c.ada])
    apr_done = _approval(c, c.task(c.ada, secret_room), key=f"done-{c.tag}")
    _ok(c.s.post(f"/v1/approvals/{apr_done}/decide", json={"principal_id": c.ada, "allow": True}))
    apr_pending = _approval(c, c.task(c.ada, secret_room), key=f"pend-{c.tag}")

    cy_u = c.link(c.cy)
    r_missing = c.event(cy_u, type="decide", approval_id="apr_does_not_exist", allow=True)
    r_done = c.event(cy_u, type="decide", approval_id=apr_done, allow=True)
    r_pending = c.event(cy_u, type="decide", approval_id=apr_pending, allow=True)

    assert r_done == r_missing, f"Leaked decided approval to unauthorized user: {r_done!r} != {r_missing!r}"
    assert r_pending == r_missing, (
        f"Leaked pending approval existence to unauthorized user: {r_pending!r} != {r_missing!r}"
    )
    assert "Approved by" not in r_done[0]["text"] and c.tag not in r_done[0]["text"]
