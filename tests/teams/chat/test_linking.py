from __future__ import annotations

import json

from tests.notifications.delivery.helpers import _ok
from tests.teams.chat.helpers import ADAPTER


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
