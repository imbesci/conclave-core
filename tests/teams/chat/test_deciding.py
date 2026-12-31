from __future__ import annotations

import json

from tests.notifications.delivery.helpers import _approval, _ok
from tests.teams.chat.helpers import _claim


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
