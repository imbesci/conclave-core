from __future__ import annotations

import json

from tests.identity.membership.helpers import WEBHOOK, _posts, _send_now


def test_rooms_post_only_to_addresses_the_installation_allows(apps, w, monkeypatch):
    from session_svc.teams.bridge.webhook_hosts import webhook_allowed

    fay = w.person("fay")
    room = w.room(fay)
    for bad in (
        "https://collector.example.com/hook",
        "https://hooks.slack.com.example.com/x",
        "https://xhooks.slack.com/x",
    ):
        w.bind(fay, room, 400, webhook_url=bad)
    assert webhook_allowed(WEBHOOK + "x") and webhook_allowed("https://acme.webhook.office.com/webhookb2/1")
    monkeypatch.setenv(
        "CONCLAVE_BRIDGE_WEBHOOK_HOSTS", "firm.webhook.office.com/webhookb2/T111/, *.acme.example"
    )
    assert webhook_allowed("https://firm.webhook.office.com/webhookb2/T111/B/x") and webhook_allowed(
        "https://chat.acme.example/x"
    )
    assert not webhook_allowed(WEBHOOK + "x") and not webhook_allowed("https://acme.example/x")
    assert not webhook_allowed("https://firm.webhook.office.com/webhookb2/T111/../T000/B/x")
    monkeypatch.setenv("CONCLAVE_BRIDGE_WEBHOOK_HOSTS", "")
    assert not webhook_allowed(WEBHOOK + "x")


def test_a_private_rooms_channel_learns_only_that_there_is_an_answer(apps, w, monkeypatch):
    from session_svc.app import db

    s, sent = apps["session"], _posts(monkeypatch)
    fay, eve = w.person("fay"), w.person("eve")
    room = w.room(fay, eve)
    b = w.bind(eve, room, webhook_url=WEBHOOK + "x", allowed_external_users={"U1": eve})
    t = w.task(room, fay)
    ap = w.ok(
        s.post(
            "/v1/approvals",
            json={
                "task_id": t["task_id"],
                "tool": "actions.email_send",
                "args_digest": "sha256:x",
                "summary": {"to": ["target@corp.example"], "subject": "Project Falcon", "body": "b"},
            },
        )
    )
    w.ok(s.post(f"/v1/tasks/{t['task_id']}/deliver", json={"body": {"text": "Covenant headroom is 0.3x"}}))
    rows = db.all("select * from channel_delivery where binding_id = %s", b["binding_id"])
    assert {r["kind"] for r in rows} >= {"approval_card", "agent_answer"} and ap
    cards = json.dumps([r["card_payload"] for r in rows])
    assert not any(x in cards for x in ("headroom", "Falcon", "target@corp"))
    answer = next(r for r in rows if r["kind"] == "agent_answer")
    assert _send_now(answer["delivery_id"])["status"] == "delivered"
    assert len(sent) == 1 and "headroom" not in sent[0][1]


def test_a_channel_post_is_tried_again_and_checked_again(apps, w, monkeypatch):
    from session_svc.app import db
    from session_svc.teams.bridge.outbound import WebhookGone

    monkeypatch.setenv("CONCLAVE_BRIDGE_WEBHOOK_HOSTS", "firm.webhook.office.com/webhookb2/T000/")
    s, base = apps["session"], w.group("base")
    _, adm, room = w.division_room(base)
    ann = w.person("ann", base)
    w.ok(s.post(f"/v1/spaces/{room}/members", json={"principal_id": ann, "added_by": ann}))
    b = w.bind(adm, room, webhook_url=WEBHOOK + "secret-part")

    def answer(text: str) -> dict:
        t = w.task(room, ann)
        w.ok(s.post(f"/v1/tasks/{t['task_id']}/deliver", json={"body": {"text": text}}))
        return db.one(
            "select * from channel_delivery where binding_id = %s order by created_at desc limit 1",
            b["binding_id"],
        )

    sent = _posts(monkeypatch, RuntimeError("the channel's webhook answered 503"))
    d = answer("The desk is flat")
    assert _send_now(d["delivery_id"])["status"] == "recorded"
    assert _send_now(d["delivery_id"])["status"] == "delivered"
    assert len(sent) == 2 and "The desk is flat" in sent[1][1]

    _posts(monkeypatch, WebhookGone("the channel's webhook answered 404"))
    assert _send_now(answer("Second")["delivery_id"])["status"] == "failed"

    sent = _posts(monkeypatch)
    d = answer("Third")
    w.ok(s.patch(f"/v1/channel-bindings/{b['binding_id']}", json={"actor": adm, "enabled": False}))
    assert _send_now(d["delivery_id"])["status"] == "blocked" and sent == []
    w.ok(s.patch(f"/v1/channel-bindings/{b['binding_id']}", json={"actor": adm, "enabled": True}))

    from session_svc.documents.artifacts import content_scan

    monkeypatch.setattr(
        content_scan, "latest_platform_config", lambda conn: {"export_deny_regex": "project\\s+falcon"}
    )
    d = answer("Update on Project Falcon")
    assert d["status"] == "blocked" and d["card_payload"] == {}


def test_a_signed_callback_speaks_for_the_holder_of_the_secret_only(apps, w):
    s, base = apps["session"], w.group("base")
    vic, mal = w.person("vic", base), w.person("mal", base)
    room = w.room(vic, mal)
    b = w.bind(mal, room, allowed_external_users={"U-MAL": mal, "U-VIC": vic})
    w.ok(
        s.post(
            f"/v1/channel-bindings/{b['binding_id']}/confirm-link",
            json={"actor": vic, "external_user_id": "U-VIC"},
        )
    )
    for action in ("message", "ask"):
        assert (
            w.callback(
                b, b["signing_secret"], external_user_id="U-VIC", action=action, text="I approve"
            ).status_code
            == 403
        )
        assert (
            w.callback(
                b, b["signing_secret"], external_user_id="U-MAL", action=action, text="Hello"
            ).status_code
            == 200
        )
    assert (
        s.post(f"/v1/channel-bindings/{b['binding_id']}/rotate-secret", json={"actor": vic}).status_code
        == 403
    )
    w.ok(s.post(f"/v1/channel-bindings/{b['binding_id']}/rotate-secret", json={"actor": mal}))

    _, adm, desk = w.division_room(base)
    boss = w.person("boss", base)
    w.role(boss, "platform_admin")
    w.ok(s.post(f"/v1/spaces/{desk}/members", json={"principal_id": vic, "added_by": vic}))
    b = w.bind(boss, desk, allowed_external_users={"U-VIC": vic})
    w.ok(
        s.post(
            f"/v1/channel-bindings/{b['binding_id']}/confirm-link",
            json={"actor": vic, "external_user_id": "U-VIC"},
        )
    )
    assert (
        w.callback(b, b["signing_secret"], external_user_id="U-VIC", action="message", text="Hi").status_code
        == 200
    )
    new = w.ok(s.post(f"/v1/channel-bindings/{b['binding_id']}/rotate-secret", json={"actor": adm}))[
        "signing_secret"
    ]
    assert w.callback(b, new, external_user_id="U-VIC", action="message", text="Hi").status_code == 403
