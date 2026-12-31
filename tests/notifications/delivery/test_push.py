from __future__ import annotations

from datetime import UTC, datetime, timedelta

from tests.conftest import ok
from tests.notifications.delivery.helpers import _alert, _due


def test_push_is_encrypted_sent_once_and_carries_no_content(w, push):
    assert ok(push.subscribe(w.ben))
    _alert(w, w.ben, space_id=w.room)
    [shown] = push.go()
    assert shown == {
        "title": "Headroom fell",
        "body": "",
        "link": "/notifications",
        "tag": shown["tag"],
        "urgent": True,
    }
    head = push.seen[0][1]
    assert (
        head["Authorization"].startswith("vapid t=")
        and head["Content-Encoding"] == "aes128gcm"
        and head["Urgency"] == "high"
    )
    assert push.go() == []

    from session_svc.notifications.delivery.claiming import claim

    for i in range(3):
        _alert(w, w.ben, title=f"a{i}")
    w.job("notification-fanout")
    with w.tx() as one, w.tx() as two:
        a, b = claim(one, ["push"], 2), claim(two, ["push"], 10)
        assert (
            len(a) == 2 and len(b) == 1 and not {x["delivery_id"] for x in a} & {x["delivery_id"] for x in b}
        )


def test_push_retries_with_back_off_and_forgets_dead_browsers(w, push):
    ok(push.subscribe(w.ben))
    push.answers.append(503)
    _alert(w, w.ben)
    push.go()
    d = w.sql("select * from notification_delivery where principal_id = %s", w.ben)[0]
    assert (
        d["status"] == "queued"
        and d["error"] == "push service answered 503"
        and d["next_attempt_at"] > datetime.now(UTC)
    )
    assert push.go() == []
    _due(w)
    push.answers.append(410)
    push.go()
    assert w.sql("select 1 from push_subscription where principal_id = %s", w.ben) == []
    assert (
        ok(w.s.get("/v1/notification-settings", params={"principal_id": w.ben}))["channels"][0]["reachable"]
        is False
    )


def test_a_sender_that_died_is_taken_over_and_its_late_answer_ignored(w, push):
    from session_svc.notifications.delivery.claiming import claim
    from session_svc.notifications.delivery.results import record_result

    ok(push.subscribe(w.ben))
    _alert(w, w.ben)
    w.job("notification-fanout")
    with w.tx() as conn:
        [first] = claim(conn, ["push"], 5)
    with w.tx() as conn:
        assert claim(conn, ["push"], 5) == []
        conn.execute(
            "update notification_delivery set lease_until = now() - interval '1 second' where delivery_id = %s",
            (first["delivery_id"],),
        )
    with w.tx() as conn:
        [again] = claim(conn, ["push"], 5)
        assert again["delivery_id"] == first["delivery_id"] and again["attempt"] == 2
        assert record_result(conn, first["delivery_id"], first["attempt"], ok=False, error="late") is None
        assert record_result(conn, again["delivery_id"], again["attempt"], ok=True) == "sent"


def test_access_is_checked_again_right_before_sending(w, push):
    ok(push.subscribe(w.ben))
    w.prefs(w.ben, channels={"mentions": {"push": True}})
    w.say(w.ada, f"@{w.ben} secret words")
    w.settle()
    w.job("notification-fanout")
    ok(w.s.delete(f"/v1/spaces/{w.room}/members/{w.ben}"))
    assert push.go() == []
    assert (
        w.sql("select error from notification_delivery where principal_id = %s", w.ben)[0]["error"]
        == "no access"
    )
    room = w.make_room("Other", [w.ada, w.ben])
    w.say(w.ada, f"@{w.ben} hello", room=room)
    w.settle()
    w.job("notification-fanout")
    w.read(w.ben, room=room)
    assert push.go() == []


def test_bodies_leave_only_when_the_firm_allows_and_nothing_is_restricted(w, push):
    admin = w.f.principal("adm", "Admin")
    w.f.role(admin, "platform_admin")
    assert (
        w.s.patch("/v1/notification-channels/push", json={"actor": w.ben, "allow_body": True}).status_code
        == 403
    )
    ok(push.subscribe(w.dee))
    w.sql(
        "insert into space_member (space_id, principal_id, joined_epoch) values (%s, %s, 1) on conflict do nothing",
        w.desk,
        w.dee,
    )
    private = w.make_room("Private", [w.ada, w.dee])
    try:
        out = ok(
            w.s.patch(
                "/v1/notification-channels/push",
                json={"actor": admin, "allow_body": True, "allow_decisions": True},
            )
        )
        ch = next(c for c in out["channels"] if c["channel"] == "push")
        assert ch["allow_body"] and not ch["allow_decisions"] and ch["state"] == "ready"
        for name, kw in {
            "desk": {"space_id": w.desk},
            "private": {"space_id": private},
            "deal": {"space_id": w.desk, "label_ids": [w.deal]},
        }.items():
            _alert(w, w.dee, title=name, **kw)
        assert {m["title"]: m["body"] for m in push.go()} == {
            "desk": "From 12.4% to 9.1%",
            "private": "",
            "deal": "",
        }
        ok(w.s.patch("/v1/notification-channels/push", json={"actor": admin, "enabled": False}))
        assert ok(w.s.get("/v1/notification-settings", params={"principal_id": w.dee}))["channels"] == []
        _alert(w, w.dee, title="late")
        assert push.go() == [] and push.subscribe(w.dee).status_code == 409
    finally:
        ok(
            w.s.patch(
                "/v1/notification-channels/push", json={"actor": admin, "enabled": True, "allow_body": False}
            )
        )


def test_quiet_hours_hold_back_and_then_gather(w, push):
    ok(push.subscribe(w.ben))
    now = datetime.now(UTC)
    window = {
        "quiet_enabled": True,
        "quiet_start": f"{now - timedelta(hours=1):%H:%M}",
        "quiet_end": f"{now + timedelta(hours=1):%H:%M}",
        "time_zone": "UTC",
    }
    w.prefs(w.ben, channels={"other": {"push": True}}, **window)
    from session_svc.notifications.notify import notify

    with w.tx() as conn:
        for i in range(5):
            notify(conn, [w.ben], kind="misc", title=f"thing {i}")
    _alert(w, w.ben, title="urgent, but not chosen")
    assert push.go() == []
    w.prefs(w.ben, urgent_in_quiet=True)
    _alert(w, w.ben, title="urgent")
    assert [m["title"] for m in push.go()] == ["urgent"]
    _due(w)
    assert sorted(m["title"] for m in push.go()) == ["5 new notifications", "urgent, but not chosen"]


def test_push_addresses_are_limited_to_real_push_services():
    from session_svc.notifications.webpush import endpoint_ok

    assert endpoint_ok("https://fcm.googleapis.com/fcm/send/abc") and endpoint_ok(
        "https://web.push.apple.com/abc"
    )
    for bad in (
        "https://169.254.169.254/latest",
        "http://fcm.googleapis.com/x",
        "https://fcm.googleapis.com.evil.example/x",
        "https://user@fcm.googleapis.com/x",
        "https://fcm.googleapis.com:8443/x",
        "https://localhost/x",
        "nonsense",
    ):
        assert not endpoint_ok(bad), bad


def test_encryption_matches_the_published_example():
    """RFC 8291, appendix A."""
    from cryptography.hazmat.primitives.asymmetric import ec
    from session_svc.notifications.webpush import _unb64, encrypt

    key = ec.derive_private_key(
        int.from_bytes(_unb64("yfWPiYE-n46HLnH0KqZOF1fJJU3MYrct3AELtAQ-oRw"), "big"), ec.SECP256R1()
    )
    out = encrypt(
        b"When I grow up, I want to be a watermelon",
        "BCVxsr7N_eNgVRqvHtD0zTZsEc6-VV-JvLexhqUzORcxaOzi6-AYWXvTBHm4bjyPjs7Vd8pZGH6SRpkNtoIAiw4",
        "BTBZMqHH6r4Tts7J_aSIgg",
        salt=_unb64("DGv6ra1nlYgDCS1FRnbzlw"),
        key=key,
    )
    assert out == _unb64(
        "DGv6ra1nlYgDCS1FRnbzlwAAEABBBP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27mlmlMoZIIgDll6e3vCYLocInmYWAmS6TlzAC8wEqKK6PBru3jl7A_yl95b"
        "Qpu6cVPTpK4Mqgkf1CXztLVBSt2Ks3oZwbuwXPXLWyouBWLVWGNWQexSgSxsj_Qulcy4a-fN"
    )
