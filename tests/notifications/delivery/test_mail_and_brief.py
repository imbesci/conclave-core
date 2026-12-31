from __future__ import annotations

from datetime import UTC, datetime, timedelta
from zoneinfo import ZoneInfo

from tests.conftest import ok
from tests.notifications.delivery.helpers import _alert, _approval, _brief_due, _due


def _mail(w, mailbox) -> list:
    from session_svc.notifications.delivery.sending import wait_for_sends

    mailbox.clear()
    w.settle()
    w.job("notification-fanout")
    _due(w)
    w.job("notification-send")
    wait_for_sends()
    return list(mailbox)


def test_email_has_both_parts_working_links_and_one_click_unsubscribe(w, mailbox):
    w.prefs(w.ben, channels={"mentions": {"email": True}})
    mid = w.say(w.ada, f"@{w.ben} <b>secret</b> words")
    [m] = _mail(w, mailbox)
    text, html = (p.get_content() for p in m.iter_parts())
    link = f"https://conclave.firm.example/spaces/{w.room}/messages/{mid}"
    assert m["To"] == f"{w.ben}@firm.example" and link in text and link in html
    assert "secret" not in m.as_string() and "http" in m["List-Unsubscribe"]
    assert m["List-Unsubscribe-Post"] == "List-Unsubscribe=One-Click"
    token = m["List-Unsubscribe"].strip("<>").split("t=")[1]
    assert ok(w.s.post("/v1/notifications/unsubscribe", json={"token": token})) == {"what": "email"}
    w.say(w.ada, f"@{w.ben} again")
    assert _mail(w, mailbox) == []
    assert w.s.post("/v1/notifications/unsubscribe", json={"token": "x" * 43}).status_code == 404


def test_mail_goes_only_to_the_firms_own_domain(monkeypatch):
    from session_svc.notifications.mailer import address_of

    monkeypatch.setenv("CONCLAVE_EMAIL_DOMAIN", "firm.example")
    assert address_of({"principal_id": "ben", "upn": None}) == "ben@firm.example"
    assert address_of({"principal_id": "x1", "upn": "ben.o@firm.example"}) == "ben.o@firm.example"
    assert address_of({"principal_id": "ben@evil.example", "upn": "ben@evil.example"}) is None
    assert address_of({"principal_id": "a b, c", "upn": None}) is None


def _brief(w, who: str) -> dict[str, list[str]]:
    w.settle()
    b = ok(w.s.get("/v1/morning-brief", params={"principal_id": who}))
    return {s["id"]: [x["text"] for x in s["lines"]] for s in b["sections"]}


def test_the_brief_shows_only_what_the_person_can_open_now(w):
    apr = _approval(w, w.task(w.ben))
    w.say(w.ada, f"@{w.ben} see this")
    _alert(w, w.ben, title="Headroom fell", space_id=w.room, link="/monitors/m1")
    t = w.task(w.ben)
    ok(
        w.s.post(
            f"/v1/spaces/{w.room}/messages",
            json={"author": w.ben, "kind": "task", "body": {"prompt": "Summarise Q4"}, "task_id": t},
        )
    )
    ok(w.s.post(f"/v1/tasks/{t}/deliver", json={"body": {"text": "Done"}}))
    assert _brief(w, w.ben) == {
        "waiting": ["Approve or decline: send an email in Q4 review"],
        "alerts": ["Headroom fell"],
        "mentions": [f"Ada {w.tag} mentioned you in Q4 review"],
        "finished": ["An answer is ready in Q4 review: “Summarise Q4”"],
    }
    full = ok(w.s.get("/v1/morning-brief", params={"principal_id": w.ben}))
    assert full["sections"][0]["lines"][0]["link"] == f"/inbox/{apr}"
    assert full["headline"] == "1 approval waiting, 1 alert, 1 unread mention and 1 piece of finished work."
    assert full["sections"][3]["lines"][0]["safe"] == "An answer is ready in Q4 review"
    assert _brief(w, w.cy) == {}
    ok(w.s.delete(f"/v1/spaces/{w.room}/members/{w.ben}"))
    assert "Q4 review" not in str(_brief(w, w.ben))


def test_the_brief_lists_schedules_and_monitors(w):
    from conclave_policy import viewer_permitted
    from session_svc.automation.cron import cron_times
    from session_svc.notifications.morning_brief.sections import _SECTIONS, Reader

    ny = ZoneInfo("America/New_York")
    day = datetime(2026, 3, 9, 0, 0, tzinfo=ny)
    assert [t.strftime("%H:%M") for t in cron_times("30 8,16 * * 1-5", ny, day, day + timedelta(days=1))] == [
        "08:30",
        "16:30",
    ]
    assert cron_times("0 9 * * 0", ny, day, day + timedelta(days=1)) == []
    assert len(cron_times("0 9 9 * 0", ny, day, day + timedelta(days=1))) == 1
    now = datetime.now(UTC).replace(hour=10, minute=0)
    with w.tx() as conn:
        conn.execute(
            "create temp table monitor (monitor_id text, space_id text, epoch int, label_ids int[], name text, state text, next_check_at timestamptz) on commit drop"
        )
        for i, state, labels, epoch in [
            ("m1", "attention", [], 9),
            ("m2", "watching", [], 9),
            ("m3", "attention", [w.deal], 9),
            ("m4", "attention", [], 0),
        ]:
            conn.execute(
                "insert into monitor values (%s, %s, %s, %s, %s, %s, %s)",
                (i, w.room, epoch, labels, f"Mon {i}", state, now + timedelta(hours=2)),
            )
        r = Reader(w.ben, viewer_permitted(conn, w.ben), now, now - timedelta(days=1), ZoneInfo("UTC"))
        assert [x.link for x in _SECTIONS["monitors"][2](conn, r)] == ["/monitors/m1"]
        assert [x.text for x in _SECTIONS["today"][2](conn, r)] == ["12:00 Monitor: Mon m2"]


def test_the_brief_is_sent_once_a_day_and_not_when_it_is_far_too_late(w, mailbox):
    w.prefs(
        w.ben,
        brief_enabled=True,
        brief_days=[1, 2, 3, 4, 5, 6, 7],
        time_zone="UTC",
        brief_channels=["email"],
        brief_when_empty="none",
    )
    _brief_due(w, w.ben)
    w.job("morning-brief")
    assert _mail(w, mailbox) == [] and w.news(w.ben) == []
    w.sql("update user_preference set brief_last_for_date = null where principal_id = %s", w.ben)
    w.say(w.ada, f"@{w.ben} see this")
    _brief_due(w, w.ben, datetime.now(UTC) - timedelta(hours=6))
    w.job("morning-brief")
    assert _mail(w, mailbox) == []
    _brief_due(w, w.ben)
    w.job("morning-brief")
    [m] = _mail(w, mailbox)
    text = m.get_body(("plain",)).get_content()
    assert m["Subject"] == "Your morning brief: 1 unread mention." and "see this" not in m.as_string()
    assert f"Ada {w.tag} mentioned you in Q4 review" in text and "Stop the morning brief" in text
    _brief_due(w, w.ben)
    w.job("morning-brief")
    assert _mail(w, mailbox) == [] and [n["kind"] for n in w.news(w.ben) if n["kind"] == "brief"] == ["brief"]
    ok(
        w.s.post(
            "/v1/notifications/unsubscribe", json={"token": m["List-Unsubscribe"].strip("<>").split("t=")[1]}
        )
    )
    assert ok(w.s.get("/v1/notification-settings", params={"principal_id": w.ben}))["brief_channels"] == []


def test_a_brief_once_sent_to_slack_can_still_be_changed(w):
    """Slack was removed; a choice of it that was saved before is left out, so that the page can save what it is given."""
    w.prefs(w.ben, brief_channels=["email"])
    w.sql("update user_preference set brief_channels = '{slack,email}' where principal_id = %s", w.ben)
    got = ok(w.s.get("/v1/notification-settings", params={"principal_id": w.ben}))["brief_channels"]
    assert got == ["email"]
    w.prefs(w.ben, brief_channels=got)


def test_the_stop_switch_holds_everything_that_leaves_the_app(w, push):
    ok(push.subscribe(w.ben))
    _alert(w, w.ben)
    w.sql("insert into platform_config (actions_frozen, changed_by, reason) values (true, 'test', 'freeze')")
    try:
        assert push.go() == []
    finally:
        w.sql(
            "insert into platform_config (actions_frozen, changed_by, reason) values (false, 'test', 'unfreeze')"
        )
    assert len(push.go()) == 1
