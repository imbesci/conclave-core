from __future__ import annotations

from datetime import UTC, datetime, timedelta

import psycopg
import pytest

from tests.conftest import ok


def test_briefs_start_one_person_at_a_time_and_cover_everything_since_the_one_before(w, monkeypatch):
    from session_svc.notifications.morning_brief import building, sending

    woken: list[str] = []
    monkeypatch.setattr(sending, "wake_job", woken.append)
    people = [w.ann, w.bob]
    for who in people:
        ok(
            w.s.put(
                "/v1/notification-settings",
                json={
                    "principal_id": who,
                    "brief_enabled": True,
                    "brief_days": [1, 2, 3, 4, 5, 6, 7],
                    "time_zone": "UTC",
                    "brief_when_empty": "short",
                },
            )
        )
    ok(w.s.patch(f"/v1/principals/{w.ann}/preferences", json={"theme": "dark"}))
    ok(w.s.put("/v1/notification-settings", json={"principal_id": w.ann, "quiet_enabled": True}))
    assert ok(w.s.get(f"/v1/principals/{w.ann}/preferences"))["theme"] == "dark"
    ok(w.s.patch(f"/v1/principals/{w.ann}/preferences", json={"density": "compact"}))
    settings = ok(w.s.get("/v1/notification-settings", params={"principal_id": w.ann}))
    assert settings["quiet_enabled"] and settings["brief_enabled"] and settings["time_zone"] == "UTC"

    def due() -> int:
        return w.one(
            "select count(*)::int as n from user_preference where brief_enabled and next_brief_at <= now()"
        )["n"]

    while due():
        w.job("morning-brief")
    w.sql(
        "update user_preference set next_brief_at = now() - interval '1 minute' where principal_id = any(%s)",
        people,
    )
    woken.clear()
    assert w.job("morning-brief") == 1 and due() == 1 and woken == ["morning-brief"], (
        "one, and straight on to the next"
    )
    assert w.job("morning-brief") == 1 and due() == 0 and woken == ["morning-brief"]
    assert w.job("morning-brief") == 0
    for who in people:
        sent = w.sql("select kind from notification where principal_id = %s and kind = 'brief'", who)
        assert len(sent) == 1
    w.sql(
        "update user_preference set next_brief_at = now() - interval '1 minute' where principal_id = %s",
        w.ann,
    )
    assert (
        w.job("morning-brief") == 0
        and len(w.sql("select 1 from notification where principal_id = %s and kind = 'brief'", w.ann)) == 1
    )

    now = datetime.now(UTC)
    with w.f.tx() as conn:

        def since(last: timedelta, prev: timedelta | None) -> datetime:
            conn.execute(
                "update user_preference set brief_last_sent_at = %s, brief_prev_sent_at = %s where principal_id = %s",
                (now - last, now - prev if prev else None, w.ann),
            )
            return building.build_brief(conn, w.ann, now=now)["since"]

        assert since(timedelta(minutes=5), timedelta(days=3)) == now - timedelta(days=3), (
            "Monday's covers the weekend"
        )
        assert since(timedelta(hours=20), timedelta(days=3)) == now - timedelta(hours=20)
        assert since(timedelta(minutes=5), timedelta(days=9)) == now - timedelta(days=1), "none lately: a day"
        assert since(timedelta(minutes=5), None) == now - timedelta(days=1)
        conn.rollback()
    for who in people:
        ok(w.s.put("/v1/notification-settings", json={"principal_id": who, "brief_enabled": False}))


def test_a_briefs_deliveries_hang_on_its_notification(w, monkeypatch):
    from session_svc.notifications.delivery import claiming, queueing
    from session_svc.notifications.notify import notify_one

    usable = {
        ch: {"usable": ch == "email", "enabled": True, "allow_body": False}
        for ch in ("push", "email", "teams")
    }
    monkeypatch.setattr(claiming, "firm_channels", lambda conn: usable)
    monkeypatch.setattr(queueing, "firm_channels", lambda conn: usable)
    monkeypatch.setattr(
        claiming, "reachable", lambda conn, pid: {"push": False, "email": True, "teams": False}
    )
    monkeypatch.setattr(
        queueing, "reachable", lambda conn, pid: {"push": False, "email": True, "teams": False}
    )
    with w.f.tx() as conn:
        first = notify_one(conn, w.ann, kind="brief", title="Your morning brief", dedupe_key=f"brief:{w.tag}")
        assert (
            first
            and notify_one(conn, w.ann, kind="brief", title="Again", dedupe_key=f"brief:{w.tag}") == first
        )
        assert notify_one(conn, f"nobody_{w.tag}", kind="brief", title="x") is None
        queueing.queue_brief(conn, first, w.ann, ["email", "teams", "slack"])
        queueing.queue_brief(conn, first, w.ann, ["email"])
    rows = w.sql(
        "select kind, channel, principal_id from notification_delivery where notification_id = %s", first
    )
    assert rows == [{"kind": "brief", "channel": "email", "principal_id": w.ann}]
    w.sql("update notification_delivery set status = 'skipped' where notification_id = %s", first)


def test_an_answers_wake_is_never_dropped_for_its_age(w):
    old = datetime.now(UTC) - timedelta(days=30)
    for kind in ("approval", "question"):
        w.sql(
            "insert into run_wake (kind, ref_id, created_at) values (%s, %s, %s)", kind, f"old_{w.tag}", old
        )
    w.job("notification-prune")
    assert [r["kind"] for r in w.sql("select kind from run_wake where ref_id = %s", f"old_{w.tag}")] == [
        "question"
    ]
    w.sql("delete from run_wake where ref_id = %s", f"old_{w.tag}")
    with pytest.raises(psycopg.errors.CheckViolation):
        w.sql("insert into run_wake (kind, ref_id) values ('monitor', 'x')")
