from __future__ import annotations

from datetime import UTC, datetime, time
from zoneinfo import ZoneInfo

from tests.conftest import ok


def test_quiet_hours_cross_midnight_and_follow_the_persons_clock():
    from session_svc.notifications.preferences import quiet_until

    pref = {
        "quiet_enabled": True,
        "quiet_start": time(19),
        "quiet_end": time(7),
        "time_zone": "America/New_York",
    }
    ny = ZoneInfo("America/New_York")
    assert quiet_until(pref, datetime(2026, 1, 5, 22, tzinfo=ny)) == datetime(2026, 1, 6, 7, tzinfo=ny)
    assert quiet_until(pref, datetime(2026, 1, 6, 3, tzinfo=ny)) == datetime(2026, 1, 6, 7, tzinfo=ny)
    assert quiet_until(pref, datetime(2026, 1, 6, 12, tzinfo=ny)) is None
    end = quiet_until(pref, datetime(2026, 3, 7, 23, tzinfo=ny))
    assert end.astimezone(ny).strftime("%d %H:%M") == "08 07:00" and end == datetime(
        2026, 3, 8, 11, tzinfo=UTC
    )


def test_the_brief_keeps_its_wall_clock_time_across_clock_changes():
    from session_svc.notifications.preferences import next_brief

    ny = ZoneInfo("America/New_York")
    pref = {
        "brief_enabled": True,
        "brief_days": [1, 2, 3, 4, 5],
        "brief_time": time(8),
        "time_zone": "America/New_York",
    }
    assert next_brief(pref, datetime(2026, 3, 6, 8, 1, tzinfo=ny)) == datetime(2026, 3, 9, 12, tzinfo=UTC)
    every = {**pref, "brief_days": [7], "brief_time": time(2, 30)}
    assert (
        next_brief(every, datetime(2026, 3, 7, 12, tzinfo=ny)).astimezone(ny).strftime("%d %H:%M")
        == "08 03:30"
    )
    first = next_brief({**every, "brief_time": time(1, 30)}, datetime(2026, 10, 31, 12, tzinfo=ny))
    assert first == datetime(2026, 11, 1, 5, 30, tzinfo=UTC)
    assert (
        next_brief({**every, "brief_time": time(1, 30)}, first).astimezone(ny).date().isoformat()
        == "2026-11-08"
    )


def test_settings_are_validated_merged_and_the_time_zone_is_offered_once(w):
    got = ok(w.s.get("/v1/notification-settings", params={"principal_id": w.ben}))
    assert got["channels"] == [] and got["push_key"] is None and not got["brief_enabled"]
    on = {c["id"]: c["channels"] for c in got["categories"]}
    assert on["approvals"]["push"] and on["alerts"]["push"] and not on["mentions"]["push"]
    w.prefs(w.ben, time_zone="Europe/London", only_if_unset=True)
    assert w.prefs(w.ben, time_zone="Asia/Tokyo", only_if_unset=True)["time_zone"] == "Europe/London"
    w.prefs(w.ben, channels={"mentions": {"email": True}})
    both = {
        c["id"]: c["channels"] for c in w.prefs(w.ben, channels={"mentions": {"push": True}})["categories"]
    }
    assert both["mentions"]["email"] and both["mentions"]["push"]
    for bad in (
        {"time_zone": "Mars/Base"},
        {"brief_time": "8am"},
        {"brief_days": [8]},
        {"channels": {"nope": {"push": True}}},
        {"brief_enabled": True, "brief_days": []},
    ):
        assert w.s.put("/v1/notification-settings", json={"principal_id": w.ben, **bad}).status_code in (
            400,
            422,
        ), bad
    assert w.s.get("/v1/notification-settings", params={"principal_id": "nobody"}).status_code == 404
