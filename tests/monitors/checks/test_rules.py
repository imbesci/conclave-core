from __future__ import annotations

from datetime import UTC, datetime
from decimal import Decimal

import pytest
from session_svc.monitors.rules.conditions import clean_condition, describe
from session_svc.monitors.rules.evaluating import evaluate, headline
from session_svc.monitors.rules.units import ValueProblem, parse_date
from session_svc.monitors.rules.values import parse_value, show


@pytest.mark.parametrize(
    ("text", "unit", "kind", "value", "shown"),
    [
        ("9.1%", "", "percent", "9.1", "9.1%"),
        ("50 bps", "", "percent", "0.5", "0.5%"),
        ("250 bp", "", "percent", "2.5", "2.5%"),
        ("9.1", "%", "percent", "9.1", "9.1%"),
        ("4.10x", "", "multiple", "4.10", "4.1x"),
        ("$250m", "", "amount", "250000000", "$250m"),
        ("344", "$M", "amount", "344000000", "$344m"),
        ("$344M", "$M", "amount", "344000000", "$344m"),
        ("182000000", "", "number", "182000000", "182m"),
        ("EUR 1.2bn", "", "amount", "1200000000", "€1.2bn"),
        ("(12.5)", "$m", "amount", "-12500000", "-$12.5m"),
        ("30 September 2026", "", "date", "739889", "30 Sep 2026"),
        ("Q3 2026", "", "date", "739889", "30 Sep 2026"),
    ],
)
def test_values_are_read_with_their_units(text, unit, kind, value, shown):
    v = parse_value(text, unit)
    assert (v.kind, v.value, show(v)) == (kind, Decimal(value), shown)


def test_words_stay_text_and_ratings_have_an_order():
    assert parse_value("Stable").kind == "text"
    assert parse_value("stable since 2024").kind == "text"
    assert parse_value("BB-").value < parse_value("BB").value < parse_value("Baa3").value
    assert parse_date("31 February 2026") is None
    with pytest.raises(ValueProblem):
        parse_value("9.1%", "USD")


def _run(cond, values):
    """Feed values one after another; return the sentences told."""
    cond, state, last, told = clean_condition(cond), {}, None, []
    first = parse_value(values[0])
    for text in values:
        now = parse_value(text)
        v = evaluate(cond, now, last=last, baseline=first, state=state)
        if v.fire:
            told.append(headline("Headroom", cond, now, v))
        state, last = v.state, now
    return told


def test_a_limit_is_told_once_and_rearms_only_after_clearly_going_back():
    assert _run(
        {"type": "below", "limit": "10%"}, ["12.4%", "9.1%", "8.8%", "10.1%", "9.9%", "10.5%", "9.5%"]
    ) == [
        "Headroom fell from 12.4% to 9.1% (limit 10%)",
        "Headroom fell from 10.5% to 9.5% (limit 10%)",
    ]
    assert _run({"type": "below", "limit": "10%"}, ["9.1%"]) == ["Headroom is 9.1%, below the 10% limit"]
    assert _run({"type": "below", "limit": "10%"}, ["10%", "10.0%"]) == []
    assert _run(
        {"type": "above", "limit": "4.5x", "margin": "0.5x"}, ["4.6x", "4.2x", "4.7x", "3.9x", "4.6x"]
    ) == [
        "Headroom is 4.6x, above the 4.5x limit",
        "Headroom rose from 3.9x to 4.6x (limit 4.5x)",
    ]


def test_crossing_works_both_ways_without_flapping():
    assert _run({"type": "crosses", "limit": "10%"}, ["12%", "9%", "10.05%", "9%", "11%"]) == [
        "Headroom fell from 12% to 9% (limit 10%)",
        "Headroom rose from 9% to 11% (limit 10%)",
    ]


def test_changes_ignore_rounding_and_respect_direction():
    assert _run({"type": "any_change"}, ["4.08x", "4.1x", "4.1x", "4.2x"]) == [
        "Headroom rose from 4.1x to 4.2x"
    ]
    assert _run({"type": "change", "by": "5%", "relative": True}, ["$100m", "$104m", "$110m"]) == [
        "Headroom rose from $104m to $110m"
    ]
    assert _run({"type": "change", "by": "1%", "direction": "down"}, ["12%", "14%", "12.5%"]) == [
        "Headroom fell from 14% to 12.5%"
    ]
    assert _run(
        {"type": "change", "by": "2%", "since": "baseline"}, ["12%", "11.2%", "10.4%", "9.8%", "9.5%"]
    ) == ["Headroom fell from 12% to 9.8% since the start"]
    assert _run({"type": "becomes", "value": "BB-"}, ["BB", "BB-", "BB-"]) == [
        "Headroom was downgraded from BB to BB-"
    ]
    assert _run({"type": "below", "limit": "BB"}, ["BB+", "BB", "B+"]) == [
        "Headroom was downgraded from BB to B+ (limit BB)"
    ]


def test_unlike_values_are_refused_not_compared():
    for limit, value in (
        ("10%", "$9m"),
        ("$10m", "€9m"),
        ("$10m", "C$9m"),
        ("US$10m", "A$9m"),
        ("C$10m", "HK$9m"),
        ("250", "$182m"),
        ("10%", "Stable"),
    ):
        with pytest.raises(ValueProblem):
            evaluate(clean_condition({"type": "below", "limit": limit}), parse_value(value))
    for text, unit in (("C$250m", "$m"), ("US$250m", "C$m")):
        with pytest.raises(ValueProblem):
            parse_value(text, unit)
    assert parse_value("C$250m", "C$m").currency == "CAD"
    assert evaluate(clean_condition({"type": "below", "limit": "10"}), parse_value("9.1%")).fire


def test_monitor_parses_covenant_ratios_and_qualified_figures():
    from session_svc.monitors.rules.comparing import differs

    forms = [parse_value(s) for s in ("6.50 to 1.00", "6.50:1.00", "6.50 : 1.0", "6.50x")]
    for v in forms:
        assert (v.kind, v.value, show(v)) == ("multiple", Decimal("6.50"), "6.5x") and not differs(
            v, forms[-1]
        )
    for text, kind, val in (
        ("4.5:1", "multiple", "4.5"),
        ("5.25 : 1.0", "multiple", "5.25"),
        ("~10%", "percent", "10"),
        (">=4.5x", "multiple", "4.5"),
        ("<= 6.50 to 1.00", "multiple", "6.50"),
        ("4.5x (pro forma)", "multiple", "4.5"),
    ):
        v = parse_value(text)
        assert (v.kind, v.value) == (kind, Decimal(val))
    assert parse_value("~$250m (est.)").kind == "amount" and parse_value("~$250m (est.)").currency == "USD"
    for s in ("10 to 12", "5:30 pm", "1:1 meeting", "2024 to 2025"):
        assert parse_value(s).kind == "text", f"expected text for {s!r}, got {parse_value(s)}"
    assert describe(clean_condition({"type": "change", "by": "5%", "relative": True}), "Exposure") == (
        "Exposure changes by 5% of its value or more since the last check"
    )
    with pytest.raises(ValueProblem):
        clean_condition({"type": "below", "limit": "soon"})


def test_next_check_follows_the_local_clock():
    from session_svc.monitors.schedule import (
        ScheduleIn,
        clean_schedule,
        describe_schedule,
        next_check,
        next_fire,
    )

    weekday = clean_schedule(ScheduleIn(every="weekday", time="8:00", timezone="America/New_York"))
    assert describe_schedule(weekday) == "Every weekday at 8:00"
    assert next_check(weekday, datetime(2026, 12, 25, 14, 0, tzinfo=UTC)) == datetime(
        2026, 12, 28, 13, 0, tzinfo=UTC
    )
    assert next_fire("30 2 * * *", "America/New_York", datetime(2027, 3, 14, 5, tzinfo=UTC)).hour == 7
    assert next_fire("30 1 * * *", "America/New_York", datetime(2026, 11, 1, 5, 45, tzinfo=UTC)).day == 2
