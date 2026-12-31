"""Monitors that read a ratio, share or % change, which the warehouse writes as 0.95 for 95%."""

from __future__ import annotations

import json

import pytest
from session_svc.monitors.rules.conditions import clean_condition
from session_svc.monitors.rules.evaluating import evaluate
from session_svc.monitors.rules.units import ValueProblem
from session_svc.monitors.rules.values import parse_value

from tests.conftest import ok
from tests.monitors.checks.conftest import _quiet_queue, tx, w
from tests.monitors.checks.helpers import _act, _claim, _create, _finish, _get, _reading, _reads, _room, _told

OLD_SQL = """with base as (select 1), grouped as (
      select body->>'issuer' as "issuer", sum((case jsonb_typeof(body->'exposure') when 'number' then 1 end)) as "exp", sum(x) as "lim", count(*) as "n", count(*)::int as row_count
      from base group by 1),
    enriched as (
      select *, ("exp"::numeric / nullif("lim"::numeric, 0)) as "util", (("exp"::numeric / nullif("lim"::numeric, 0)) * %(rm_1)s) as "util_pct", ("exp"::numeric / nullif("n"::numeric, 0)) as "avg_size", ("exp"::numeric / nullif(sum("exp"::numeric) over (), 0)) as "exp_share"
      from grouped) select * from enriched"""
MARKS = {"util": "ratio", "exp_share": "fraction", "exp_pct_change": "fraction", "util_pct": "percent"}
LABELS = {"exp_pct_change": "Exp % change"}


def _query(values, *, marked=True, sql=OLD_SQL):
    cols = [
        {
            "key": k,
            "label": LABELS.get(k, k.replace("_", " ").capitalize()),
            **({"unit": MARKS[k]} if marked and k in MARKS else {}),
        }
        for k in ("issuer", *values)
    ]
    return {
        "kind": "sql_aggregate",
        "title": "Exposures",
        "sql": sql,
        "columns": cols,
        "rows": [{"issuer": "Northwind Logistics", **values}],
    }


def _run(w, m, values, *, field="util", unit="%", first=False, ref="query:exposure:a", **kw):
    if not first:
        _act(w, m["monitor_id"], "check")
    (c,) = _claim(w)
    _reads(w, c["task_id"], "store1", {"object_ref": ref, "evidence": _query(values, **kw)})
    _finish(
        w, c["task_id"], [_reading(m, source_id=ref, field=field, group="Northwind Logistics", unit=unit)]
    )
    return _get(w, m["monitor_id"])


def _watch(w, *conditions):
    return _create(w, _room(w), figures=[{"name": "Utilization"}], conditions=list(conditions))


def _saved_before(w, m, *readings, tripped=None):
    """Put the monitor's readings back to how they were kept before: 0.8 with the unit "%" as 0.8%."""
    rows = w["f"].sql(
        "select reading_id from monitor_reading where monitor_id = %s order by created_at", m["monitor_id"]
    )
    for r, (value, unit) in zip(rows, readings, strict=True):
        w["f"].sql(
            "update monitor_reading set kind = %s, value = %s, step = 0.01, shown = %s, how = (how - 'fraction') || %s::jsonb where reading_id = %s",
            "percent" if unit == "%" else "number",
            value,
            f"{value}{unit}",
            json.dumps({"unit": unit}),
            r["reading_id"],
        )
    if tripped is not None:
        key = f"{m['subjects'][0]['id']}|{m['figures'][0]['id']}|{m['conditions'][0]['id']}"
        w["f"].sql(
            "update monitor set tripped = %s where monitor_id = %s",
            json.dumps({key: tripped}),
            m["monitor_id"],
        )


def _alerts(w, before):
    return [a["body"].removeprefix("Northwind Logistics: ") for a in _told(w, w["ada"])[before:]]


@pytest.mark.parametrize("marked", [True, False])
@pytest.mark.parametrize("unit", ["%", "", "fraction"])
@pytest.mark.parametrize("field", ["util", "exp_share", "exp_pct_change"])
def test_a_fraction_from_the_warehouse_is_compared_as_a_percentage(w, field, unit, marked):
    if (field, unit) == ("util", ""):
        pytest.skip("a plain ratio without a unit may be anything")
    n = len(_told(w, w["ada"]))
    m = _watch(w, {"type": "above", "limit": "90%"})
    assert (
        _run(w, m, {field: 0.8}, field=field, unit=unit, first=True, marked=marked)["latest"][0]["shown"]
        == "80%"
    )
    d = _run(w, m, {field: 0.95}, field=field, unit=unit, marked=marked)
    assert (d["latest"][0]["shown"], d["breaches"], d["last_check"]["status"]) == ("95%", 1, "ok")
    assert _alerts(w, n) == ["Utilization rose from 80% to 95% (limit 90%)"]


@pytest.mark.parametrize("marked", [True, False])
def test_figures_already_in_percent_or_not_a_percentage_stay_as_they_are(w, marked):
    m = _watch(w, {"type": "above", "limit": "90%"})
    assert (
        _run(w, m, {"util_pct": 80.5}, field="util_pct", first=True, marked=marked)["latest"][0]["shown"]
        == "80.5%"
    )
    assert _run(w, m, {"util_pct": 0.5}, field="util_pct", marked=marked)["latest"][0]["shown"] == "0.5%"
    m = _watch(w, {"type": "above", "limit": "$90m"})
    assert (
        _run(w, m, {"avg_size": 5e6}, field="avg_size", unit="USD", first=True, marked=marked)["latest"][0][
            "shown"
        ]
        == "$5m"
    )
    m = _watch(w, {"type": "above", "limit": "4.5x"})
    assert _run(w, m, {"util": 4.1}, unit="x", first=True, marked=marked)["latest"][0]["shown"] == "4.1x"


def test_a_long_fraction_is_shown_short_and_the_same_value_is_no_change(w):
    n = len(_told(w, w["ada"]))
    m = _watch(w, {"type": "any_change"})
    assert _run(w, m, {"util": 0.9533333333333333}, first=True)["latest"][0]["shown"] == "95.3333%"
    _run(w, m, {"util": 0.9533333333333334})
    assert _alerts(w, n) == []
    _run(w, m, {"util": 0.9})
    assert _alerts(w, n) == ["Utilization fell from 95.3333% to 90%"]


@pytest.mark.parametrize("since", ["last", "baseline"])
@pytest.mark.parametrize("ref", ["query:exposure:a", "query:exposure:b"])
@pytest.mark.parametrize("marked", [True, False])
def test_a_running_monitor_goes_over_to_the_right_unit_without_a_false_change(w, since, ref, marked):
    n = len(_told(w, w["ada"]))
    m = _watch(w, {"type": "change", "by": "5%", "since": since}, {"type": "above", "limit": "99%"})
    _run(w, m, {"util": 0.94}, first=True, marked=False)
    _saved_before(w, m, ("0.94", "%"))
    d = _run(w, m, {"util": 0.95}, ref=ref, marked=marked)
    assert _alerts(w, n) == [] and [p["shown"] for p in d["history"][0]["points"]] == ["94%", "95%"]
    _run(w, m, {"util": 0.87}, ref=ref, marked=marked)
    assert len(_alerts(w, n)) == 1


def test_an_earlier_reading_that_was_in_percent_is_not_corrected(w):
    n = len(_told(w, w["ada"]))
    m = _watch(w, {"type": "change", "by": "5%"})
    times_100 = OLD_SQL.replace('as "util"', 'as "was"').replace('as "util_pct"', 'as "util"')
    _run(w, m, {"util": 94.0}, first=True, marked=False, sql=times_100)
    d = _run(w, m, {"util": 0.95}, ref="query:exposure:b")
    assert _alerts(w, n) == [] and [p["shown"] for p in d["history"][0]["points"]] == ["94%", "95%"]


@pytest.mark.parametrize(
    ("condition", "old", "remembered", "now", "told"),
    [
        (
            {"type": "above", "limit": "90%"},
            "0.95",
            {"on": False},
            0.95,
            ["Utilization is 95%, above the 90% limit"],
        ),
        (
            {"type": "below", "limit": "10%"},
            "0.12",
            {"on": True},
            0.08,
            ["Utilization fell from 12% to 8% (limit 10%)"],
        ),
        ({"type": "below", "limit": "10%"}, "0.80", {"on": True}, 0.81, []),
        (
            {"type": "crosses", "limit": "90%"},
            "0.80",
            {"side": "below"},
            0.95,
            ["Utilization rose from 80% to 95% (limit 90%)"],
        ),
        ({"type": "crosses", "limit": "90%"}, "0.94", {"side": "below"}, 0.95, []),
    ],
)
def test_a_limit_judged_on_misread_values_is_judged_again(w, condition, old, remembered, now, told):
    n = len(_told(w, w["ada"]))
    m = _watch(w, condition)
    _run(w, m, {"util": float(old)}, first=True)
    _saved_before(w, m, (old, "%"), tripped=remembered)
    n = len(_told(w, w["ada"]))
    _run(w, m, {"util": now})
    assert _alerts(w, n) == told


def test_a_limit_without_a_unit_is_never_guessed(w):
    for limit in ("0.9", "90"):
        with pytest.raises(ValueProblem, match="needs a unit"):
            evaluate(clean_condition({"type": "above", "limit": limit}), parse_value("0.95", "fraction"))
    n = len(_told(w, w["ada"]))
    m = _watch(w, {"type": "above", "limit": "0.9"})
    _run(w, m, {"util": 0.8}, unit="", first=True)
    _saved_before(w, m, ("0.80", ""))
    d = _run(w, m, {"util": 0.95}, unit="fraction")
    assert (d["latest"][0]["shown"], d["last_check"]["status"], len(_alerts(w, n))) == ("0.95", "ok", 1)
    d = _run(w, _limit(w, m, "90%"), {"util": 0.96}, unit="%")
    assert [p["shown"] for p in d["history"][0]["points"]] == ["0.80", "0.95", "96%"] and d["breaches"] == 1


def _limit(w, m, limit):
    ok(
        w["s"].put(
            f"/v1/monitors/{m['monitor_id']}",
            json={
                "actor": w["ada"],
                "name": m["name"],
                "subjects": ["Northwind Logistics"],
                "figures": [{"name": "Utilization"}],
                "conditions": [{"type": "above", "limit": limit}],
                "schedule": {"every": "weekday", "time": "08:00"},
            },
        )
    )
    return _get(w, m["monitor_id"])


def _rows(w, m):
    return w["f"].sql(
        "select reading_id, kind, value, step, currency, shown, how from monitor_reading where monitor_id = %s and status = 'value' order by created_at",
        m["monitor_id"],
    )


@pytest.mark.parametrize("marked", [True, False])
@pytest.mark.parametrize(
    ("unit", "limit", "old", "now", "shown", "told"),
    [
        (
            "USD",
            "$105",
            101.35,
            106.5,
            ["$101.35", "$106.5"],
            ["Utilization rose from $101.35 to $106.5 (limit $105)"],
        ),
        ("", "5", 4.2, 5.5, ["4.2", "5.5"], ["Utilization rose from 4.2 to 5.5 (limit 5)"]),
        ("x", "5x", 4.8, 5.1, ["4.8x", "5.1x"], ["Utilization rose from 4.8x to 5.1x (limit 5x)"]),
        ("bps", "2%", 150, 210, ["1.5%", "2.1%"], ["Utilization rose from 1.5% to 2.1% (limit 2%)"]),
    ],
)
def test_a_ratio_that_is_not_a_share_keeps_its_own_unit(w, unit, limit, old, now, shown, told, marked):
    n = len(_told(w, w["ada"]))
    m = _watch(w, {"type": "above", "limit": limit})
    _run(w, m, {"util": old}, unit=unit, first=True, marked=False)
    saved = _rows(w, m)
    d = _run(w, m, {"util": now}, unit=unit, marked=marked)
    assert _rows(w, m)[0] == saved[0]
    assert [p["shown"] for p in d["history"][0]["points"]] == shown and _alerts(w, n) == told
    d = _run(w, m, {"util": now}, unit={"": "years"}.get(unit, "%"), marked=marked)
    assert _rows(w, m)[0] == saved[0] and d["latest"][0]["shown"] == shown[1]


@pytest.mark.parametrize("marked", [True, False])
@pytest.mark.parametrize("unit", ["ratio", "years"])
def test_a_unit_nobody_can_compare_is_said_and_not_made_a_percentage(w, unit, marked):
    m = _watch(w, {"type": "above", "limit": "5x"})
    d = _run(w, m, {"util": 4.8}, unit=unit, first=True, marked=marked)
    assert (
        d["latest"][0]["shown"] == ""
        and f"“{unit}” isn't a unit this can compare" in d["last_check"]["problem"]
    )


@pytest.mark.parametrize("marked", [True, False])
def test_a_ratio_without_a_unit_stays_a_number_until_a_run_gives_one(w, marked):
    n = len(_told(w, w["ada"]))
    m = _watch(w, {"type": "above", "limit": "90%"})
    d = _run(w, m, {"util": 0.8}, unit="", first=True, marked=marked)
    assert (
        d["latest"][0]["shown"] == "0.8"
        and "is a plain number but 90% is a percentage" in d["last_check"]["problem"]
    )
    d = _run(w, m, {"util": 0.95}, unit="%", marked=marked)
    assert (d["latest"][0]["shown"], d["last_check"]["status"], len(_alerts(w, n))) == ("95%", "ok", 1)
    assert _rows(w, m)[0]["shown"] == "0.8"


@pytest.mark.parametrize(
    "condition", [{"type": "any_change"}, {"type": "change", "by": "10%", "relative": True}]
)
def test_a_ratio_is_not_corrected_on_the_runs_word_alone(w, condition):
    """Without a limit in percent the ratio goes on as it was read, so the unit is not told as a change."""
    m = _watch(w, condition)
    _run(w, m, {"util": 0.95}, first=True)
    _saved_before(w, m, ("0.95", "%"))
    n, saved = len(_told(w, w["ada"])), _rows(w, m)
    d = _run(w, m, {"util": 0.95})
    assert _alerts(w, n) == [] and d["latest"][0]["shown"] == "0.95%" and _rows(w, m)[0] == saved[0]
    _run(w, m, {"util": 0.5})
    assert len(_alerts(w, n)) == 1


def test_a_misread_ratio_with_a_limit_without_a_unit_is_asked_about(w):
    m = _watch(w, {"type": "above", "limit": "90"}, {"type": "any_change"})
    _run(w, m, {"util": 0.8}, first=True)
    _saved_before(w, m, ("0.80", "%"))
    n, saved = len(_told(w, w["ada"])), _rows(w, m)
    d = _run(w, m, {"util": 0.95})
    assert (
        _alerts(w, n) == []
        and _rows(w, m) == saved
        and "Write the limit with its unit" in d["last_check"]["problem"]
    )
    d = _run(w, _limit(w, m, "90%"), {"util": 0.95})
    assert [p["shown"] for p in d["history"][0]["points"]] == ["80%", "95%"] and len(_alerts(w, n)) == 1


def test_only_a_share_kept_as_a_percentage_or_a_bare_number_is_corrected(w):
    m = _watch(w, {"type": "above", "limit": "90%"})
    for i in range(3):
        _run(w, m, {"exp_share": 0.5}, field="exp_share", first=not i)
    ids = [r["reading_id"] for r in _rows(w, m)]
    for rid, (kind, value, shown, unit) in zip(
        ids,
        (("percent", "0.5", "0.5%", "%"), ("number", "0.5", "0.5", ""), ("amount", "0.5", "$0.5", "USD")),
        strict=True,
    ):
        w["f"].sql(
            "update monitor_reading set kind = %s, value = %s, shown = %s, how = (how - 'fraction') || %s::jsonb where reading_id = %s",
            kind,
            value,
            shown,
            json.dumps({"unit": unit}),
            rid,
        )
    _run(w, m, {"exp_share": 0.6}, field="exp_share")
    assert [r["shown"] for r in _rows(w, m)] == ["50%", "50%", "$0.5", "60%"]


def test_a_run_can_say_that_a_record_field_is_a_fraction(w):
    def check(m, value, unit, first=False):
        if not first:
            _act(w, m["monitor_id"], "check")
        (c,) = _claim(w)
        _reads(
            w,
            c["task_id"],
            "store1",
            {
                "object_ref": "r1",
                "evidence": {
                    "kind": "sql_row",
                    "title": "Northwind Logistics",
                    "fields": {"headroom": value},
                },
            },
        )
        _finish(w, c["task_id"], [_reading(m, source_id="r1", unit=unit)])
        return _get(w, m["monitor_id"])

    n = len(_told(w, w["ada"]))
    m = _watch(w, {"type": "below", "limit": "10%"})
    assert check(m, 0.124, "fraction", first=True)["latest"][0]["shown"] == "12.4%"
    assert check(m, 0.091, "%")["latest"][0]["shown"] == "9.1%"
    assert _alerts(w, n) == ["Utilization fell from 12.4% to 9.1% (limit 10%)"]

    m = _watch(w, {"type": "below", "limit": "10%"})
    assert check(m, 12.4, "%", first=True)["latest"][0]["shown"] == "12.4%"
    d = check(m, 12.1, "fraction")
    assert d["latest"][0]["shown"] == "12.4%" and "says it is a fraction" in d["last_check"]["problem"]

    m = _watch(w, {"type": "below", "limit": "10%"})
    check(m, 0.12, "", first=True)
    d = check(m, 0.13, "fraction")
    assert [p["shown"] for p in d["history"][0]["points"]] == ["0.12", "13%"] and d["last_check"][
        "status"
    ] == "ok"
