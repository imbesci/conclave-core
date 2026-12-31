from __future__ import annotations

from tests.conftest import ok
from tests.monitors.checks.helpers import (
    HEADROOM,
    _claim,
    _create,
    _finish,
    _get,
    _lead,
    _reading,
    _reads,
    _room,
)


def test_totals_are_read_from_the_group_they_name(w):
    m = _create(
        w, _room(w), figures=[{"name": "Total exposure"}], conditions=[{"type": "above", "limit": "$200m"}]
    )
    (c,) = _claim(w)
    evidence = {
        "kind": "sql_aggregate",
        "title": "SUM(exposure) on exposure grouped by issuer",
        "rows": [
            {"group": "Harbor Utilities", "total": 95e6, "count": 1},
            {"group": "Northwind Logistics", "total": 215e6, "count": 2},
        ],
    }
    ref = "agg:exposure:exposure:by:issuer"
    _reads(w, c["task_id"], "store1", {"object_ref": ref, "evidence": evidence})
    _finish(
        w,
        c["task_id"],
        [_reading(m, source_id="", field="exposure", group="Northwind Logistics", unit="USD")],
    )
    d = _get(w, m["monitor_id"])
    assert (
        d["latest"][0]["shown"] == "$215m"
        and d["breaches"] == 1
        and d["latest"][0]["evidence"]["object_ref"] == ref
    )

    task = _lead(w, m["space_id"])
    _reads(w, task, "store1", {"object_ref": ref, "evidence": evidence})
    r = ok(
        w["s"].post(
            f"/v1/tasks/{task}/monitors",
            json={
                **HEADROOM,
                "figures": [{"name": "Total exposure"}],
                "conditions": [{"type": "above", "limit": "$200m"}],
                "readings": [
                    {
                        "subject": "Northwind Logistics",
                        "figure": "Total exposure",
                        "value": "$215m",
                        "unit": "USD",
                        "server": "store1",
                        "field": "exposure",
                        "group": "Northwind Logistics",
                    }
                ],
            },
        ),
        201,
    )
    assert r["first_readings"][0]["value"] == "$215m"


def test_confirm_rejects_currency_mismatch_and_opposite_accounting_sign(w, tx):
    from session_svc.monitors.readings.confirming import confirm

    task = _lead(w, _room(w))
    quote = "Northwind net income was ($50M) and debt is ¥100M."
    _reads(
        w,
        task,
        "docs",
        {"object_ref": "doc-mon#0", "evidence": {"kind": "passage", "doc_id": "doc-mon", "text": quote}},
    )
    with tx() as conn:
        chk = lambda val: (
            confirm(
                conn,
                task,
                "Northwind",
                {"status": "found", "value": val, "server": "docs", "source_id": "doc-mon#0", "quote": quote},
            ).status
        )
        assert (
            chk("$100M") != "value"
            and chk("$50M") != "value"
            and chk("-$50M") == "value"
            and chk("¥100M") == "value"
        )


def test_confirm_accepts_parenthetical_prose_and_table_scale_headers(w, tx):
    """W-1 / W-2: monitor_readings.confirm accepts positive parenthetical prose and propagates table scale headers
    when a reading quotes an isolated row from a '($ in millions)' table."""
    from session_svc.monitors.readings.confirming import confirm

    task = _lead(w, _room(w))
    prose = "Northwind maintains a Revolving Credit Facility ($150M) with covenant headroom (12.4%)."
    table = (
        "Northwind Consolidated Financial Summary ($ in millions)\n"
        "| Metric | FY2024 | FY2025 |\n| --- | --- | --- |\n| Revenue | 310.0 | 344.0 |"
    )
    _reads(
        w,
        task,
        "docs",
        {"object_ref": "doc-prose#0", "evidence": {"kind": "passage", "doc_id": "doc-prose", "text": prose}},
        {"object_ref": "doc-tbl#0", "evidence": {"kind": "passage", "doc_id": "doc-tbl", "text": table}},
    )
    with tx() as conn:
        chk = lambda src, val, q: (
            confirm(
                conn,
                task,
                "Northwind",
                {"status": "found", "value": val, "server": "docs", "source_id": src, "quote": q},
            ).status
        )
        assert chk("doc-prose#0", "$150M", "Revolving Credit Facility ($150M)") == "value"
        assert chk("doc-prose#0", "12.4%", "covenant headroom (12.4%)") == "value"
        assert chk("doc-tbl#0", "$344M", "| Revenue | 310.0 | 344.0 |") == "value"
        assert chk("doc-tbl#0", "€344M", "| Revenue | 310.0 | 344.0 |") != "value"
