from __future__ import annotations

import json

from tests.monitors.checks.helpers import _check, _create, _due, _job, _lead, _room, _upload


def test_store1_query_totals_confirm_exact_names_and_reject_mismatches_or_ambiguity(w, tx):
    from session_svc.monitors.readings import confirming

    task_id = _lead(w, _room(w))

    def _add_query(ref: str, columns: list[dict], rows: list[dict]):
        w["f"].sql(
            "insert into read_log (task_id, root_task_id, label_id, server, object_ref, evidence) values (%s, %s, %s, 'store1', %s, %s)",
            task_id,
            task_id,
            w["label"],
            ref,
            json.dumps({"kind": "sql_aggregate", "columns": columns, "rows": rows}),
        )

    def chk(conn, subj: str, src: str, grp: str, val: str = "182000000", **kw):
        return confirming.confirm(
            conn,
            task_id,
            subj,
            {
                "status": "found",
                "server": "store1",
                "source_id": src,
                "group": grp,
                "value": val,
                "unit": "$",
                **kw,
            },
        )

    _add_query(
        "query:exposure:exact1",
        [
            {"key": "issuer", "label": "Issuer"},
            {"key": "total_exposure", "label": "Total exposure"},
            {"key": "row_count", "label": "Records"},
        ],
        [
            {"issuer": "Northwind Logistics", "total_exposure": 182000000, "row_count": 3},
            {"issuer": "Northwind Europe", "total_exposure": 50000000, "row_count": 1},
            {"issuer": "Northwind Holdings", "total_exposure": 90000000, "row_count": 2},
        ],
    )
    with tx() as conn:
        for src, kw in (
            ("query:exposure:exact1", {"field": "total_exposure"}),
            ("", {"field": "total_exposure"}),
            ("query:exposure:exact1", {}),
        ):
            res = chk(conn, "Northwind Logistics", src, "Northwind Logistics", **kw)
            assert res.status == "value" and res.typed.shown == "$182m"
        for subj, wrong in (
            ("Northwind Logistics", "Northwind Europe"),
            ("Northwind Logistics", "Northwind Holdings"),
            ("Northwind", "Northwind Europe"),
        ):
            assert (
                chk(conn, subj, "query:exposure:exact1", wrong, "50000000", field="total_exposure").status
                == "unverified"
            )

    _add_query(
        "query:exposure:other1",
        [{"key": "issuer", "label": "Issuer"}, {"key": "total_exposure", "label": "Total exposure"}],
        [{"issuer": "Harbor Utilities", "total_exposure": 95000000}],
    )
    with tx() as conn:
        assert (
            chk(
                conn,
                "Northwind Logistics",
                "query:exposure:other1",
                "Harbor Utilities",
                "95000000",
                field="total_exposure",
            ).status
            == "unverified"
        )

    _add_query(
        "query:exposure:ambig_rows",
        [
            {"key": "issuer", "label": "Issuer"},
            {"key": "currency", "label": "Currency"},
            {"key": "total_exposure", "label": "Total exposure"},
        ],
        [
            {"issuer": "Northwind Logistics", "currency": "USD", "total_exposure": 120000000},
            {"issuer": "Northwind Logistics", "currency": "EUR", "total_exposure": 62000000},
        ],
    )
    with tx() as conn:
        assert (
            chk(
                conn,
                "Northwind Logistics",
                "query:exposure:ambig_rows",
                "Northwind Logistics",
                "120000000",
                field="total_exposure",
            ).status
            == "unverified"
        )

    _add_query(
        "query:exposure:ambig_cols",
        [
            {"key": "issuer", "label": "Issuer"},
            {"key": "total_exposure", "label": "Total exposure"},
            {"key": "avg_spread", "label": "Average spread"},
        ],
        [{"issuer": "Northwind Logistics", "total_exposure": 182000000, "avg_spread": 350}],
    )
    with tx() as conn:
        assert (
            chk(conn, "Northwind Logistics", "query:exposure:ambig_cols", "Northwind Logistics").status
            == "unverified"
        )
        named = chk(
            conn,
            "Northwind Logistics",
            "query:exposure:ambig_cols",
            "Northwind Logistics",
            field="total_exposure",
        )
        assert named.status == "value" and named.typed.shown == "$182m"
        assert (
            chk(
                conn,
                "Northwind Logistics",
                "query:exposure:ambig_cols",
                "Northwind Logistics",
                field="not_there",
            ).status
            == "unverified"
        )
        assert (
            chk(conn, "Northwind Logistics", "", "Northwind Logistics", field="total_exposure").status
            == "unverified"
        )


def test_revised_files_and_inline_artifacts_reach_monitors_once(w, tx, monkeypatch):
    from session_svc.automation.events import draining
    from session_svc.files.stored_files import StoredFile, save_artifact
    from session_svc.monitors import event_triggers as me

    assert "artifact.revised" in me._MONITOR_EVENT_KINDS
    room = _room(w)
    m = _create(w, room)
    _check(w, m, 12.4)
    mid = m["monitor_id"]

    handled: list[tuple[str, str]] = []
    orig_file_event = me._file_event

    def _spy(conn, e, noticed):
        if res := orig_file_event(conn, e, noticed):
            handled.append((e["kind"], e["ref_id"]))
        return res

    monkeypatch.setattr(me, "_file_event", _spy)

    task = _lead(w, room)
    v1_inline = (
        w["s"]
        .post(
            f"/v1/tasks/{task}/artifacts",
            json={"render_mode": "markdown", "title": "Memo", "content": "General overview."},
        )
        .json()["artifact_id"]
    )
    _job("monitor-events")
    assert _due(w, mid) is None
    handled.clear()

    v2_inline = (
        w["s"]
        .post(
            f"/v1/tasks/{task}/artifacts/{v1_inline}/revise",
            json={"content": "Northwind Logistics covenant headroom fell to 8.5%."},
        )
        .json()["artifact_id"]
    )
    _job("monitor-events")
    assert _due(w, mid) is not None and handled == [("artifact.revised", v2_inline)]

    w["f"].sql("update monitor set event_due_at = null where monitor_id = %s", mid)
    v1_file = _upload(w, room, "report.txt", "Initial report without subject.")
    _job("monitor-events")
    assert _due(w, mid) is None
    handled.clear()

    with tx() as conn:
        sp = conn.execute("select * from space where space_id = %s", (room,)).fetchone()
        parent = conn.execute("select * from artifact where artifact_id = %s", (v1_file,)).fetchone()
        v2_file = save_artifact(
            conn,
            StoredFile(
                uri="file:///tmp/report_v2.txt",
                name="report.txt",
                kind="text",
                size_bytes=60,
                chunks=[{"ord": 0, "page": 1, "text": "Northwind Logistics updated headroom: 8.2%"}],
            ),
            space=sp,
            saved_by=w["ada"],
            revises=parent,
        )["artifact_id"]
    orig_drain = draining.drain
    monkeypatch.setattr(
        draining,
        "drain",
        lambda conn, consumer, kinds=None, limit=200: orig_drain(conn, consumer, kinds=kinds, limit=1),
    )
    for _ in range(4):
        _job("monitor-events")
    assert _due(w, mid) is not None and handled == [("file.text_ready", v2_file)]

    w["f"].sql("update monitor set event_due_at = null where monitor_id = %s", mid)
    handled.clear()
    with tx() as conn:
        sp = conn.execute("select * from space where space_id = %s", (room,)).fetchone()
        parent_in = conn.execute("select * from artifact where artifact_id = %s", (v1_inline,)).fetchone()
        v3_inline = save_artifact(
            conn,
            StoredFile(uri="inline://", name="memo.md", kind="markdown", size_bytes=50),
            space=sp,
            saved_by=w["ada"],
            revises=parent_in,
            inline_content="Northwind Logistics revised memo: 7.9%",
        )["artifact_id"]
    for _ in range(4):
        _job("monitor-events")
    assert _due(w, mid) is not None and handled == [("file.text_ready", v3_inline)]
