from __future__ import annotations

from importlib import resources

from tests.database.upgrade.helpers import BUS, READERS


def test_the_adapters_report_is_on_the_channel_and_is_not_audited(upgraded):
    conn, _ = upgraded
    slack = conn.execute("select * from notification_channel where channel = 'slack'").fetchone()
    assert (slack["workspace_id"], slack["workspace_name"], slack["bot_name"], slack["conn_state"]) == (
        "T1",
        "Firm",
        "Conclave",
        "ok",
    )
    assert slack["conn_seen_at"] is not None
    teams = conn.execute(
        "select conn_state, conn_seen_at from notification_channel where channel = 'teams'"
    ).fetchone()
    assert (teams["conn_state"], teams["conn_seen_at"]) == (None, None)

    def audited() -> int:
        return conn.execute(
            "select count(*) as n from audit_event where stream = 'notification_channel'"
        ).fetchone()["n"]

    n = audited()
    conn.execute(
        "update notification_channel set conn_seen_at = now(), conn_detail = 'still here', bot_name = 'Bot' where channel = 'slack'"
    )
    assert audited() == n
    conn.execute("update notification_channel set allow_body = true where channel = 'slack'")
    assert audited() == n + 1
    conn.execute(
        "update notification_channel set allow_body = true, conn_seen_at = now() where channel = 'slack'"
    )
    assert audited() == n + 1
    conn.rollback()


def test_every_bus_event_is_an_event_of_the_one_stream_and_reads_as_before(upgraded):
    from session_svc.automation.event_bus.bus_events import bus_events_by_id

    conn, _ = upgraded
    legacy = BUS["legacy"]
    now = {e["bus_event_id"]: e for e in bus_events_by_id(conn, list(legacy))}
    assert set(now) == set(legacy) and len(legacy) == 7
    same = ("source_id", "event_type", "subject_ref", "space_id", "epoch", "principal_id", "label_ids", "payload", "trust_level",
            "idempotency_key", "causation_id", "chain_depth", "occurred_at")  # fmt: skip
    for bus_id, was in legacy.items():
        assert {k: now[bus_id][k] for k in same} == {k: was[k] for k in same}, bus_id
        if not was["idempotency_key"].startswith("dom:"):
            assert now[bus_id]["received_at"] == was["received_at"], bus_id
        assert now[bus_id]["dispatched"] is was["dispatched"], bus_id
    rows = {
        r["bus_event_id"]: r
        for r in conn.execute(
            "select *, txid::text as tx from domain_event where bus_event_id is not null"
        ).fetchall()
    }
    assert (rows["bev_up_file"]["event_id"], rows["bev_up_table"]["event_id"]) == (
        BUS["uploaded"],
        BUS["changed"],
    )
    assert rows["bev_up_file"]["tx"] == BUS["read_at"][0] and rows["bev_up_file"]["kind"] == "file.uploaded"
    assert (rows["bev_up_gone"]["event_id"], rows["bev_up_gone"]["kind"], rows["bev_up_gone"]["ref_id"]) == (
        999001,
        "message.posted",
        "up_msg_gone",
    )
    carried = {"bev_up_gone", "bev_up_hook", "bev_up_hook_new", "bev_up_agent", "bev_up_done"}
    assert {b for b, r in rows.items() if r["tx"] == "0"} == carried
    assert conn.execute("select count(*) as n from domain_event").fetchone()["n"] == BUS["events"] + len(
        carried
    )
    assert {
        (r["kind"], r["source_id"], r["bus_event_type"])
        for b, r in rows.items()
        if r["source_id"] != "internal"
    } == {
        ("bus.external", "up_src", "deal.signed"),
        ("bus.external", "up_src", "task.finished"),
        ("bus.external", "agent", "memo.ready"),
    }
    assert (
        rows["bev_up_done"]["kind"],
        rows["bev_up_done"]["source_id"],
        rows["bev_up_done"]["bus_event_type"],
    ) == ("workflow.completed", "internal", "")
    assert (
        conn.execute(
            "select count(*) as n from domain_event where bus_event_id is null and trust_level <> 'internal_verified'"
        ).fetchone()["n"]
        == 0
    )
    conn.execute(
        "insert into message (message_id, space_id, epoch, author, kind, body) values ('up_msg_new', 'up_room', 1, 'up_ann', 'question', '{}')"
    )
    conn.execute("insert into domain_event (kind, ref_id) values ('test.silent', 'up_silent')")
    trust = {
        r["ref_id"]: (r["source_id"], r["trust_level"])
        for r in conn.execute(
            "select * from domain_event where ref_id in ('up_msg_new', 'up_silent')"
        ).fetchall()
    }
    assert trust == {
        "up_msg_new": ("internal", "internal_verified"),
        "up_silent": ("internal", "external_untrusted"),
    }
    conn.rollback()


def test_no_reader_of_events_is_given_anything_twice(upgraded):
    from session_svc.automation.event_bus.dispatching import DISPATCHER
    from session_svc.automation.event_bus.matching import _BUS_VISIBLE_KINDS
    from session_svc.automation.events import draining, pruning

    conn, _ = upgraded
    cursors = {
        r["consumer"]: (r["tx"], r["last_event"])
        for r in conn.execute("select *, last_txid::text as tx from domain_event_cursor").fetchall()
    }
    assert cursors == {reader: BUS["read_at"] for reader in (*READERS, DISPATCHER)}
    for reader in READERS:
        assert [e["event_id"] for e in draining.drain(conn, reader, include_external=True)] == [
            BUS["late"]
        ], reader
        assert draining.drain(conn, reader, include_external=True) == []
    got: list[dict] = []
    assert (
        draining.consume(
            conn, DISPATCHER, lambda c, e: got.append(e), kinds=_BUS_VISIBLE_KINDS, include_external=True
        )
        == 3
    )
    assert sorted((e["bus_event_id"] or "", e["event_id"] == BUS["late"]) for e in got) == [
        ("", True),
        ("bev_up_hook_new", False),
        ("bev_up_table", False),
    ]
    assert (
        draining.consume(
            conn, DISPATCHER, lambda c, e: got.append(e), kinds=_BUS_VISIBLE_KINDS, include_external=True
        )
        == 0
    )
    assert not conn.execute("select 1 from domain_event_failure").fetchone()
    conn.execute("update domain_event set created_at = now() - interval '40 days'")
    pruning.prune(conn)
    left = {
        r["ref_id"] or r["bus_event_id"]
        for r in conn.execute("select ref_id, bus_event_id from domain_event").fetchall()
    }
    assert left == {
        "up_file",
        "up_table",
        "up_msg_gone",
        "bev_up_hook",
        "bev_up_hook_new",
        "bev_up_agent",
        "bev_up_done",
    }
    conn.rollback()


def test_new_events_are_numbered_past_every_number_that_was_put_back(upgraded):
    """0061 puts an event that was removed back under its old number, which may lie far ahead of the sequence."""
    conn, _ = upgraded
    x = conn.execute

    def sequence() -> tuple[int, bool]:
        at = x("select last_value, is_called from domain_event_event_id_seq").fetchone()
        return at["last_value"], at["is_called"]

    def top() -> int:
        return x("select max(event_id) as m from domain_event").fetchone()["m"]

    def harden() -> None:
        x(resources.files("conclave_db").joinpath("migrations", "0062_baseline_hardening.sql").read_text())

    start = sequence()
    try:
        assert start[0] >= top() > 999001 and start[1]
        others = x("select count(*) as n from domain_event where event_id > 999001").fetchone()["n"]
        assert others == 4, "everything else that was carried over"
        assert (
            x("insert into domain_event (kind) values ('test.next') returning event_id").fetchone()[
                "event_id"
            ]
            == start[0] + 1
        )
        conn.rollback()

        x("select setval('domain_event_event_id_seq', 7)")
        x(
            "insert into domain_event (event_id, kind, ref_id, trust_level) values (5000000, 'message.posted', 'up_far', 'internal_verified')"
        )
        harden()
        assert sequence() == (5000000, True)
        assert (
            x("insert into domain_event (kind) values ('test.next') returning event_id").fetchone()[
                "event_id"
            ]
            == 5000001
        )
        harden()
        assert sequence() == (5000001, True)
        x("select setval('domain_event_event_id_seq', 6000000)")
        harden()
        assert sequence() == (6000000, True)
        x("delete from domain_event")
        x("select setval('domain_event_event_id_seq', 1, false)")
        harden()
        assert sequence() == (1, False)
        x("insert into domain_event (event_id, kind) values (1, 'test.first')")
        harden()
        assert sequence() == (1, True)
        assert (
            x("insert into domain_event (kind) values ('test.next') returning event_id").fetchone()[
                "event_id"
            ]
            == 2
        )
    finally:
        conn.rollback()
        x("select setval('domain_event_event_id_seq', %s, %s)", start)
        conn.commit()
    assert sequence() == start and start[0] >= top()
    conn.rollback()
