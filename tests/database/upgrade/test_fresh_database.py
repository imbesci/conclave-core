from __future__ import annotations

import json
import os

import psycopg
import pytest
from psycopg.rows import dict_row

from tests.database.upgrade.helpers import GONE, NEW


def _the_service_may(conn) -> dict:
    """What `conclave_core` may change in the two tables that are otherwise only added to (0061, 0062)."""
    may = {
        table: {
            r["column_name"]
            for r in conn.execute(
                """select column_name from information_schema.columns
                   where table_schema = 'public' and table_name = %s
                     and has_column_privilege('conclave_core', format('public.%%I', table_name)::regclass, column_name, 'UPDATE')""",
                (table,),
            ).fetchall()
        }
        for table in ("domain_event", "monitor_reading")
    }
    for table, privilege in (
        ("domain_event", "UPDATE"),
        ("monitor_reading", "UPDATE"),
        ("monitor_reading", "DELETE"),
        ("monitor_reading", "TRUNCATE"),
        ("domain_event", "DELETE"),
        ("domain_event", "INSERT"),
    ):
        may[f"{table} {privilege}"] = conn.execute(
            "select has_table_privilege('conclave_core', %s, %s) as p", (table, privilege)
        ).fetchone()["p"]
    may["audited"] = conn.execute(
        "select pg_get_triggerdef(oid) as d from pg_trigger where tgrelid = 'monitor_reading'::regclass and tgname = 'trg_audit_monitor_reading'"
    ).fetchone()["d"]
    return may


SERVICE_MAY = {
    "domain_event": {"bus_event_id"},
    "monitor_reading": {"kind", "value", "step", "currency", "shown", "how"},
    "domain_event UPDATE": False,
    "monitor_reading UPDATE": False,
    "monitor_reading DELETE": False,
    "monitor_reading TRUNCATE": False,
    "domain_event DELETE": True,
    "domain_event INSERT": True,
}


def test_the_service_may_change_the_same_few_columns_however_the_database_came_to_be(upgraded, apps):
    conn, _ = upgraded
    was_upgraded = _the_service_may(conn)
    conn.rollback()
    with psycopg.connect(os.environ["CONCLAVE_APP_DB_URL"], row_factory=dict_row) as fresh:
        was_new = _the_service_may(fresh)
    assert was_upgraded == was_new
    assert "AFTER INSERT OR UPDATE ON" in was_new.pop("audited")
    assert was_new == SERVICE_MAY


def test_a_fresh_database_gets_the_same_tables(apps):
    """The other way in: every migration on an empty database, which is what the rest of the suite runs on."""
    with psycopg.connect(os.environ["CONCLAVE_APP_DB_URL"], row_factory=dict_row) as conn:
        tables = {
            r["table_name"]
            for r in conn.execute(
                """select table_name from information_schema.tables
                   where table_schema = 'public' and table_type = 'BASE TABLE' and table_name <> 'schema_migration'"""
            ).fetchall()
        }
        assert not tables & set(GONE) and set(NEW) <= tables and len(tables) == 116
        views = [
            r["table_name"]
            for r in conn.execute(
                "select table_name from information_schema.views where table_schema = 'public'"
            ).fetchall()
        ]
        assert sorted(views) == ["principal_permission", "role_holder"]
        assert not conn.execute(
            "select 1 from domain_event_cursor where consumer = 'event-bus-bridge' or last_txid = '0'::xid8"
        ).fetchone()
        first = conn.execute("select * from platform_config order by version limit 1").fetchone()
        assert (
            first["room_keep_days"],
            first["feature_private_room_policy"],
            first["firm_monthly_spend_cap_usd"],
        ) == (None, "acting_user", None)
        assert json.dumps(first["reason"]) == '"initial defaults"'


@pytest.mark.parametrize(
    ("key", "on"), [("verification.answers", False), ("pages.store", True), ("pages.libraries", True)]
)
def test_how_a_part_of_a_feature_starts_and_the_catalogue_agrees_with_the_migration(upgraded, key, on):
    from session_svc.features.catalog import CATALOG_BY_KEY

    conn, _ = upgraded
    row = conn.execute("select * from feature_flag where feature_key = %s", (key,)).fetchone()
    spec = CATALOG_BY_KEY[key]
    assert row["default_enabled"] is spec.default_enabled is on
    assert (row["parent_key"], row["category"], row["display_name"], row["description"]) == (
        spec.parent_key,
        spec.category,
        spec.display_name,
        spec.description,
    )
