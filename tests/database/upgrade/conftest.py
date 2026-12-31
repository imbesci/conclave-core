from __future__ import annotations

import psycopg
import pytest
from psycopg.rows import dict_row

from tests.database.upgrade.helpers import BASE, DB, _apply_up_to, _seed, _seed_bus


@pytest.fixture(scope="module")
def upgraded():
    """A database at 0050 with a row in every table that is about to go, then brought up to date."""
    from conclave_db import apply_migrations

    with psycopg.connect(f"{BASE}/postgres", autocommit=True) as conn:
        conn.execute(f"drop database if exists {DB} with (force)")
        conn.execute(f"create database {DB}")
    url = f"{BASE}/{DB}"
    _apply_up_to(url, "0050")
    with psycopg.connect(url, row_factory=dict_row) as conn:
        _seed(conn)
        before = conn.execute("select max(version) as v from platform_config").fetchone()["v"]
    _seed_bus(url)
    applied = apply_migrations(url)
    assert [name[:4] for name in applied] == [f"{n:04d}" for n in range(51, 84)]
    assert apply_migrations(url) == []
    with psycopg.connect(url, row_factory=dict_row) as conn:
        yield conn, before
    with psycopg.connect(f"{BASE}/postgres", autocommit=True) as conn:
        conn.execute(f"drop database if exists {DB} with (force)")
