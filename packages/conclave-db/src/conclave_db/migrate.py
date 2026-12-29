from __future__ import annotations

import os
import re
from importlib import resources
from urllib.parse import urlparse

import psycopg
from psycopg import sql

from .db import IamConnection

_DB_NAME_RE = re.compile(r"^[a-zA-Z_][a-zA-Z0-9_-]{0,62}$")


def ensure_database(admin_url: str, name: str) -> None:
    """Create the target database if missing (safe to run repeatedly)."""
    if not _DB_NAME_RE.fullmatch(name):
        raise ValueError(f"invalid database name: {name!r}")
    parsed = urlparse(admin_url)
    base = f"{parsed.scheme}://{parsed.netloc}/postgres"
    with psycopg.connect(base, autocommit=True) as conn:
        if not conn.execute("select 1 from pg_database where datname = %s", (name,)).fetchone():
            conn.execute(sql.SQL("create database {}").format(sql.Identifier(name)))


_CONCURRENT_INDEX_RE = re.compile(
    r"^\s*create\s+(?:unique\s+)?index\s+concurrently\s+(?:if\s+not\s+exists\s+)?([a-zA-Z_][a-zA-Z0-9_]*)\s+on\b",
    re.IGNORECASE,
)


def _split_statements(sql_text: str) -> list[str]:
    """Split a non-transactional SQL file (e.g. CREATE INDEX CONCURRENTLY) into individual statements."""
    lines = [line for line in sql_text.splitlines() if not line.lstrip().startswith("--")]
    body = "\n".join(lines)
    return [stmt.strip() for stmt in body.split(";") if stmt.strip()]


def _run_concurrent_statement(conn: psycopg.Connection, stmt: str) -> None:
    """Execute one autocommit DDL statement, recovering and verifying any interrupted CONCURRENTLY index."""
    m = _CONCURRENT_INDEX_RE.match(stmt)
    if not m:
        conn.execute(stmt)
        return
    idx_name = m.group(1)
    # If an earlier interrupted run left an invalid index, drop it first so IF NOT EXISTS recreates it validly.
    existing = conn.execute(
        """select i.indisvalid
           from pg_index i
           join pg_class c on c.oid = i.indexrelid
           join pg_namespace n on n.oid = c.relnamespace
           where c.relname = %s and n.nspname = current_schema()""",
        (idx_name,),
    ).fetchone()
    if existing is not None and not existing[0]:
        conn.execute(sql.SQL("drop index concurrently if exists {}").format(sql.Identifier(idx_name)))
    conn.execute(stmt)
    valid = conn.execute(
        """select i.indisvalid
           from pg_index i
           join pg_class c on c.oid = i.indexrelid
           join pg_namespace n on n.oid = c.relnamespace
           where c.relname = %s and n.nspname = current_schema()""",
        (idx_name,),
    ).fetchone()
    if not valid or not valid[0]:
        raise RuntimeError(f"concurrent index {idx_name!r} is not valid after creation")


def apply_migrations(url: str) -> list[str]:
    """Apply every migrations/*.sql file not yet recorded, in name order.

    Serializes concurrent migrators with a PostgreSQL advisory lock and retries transient lock timeouts.
    Normal migrations run inside a transaction. A migration whose first line is
    ``-- migrate: no-transaction`` executes each statement sequentially in autocommit mode
    (required by PostgreSQL for ``CREATE INDEX CONCURRENTLY``) and verifies every index is valid.
    """
    import time

    applied: list[str] = []
    files = sorted(
        (f for f in resources.files("conclave_db").joinpath("migrations").iterdir() if f.name.endswith(".sql")),
        key=lambda f: f.name,
    )
    use_iam = os.environ.get("CONCLAVE_APP_DB_IAM") == "1" and "@" in url and ":" not in url.split("://", 1)[1].split("@", 1)[0]
    conn_cls = IamConnection if use_iam else psycopg.Connection
    with conn_cls.connect(url, autocommit=True) as conn:
        # Poll pg_try_advisory_lock instead of blocking pg_advisory_lock so waiting migrators do NOT
        # hold an open statement/snapshot that deadlocks with another migrator's CREATE INDEX CONCURRENTLY.
        from conclave_telemetry import suppress_tracing

        deadline = time.monotonic() + 60.0
        with suppress_tracing():
            while True:
                got = conn.execute("select pg_try_advisory_lock(hashtext('conclave_app_schema_migrate'))").fetchone()
                if got and got[0]:
                    break
                if time.monotonic() >= deadline:
                    raise TimeoutError("timed out waiting for conclave_app_schema_migrate advisory lock")
                time.sleep(0.15)
        try:
            conn.execute(
                "create table if not exists schema_migration (name text primary key, applied_at timestamptz default now())"
            )
            done = {r[0] for r in conn.execute("select name from schema_migration").fetchall()}
            for f in files:
                if f.name in done:
                    continue
                text = f.read_text()
                first_line = text.splitlines()[0].strip() if text else ""
                if first_line == "-- migrate: no-transaction":
                    for stmt in _split_statements(text):
                        _run_concurrent_statement(conn, stmt)
                    conn.execute("insert into schema_migration (name) values (%s)", (f.name,))
                else:
                    for attempt in range(3):
                        try:
                            with conn.transaction():
                                conn.execute(text)
                                conn.execute("insert into schema_migration (name) values (%s)", (f.name,))
                            break
                        except (psycopg.errors.LockNotAvailable, psycopg.errors.DeadlockDetected):
                            if attempt == 2:
                                raise
                            time.sleep(0.5 * (attempt + 1))
                applied.append(f.name)
        finally:
            conn.execute("select pg_advisory_unlock(hashtext('conclave_app_schema_migrate'))")
    return applied
