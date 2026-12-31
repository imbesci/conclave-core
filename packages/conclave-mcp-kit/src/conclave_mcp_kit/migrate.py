from __future__ import annotations

import argparse
import os
import re
from importlib import resources
from urllib.parse import urlparse

import psycopg
from psycopg import sql

_DB_NAME_RE = re.compile(r"^[a-zA-Z_][a-zA-Z0-9_-]{0,62}$")


def apply_migrations(url: str, package: str) -> list[str]:
    """Apply ``<package>/migrations/*.sql`` not yet recorded, in name order, one transaction each.

    Runs as the store's admin role. ``{reader}`` and ``{ingest}`` in a file are replaced with the role names, so
    the same SQL works locally and on RDS.
    """
    reader = os.environ.get("CONCLAVE_STORE_READER_ROLE", "conclave_mcp_reader")
    ingest = os.environ.get("CONCLAVE_STORE_INGEST_ROLE", "conclave_ingest")
    files = sorted(
        (f for f in resources.files(package).joinpath("migrations").iterdir() if f.name.endswith(".sql")),
        key=lambda f: f.name,
    )
    applied: list[str] = []
    with psycopg.connect(url, autocommit=True) as conn:
        conn.execute(
            "create table if not exists schema_migration (name text primary key, applied_at timestamptz default now())"
        )
        done = {r[0] for r in conn.execute("select name from schema_migration").fetchall()}
        for f in files:
            if f.name in done:
                continue
            sql = f.read_text().replace("{reader}", reader).replace("{ingest}", ingest)
            with conn.transaction():
                conn.execute(sql)
                conn.execute("insert into schema_migration (name) values (%s)", (f.name,))
            applied.append(f.name)
    return applied


def ensure_database(admin_url: str, name: str) -> None:
    """Create a database if it is missing (local development, tests, and RDS bootstrap)."""
    if not _DB_NAME_RE.fullmatch(name):
        raise ValueError(f"invalid database name: {name!r}")
    with psycopg.connect(admin_url, autocommit=True) as conn:
        if not conn.execute("select 1 from pg_database where datname = %s", (name,)).fetchone():
            conn.execute(sql.SQL("create database {}").format(sql.Identifier(name)))


def main() -> None:
    parser = argparse.ArgumentParser(description="Apply a store's migrations")
    parser.add_argument("package", help="python package holding a migrations/ folder, e.g. store1_mcp")
    parser.add_argument("--url", default=os.environ.get("CONCLAVE_STORE_ADMIN_URL"))
    parser.add_argument("--create-db", action="store_true", help="create the database first if missing")
    args = parser.parse_args()
    if args.create_db and args.url:
        parsed = urlparse(args.url)
        db_name = parsed.path.lstrip("/")
        if db_name:
            ensure_database(f"{parsed.scheme}://{parsed.netloc}/postgres", db_name)
    for name in apply_migrations(args.url, args.package):
        print(f"applied {name}")
