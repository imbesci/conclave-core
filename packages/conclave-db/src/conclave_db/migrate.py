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


def apply_migrations(url: str) -> list[str]:
    """Apply every migrations/*.sql file not yet recorded, in name order, each in its own transaction."""
    applied: list[str] = []
    files = sorted(
        (f for f in resources.files("conclave_db").joinpath("migrations").iterdir() if f.name.endswith(".sql")),
        key=lambda f: f.name,
    )
    use_iam = os.environ.get("CONCLAVE_APP_DB_IAM") == "1" and "@" in url and ":" not in url.split("://", 1)[1].split("@", 1)[0]
    conn_cls = IamConnection if use_iam else psycopg.Connection
    with conn_cls.connect(url, autocommit=True) as conn:
        conn.execute("create table if not exists schema_migration (name text primary key, applied_at timestamptz default now())")
        done = {r[0] for r in conn.execute("select name from schema_migration").fetchall()}
        for f in files:
            if f.name in done:
                continue
            with conn.transaction():
                conn.execute(f.read_text())
                conn.execute("insert into schema_migration (name) values (%s)", (f.name,))
            applied.append(f.name)
    return applied
