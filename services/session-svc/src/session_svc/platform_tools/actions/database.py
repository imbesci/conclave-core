from __future__ import annotations

from conclave_db import Database

_DB: Database | None = None


def _use_database(db: Database) -> None:
    global _DB
    _DB = db


def _current_database() -> Database | None:
    return _DB
