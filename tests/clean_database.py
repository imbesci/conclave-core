"""Puts the shared test database back to how the migrations left it, so that test files never depend on each other."""

from __future__ import annotations

import psycopg
from psycopg import sql

_TABLES = """
select c.relname, array_agg(a.attname::text order by a.attnum) as columns
from pg_class c join pg_attribute a on a.attrelid = c.oid
where c.relnamespace = 'public'::regnamespace and c.relkind in ('r', 'p') and not c.relispartition
  and a.attnum > 0 and not a.attisdropped and a.attgenerated = ''
group by c.relname order by c.relname
"""


class CleanDatabase:
    """Keeps the rows a fresh database starts with in memory and puts exactly those back on request."""

    def __init__(self, url: str) -> None:
        self.url = url
        self.rows: dict[str, tuple[list[str], bytes]] = {}
        with psycopg.connect(url, autocommit=True) as conn:
            self.tables = conn.execute(_TABLES).fetchall()
            for name, columns in self.tables:
                data = self._read(conn, name, columns)
                if data:
                    self.rows[name] = (columns, data)
            self.sequences = conn.execute(
                "select sequencename, last_value from pg_sequences where schemaname = 'public'"
            ).fetchall()

    def restore(self) -> None:
        with psycopg.connect(self.url) as conn:
            conn.execute("set local session_replication_role = replica")
            for name, _ in self.tables:
                conn.execute(sql.SQL("delete from {}").format(sql.Identifier(name)))
            for name, (columns, data) in self.rows.items():
                with conn.cursor().copy(self._copy("copy {} ({}) from stdin", name, columns)) as copy:
                    copy.write(data)
            for name, last in self.sequences:
                conn.execute(
                    "select setval(%s::regclass, %s, %s)", (f'public."{name}"', last or 1, last is not None)
                )

    def _read(self, conn: psycopg.Connection, name: str, columns: list[str]) -> bytes:
        with conn.cursor().copy(self._copy("copy (select {1} from {0}) to stdout", name, columns)) as copy:
            return b"".join(copy)

    @staticmethod
    def _copy(statement: str, name: str, columns: list[str]) -> sql.Composed:
        return sql.SQL(statement).format(
            sql.Identifier(name), sql.SQL(", ").join(sql.Identifier(c) for c in columns)
        )
