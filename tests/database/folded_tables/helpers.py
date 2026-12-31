"""What the folded tables still guarantee (migrations 0051 to 0062), through the API wherever there is one.

``tests/database/upgrade`` checks that existing rows arrive. This checks that the rules they lived under still hold.
"""

from __future__ import annotations

import psycopg
import pytest

from tests.conftest import CoreFactory, ok


class World:
    def __init__(self, apps) -> None:
        self.f = CoreFactory(apps)
        self.s, self.sql, self.tag = self.f.s, self.f.sql, self.f.tag
        self.group = self.f.group("open")
        self.boss, self.ann, self.bob = (
            self.f.principal(n, n.title(), groups=[self.group]) for n in ("boss", "ann", "bob")
        )
        self.f.role(self.boss, "super_admin")

    def one(self, query: str, *args):
        rows = self.sql(query, *args)
        return rows[0] if rows else None

    def job(self, name: str):
        from session_svc.app import db
        from session_svc.automation.jobs import run_job

        return run_job(db, name)

    def version(self) -> int:
        return self.one("select max(version) as v from platform_config")["v"]

    def run(self, room: str, by: str) -> str:
        """A run in ``room``. Its agent is defined here only for when no other test has: theirs go first."""
        ok(
            self.s.post(
                "/v1/agent-definitions",
                json={"role": "lead", "version": -1, "tools": ["actions.email_send"], "model": "m"},
            )
        )
        return self.f.task(room, by)["task_id"]


def refused(conn, statement: str, *args) -> None:
    """``statement`` is not the service's to make. Only that statement is taken back."""
    with pytest.raises(psycopg.errors.InsufficientPrivilege), conn.transaction():
        conn.execute(statement, args)
