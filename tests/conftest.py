"""Integration tests run against a real Postgres. Set CONCLAVE_TEST_PG (default postgresql://postgres@localhost:5432)."""

from __future__ import annotations

import os
import re
import tempfile
import time
import uuid
from contextlib import contextmanager
from typing import Any

import psycopg
import pytest
from psycopg.rows import dict_row

BASE = os.environ.get("CONCLAVE_TEST_PG", "postgresql://postgres@localhost:5432")
DB = os.environ.get("CONCLAVE_TEST_DB", "conclave_core_test")
assert re.fullmatch(r"conclave_core_test[a-z0-9_]*", DB), f"CONCLAVE_TEST_DB must start with conclave_core_test: {DB!r}"
# CONCLAVE_TEST_APP_ROLE=conclave_core has the services under test work with that role's privileges, as they do when
# deployed, so a grant that is missing fails here too. The tests' own SQL stays the superuser's.
APP_ROLE = os.environ.get("CONCLAVE_TEST_APP_ROLE", "")
assert re.fullmatch(r"[a-z_][a-z0-9_]*|", APP_ROLE), f"CONCLAVE_TEST_APP_ROLE is not a role name: {APP_ROLE!r}"
# Bind static test service auth before any unit test imports conclave_service (which reads these at import time).
os.environ["CONCLAVE_SERVICE_AUTH"] = "static"
os.environ["CONCLAVE_SERVICE_TOKEN"] = "test-token"


def ok(resp, expected: int | tuple[int, ...] | None = None):
    """Assert an HTTP TestClient response succeeded and return its decoded JSON."""
    if expected is not None:
        allowed = (expected,) if isinstance(expected, int) else expected
        assert resp.status_code in allowed, f"expected {allowed}, got {resp.status_code}: {resp.text}"
    else:
        assert resp.status_code < 300, f"{resp.status_code}: {resp.text}"
    return resp.json() if resp.content else None


class CoreFactory:
    """Shared test factory eliminating repetitive group/principal/room/task/artifact setup across test suites."""

    def __init__(self, apps: dict[str, Any], prefix: str | None = None) -> None:
        self.apps = apps
        self.s = apps["session"]
        self.p = apps["policy"]
        self.b = apps["broker"]
        self.tag = prefix or uuid.uuid4().hex[:6]

    def uid(self, name: str) -> str:
        return f"{name}_{self.tag}"

    def group(self, gid: str, name: str | None = None, *, allow_release: bool = True, raw: bool = False) -> str:
        full = gid if raw else self.uid(gid)
        ok(self.s.post("/v1/groups", json={"group_id": full, "display_name": name or full, "allow_release": allow_release}))
        return full

    def principal(
        self,
        pid: str,
        name: str | None = None,
        *,
        groups: list[str] | None = None,
        barrier: str | None = None,
        is_compliance: bool = False,
        raw: bool = False,
    ) -> str:
        full = pid if raw else self.uid(pid)
        payload: dict[str, Any] = {
            "principal_id": full,
            "display_name": name or full,
            "groups": list(groups or []),
            "is_compliance": is_compliance,
        }
        if barrier is not None:
            payload["barrier"] = barrier
        ok(self.s.post("/v1/principals", json=payload))
        return full

    def role(self, pid: str, role: str, scope_id: str = "*") -> dict[str, Any]:
        return ok(self.s.post("/v1/roles", json={"principal_id": pid, "role": role, "scope_id": scope_id}))

    def label(self, all_of: list[str] | None = None, any_of: list[str] | None = None) -> int:
        return int(ok(self.p.post("/v1/labels:intern", json={"all_of": list(all_of or []), "any_of": list(any_of or [])}))["label_id"])

    def space(
        self,
        created_by: str,
        members: list[str] | None = None,
        *,
        name: str = "Room",
        kind: str = "private",
        admission: dict[str, Any] | None = None,
        division_id: str | None = None,
    ) -> str:
        body: dict[str, Any] = {
            "kind": kind,
            "name": name,
            "created_by": created_by,
            "members": [m for m in (members or []) if m != created_by],
        }
        if admission is not None:
            body["admission"] = admission
        if division_id is not None:
            body["division_id"] = division_id
        return ok(self.s.post("/v1/spaces", json=body))["space_id"]

    def task(
        self,
        space_id: str,
        requested_by: str,
        *,
        role: str = "lead",
        thread_root_id: str | None = None,
        purpose: str | None = None,
    ) -> dict[str, Any]:
        body: dict[str, Any] = {"space_id": space_id, "requested_by": requested_by, "agent_role": role}
        if thread_root_id:
            body["thread_root_id"] = thread_root_id
        if purpose:
            body["purpose"] = purpose
        return ok(self.s.post("/v1/tasks", json=body))

    def message(
        self,
        space_id: str,
        author: str,
        text: str,
        *,
        kind: str = "chat",
        task_id: str | None = None,
        label_ids: list[int] | None = None,
        thread_root_id: str | None = None,
    ) -> dict[str, Any]:
        body: dict[str, Any] = {"author": author, "kind": kind, "body": {"text": text}}
        if task_id:
            body["task_id"] = task_id
        if label_ids is not None:
            body["label_ids"] = label_ids
        if thread_root_id:
            body["thread_root_id"] = thread_root_id
        return ok(self.s.post(f"/v1/spaces/{space_id}/messages", json=body))

    def upload(
        self,
        space_id: str,
        uploaded_by: str,
        name: str = "doc.pdf",
        *,
        kind: str = "pdf",
        text: str = "Sample document text",
        label_ids: list[int] | None = None,
    ) -> str:
        payload: dict[str, Any] = {
            "uploaded_by": uploaded_by,
            "uri": f"file:///tmp/{uuid.uuid4().hex[:8]}-{name}",
            "name": name,
            "kind": kind,
            "size_bytes": max(1, len(text.encode())),
            "chunks": [{"ord": 0, "page": 1, "heading": "", "text": text}],
        }
        if label_ids is not None:
            payload["label_ids"] = label_ids
        return ok(self.s.post(f"/v1/spaces/{space_id}/uploads", json=payload))["artifact_id"]

    @contextmanager
    def tx(self):
        with psycopg.connect(os.environ["CONCLAVE_APP_DB_URL"], row_factory=dict_row) as conn:
            yield conn
            conn.commit()

    def sql(self, query: str, *args: Any):
        with psycopg.connect(os.environ["CONCLAVE_APP_DB_URL"], autocommit=True, row_factory=dict_row) as conn:
            cur = conn.execute(query, args)
            return cur.fetchall() if cur.description else None


def settle() -> None:
    """Wait until every transaction open now has ended, on any database of this Postgres. Until then a reader that goes by
    the oldest open one (a grid's cursor, the audit export) rightly holds back, or repeats, what was just written."""
    with psycopg.connect(os.environ["CONCLAVE_APP_DB_URL"], autocommit=True) as conn:
        (now,) = conn.execute("select pg_current_xact_id()::text").fetchone()
        for _ in range(600):
            if conn.execute("select pg_snapshot_xmin(pg_current_snapshot()) > %s::text::xid8", (now,)).fetchone()[0]:
                return
            time.sleep(0.1)
    raise AssertionError("a transaction has been open on this Postgres for a minute")


@pytest.fixture(scope="session")
def apps():
    with psycopg.connect(f"{BASE}/postgres", autocommit=True) as conn:
        conn.execute(f"drop database if exists {DB} with (force)")
        conn.execute(f"create database {DB}")
    url = f"{BASE}/{DB}"
    os.environ["CONCLAVE_APP_DB_URL"] = url
    os.environ["CONCLAVE_SERVICE_AUTH"] = "static"
    os.environ["CONCLAVE_SERVICE_TOKEN"] = "test-token"
    os.environ["CONCLAVE_BROKER_KEY_FILE"] = os.path.join(tempfile.mkdtemp(), "broker.pem")
    os.environ.setdefault("CONCLAVE_BACKGROUND_JOBS", "0")

    from conclave_db import apply_migrations

    apply_migrations(url)
    # M-5: Disable autovacuum on the throwaway test DB so background `ANALYZE` workers never hold an old
    # transaction open and pin `_horizon()` during integration test runs on a shared Postgres cluster.
    with psycopg.connect(url, autocommit=True) as conn:
        for (tbl,) in conn.execute("select tablename from pg_tables where schemaname = 'public'").fetchall():
            conn.execute(f'alter table "{tbl}" set (autovacuum_enabled = false)')
        # Claim checks ship turned off. Most of what they do is tested here, so they are on unless a test turns them off.
        conn.execute("update feature_flag set default_enabled = true where feature_key = 'verification.answers'")

    # Each service opens its pool when it is imported, and that is the only time it reads the address.
    if APP_ROLE:
        os.environ["CONCLAVE_APP_DB_URL"] = f"{url}?options=-c%20role%3D{APP_ROLE}"
    from broker_svc.app import app as broker
    from fastapi.testclient import TestClient
    from policy_svc.app import app as policy
    from session_svc.app import app as session

    os.environ["CONCLAVE_APP_DB_URL"] = url
    headers = {"Authorization": "Bearer test-token", "X-Conclave-Service": "tests"}
    return {
        "session": TestClient(session, headers=headers),
        "policy": TestClient(policy, headers=headers),
        "broker": TestClient(broker, headers=headers),
    }


@pytest.fixture
def cf(apps) -> CoreFactory:
    return CoreFactory(apps)


@pytest.fixture(scope="session")
def db_sql(apps):
    def _run(query: str, *args: Any):
        with psycopg.connect(os.environ["CONCLAVE_APP_DB_URL"], autocommit=True, row_factory=dict_row) as conn:
            cur = conn.execute(query, args)
            return cur.fetchall() if cur.description else None

    return _run
