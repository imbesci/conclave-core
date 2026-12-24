"""Integration tests run against a real Postgres. Set CONCLAVE_TEST_PG (default postgresql://postgres@localhost:5432)."""

import os
import tempfile

import psycopg
import pytest

BASE = os.environ.get("CONCLAVE_TEST_PG", "postgresql://postgres@localhost:5432")
DB = "conclave_core_test"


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

    from broker_svc.app import app as broker
    from fastapi.testclient import TestClient
    from policy_svc.app import app as policy
    from session_svc.app import app as session

    headers = {"Authorization": "Bearer test-token", "X-Conclave-Service": "tests"}
    return {
        "session": TestClient(session, headers=headers),
        "policy": TestClient(policy, headers=headers),
        "broker": TestClient(broker, headers=headers),
    }
