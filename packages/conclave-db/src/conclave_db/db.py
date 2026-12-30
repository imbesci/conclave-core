from __future__ import annotations

import atexit
import functools
import logging
import os
import threading
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from typing import Any

import psycopg
from conclave_telemetry import (
    current_trace_headers,
    current_trace_id,
    suppress_tracing,
    trace_id_from_traceparent,
)
from psycopg.rows import dict_row
from psycopg_pool import ConnectionPool

log = logging.getLogger("conclave.db")

_WRITE_KEYWORDS = (
    "insert ",
    "update ",
    "delete ",
    "merge ",
    "returning ",
    "set_config",
    "pg_notify",
    "nextval",
    "setval",
    "create ",
    "alter ",
    "drop ",
    "truncate ",
    "copy ",
    "call ",
    "do ",
    "lock ",
    "for update",
    "for no key update",
    "for share",
    "for key share",
)


def _is_read_only_select(sql_text: str) -> bool:
    s = sql_text.lstrip().lower()
    if not s.startswith(("select ", "with ")):
        return False
    return not any(kw in s for kw in _WRITE_KEYWORDS)


def set_tx_trace_context(
    conn: psycopg.Connection,
    *,
    trace_id: str | None = None,
    traceparent: str | None = None,
) -> None:
    """Bind (or clear with empty strings) transaction-local W3C trace GUCs for INSERT defaults & WORM triggers."""
    tid = trace_id or trace_id_from_traceparent(traceparent) or ""
    tp = traceparent or ""
    with suppress_tracing():
        conn.execute(
            "select set_config('conclave.trace_id', %s, true), "
            "set_config('conclave.traceparent', %s, true)",
            (tid, tp),
        )

IDLE_IN_TRANSACTION_MS = 5 * 60 * 1000

_COMMIT_HOOKS_LOCK = threading.Lock()
_COMMIT_HOOKS: dict[int, list[Callable[[], None]]] = {}


def after_commit(conn: psycopg.Connection | None, fn: Callable[[], None]) -> None:
    """Schedule ``fn`` to run immediately after ``conn``'s enclosing ``Database.tx()`` commits.

    If ``conn`` is None or not inside an active ``Database.tx()`` block, ``fn`` runs immediately.
    If the transaction rolls back, scheduled callbacks are discarded without running.
    """
    if conn is None:
        fn()
        return
    with _COMMIT_HOOKS_LOCK:
        hooks = _COMMIT_HOOKS.get(id(conn))
        if hooks is not None:
            hooks.append(fn)
            return
    fn()


def connect_url() -> str:
    """Database URL from the environment.

    Locally: ``CONCLAVE_APP_DB_URL=postgresql://postgres@localhost:5432/conclave_app``.
    On AWS: set ``CONCLAVE_APP_DB_IAM=1`` plus host/user/db and the pool asks RDS for a 15-minute IAM auth token
    for every new connection, so no password is stored anywhere.
    """
    url = os.environ.get("CONCLAVE_APP_DB_URL")
    if url:
        return url
    return "postgresql://postgres@localhost:5432/conclave_app"


_RDS_TOKEN_LOCK = threading.Lock()
_RDS_TOKEN_CACHE: dict[tuple[str, int, str, str], tuple[str, float]] = {}
_RDS_TOKEN_TTL_SECONDS = 600.0  # RDS IAM auth tokens stay valid for 15 minutes (900s)


@functools.cache
def _rds_client(region: str):
    import boto3

    return boto3.client("rds", region_name=region)


def _iam_password() -> str:
    host = os.environ["CONCLAVE_APP_DB_HOST"]
    port = int(os.environ.get("CONCLAVE_APP_DB_PORT", "5432"))
    user = os.environ["CONCLAVE_APP_DB_USER"]
    region = os.environ.get("AWS_REGION", "us-east-1")
    key = (host, port, user, region)
    now = time.monotonic()
    with _RDS_TOKEN_LOCK:
        hit = _RDS_TOKEN_CACHE.get(key)
        if hit is not None and now < hit[1]:
            return hit[0]
    token = _rds_client(region).generate_db_auth_token(host, port, user, region)
    with _RDS_TOKEN_LOCK:
        _RDS_TOKEN_CACHE[key] = (token, time.monotonic() + _RDS_TOKEN_TTL_SECONDS)
    return token


def _evict_iam_password() -> None:
    host = os.environ["CONCLAVE_APP_DB_HOST"]
    port = int(os.environ.get("CONCLAVE_APP_DB_PORT", "5432"))
    user = os.environ["CONCLAVE_APP_DB_USER"]
    region = os.environ.get("AWS_REGION", "us-east-1")
    with _RDS_TOKEN_LOCK:
        _RDS_TOKEN_CACHE.pop((host, port, user, region), None)


class IamConnection(psycopg.Connection):
    """Asks RDS for a cached (10m) IAM auth token for every new connection (evicts & retries once on auth failure)."""

    @classmethod
    def connect(cls, conninfo: str = "", **kwargs: Any):  # type: ignore[override]
        kw = {**kwargs, "password": _iam_password()}
        kw.setdefault("sslmode", "require")
        try:
            return super().connect(conninfo, **kw)
        except psycopg.OperationalError as exc:
            timeout_cls = getattr(psycopg.errors, "ConnectionTimeout", None)
            if timeout_cls is not None and isinstance(exc, timeout_cls):
                raise
            _evict_iam_password()
            kw["password"] = _iam_password()
            return super().connect(conninfo, **kw)


class Database:
    """A small pool wrapper. Every connection returns rows as dicts."""

    def __init__(self, url: str | None = None, min_size: int | None = None, max_size: int | None = None) -> None:
        self.url = url or connect_url()
        eff_min = min_size if min_size is not None else max(1, int(os.environ.get("CONCLAVE_DB_POOL_MIN", "1")))
        eff_max = max_size if max_size is not None else max(eff_min, int(os.environ.get("CONCLAVE_DB_POOL_MAX", "20")))
        kwargs: dict[str, Any] = {"row_factory": dict_row, "autocommit": False}
        if "options=" not in self.url:
            # A connection left open in the middle of a transaction holds its locks and every event behind it.
            kwargs["options"] = f"-c idle_in_transaction_session_timeout={IDLE_IN_TRANSACTION_MS}"
        connection_class = IamConnection if os.environ.get("CONCLAVE_APP_DB_IAM") == "1" else psycopg.Connection
        self.pool = ConnectionPool(
            self.url,
            min_size=eff_min,
            max_size=eff_max,
            kwargs=kwargs,
            connection_class=connection_class,
            open=True,
        )
        atexit.register(self.close)

    @contextmanager
    def readonly(self) -> Iterator[psycopg.Connection]:
        """Autocommit read-only checkout: avoids BEGIN / set_config / COMMIT round-trips for pure SELECT reads."""
        with self.pool.connection() as conn:
            conn.autocommit = True
            try:
                yield conn
            finally:
                if not conn.closed:
                    conn.autocommit = False

    @contextmanager
    def tx(self, *, bind_trace: bool = True) -> Iterator[psycopg.Connection]:
        with self.pool.connection() as conn:
            key = id(conn)
            with _COMMIT_HOOKS_LOCK:
                _COMMIT_HOOKS[key] = []
            committed = False
            try:
                with conn.transaction():
                    if bind_trace:
                        tid = current_trace_id()
                        if tid:
                            hdrs = current_trace_headers()
                            set_tx_trace_context(
                                conn,
                                trace_id=tid,
                                traceparent=hdrs.get("traceparent"),
                            )
                    yield conn
                committed = True
            finally:
                with _COMMIT_HOOKS_LOCK:
                    hooks = _COMMIT_HOOKS.pop(key, [])
            if committed:
                for fn in hooks:
                    try:
                        fn()
                    except Exception as exc:  # noqa: BLE001 - post-commit listeners must not break committed writes
                        log.debug("after_commit hook error: %s", exc)

    def one(self, sql: str, *params: Any) -> dict | None:
        if _is_read_only_select(sql):
            with self.readonly() as conn:
                return conn.execute(sql, params).fetchone()
        with self.tx(bind_trace=True) as conn:
            return conn.execute(sql, params).fetchone()

    def all(self, sql: str, *params: Any) -> list[dict]:
        if _is_read_only_select(sql):
            with self.readonly() as conn:
                return conn.execute(sql, params).fetchall()
        with self.tx(bind_trace=True) as conn:
            return conn.execute(sql, params).fetchall()

    def execute(self, sql: str, *params: Any) -> None:
        with self.tx() as conn:
            conn.execute(sql, params)

    def check(self) -> None:
        """Raise unless a query gets through within a few seconds."""
        with self.pool.connection(timeout=3) as conn:
            conn.execute("select 1")

    def close(self) -> None:
        if not self.pool.closed:
            self.pool.close(timeout=1)
