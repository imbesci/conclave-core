from __future__ import annotations

import asyncio
import contextlib
import functools
import logging
import os
import threading
import time
from collections.abc import AsyncIterator, Iterable
from contextlib import asynccontextmanager
from typing import Any
from urllib.parse import urlparse

import psycopg
from psycopg.rows import dict_row

log = logging.getLogger("conclave.mcp.stores")
_POOL_MISSING_WARNED = False

try:
    from psycopg_pool import AsyncConnectionPool
except ImportError:  # pragma: no cover - psycopg-pool is installed via psycopg[binary,pool]
    AsyncConnectionPool = None  # type: ignore[assignment,misc]

_IAM_TOKEN_LOCK = threading.Lock()
_IAM_TOKEN_CACHE: dict[tuple[str, int, str, str], tuple[str, float]] = {}
_IAM_TOKEN_TTL_SECONDS = 600.0  # RDS IAM auth tokens stay valid for 15 minutes (900s)

_LOOP_POOLS_LOCK = threading.Lock()
_LOOP_POOLS: dict[int, tuple[asyncio.AbstractEventLoop, dict[tuple[str, bool], Any]]] = {}
_LOOP_LOCKS: dict[int, asyncio.Lock] = {}


@functools.cache
def _rds_client(region: str):
    import boto3

    return boto3.client("rds", region_name=region)


def _iam_token_cached(url: str) -> tuple[str | None, tuple[str, int, str, str]]:
    parsed = urlparse(url)
    region = os.environ.get("AWS_REGION", "us-east-1")
    key = (parsed.hostname or "", parsed.port or 5432, parsed.username or "", region)
    now = time.monotonic()
    with _IAM_TOKEN_LOCK:
        hit = _IAM_TOKEN_CACHE.get(key)
        if hit is not None and now < hit[1]:
            return hit[0], key
    return None, key


def _iam_kwargs(url: str) -> dict[str, Any]:
    """On AWS (``CONCLAVE_STORE_IAM=1``) the password is a cached 10-minute RDS IAM token from the pod's role."""
    if os.environ.get("CONCLAVE_STORE_IAM") != "1":
        return {}
    token, key = _iam_token_cached(url)
    if token is None:
        host, port, user, region = key
        token = _rds_client(region).generate_db_auth_token(host, port, user, region)
        with _IAM_TOKEN_LOCK:
            _IAM_TOKEN_CACHE[key] = (token, time.monotonic() + _IAM_TOKEN_TTL_SECONDS)
    return {"password": token, "sslmode": "require"}


async def _iam_kwargs_async(url: str) -> dict[str, Any]:
    """Non-blocking IAM token fetch: serves cache hits synchronously, offloads botocore misses to a worker thread."""
    if os.environ.get("CONCLAVE_STORE_IAM") != "1":
        return {}
    token, _key = _iam_token_cached(url)
    if token is not None:
        return {"password": token, "sslmode": "require"}
    return await asyncio.to_thread(_iam_kwargs, url)


def _evict_iam_token(url: str) -> None:
    _, key = _iam_token_cached(url)
    with _IAM_TOKEN_LOCK:
        _IAM_TOKEN_CACHE.pop(key, None)


def _is_connection_timeout(exc: BaseException) -> bool:
    timeout_cls = getattr(psycopg.errors, "ConnectionTimeout", None)
    return timeout_cls is not None and isinstance(exc, timeout_cls)


_POOL_TCP_KWARGS: dict[str, Any] = {
    "connect_timeout": 5,
    "keepalives_idle": 5,
    "keepalives_interval": 5,
    "keepalives_count": 2,
    "tcp_user_timeout": 10000,
}


class _IamAsyncConnection(psycopg.AsyncConnection):
    """Supplies a cached RDS IAM auth token whenever the pool opens a fresh physical connection."""

    @classmethod
    async def connect(cls, conninfo: str = "", **kwargs: Any):  # type: ignore[override]
        iam = await _iam_kwargs_async(conninfo)
        try:
            return await super().connect(conninfo, **{**kwargs, **iam})
        except psycopg.OperationalError as exc:
            if os.environ.get("CONCLAVE_STORE_IAM") != "1" or _is_connection_timeout(exc):
                raise
            _evict_iam_token(conninfo)
            fresh_iam = await _iam_kwargs_async(conninfo)
            return await super().connect(conninfo, **{**kwargs, **fresh_iam})


async def _reset_connection(conn: psycopg.AsyncConnection) -> None:
    """Clear session-level GUCs, role/session authorization, and session advisory locks before reuse."""
    async with conn.pipeline():
        await conn.execute("reset all")
        await conn.execute("reset session authorization")
        await conn.execute("select pg_advisory_unlock_all()")
    await conn.commit()


def _sweep_closed_loops() -> None:
    """Reclaim pools bound to already-closed event loops (e.g., per-test asyncio.run loops) to avoid leaking sockets."""
    stale: list[dict[tuple[str, bool], Any]] = []
    with _LOOP_POOLS_LOCK:
        for lid, (lp, pools) in list(_LOOP_POOLS.items()):
            if lp.is_closed():
                _LOOP_POOLS.pop(lid, None)
                _LOOP_LOCKS.pop(lid, None)
                stale.append(pools)
    for pools in stale:
        for pool in pools.values():
            idle = getattr(pool, "_pool", None)
            if idle is not None:
                for conn in list(idle):
                    with contextlib.suppress(Exception):
                        pgconn = getattr(conn, "pgconn", None)
                        if pgconn is not None and not pgconn.closed:
                            pgconn.finish()
                idle.clear()


async def _pool_for(url: str) -> Any | None:
    global _POOL_MISSING_WARNED
    if AsyncConnectionPool is None:
        if not _POOL_MISSING_WARNED:
            _POOL_MISSING_WARNED = True
            log.warning("psycopg_pool is not installed; falling back to unpooled per-call store connections")
        return None
    if os.environ.get("CONCLAVE_STORE_POOL", "1") == "0":
        return None
    _sweep_closed_loops()
    loop = asyncio.get_running_loop()
    lid = id(loop)
    use_iam = os.environ.get("CONCLAVE_STORE_IAM") == "1"
    pool_key = (url, use_iam)
    with _LOOP_POOLS_LOCK:
        entry = _LOOP_POOLS.get(lid)
        if entry is not None and entry[0] is loop:
            existing = entry[1].get(pool_key)
            if existing is not None and not existing.closed:
                return existing
        lock = _LOOP_LOCKS.get(lid)
        if lock is None or (entry is not None and entry[0] is not loop):
            lock = asyncio.Lock()
            _LOOP_LOCKS[lid] = lock
    async with lock:
        with _LOOP_POOLS_LOCK:
            entry = _LOOP_POOLS.get(lid)
            if entry is None or entry[0] is not loop:
                pools: dict[tuple[str, bool], Any] = {}
                _LOOP_POOLS[lid] = (loop, pools)
            else:
                pools = entry[1]
            existing = pools.get(pool_key)
            if existing is not None and not existing.closed:
                return existing
        max_size = max(1, int(os.environ.get("CONCLAVE_STORE_POOL_MAX", "10")))
        conn_cls = _IamAsyncConnection if use_iam else psycopg.AsyncConnection
        pool = AsyncConnectionPool(
            url,
            min_size=0,
            max_size=max_size,
            max_idle=60.0,
            timeout=5.0,
            reconnect_timeout=30.0,
            check=AsyncConnectionPool.check_connection,
            reset=_reset_connection,
            kwargs={"row_factory": dict_row, **_POOL_TCP_KWARGS},
            connection_class=conn_cls,
            open=False,
        )
        await pool.open()
        with _LOOP_POOLS_LOCK:
            _LOOP_POOLS.setdefault(lid, (loop, {}))[1][pool_key] = pool
        return pool


async def close_pools() -> None:
    """Close all store pools bound to the current event loop (useful for clean test/service shutdown)."""
    loop = asyncio.get_running_loop()
    lid = id(loop)
    with _LOOP_POOLS_LOCK:
        entry = _LOOP_POOLS.pop(lid, None)
        _LOOP_LOCKS.pop(lid, None)
    if not entry:
        return
    for pool in entry[1].values():
        if not pool.closed:
            await pool.close()
    _sweep_closed_loops()


async def connect(url: str, *, application_name: str | None = None) -> psycopg.AsyncConnection:
    kw = await _iam_kwargs_async(url)
    kw.setdefault("connect_timeout", 5)
    if application_name:
        kw["application_name"] = application_name[:63]
    try:
        return await psycopg.AsyncConnection.connect(url, row_factory=dict_row, **kw)
    except psycopg.OperationalError as exc:
        if os.environ.get("CONCLAVE_STORE_IAM") != "1" or _is_connection_timeout(exc):
            raise
        _evict_iam_token(url)
        kw = await _iam_kwargs_async(url)
        kw.setdefault("connect_timeout", 5)
        if application_name:
            kw["application_name"] = application_name[:63]
        return await psycopg.AsyncConnection.connect(url, row_factory=dict_row, **kw)


def connect_sync(url: str, *, application_name: str | None = None) -> psycopg.Connection:
    kw = _iam_kwargs(url)
    kw.setdefault("connect_timeout", 5)
    if application_name:
        kw["application_name"] = application_name[:63]
    try:
        return psycopg.connect(url, row_factory=dict_row, **kw)
    except psycopg.OperationalError as exc:
        if os.environ.get("CONCLAVE_STORE_IAM") != "1" or _is_connection_timeout(exc):
            raise
        _evict_iam_token(url)
        kw = _iam_kwargs(url)
        kw.setdefault("connect_timeout", 5)
        if application_name:
            kw["application_name"] = application_name[:63]
        return psycopg.connect(url, row_factory=dict_row, **kw)


@asynccontextmanager
async def labeled_tx(
    url: str,
    permitted_label_ids: Iterable[int],
    *,
    application_name: str | None = None,
) -> AsyncIterator[psycopg.AsyncConnection]:
    """One read-only transaction for one call, as the reader role, with the epoch's permitted labels set.

    Row-level security reads ``app.permitted_labels``; ``app.permitted_labels`` and ``application_name``
    are transaction-local (``set_config(..., true)``), and pooled connections run ``RESET ALL``,
    ``RESET SESSION AUTHORIZATION``, and ``pg_advisory_unlock_all()`` before return to clear session-level
    GUCs, role/session authorization, and session advisory locks across calls.
    """
    ids = "{" + ",".join(str(int(i)) for i in permitted_label_ids) + "}"
    app_name = application_name[:63] if application_name else None
    pool = await _pool_for(url)
    if pool is not None:
        async with pool.connection() as conn, conn.transaction():
            async with conn.pipeline():
                await conn.execute("set transaction isolation level repeatable read, read only")
                if app_name:
                    await conn.execute(
                        "select set_config('app.permitted_labels', %s, true), set_config('application_name', %s, true)",
                        (ids, app_name),
                    )
                else:
                    await conn.execute("select set_config('app.permitted_labels', %s, true)", (ids,))
            yield conn
        return

    conn = await connect(url, application_name=app_name)
    try:
        async with conn.transaction():
            async with conn.pipeline():
                await conn.execute("set transaction isolation level repeatable read, read only")
                await conn.execute("select set_config('app.permitted_labels', %s, true)", (ids,))
            yield conn
    finally:
        await conn.close()
