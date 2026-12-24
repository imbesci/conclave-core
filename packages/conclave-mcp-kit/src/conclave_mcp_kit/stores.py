from __future__ import annotations

import os
from collections.abc import AsyncIterator, Iterable
from contextlib import asynccontextmanager
from urllib.parse import urlparse

import psycopg
from psycopg.rows import dict_row


def _iam_kwargs(url: str) -> dict:
    """On AWS (``CONCLAVE_STORE_IAM=1``) the password is a fresh 15-minute RDS IAM token from the pod's role.

    The token only gates login, so connections are opened per call and closed afterwards: nothing reusable is
    held, and no database password exists anywhere.
    """
    if os.environ.get("CONCLAVE_STORE_IAM") != "1":
        return {}
    import boto3

    parsed = urlparse(url)
    region = os.environ.get("AWS_REGION", "us-east-1")
    token = boto3.client("rds", region_name=region).generate_db_auth_token(
        parsed.hostname, parsed.port or 5432, parsed.username, region
    )
    return {"password": token, "sslmode": "require"}


async def connect(url: str, *, application_name: str | None = None) -> psycopg.AsyncConnection:
    kw = _iam_kwargs(url)
    if application_name:
        kw["application_name"] = application_name[:63]
    return await psycopg.AsyncConnection.connect(url, row_factory=dict_row, **kw)


def connect_sync(url: str, *, application_name: str | None = None) -> psycopg.Connection:
    kw = _iam_kwargs(url)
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

    Row-level security reads ``app.permitted_labels``; the setting is transaction-local, so it can't leak into
    another call even if a connection were reused. Setting ``application_name`` ties database logs back to
    the exact task and person.
    """
    conn = await connect(url, application_name=application_name)
    try:
        async with conn.transaction():
            await conn.execute("set transaction isolation level repeatable read, read only")
            ids = "{" + ",".join(str(int(i)) for i in permitted_label_ids) + "}"
            await conn.execute("select set_config('app.permitted_labels', %s, true)", (ids,))
            yield conn
    finally:
        await conn.close()
