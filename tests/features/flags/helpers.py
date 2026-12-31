"""Feature flags: defaults, scoped allow/deny, private-room policy, ownership, Temporal approvals, safety invariants, and tool gating."""

import os

import psycopg
from psycopg.rows import dict_row

P = "ff_"


def _sql(q, *args):
    with psycopg.connect(os.environ["CONCLAVE_APP_DB_URL"], autocommit=True, row_factory=dict_row) as conn:
        cur = conn.execute(q, args)
        return cur.fetchall() if cur.description else None
