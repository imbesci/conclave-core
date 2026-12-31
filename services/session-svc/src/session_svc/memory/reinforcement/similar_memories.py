from __future__ import annotations

from typing import Any


def _load_similar_candidates(conn, task: dict[str, Any], space: dict[str, Any], scope: str, requester):
    if scope == "session":
        body_pool = conn.execute(
            """
                select * from memory
                where scope = 'session' and space_id = %s and owner_id = %s
                  and status = 'active'
                  and coalesce(thread_root_id, '') = coalesce(%s, '')
                order by updated_at desc limit 50 for update
                """,
            (space["space_id"], requester, task.get("thread_root_id")),
        ).fetchall()
    else:
        body_pool = conn.execute(
            """
                select * from memory
                where scope = 'personal' and owner_id = %s and status = 'active'
                order by updated_at desc limit 200 for update
                """,
            (requester,),
        ).fetchall()
    return body_pool


def _load_prior_on_subject(conn, task: dict[str, Any], space: dict[str, Any], scope: str, requester, subj):
    if scope == "session":
        prior = conn.execute(
            """
                    select * from memory
                    where scope = 'session' and space_id = %s and owner_id = %s
                      and subject_key = %s and status = 'active'
                      and coalesce(thread_root_id, '') = coalesce(%s, '')
                    order by updated_at desc limit 1 for update
                    """,
            (space["space_id"], requester, subj, task.get("thread_root_id")),
        ).fetchone()
    else:
        prior = conn.execute(
            """
                    select * from memory
                    where scope = 'personal' and owner_id = %s
                      and subject_key = %s and status = 'active'
                    order by updated_at desc limit 1 for update
                    """,
            (requester, subj),
        ).fetchone()
    return prior
