from __future__ import annotations

from session_svc.automation.jobs import periodic
from session_svc.memory.closing_changes import expire_memory_change_in_tx
from session_svc.memory.embeddings.backfill import embed_pending_memories_with_db
from session_svc.memory.embeddings.queries import delete_stale_memory_embeddings
from session_svc.memory.memory_rules import CANDIDATE_EXPIRY_DAYS, SESSION_MEMORY_IDLE_DAYS


@periodic("memory-hygiene", seconds=3600)
def run_memory_hygiene(conn) -> int:
    """Expire unreinforced candidates (>30d), valid_until memories, cold session memories (>14d idle),
    stale embeddings, and timed-out memory_change_requests (H5: system_memory_op + per-step savepoints)."""
    changed = 0
    conn.execute("select set_config('conclave.system_memory_op', '1', true)")

    with conn.transaction():
        cand = conn.execute(
            """
            update memory
            set status = 'expired', updated_at = now(), updated_by = 'system'
            where status = 'candidate'
              and updated_at < now() - make_interval(days => %s)
            returning memory_id
            """,
            (CANDIDATE_EXPIRY_DAYS,),
        ).fetchall()
        changed += len(cand)

    with conn.transaction():
        vu = conn.execute(
            """
            update memory
            set status = 'expired', updated_at = now(), updated_by = 'system'
            where status = 'active'
              and valid_until is not null
              and valid_until <= now()
            returning memory_id
            """
        ).fetchall()
        changed += len(vu)

    with conn.transaction():
        sess = conn.execute(
            """
            update memory m
            set status = 'expired', updated_at = now(), updated_by = 'system'
            where m.scope = 'session'
              and m.status = 'active'
              and m.updated_at < now() - make_interval(days => %s)
              and not exists (
                select 1 from message msg
                where msg.space_id = m.space_id
                  and msg.created_at >= now() - make_interval(days => %s)
              )
            returning m.memory_id
            """,
            (SESSION_MEMORY_IDLE_DAYS, SESSION_MEMORY_IDLE_DAYS),
        ).fetchall()
        changed += len(sess)

    with conn.transaction():
        delete_stale_memory_embeddings(conn)

    stale_reqs = conn.execute(
        """
        select request_id from memory_change_request
        where status = 'pending'
          and created_at + make_interval(hours => coalesce(ttl_hours, 168)) <= now()
        limit 50
        """
    ).fetchall()
    for sr in stale_reqs:
        with conn.transaction():
            expire_memory_change_in_tx(conn, sr["request_id"])
            changed += 1

    return changed


@periodic("memory-embeddings", seconds=30, needs_tx=False)
def run_memory_embeddings_backfill(db) -> int:
    """Asynchronously embed newly created or updated active/candidate memories OUTSIDE DB transactions (M7)."""
    return embed_pending_memories_with_db(db, batch_size=24)
