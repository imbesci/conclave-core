from __future__ import annotations

TRUSTED_READ_SERVERS_CHAT = ("memory", "history", "prompt", "steer")


TRUSTED_READ_SERVERS_STRICT = ("memory", "prompt")


def task_has_untrusted_reads(
    conn,
    root_task_id: str,
    *,
    exempt_history: bool = True,
    exclude_servers: tuple[str, ...] = (),
) -> bool:
    """Single source of truth for FIDES untrusted-data taint checks on a root task's read_log.

    * ``exempt_history=True``: chat approvals, monitors, memory pinning, history replay, platform making.
      ``memory``, ``history``, ``prompt``, and ``steer`` rows are trusted UNLESS ``evidence->>'untrusted' = 'true'``.
    * ``exempt_history=False``: strict Tier-1 auto-internal workflows, event bus, and workflow state.
      Only ``memory`` and ``prompt`` rows without ``evidence->>'untrusted' = 'true'`` are trusted.
    """
    trusted = list(TRUSTED_READ_SERVERS_CHAT if exempt_history else TRUSTED_READ_SERVERS_STRICT)
    if exclude_servers:
        row = conn.execute(
            """select exists (
                 select 1 from read_log
                 where root_task_id = %s
                   and server <> all(%s)
                   and (server <> all(%s) or coalesce((evidence->>'untrusted')::boolean, false) = true)
               ) as u""",
            (root_task_id, list(exclude_servers), trusted),
        ).fetchone()
    else:
        row = conn.execute(
            """select exists (
                 select 1 from read_log
                 where root_task_id = %s
                   and (server <> all(%s) or coalesce((evidence->>'untrusted')::boolean, false) = true)
               ) as u""",
            (root_task_id, trusted),
        ).fetchone()
    return bool(row and row["u"])


def tasks_with_untrusted_reads(
    conn,
    root_task_ids: list[str],
    *,
    exempt_history: bool = False,
) -> set[str]:
    """Batch version of ``task_has_untrusted_reads`` for event-bus dispatch."""
    if not root_task_ids:
        return set()
    trusted = list(TRUSTED_READ_SERVERS_CHAT if exempt_history else TRUSTED_READ_SERVERS_STRICT)
    return {
        r["task_id"]
        for r in conn.execute(
            """select t.task_id from unnest(%s::text[]) as t (task_id)
               where exists (
                 select 1 from read_log l
                 where l.root_task_id = t.task_id
                   and (l.server <> all(%s) or coalesce((l.evidence->>'untrusted')::boolean, false) = true)
               )""",
            (root_task_ids, trusted),
        ).fetchall()
    }
