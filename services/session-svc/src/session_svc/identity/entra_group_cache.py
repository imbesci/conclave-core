from __future__ import annotations

from session_svc.automation.jobs import periodic


def _upsert_entra_group_cache_in_tx(
    conn,
    *,
    ext_oid: str,
    pid: str,
    raw_groups: list[str] | None,
    ttl_seconds: int,
    group_source: str,
    lease_token: str = "",
) -> None:
    """Persist a Graph-verified group snapshot into L2 and release the caller's fenced lease (H-2, H-4, fenced CAS)."""
    if group_source != "graph" or ttl_seconds <= 0 or raw_groups is None:
        return
    clean_raw = sorted({g.strip() for g in raw_groups if g and g.strip()})
    if lease_token:
        conn.execute(
            """
            insert into entra_group_cache (
              external_oid, principal_id, raw_groups, fetched_at, expires_at,
              refresh_claimed_until, lease_token, source, negative, updated_at
            )
            values (
              %s, %s, %s, now(), now() + make_interval(secs => %s),
              to_timestamp(0), '', 'graph', false, now()
            )
            on conflict (external_oid) do update
              set principal_id = excluded.principal_id,
                  raw_groups = excluded.raw_groups,
                  fetched_at = excluded.fetched_at,
                  expires_at = excluded.expires_at,
                  refresh_claimed_until = to_timestamp(0),
                  lease_token = '',
                  source = 'graph',
                  negative = false,
                  updated_at = now()
             where entra_group_cache.lease_token = %s
                or entra_group_cache.lease_token = ''
                or entra_group_cache.expires_at <= now()
            """,
            (ext_oid, pid, clean_raw, ttl_seconds, lease_token),
        )
    else:
        conn.execute(
            """
            insert into entra_group_cache (
              external_oid, principal_id, raw_groups, fetched_at, expires_at,
              refresh_claimed_until, lease_token, source, negative, updated_at
            )
            values (
              %s, %s, %s, now(), now() + make_interval(secs => %s),
              to_timestamp(0), '', 'graph', false, now()
            )
            on conflict (external_oid) do update
              set principal_id = excluded.principal_id,
                  raw_groups = excluded.raw_groups,
                  fetched_at = excluded.fetched_at,
                  expires_at = excluded.expires_at,
                  refresh_claimed_until = to_timestamp(0),
                  lease_token = '',
                  source = 'graph',
                  negative = false,
                  updated_at = now()
            """,
            (ext_oid, pid, clean_raw, ttl_seconds),
        )


@periodic("entra-group-cache-cleanup", seconds=300)
def cleanup_expired_entra_group_cache(conn) -> int:
    """Prune expired entra_group_cache rows older than 1 hour so the table stays bounded."""
    rows = conn.execute(
        """delete from entra_group_cache
            where expires_at < now() - interval '1 hour'
              and refresh_claimed_until < now()
            returning external_oid"""
    ).fetchall()
    return len(rows)
