from __future__ import annotations

import asyncio
import json
import secrets

from conclave_db import Database
from conclave_service import EdgeOrCoreCaller
from fastapi import APIRouter, HTTPException
from fastapi.responses import StreamingResponse

from session_svc.identity.schemas import EntraGroupLookupIn, EntraGroupStoreIn
from session_svc.live.drafts import AUTH_EVICT_CHANNEL
from session_svc.live.hub.live_hub import hub


def add_entra_group_cache_routes(router: APIRouter, db: Database) -> None:
    @router.post("/v1/auth/entra-groups/lookup")
    def entra_group_lookup(body: EntraGroupLookupIn, _=EdgeOrCoreCaller) -> dict:
        """L2 shared Entra group cache lookup with atomic distributed refresh lease across edge replicas.

        Returns one of:
        - ``fresh``: cached groups are within ``soft_ttl_seconds`` (0 Entra calls).
        - ``stale_ok``: cached groups are between ``soft_ttl_seconds`` and ``hard_ttl_seconds``; served immediately
          with ``should_refresh=True`` granted atomically to at most one replica for background refresh.
        - ``negative``: cached entry-denied result still within its short negative TTL.
        - ``expired`` / ``miss``: past the hard cutoff (or never cached); at most one replica wins
          ``should_refresh=True`` while concurrent replicas see ``lease_active=True`` and coalesce.
        """
        ext_oid = body.external_oid.strip()
        soft_ttl = min(body.soft_ttl_seconds, body.hard_ttl_seconds)
        hard_ttl = body.hard_ttl_seconds
        with db.tx() as conn:
            p = conn.execute(
                "select principal_id, active, is_service, last_entra_iat, entitlements_updated_at from principal where external_oid = %s",
                (ext_oid,),
            ).fetchone()
            if p:
                if p.get("is_service"):
                    raise HTTPException(403, "service principals cannot authenticate via Entra ID")
                if not p.get("active", True):
                    raise HTTPException(403, "account is inactive")
            pid = p["principal_id"] if p else None
            last_iat = int(p.get("last_entra_iat") or 0) if p else 0

            row = conn.execute(
                """
                select external_oid, principal_id, raw_groups, fetched_at, expires_at, source, negative,
                       extract(epoch from (now() - fetched_at)) as age_seconds,
                       extract(epoch from (expires_at - now())) as ttl_remaining,
                       (refresh_claimed_until > now()) as lease_active
                  from entra_group_cache
                 where external_oid = %s
                """,
                (ext_oid,),
            ).fetchone()

            if row is not None and row.get("source") == "graph":
                age = float(row["age_seconds"] or 0.0)
                ttl_rem = float(row["ttl_remaining"] or 0.0)
                expired = ttl_rem <= 0.0 or age >= float(hard_ttl)
                if not expired:
                    effective_rem = min(ttl_rem, max(0.0, float(hard_ttl) - age))
                    if row["negative"]:
                        return {
                            "status": "negative",
                            "raw_groups": list(row["raw_groups"] or []),
                            "principal_id": row["principal_id"] or pid,
                            "last_entra_iat": last_iat,
                            "source": row["source"],
                            "ttl_remaining": effective_rem,
                            "should_refresh": False,
                            "lease_active": False,
                            "lease_token": "",
                        }
                    if age < float(soft_ttl):
                        return {
                            "status": "fresh",
                            "raw_groups": list(row["raw_groups"] or []),
                            "principal_id": row["principal_id"] or pid,
                            "last_entra_iat": last_iat,
                            "source": row["source"],
                            "age_seconds": age,
                            "ttl_remaining": effective_rem,
                            "should_refresh": False,
                            "lease_active": False,
                            "lease_token": "",
                        }
                    new_tok = secrets.token_hex(12)
                    claimed = (
                        conn.execute(
                            """
                            update entra_group_cache
                               set refresh_claimed_until = now() + make_interval(secs => %s),
                                   lease_token = %s,
                                   updated_at = now()
                             where external_oid = %s and refresh_claimed_until <= now()
                             returning external_oid
                            """,
                            (body.lease_seconds, new_tok, ext_oid),
                        ).fetchone()
                        is not None
                    )
                    return {
                        "status": "stale_ok",
                        "raw_groups": list(row["raw_groups"] or []),
                        "principal_id": row["principal_id"] or pid,
                        "last_entra_iat": last_iat,
                        "source": row["source"],
                        "age_seconds": age,
                        "ttl_remaining": effective_rem,
                        "should_refresh": claimed,
                        "lease_active": not claimed,
                        "lease_token": new_tok if claimed else "",
                    }

                sync_lease = min(body.lease_seconds, 15)
                new_tok = secrets.token_hex(12)
                claimed = (
                    conn.execute(
                        """
                        update entra_group_cache
                           set refresh_claimed_until = now() + make_interval(secs => %s),
                               lease_token = %s,
                               updated_at = now()
                         where external_oid = %s and refresh_claimed_until <= now()
                         returning external_oid
                        """,
                        (sync_lease, new_tok, ext_oid),
                    ).fetchone()
                    is not None
                )
                return {
                    "status": "expired",
                    "raw_groups": [],
                    "principal_id": row["principal_id"] or pid,
                    "last_entra_iat": last_iat,
                    "source": row["source"],
                    "ttl_remaining": 0.0,
                    "should_refresh": claimed,
                    "lease_active": not claimed,
                    "lease_token": new_tok if claimed else "",
                }

            sync_lease = min(body.lease_seconds, 15)
            new_tok = secrets.token_hex(12)
            claimed = (
                conn.execute(
                    """
                    insert into entra_group_cache (
                      external_oid, principal_id, raw_groups, fetched_at, expires_at,
                      refresh_claimed_until, lease_token, source, negative, updated_at
                    )
                    values (%s, %s, '{}', to_timestamp(0), to_timestamp(0), now() + make_interval(secs => %s), %s, 'graph', false, now())
                    on conflict (external_oid) do update
                      set refresh_claimed_until = excluded.refresh_claimed_until,
                          lease_token = excluded.lease_token,
                          source = 'graph',
                          updated_at = now()
                     where entra_group_cache.refresh_claimed_until <= now()
                       and (entra_group_cache.expires_at <= now() or entra_group_cache.source <> 'graph')
                     returning external_oid
                    """,
                    (ext_oid, pid, sync_lease, new_tok),
                ).fetchone()
                is not None
            )
            return {
                "status": "miss",
                "raw_groups": [],
                "principal_id": pid,
                "last_entra_iat": last_iat,
                "source": "graph",
                "ttl_remaining": 0.0,
                "should_refresh": claimed,
                "lease_active": not claimed,
                "lease_token": new_tok if claimed else "",
            }

    @router.post("/v1/auth/entra-groups/store")
    def entra_group_store(body: EntraGroupStoreIn, _=EdgeOrCoreCaller) -> dict:
        """Store a negative-cached entry-denied snapshot (and flag core principal.entry_denied) or release a fenced lease."""
        if not body.release_lease and not body.negative:
            raise HTTPException(400, "positive group cache entries must be stored via /v1/auth/entra-sync")
        ext_oid = body.external_oid.strip()
        with db.tx() as conn:
            if body.release_lease:
                if body.lease_token:
                    conn.execute(
                        """update entra_group_cache
                              set refresh_claimed_until = to_timestamp(0), lease_token = '', updated_at = now()
                            where external_oid = %s and lease_token = %s""",
                        (ext_oid, body.lease_token),
                    )
                else:
                    conn.execute(
                        """update entra_group_cache
                              set refresh_claimed_until = to_timestamp(0), lease_token = '', updated_at = now()
                            where external_oid = %s""",
                        (ext_oid,),
                    )
                return {"ok": True}
            clean_raw = sorted({g.strip() for g in body.raw_groups if g and g.strip()})
            existing_p = conn.execute(
                "select principal_id from principal where external_oid = %s",
                (ext_oid,),
            ).fetchone()
            pid = existing_p["principal_id"] if existing_p else ((body.principal_id or "").strip() or None)
            if (
                pid
                and not existing_p
                and not conn.execute("select 1 from principal where principal_id = %s", (pid,)).fetchone()
            ):
                pid = None
            if pid:
                conn.execute(
                    "update principal set entry_denied = true, entitlements_updated_at = now() where principal_id = %s",
                    (pid,),
                )
            conn.execute(
                """
                insert into entra_group_cache (
                  external_oid, principal_id, raw_groups, fetched_at, expires_at,
                  refresh_claimed_until, lease_token, source, negative, updated_at
                )
                values (
                  %s, %s, %s, now(), now() + make_interval(secs => %s),
                  to_timestamp(0), '', 'graph', true, now()
                )
                on conflict (external_oid) do update
                  set principal_id = coalesce(excluded.principal_id, entra_group_cache.principal_id),
                      raw_groups = excluded.raw_groups,
                      fetched_at = excluded.fetched_at,
                      expires_at = excluded.expires_at,
                      refresh_claimed_until = to_timestamp(0),
                      lease_token = '',
                      source = 'graph',
                      negative = true,
                      updated_at = now()
                """,
                (ext_oid, pid, clean_raw, body.ttl_seconds),
            )
            if body.broadcast_evict or pid:
                hub.publish_auth_evict(conn, external_oid=ext_oid, principal_id=pid)
        return {"ok": True}

    @router.get("/v1/auth/evictions/stream")
    async def auth_evictions_stream(_=EdgeOrCoreCaller) -> StreamingResponse:
        """Cluster-wide SSE stream notifying edge replicas immediately when SCIM/revocations evict a user's L1 cache."""
        q, unsub = hub.subscribe(AUTH_EVICT_CHANNEL)

        async def _gen():
            try:
                yield 'data: {"type":"ready"}\n\n'
                while True:
                    try:
                        ev = await asyncio.wait_for(q.get(), timeout=15.0)
                    except TimeoutError:
                        yield ": ping\n\n"
                        continue
                    yield f"data: {json.dumps(ev, separators=(',', ':'))}\n\n"
            finally:
                unsub()

        return StreamingResponse(
            _gen(),
            media_type="text/event-stream",
            headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
        )
