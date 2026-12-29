"""Principals, groups, Entra ID atomic sync, and IdP/SCIM entitlement events."""

from __future__ import annotations

import asyncio
import json
import re
import secrets
from typing import Literal

from conclave_db import Database
from conclave_policy import barriers_of
from conclave_service import EdgeOrCoreCaller, ServiceCaller, ServiceIdentity
from fastapi import APIRouter, HTTPException
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field

from .config_api import principal_roles
from .config_common import IS_COMPLIANCE_SQL, _validate_regex, compile_safe_regex, is_valid_barrier
from .helpers import (
    _advisory_lock_key,
    _ensure_personal_space,
    _rescope_principal_spaces,
    act_as,
    assert_no_self_conflicting_barriers,
    group_add_is_revocation,
    rescope_principals_batch,
    seed_legacy_scalar_barrier,
    sync_principal_barriers,
    table_barriers_of,
)
from .jobs import periodic
from .live import AUTH_EVICT_CHANNEL, hub
from .permissions import permissions_of


class GroupIn(BaseModel):
    group_id: str
    display_name: str
    allow_release: bool = False  # fail-closed: only explicitly marked non-barrier groups may be released
    dlp_patterns: list[str] | None = Field(default=None, max_length=100)
    sensitivity_labels: list[str] | None = Field(default=None, max_length=100)
    actor: str | None = Field(default=None, max_length=120)


class PrincipalIn(BaseModel):
    principal_id: str
    display_name: str
    barrier: str | None = None
    barriers: list[str] | None = None
    can_act: bool = True
    is_compliance: bool = False
    groups: list[str] = Field(default_factory=list)


class EntraRoleSpec(BaseModel):
    role: Literal["super_admin", "platform_admin", "compliance_admin", "division_admin"]
    scope_id: str = "*"


class EntraSyncIn(BaseModel):
    principal_id: str = Field(min_length=1, max_length=120)
    display_name: str = Field(min_length=1, max_length=160)
    external_oid: str = Field(min_length=1, max_length=120)
    upn: str | None = Field(default=None, max_length=240)
    acg_groups: list[str] = Field(default_factory=list, max_length=2000)
    barrier: str | None = None
    barriers: list[str] | None = None
    sync_barrier: bool = False
    roles: list[EntraRoleSpec] = Field(default_factory=list, max_length=50)
    sync_roles: bool = False
    allow_unknown_groups: bool = False
    token_iat: int = Field(default=0, ge=0)
    raw_groups: list[str] | None = Field(default=None, max_length=4000)
    group_cache_ttl_seconds: int = Field(default=0, ge=0, le=1200)
    group_source: Literal["graph", "jwt"] = "jwt"
    lease_token: str = Field(default="", max_length=64)


class EntraGroupLookupIn(BaseModel):
    external_oid: str = Field(min_length=1, max_length=120)
    soft_ttl_seconds: int = Field(default=900, ge=0, le=1200)
    hard_ttl_seconds: int = Field(default=1200, ge=1, le=1200)
    lease_seconds: int = Field(default=30, ge=5, le=120)


class EntraGroupStoreIn(BaseModel):
    external_oid: str = Field(min_length=1, max_length=120)
    principal_id: str | None = Field(default=None, max_length=120)
    raw_groups: list[str] = Field(default_factory=list, max_length=4000)
    ttl_seconds: int = Field(default=30, ge=0, le=300)
    source: Literal["graph", "jwt", "scim"] = "graph"
    negative: bool = False
    release_lease: bool = False
    lease_token: str = Field(default="", max_length=64)
    broadcast_evict: bool = False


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


def _normalize_barriers(barrier: str | None, barriers: list[str] | None) -> list[str]:
    """Validate and deduplicate single + multi-deal barrier names into canonical lowercase sorted form."""
    out: set[str] = set()
    if barrier is not None:
        if not is_valid_barrier(barrier):
            raise HTTPException(400, f"invalid barrier class {barrier!r}")
        out.add(barrier.strip().lower())
    if barriers is not None:
        for raw in barriers:
            if not isinstance(raw, str) or not raw.strip() or not is_valid_barrier(raw):
                raise HTTPException(400, f"invalid barrier class {raw!r}")
            out.add(raw.strip().lower())
    return sorted(out)


class EntitlementEvent(BaseModel):
    principal_id: str
    group_id: str | None = None
    barrier: str | None = None
    op: Literal["add", "remove", "add_barrier", "remove_barrier"]


class BatchEntitlementsIn(BaseModel):
    events: list[EntitlementEvent] = Field(default_factory=list, max_length=2000)


def _validate_entitlement_event(ev: EntitlementEvent) -> None:
    if ev.principal_id.startswith("svc:"):
        raise HTTPException(403, "service principals cannot hold IdP groups or barriers")
    if ev.op in ("add", "remove"):
        if not (ev.group_id and ev.group_id.strip()):
            raise HTTPException(400, f"group_id is required for op={ev.op!r}")
    else:
        if not (ev.barrier and ev.barrier.strip()) or not is_valid_barrier(ev.barrier):
            raise HTTPException(400, f"valid barrier is required for op={ev.op!r}")


def _apply_entitlement_event(conn, ev: EntitlementEvent) -> dict[str, bool]:
    """Apply one group or barrier mutation inside an already-locked transaction."""
    pid = ev.principal_id
    if ev.op == "add":
        gid = (ev.group_id or "").strip()
        ins = conn.execute(
            "insert into principal_group values (%s, %s) on conflict do nothing returning principal_id",
            (pid, gid),
        ).fetchone()
        if ins is not None:
            conn.execute(
                "insert into entitlement_event (principal_id, group_id, op) values (%s, %s, 'add')",
                (pid, gid),
            )
            is_rev = group_add_is_revocation(conn, [gid])
            return {"changed": True, "revocation": is_rev, "barrier_added": False, "barrier_removed": False}
        return {"changed": False, "revocation": False, "barrier_added": False, "barrier_removed": False}
    if ev.op == "remove":
        gid = (ev.group_id or "").strip()
        deleted = conn.execute(
            "delete from principal_group where principal_id = %s and group_id = %s returning principal_id",
            (pid, gid),
        ).fetchone()
        if deleted is not None:
            conn.execute(
                "insert into entitlement_event (principal_id, group_id, op) values (%s, %s, 'remove')",
                (pid, gid),
            )
            return {"changed": True, "revocation": True, "barrier_added": False, "barrier_removed": False}
        return {"changed": False, "revocation": False, "barrier_added": False, "barrier_removed": False}
    b = (ev.barrier or "").strip().lower()
    seed_legacy_scalar_barrier(conn, pid)
    cur = table_barriers_of(conn, pid)
    if ev.op == "add_barrier":
        assert_no_self_conflicting_barriers(conn, cur | {b}, prior_barriers=cur)
        conn.execute(
            """insert into principal_barrier (principal_id, barrier, source)
               values (%s, %s, 'acl_push')
               on conflict (principal_id, barrier, source) do nothing""",
            (pid, b),
        )
        effective_added = b not in cur
        return {
            "changed": effective_added,
            "revocation": effective_added,
            "barrier_added": effective_added,
            "barrier_removed": False,
        }
    conn.execute(
        "delete from principal_barrier where principal_id = %s and barrier = %s and source = any(%s)",
        (pid, b, ["acl_push", "manual", "legacy"]),
    )
    after = table_barriers_of(conn, pid)
    effective_removed = b in cur and b not in after
    return {
        "changed": effective_removed,
        "revocation": False,
        "barrier_added": False,
        "barrier_removed": effective_removed,
    }


def build_principals_router(db: Database) -> APIRouter:
    router = APIRouter()

    @router.get("/v1/groups")
    def list_groups(_=EdgeOrCoreCaller) -> list[dict]:
        return db.all(
            "select group_id, display_name, allow_release, dlp_patterns, sensitivity_labels from acg_group order by group_id"
        )

    @router.post("/v1/groups")
    def upsert_group(body: GroupIn, caller: ServiceIdentity = EdgeOrCoreCaller) -> dict:
        clean_patterns: list[str] | None = None
        if body.dlp_patterns is not None:
            from .content_guard import _fold_dlp_pattern, _nfkc_preserve_regex

            clean_patterns = []
            for pat in body.dlp_patterns:
                p = pat.strip()
                if not p:
                    continue
                _validate_regex(p, "dlp_patterns", max_len=300)
                # Also validate NFKC and folded forms so patterns like [ｦ-ﾟ] cannot save and then silently fail to compile.
                _validate_regex(_nfkc_preserve_regex(p), "dlp_patterns", max_len=600)
                _validate_regex(_fold_dlp_pattern(p), "dlp_patterns", max_len=600)
                if compile_safe_regex(p, case_sensitive=False).search(""):
                    raise HTTPException(400, "dlp_patterns entries must not match empty text")
                clean_patterns.append(p)
        clean_labels: list[str] | None = None
        if body.sensitivity_labels is not None:
            clean_labels = sorted({s.strip() for s in body.sensitivity_labels if s and s.strip()})
        with db.tx() as conn:
            if body.actor:
                from .permissions import require_permission

                require_permission(conn, body.actor, "barriers.manage")
                act_as(conn, body.actor)
            elif caller.name in ("edge", "conclave-edge-api"):
                raise HTTPException(403, "actor is required to modify group rules")
            else:
                act_as(conn, "system")
            # Preserve omitted dlp_patterns / sensitivity_labels on conflict so reseeding never wipes rules (P2-H11).
            conn.execute(
                """insert into acg_group (group_id, display_name, allow_release, dlp_patterns, sensitivity_labels)
                   values (%s, %s, %s, coalesce(%s::text[], '{}'::text[]), coalesce(%s::text[], '{}'::text[]))
                   on conflict (group_id) do update
                     set display_name = excluded.display_name,
                         allow_release = excluded.allow_release,
                         dlp_patterns = case when %s then excluded.dlp_patterns else acg_group.dlp_patterns end,
                         sensitivity_labels = case when %s then excluded.sensitivity_labels else acg_group.sensitivity_labels end""",
                (
                    body.group_id,
                    body.display_name,
                    body.allow_release,
                    clean_patterns,
                    clean_labels,
                    clean_patterns is not None,
                    clean_labels is not None,
                ),
            )
        return {"ok": True}


    @router.post("/v1/principals")
    def upsert_principal(body: PrincipalIn, _=EdgeOrCoreCaller) -> dict:
        if body.principal_id.startswith("svc:"):
            raise HTTPException(403, "service principals cannot be modified via /v1/principals")
        desired_barriers = _normalize_barriers(body.barrier, body.barriers)
        with db.tx() as conn:
            # Global lock order (M3): lock spaces in ascending space_id order FIRST, then principal FOR NO KEY UPDATE!
            conn.execute(
                """select s.space_id from space s join space_member m using (space_id)
                   where m.principal_id = %s order by s.space_id for update of s""",
                (body.principal_id,),
            ).fetchall()
            prior = conn.execute(
                "select barrier, is_service from principal where principal_id = %s for no key update",
                (body.principal_id,),
            ).fetchone()
            if prior and prior.get("is_service"):
                raise HTTPException(403, "service principals cannot be modified via /v1/principals")
            prior_groups = (
                {
                    r["group_id"]
                    for r in conn.execute(
                        "select group_id from principal_group where principal_id = %s", (body.principal_id,)
                    ).fetchall()
                }
                if prior
                else set()
            )
            # Do not clobber principal.barrier ahead of sync_principal_barriers; DB trigger derives the scalar mirror (P1-C1).
            conn.execute(
                """
                insert into principal (principal_id, display_name, can_act) values (%s, %s, %s)
                on conflict (principal_id) do update
                  set display_name = excluded.display_name, can_act = excluded.can_act
                """,
                (body.principal_id, body.display_name, body.can_act),
            )
            _prior_barriers, barrier_changed = sync_principal_barriers(
                conn, body.principal_id, desired_barriers, source="manual", replace_sources=("manual", "legacy")
            )
            # `is_compliance` is the compliance_admin role, given or taken here.
            if body.is_compliance:
                conn.execute(
                    """insert into principal_role (principal_id, role, scope_id, granted_by)
                       values (%s, 'compliance_admin', '*', 'system')
                       on conflict (principal_id, role, scope_id) do nothing""",
                    (body.principal_id,),
                )
            else:
                conn.execute(
                    "delete from principal_role where principal_id = %s and role = 'compliance_admin'",
                    (body.principal_id,),
                )
            conn.execute("delete from principal_group where principal_id = %s", (body.principal_id,))
            new_groups = set(body.groups)
            for g in sorted(new_groups):
                conn.execute("insert into principal_group values (%s, %s)", (body.principal_id, g))
            _ensure_personal_space(conn, body.principal_id)
            if prior is not None:
                removed = sorted(prior_groups - new_groups)
                added = sorted(new_groups - prior_groups)
                for gid in removed:
                    conn.execute(
                        "insert into entitlement_event (principal_id, group_id, op) values (%s, %s, 'remove')",
                        (body.principal_id, gid),
                    )
                for gid in added:
                    conn.execute(
                        "insert into entitlement_event (principal_id, group_id, op) values (%s, %s, 'add')",
                        (body.principal_id, gid),
                    )
                added_is_rev = group_add_is_revocation(conn, added)
                if removed or barrier_changed or added_is_rev:
                    _rescope_principal_spaces(
                        conn, body.principal_id, "revocation", barrier_changed=barrier_changed
                    )
                elif added:
                    _rescope_principal_spaces(conn, body.principal_id, "entitlement_added")
        return {"ok": True}


    @router.get("/v1/principals")
    def list_principals(
        q: str = "", ids: str = "", limit: int = 50, viewer: str | None = None, _=EdgeOrCoreCaller
    ) -> list[dict]:
        """The people directory: names only. Groups are never listed, and non-human service principals are excluded."""
        if viewer is not None:
            from .viewer_access import require_active_principal

            with db.tx() as conn:
                require_active_principal(conn, viewer)
        if ids.strip():
            wanted = [i.strip() for i in ids.split(",") if i.strip()][:500]
            return db.all(
                """select principal_id, display_name from principal
                   where principal_id = any(%s) and (%s or not is_service) order by display_name""",
                wanted,
                viewer is None,  # a person asking hears of people only
            )
        return db.all(
            """
            select principal_id, display_name from principal
            where not is_service and (%s = '' or principal_id ilike %s or display_name ilike %s)
            order by display_name limit %s
            """,
            q,
            f"%{q}%",
            f"%{q}%",
            max(1, min(limit, 200)),
        )


    @router.get("/v1/principals/{principal_id}")
    def get_principal(principal_id: str, _=ServiceCaller) -> dict:
        with db.tx() as conn:
            row = conn.execute(
                f"""select principal_id, display_name, barrier, can_act, {IS_COMPLIANCE_SQL} as is_compliance, active
                    from principal where principal_id = %s""",
                (principal_id,),
            ).fetchone()
            if not row:
                raise HTTPException(404, "unknown principal")
            row["barriers"] = sorted(barriers_of(conn, principal_id))
            row["roles"] = principal_roles(conn, principal_id)
            row["permissions"] = permissions_of(conn, principal_id)
            return row

    @router.post("/v1/auth/entra-sync")
    def entra_sync(body: EntraSyncIn, _=EdgeOrCoreCaller) -> dict:
        """Atomically synchronize an Entra ID user's ACG group claims (and optional barrier/app roles) into core.

        Security & concurrency invariants:
        - C1: Strictly binds ``external_oid``; refuses 403 if a matched ``principal_id`` belongs to a different ``oid``.
        - H1: Refuses stale tokens (``token_iat < last_entra_iat`` or older than ``entitlements_updated_at``) from
          widening groups, changing barriers, or granting roles after a newer JWT or SCIM revocation.
        - H2: Never clears an existing non-null information barrier to NULL via Entra token sync.
        - Refuses service principals (``svc:*``) and NEVER reactivates SCIM-deactivated accounts (403).
        - Serializes per-user sync via advisory locks and locks spaces BEFORE updating principal (zero deadlocks,
          zero first-sign-in races, and zero audit noise on unchanged syncs).
        """
        from datetime import UTC, datetime

        pid = body.principal_id.strip()
        ext_oid = body.external_oid.strip()
        norm_upn = (body.upn or "").strip().lower() or None
        if not pid or pid.startswith("svc:"):
            raise HTTPException(403, "service principals cannot authenticate via Entra ID")
        if not ext_oid:
            raise HTTPException(401, "external_oid is required for Entra ID sign-in")
        synced_barriers = _normalize_barriers(body.barrier, body.barriers) if body.sync_barrier else []

        # Deterministic advisory locks prevent first-sign-in unique collisions and concurrent sync races without
        # taking `FOR UPDATE` on `principal` (which would deadlock against `task` FK `FOR KEY SHARE` locks).
        raw_tags = {f"entra_oid:{ext_oid}", f"entra_pid:{pid}"}
        if norm_upn:
            raw_tags.add(f"entra_upn:{norm_upn}")
        lock_tags = sorted(raw_tags)

        raise_stale_after_commit = False

        with db.tx() as conn:
            for tag in lock_tags:
                conn.execute("select pg_advisory_xact_lock(%s)", (_advisory_lock_key(tag),))

            # Lookup order: 1) external_oid, 2) exact lower(upn) (B5 SCIM-provision-first correlation), 3) principal_id.
            found = conn.execute(
                "select principal_id, external_oid, upn from principal where external_oid = %s", (ext_oid,)
            ).fetchone()
            if found:
                pid = found["principal_id"]
            else:
                if norm_upn:
                    found = conn.execute(
                        "select principal_id, external_oid, upn from principal where lower(upn) = %s",
                        (norm_upn,),
                    ).fetchone()
                    if found:
                        if found.get("external_oid") and found["external_oid"] != ext_oid:
                            raise HTTPException(
                                403, "principal is already bound to a different Entra ID object"
                            )
                        pid = found["principal_id"]
                if found is None:
                    found = conn.execute(
                        "select principal_id, external_oid, upn from principal where principal_id = %s", (pid,)
                    ).fetchone()
                    if found:
                        if found.get("external_oid") and found["external_oid"] != ext_oid:
                            raise HTTPException(
                                403, "principal is already bound to a different Entra ID object"
                            )
                        if found.get("upn") and norm_upn and found["upn"].lower() != norm_upn:
                            raise HTTPException(
                                403, "principal is already bound to a different user principal name"
                            )

            # Global deadlock-free lock order across ALL core paths (H1 race + M3 deadlock fix):
            # 1) Lock all spaces for this principal in ascending space_id order (FOR UPDATE).
            # 2) Lock the principal row with FOR NO KEY UPDATE (compatible with task FK FOR KEY SHARE,
            #    mutually exclusive with concurrent SCIM / entitlement_event / revoke_role / upsert_principal writes).
            # 3) Re-read principal, groups, and Entra roles AFTER holding locks so concurrent SCIM revocations
            #    can never commit in the gap and get overwritten.
            if found is not None:
                conn.execute(
                    """select s.space_id from space s join space_member m using (space_id)
                       where m.principal_id = %s order by s.space_id for update of s""",
                    (pid,),
                ).fetchall()
                prior = conn.execute(
                    "select * from principal where principal_id = %s for no key update", (pid,)
                ).fetchone()
                if prior and prior.get("external_oid") and prior["external_oid"] != ext_oid:
                    raise HTTPException(
                        403, "principal is already bound to a different Entra ID object"
                    )
            else:
                prior = None

            if prior:
                if prior.get("is_service"):
                    raise HTTPException(403, "service principals cannot authenticate via Entra ID")
                if not prior.get("active", True):
                    raise HTTPException(403, "account is inactive")
                seed_legacy_scalar_barrier(conn, pid)
                prior_barriers = table_barriers_of(conn, pid)
                # H2: Never allow Entra token sync to clear an existing non-empty barrier set to empty.
                if body.sync_barrier and prior_barriers and not synced_barriers:
                    raise HTTPException(403, "cannot clear an existing information barrier via Entra token sync")
                prior_groups = {
                    r["group_id"]
                    for r in conn.execute(
                        "select group_id from principal_group where principal_id = %s", (pid,)
                    ).fetchall()
                }
                # P1-C2 / R3-H1 / R3-L-c: Entra replaces ('entra', 'legacy') and displaces conflicting SCIM/manual
                # desk barriers while preserving acl_push walls and hand-set manual deal walls!
                from .helpers import effective_barriers_after_directory_sync

                if body.sync_barrier:
                    preserved_barriers, _d_dir, _d_man = effective_barriers_after_directory_sync(
                        conn,
                        pid,
                        set(synced_barriers),
                        replace_sources=("entra", "legacy"),
                        displace_sources=("scim",),
                    )
                    new_barriers = sorted(preserved_barriers | set(synced_barriers))
                    assert_no_self_conflicting_barriers(conn, set(new_barriers), prior_barriers=prior_barriers)
                else:
                    new_barriers = sorted(prior_barriers)
                new_barrier = new_barriers[0] if new_barriers else None
            else:
                prior_barriers = set()
                prior_groups = set()
                new_barriers = synced_barriers if body.sync_barrier else []
                if body.sync_barrier:
                    assert_no_self_conflicting_barriers(conn, set(new_barriers))
                new_barrier = new_barriers[0] if new_barriers else None
            act_as(conn, "entra")

            requested_groups = {g.strip() for g in body.acg_groups if g and g.strip()}
            if requested_groups:
                if body.allow_unknown_groups:
                    for g in sorted(requested_groups):
                        conn.execute(
                            "insert into acg_group (group_id, display_name) values (%s, %s) on conflict do nothing",
                            (g, g),
                        )
                    valid_groups = set(requested_groups)
                else:
                    rows = conn.execute(
                        "select group_id from acg_group where group_id = any(%s)", (sorted(requested_groups),)
                    ).fetchall()
                    valid_groups = {r["group_id"] for r in rows}
            else:
                valid_groups = set()

            ignored_groups = sorted(requested_groups - valid_groups)
            removed = sorted(prior_groups - valid_groups)
            added = sorted(valid_groups - prior_groups)
            barrier_changed = bool(prior is not None and body.sync_barrier and prior_barriers != set(new_barriers))

            desired_roles: set[tuple[str, str]] = set()
            if body.sync_roles:
                for rs in body.roles:
                    scope = "*" if rs.role != "division_admin" else rs.scope_id
                    if rs.role == "division_admin" and not conn.execute(
                        "select 1 from division where division_id = %s", (scope,)
                    ).fetchone():
                        continue
                    desired_roles.add((rs.role, scope))
            prior_entra_roles = (
                {
                    (r["role"], r["scope_id"])
                    for r in conn.execute(
                        "select role, scope_id from principal_role where principal_id = %s and granted_by = 'entra'",
                        (pid,),
                    ).fetchall()
                }
                if (prior is not None and body.sync_roles)
                else set()
            )
            roles_changed = bool(body.sync_roles and desired_roles != prior_entra_roles)
            roles_added = bool(body.sync_roles and (desired_roles - prior_entra_roles))
            roles_removed = bool(body.sync_roles and (prior_entra_roles - desired_roles))

            # H1 + M1 + M2: Stale-token defense vs SCIM/admin mutations:
            # - Already-applied or older token (`token_iat <= last_entra_iat`): if predating `entitlements_updated_at`
            #   (or strictly older than `last_entra_iat`), refuse 401 on any widening, and NEVER undo later SCIM grants (M1).
            # - Strictly newer token (`token_iat > last_entra_iat`) predating `entitlements_updated_at`:
            #   * If it BOTH drops AND adds (M2): commit the removals + advance `last_entra_iat` FIRST (never restoring
            #     the widened items), then return 401 after commit so revocations are NEVER lost!
            #   * If it ONLY widens: refuse 401.
            #   * If it ONLY drops: apply the removals normally and advance `last_entra_iat`.
            # - C1: Always bind `external_oid` and `upn` on unbound principals before any early return.
            if prior is not None and body.token_iat > 0:
                last_iat = int(prior.get("last_entra_iat") or 0)
                ent_ts = prior.get("entitlements_updated_at")
                token_dt = datetime.fromtimestamp(body.token_iat, tz=UTC)
                stale_vs_token = last_iat > 0 and body.token_iat < last_iat
                stale_vs_ent = ent_ts is not None and token_dt < ent_ts
                already_seen_or_older = last_iat > 0 and body.token_iat <= last_iat
                strictly_newer = last_iat == 0 or body.token_iat > last_iat
                widening = bool(added or barrier_changed or roles_added)

                if stale_vs_token or (stale_vs_ent and already_seen_or_older):
                    if widening:
                        raise HTTPException(
                            401,
                            "sign-in token predates a recent entitlement change; please re-authenticate",
                        )
                    if prior.get("external_oid") is None or (norm_upn and prior.get("upn") is None) or prior.get("entry_denied"):
                        conn.execute(
                            "update principal set external_oid = coalesce(external_oid, %s), upn = coalesce(upn, %s), entry_denied = false where principal_id = %s",
                            (ext_oid, norm_upn, pid),
                        )
                    # H-4: Persist fresh Graph snapshot & release lease even on non-401 early return.
                    _upsert_entra_group_cache_in_tx(
                        conn,
                        ext_oid=ext_oid,
                        pid=pid,
                        raw_groups=body.raw_groups,
                        ttl_seconds=body.group_cache_ttl_seconds,
                        group_source=body.group_source,
                        lease_token=body.lease_token,
                    )
                    return {
                        "principal_id": pid,
                        "groups": sorted(prior_groups),
                        "ignored_groups": ignored_groups,
                        "added_groups": [],
                        "removed_groups": [],
                        "rescoped": [],
                    }

                if stale_vs_ent and strictly_newer:
                    if widening and not removed and not roles_removed:
                        raise HTTPException(
                            401,
                            "sign-in token predates a recent entitlement change; please re-authenticate",
                        )
                    if widening and (removed or roles_removed):
                        # M2: Commit removals + watermark advancement cleanly BEFORE returning 401!
                        next_iat = max(last_iat, body.token_iat)
                        conn.execute(
                            "update principal set external_oid = coalesce(external_oid, %s), upn = coalesce(upn, %s), last_entra_iat = %s where principal_id = %s",
                            (ext_oid, norm_upn, next_iat, pid),
                        )
                        if removed:
                            for gid in removed:
                                conn.execute(
                                    "delete from principal_group where principal_id = %s and group_id = %s",
                                    (pid, gid),
                                )
                                conn.execute(
                                    "insert into entitlement_event (principal_id, group_id, op) values (%s, %s, 'remove')",
                                    (pid, gid),
                                )
                        if roles_removed:
                            for role, scope in sorted(prior_entra_roles - desired_roles):
                                conn.execute(
                                    "delete from principal_role where principal_id = %s and role = %s and scope_id = %s and granted_by = 'entra'",
                                    (pid, role, scope),
                                )
                        if removed:
                            _rescope_principal_spaces(conn, pid, "revocation", stamp_entitlement_ts=False)
                        raise_stale_after_commit = True
                    elif not removed and not roles_removed:
                        next_iat = max(last_iat, body.token_iat)
                        if (
                            prior.get("external_oid") is None
                            or (norm_upn and prior.get("upn") is None)
                            or next_iat != last_iat
                            or prior.get("entry_denied")
                        ):
                            conn.execute(
                                "update principal set external_oid = coalesce(external_oid, %s), upn = coalesce(upn, %s), last_entra_iat = %s, entry_denied = false where principal_id = %s",
                                (ext_oid, norm_upn, next_iat, pid),
                            )
                        # H-4: Persist fresh Graph snapshot & release lease on this non-401 early return too.
                        _upsert_entra_group_cache_in_tx(
                            conn,
                            ext_oid=ext_oid,
                            pid=pid,
                            raw_groups=body.raw_groups,
                            ttl_seconds=body.group_cache_ttl_seconds,
                            group_source=body.group_source,
                            lease_token=body.lease_token,
                        )
                        return {
                            "principal_id": pid,
                            "groups": sorted(prior_groups),
                            "ignored_groups": ignored_groups,
                            "added_groups": [],
                            "removed_groups": [],
                            "rescoped": [],
                        }

            if not raise_stale_after_commit:
                needs_rescope = bool(prior is not None and (removed or added or barrier_changed))

                clean_name = body.display_name.strip()
                if prior is None:
                    conn.execute(
                        """
                        insert into principal (principal_id, display_name, can_act, active, external_oid, upn, last_entra_iat)
                        values (%s, %s, true, true, %s, %s, %s)
                        """,
                        (pid, clean_name, ext_oid, norm_upn, body.token_iat),
                    )
                    if body.sync_barrier and synced_barriers:
                        sync_principal_barriers(
                            conn,
                            pid,
                            synced_barriers,
                            source="entra",
                            replace_sources=("entra", "legacy"),
                            displace_sources=("scim",),
                        )
                else:
                    last_iat = int(prior.get("last_entra_iat") or 0)
                    next_iat = max(last_iat, body.token_iat)
                    next_upn = norm_upn or prior.get("upn")
                    if next_upn and next_upn != prior.get("upn"):
                        other_upn = conn.execute(
                            "select principal_id from principal where lower(upn) = %s and principal_id <> %s",
                            (next_upn.lower(), pid),
                        ).fetchone()
                        if other_upn:
                            raise HTTPException(
                                409, "user principal name is already bound to a different principal"
                            )
                    # Zero audit noise: only UPDATE principal when at least one non-barrier column actually changes.
                    # Barrier mirror is maintained deterministically by trg_sync_principal_barrier_scalar (P1-C1/C2).
                    if (
                        prior["display_name"] != clean_name
                        or prior.get("external_oid") != ext_oid
                        or prior.get("upn") != next_upn
                        or next_iat != last_iat
                        or prior.get("entry_denied")
                    ):
                        conn.execute(
                            """
                            update principal
                               set display_name = %s,
                                   external_oid = %s,
                                   upn = %s,
                                   last_entra_iat = %s,
                                   entry_denied = false
                             where principal_id = %s
                            """,
                            (clean_name, ext_oid, next_upn, next_iat, pid),
                        )
                    if body.sync_barrier:
                        sync_principal_barriers(
                            conn,
                            pid,
                            synced_barriers,
                            source="entra",
                            replace_sources=("entra", "legacy"),
                            displace_sources=("scim",),
                        )

                if removed or added or (prior is None and valid_groups):
                    conn.execute("delete from principal_group where principal_id = %s", (pid,))
                    for g in sorted(valid_groups):
                        conn.execute("insert into principal_group values (%s, %s)", (pid, g))
                    for gid in removed:
                        conn.execute(
                            "insert into entitlement_event (principal_id, group_id, op) values (%s, %s, 'remove')",
                            (pid, gid),
                        )
                    for gid in added:
                        conn.execute(
                            "insert into entitlement_event (principal_id, group_id, op) values (%s, %s, 'add')",
                            (pid, gid),
                        )

                if roles_changed:
                    conn.execute("delete from principal_role where principal_id = %s and granted_by = 'entra'", (pid,))
                    for role, scope in sorted(desired_roles):
                        conn.execute(
                            """insert into principal_role (principal_id, role, scope_id, granted_by)
                               values (%s, %s, %s, 'entra')
                               on conflict (principal_id, role, scope_id) do nothing""",
                            (pid, role, scope),
                        )

                if prior is None:
                    _ensure_personal_space(conn, pid)
                else:
                    # Avoid unnecessary writes on existing users who already have at least one active personal space.
                    has_personal = conn.execute(
                        """select 1 from space s join space_member m using (space_id)
                           where m.principal_id = %s and s.kind = 'personal' and s.archived_at is null limit 1""",
                        (pid,),
                    ).fetchone()
                    if not has_personal:
                        _ensure_personal_space(conn, pid)

                rescoped: list[dict] = []
                if needs_rescope:
                    added_is_rev = group_add_is_revocation(conn, added)
                    if removed or barrier_changed or added_is_rev:
                        rescoped = _rescope_principal_spaces(
                            conn, pid, "revocation", barrier_changed=barrier_changed, stamp_entitlement_ts=False
                        )
                    elif added:
                        rescoped = _rescope_principal_spaces(
                            conn, pid, "entitlement_added", stamp_entitlement_ts=False
                        )

                _upsert_entra_group_cache_in_tx(
                    conn,
                    ext_oid=ext_oid,
                    pid=pid,
                    raw_groups=body.raw_groups,
                    ttl_seconds=body.group_cache_ttl_seconds,
                    group_source=body.group_source,
                    lease_token=body.lease_token,
                )

        if raise_stale_after_commit:
            raise HTTPException(
                401,
                "sign-in token predates a recent entitlement change; revocations were applied, please re-authenticate",
            )

        return {
            "principal_id": pid,
            "groups": sorted(valid_groups),
            "ignored_groups": ignored_groups,
            "added_groups": added,
            "removed_groups": removed,
            "rescoped": rescoped,
        }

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

            # H-2: Treat non-Graph rows as cache misses so JWT-age groups never satisfy Graph lookups.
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

                # Expired past hard cutoff: claim a short fenced sync lease so concurrent replicas coalesce on one fetch.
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

            # Cold miss (or non-graph row): insert/update an expired placeholder with a fenced sync lease.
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
            # M-6: If this caller is an existing principal who lost the entry group, mark entry_denied in core
            # so non-HTTP paths (Teams bridges, scheduled monitors, workflows) also stop serving them.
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

    @router.post("/v1/entitlements/events")
    def entitlement_event(body: EntitlementEvent, _=EdgeOrCoreCaller) -> dict:
        """Apply a group or barrier change and re-scope every space the person is in. Revocations cancel pinned work."""
        _validate_entitlement_event(body)
        with db.tx() as conn:
            act_as(conn, "acl_push")
            # Global lock order: lock spaces FIRST (sorted space_id), then lock principal FOR NO KEY UPDATE.
            conn.execute(
                """select s.space_id from space s join space_member m using (space_id)
                   where m.principal_id = %s order by s.space_id for update of s""",
                (body.principal_id,),
            ).fetchall()
            p = conn.execute(
                "select is_service from principal where principal_id = %s for no key update",
                (body.principal_id,),
            ).fetchone()
            if not p:
                raise HTTPException(404, f"unknown principal {body.principal_id!r}")
            if p.get("is_service"):
                raise HTTPException(403, "service principals cannot hold IdP groups or barriers")
            res = _apply_entitlement_event(conn, body)
            barrier_changed = res["barrier_added"] or res["barrier_removed"]
            if res["changed"]:
                reason = "revocation" if res["revocation"] else "entitlement_added"
                changed = _rescope_principal_spaces(
                    conn, body.principal_id, reason, barrier_changed=barrier_changed
                )
            else:
                changed = []
        return {"changed": changed}

    @router.post("/v1/entitlements/batch")
    def batch_entitlement_events(body: BatchEntitlementsIn, _=EdgeOrCoreCaller) -> dict:
        """Atomically apply a batch of group and barrier ACL pushes across multiple principals and rescope once per space."""
        if not body.events:
            return {"applied": 0, "changed": []}
        for ev in body.events:
            _validate_entitlement_event(ev)
        pids = sorted({ev.principal_id for ev in body.events})
        gids = sorted({ev.group_id.strip() for ev in body.events if ev.op in ("add", "remove") and ev.group_id})
        with db.tx() as conn:
            act_as(conn, "acl_push")
            # Global lock order (M3): lock ALL affected spaces in ascending space_id order FIRST,
            # then lock ALL affected principals in ascending principal_id order FOR NO KEY UPDATE!
            conn.execute(
                """select s.space_id from space s
                   where exists (select 1 from space_member m where m.space_id = s.space_id and m.principal_id = any(%s))
                   order by s.space_id for update""",
                (pids,),
            ).fetchall()
            p_rows = conn.execute(
                "select principal_id, is_service from principal where principal_id = any(%s) order by principal_id for no key update",
                (pids,),
            ).fetchall()
            by_pid = {r["principal_id"]: r for r in p_rows}
            missing_p = [pid for pid in pids if pid not in by_pid]
            if missing_p:
                raise HTTPException(404, f"unknown principals: {', '.join(missing_p)}")
            for pid in pids:
                if by_pid[pid].get("is_service"):
                    raise HTTPException(403, f"service principal {pid!r} cannot hold IdP groups or barriers")
            if gids:
                known_g = {
                    r["group_id"]
                    for r in conn.execute(
                        "select group_id from acg_group where group_id = any(%s)", (gids,)
                    ).fetchall()
                }
                missing_g = [g for g in gids if g not in known_g]
                if missing_g:
                    raise HTTPException(400, f"unknown groups: {', '.join(missing_g)}")

            flags: dict[str, dict[str, bool]] = {
                pid: {"changed": False, "revocation": False, "added": False, "barrier_added": False, "barrier_removed": False}
                for pid in pids
            }
            applied_count = 0
            for ev in body.events:
                res = _apply_entitlement_event(conn, ev)
                if not res["changed"]:
                    continue
                applied_count += 1
                f = flags[ev.principal_id]
                f["changed"] = True
                if res["revocation"]:
                    f["revocation"] = True
                elif ev.op == "add":
                    f["added"] = True
                if res["barrier_added"]:
                    f["barrier_added"] = True
                    f["revocation"] = True
                if res["barrier_removed"]:
                    f["barrier_removed"] = True

            all_changed = rescope_principals_batch(conn, flags)
        return {"applied": applied_count, "changed": all_changed}

    return router
