"""session-svc: spaces, membership, epochs, tasks, messages, artifacts, approvals, sharing, threads and delivery.

Every route is internal: callers are other Conclave services (edge, agents, data, sandbox), authenticated as
services. Edge passes the acting person explicitly and is trusted to have authenticated them.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import os
import re
import time
from contextlib import asynccontextmanager
from typing import Any, Literal

import psycopg
from conclave_contracts import AgentDefinition, EpochInfo, TaskRecord
from conclave_db import Database
from conclave_db.db import IamConnection
from conclave_labels import Label, label_set_readable
from conclave_policy import authorize_join, groups_of, intern_label, meets_admission, viewer_permitted
from conclave_service import EdgeOrCoreCaller, ServiceCaller, create_app, new_id, require_caller_roles
from fastapi import HTTPException
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field

from .artifacts_api import (
    build_artifacts_router,
    effective_render_mode,
    infer_mime_type,
    infer_render_mode,
)
from .audit import build_audit_router
from .bridge import (
    build_bridge_router,
    disable_bindings_for_removed_member,
    dispatch_pending_bridge_deliveries,
    publish_approval_to_bridges,
    publish_space_answer_to_bridges,
)
from .compliance import build_compliance_router, expire_wall_crossings, has_active_wall_crossing
from .config_api import (
    build_config_router,
    can_decide_approval_stage,
    check_tool_policy_allowed,
    ensure_approval_satisfies_stages,
    evaluate_approval_policies,
    has_role,
    latest_platform_config,
    principal_roles,
)
from .diffs import build_diffs_router
from .epochs import epoch_info, members, start_new_epoch
from .live import hub
from .scheduler import build_scheduler_router, finalize_playbook_run, service_principal_id
from .scim import build_scim_router
from .skills import build_skills_router
from .uploads import _division_upload_labels, _room_file_min_epoch, build_uploads_router

_AgentsOrCoreCaller = require_caller_roles(
    "agents:conclave-agents-worker", "agents:conclave-agents-api", "core:conclave-core"
)

log = logging.getLogger("conclave.session")
db = Database()


@asynccontextmanager
async def _lifespan(_app):
    conn_cls = IamConnection if os.environ.get("CONCLAVE_APP_DB_IAM") == "1" else psycopg.Connection
    hub.start_pg_listener(lambda: conn_cls.connect(db.url, autocommit=True))
    try:
        yield
    finally:
        hub.stop()


app = create_app("session-svc", lifespan=_lifespan)


# ---------------------------------------------------------------- people and groups (seed and IdP sync)


class GroupIn(BaseModel):
    group_id: str
    display_name: str
    allow_release: bool = False  # fail-closed: only explicitly marked non-barrier groups may be released


class PrincipalIn(BaseModel):
    principal_id: str
    display_name: str
    barrier: str | None = None
    can_act: bool = True
    is_compliance: bool = False
    groups: list[str] = Field(default_factory=list)


def _rescope_principal_spaces(
    conn,
    principal_id: str,
    reason: str,
    *,
    barrier_changed: bool = False,
    stamp_entitlement_ts: bool = True,
) -> list[dict]:
    """Re-scope every space a person belongs to after an entitlement or barrier change.

    Locks spaces in deterministic ``space_id`` order to prevent deadlocks, and re-checks Cedar barriers on BOTH
    division AND private rooms when a person's barrier class changes (H1).
    """
    changed: list[dict] = []
    person = conn.execute("select * from principal where principal_id = %s", (principal_id,)).fetchone()
    spaces = conn.execute(
        """select s.* from space s join space_member m using (space_id)
           where m.principal_id = %s
           order by s.space_id for update of s""",
        (principal_id,),
    ).fetchall()
    for space in spaces:
        other_barriers = [
            r["barrier"]
            for r in conn.execute(
                "select p.barrier from space_member m join principal p using (principal_id) where m.space_id = %s and m.principal_id <> %s",
                (space["space_id"], principal_id),
            ).fetchall()
            if r["barrier"]
        ]
        if space["kind"] == "division":
            qualifies = meets_admission(groups_of(conn, principal_id), space["admission"])
            barrier_ok = True
            if barrier_changed and person:
                crossed = has_active_wall_crossing(conn, principal_id, space["space_id"])
                barrier_ok = authorize_join(
                    person, space, other_barriers, qualifies, has_wall_crossing=crossed
                ).allowed
            if not qualifies or not barrier_ok:
                from .bridge import disable_bindings_for_removed_member

                conn.execute(
                    "delete from space_member where space_id = %s and principal_id = %s",
                    (space["space_id"], principal_id),
                )
                disable_bindings_for_removed_member(conn, space["space_id"], principal_id)
                conn.execute(
                    """update task set status = 'cancelled', ended_at = now()
                       where space_id = %s and requested_by = %s and status = 'running'""",
                    (space["space_id"], principal_id),
                )
                changed.append({"space_id": space["space_id"], "removed": True})
            continue
        if space["kind"] == "private" and barrier_changed and person:
            crossed = has_active_wall_crossing(conn, principal_id, space["space_id"])
            if not authorize_join(person, space, other_barriers, True, has_wall_crossing=crossed).allowed:
                from .bridge import disable_bindings_for_removed_member

                conn.execute(
                    "delete from space_member where space_id = %s and principal_id = %s",
                    (space["space_id"], principal_id),
                )
                disable_bindings_for_removed_member(conn, space["space_id"], principal_id)
                conn.execute(
                    """update task set status = 'cancelled', ended_at = now()
                       where space_id = %s and requested_by = %s and status = 'running'""",
                    (space["space_id"], principal_id),
                )
                info = start_new_epoch(conn, space, "revocation")
                _event(
                    conn,
                    space["space_id"],
                    info["epoch"],
                    "Access changed · running tasks stopped and agents restarted",
                )
                changed.append({"space_id": space["space_id"], "removed": True, "epoch": info["epoch"]})
                continue
        info = start_new_epoch(conn, space, reason)
        if reason == "revocation":
            _event(
                conn,
                space["space_id"],
                info["epoch"],
                "Access changed · running tasks stopped and agents restarted",
            )
        changed.append({"space_id": space["space_id"], "epoch": info["epoch"]})
    if stamp_entitlement_ts:
        conn.execute(
            "update principal set entitlements_updated_at = now() where principal_id = %s",
            (principal_id,),
        )
    return changed


@app.post("/v1/groups")
def upsert_group(body: GroupIn, _=EdgeOrCoreCaller) -> dict:
    db.execute(
        """insert into acg_group (group_id, display_name, allow_release) values (%s, %s, %s)
           on conflict (group_id) do update
             set display_name = excluded.display_name, allow_release = excluded.allow_release""",
        body.group_id,
        body.display_name,
        body.allow_release,
    )
    return {"ok": True}


@app.post("/v1/principals")
def upsert_principal(body: PrincipalIn, _=EdgeOrCoreCaller) -> dict:
    if body.principal_id.startswith("svc:"):
        raise HTTPException(403, "service principals cannot be modified via /v1/principals")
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
        conn.execute(
            """
            insert into principal (principal_id, display_name, barrier, can_act, is_compliance) values (%s, %s, %s, %s, %s)
            on conflict (principal_id) do update
              set display_name = excluded.display_name, barrier = excluded.barrier,
                  can_act = excluded.can_act, is_compliance = excluded.is_compliance
            """,
            (body.principal_id, body.display_name, body.barrier, body.can_act, body.is_compliance),
        )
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
            barrier_changed = prior["barrier"] != body.barrier
            if removed or barrier_changed:
                _rescope_principal_spaces(
                    conn, body.principal_id, "revocation", barrier_changed=barrier_changed
                )
            elif added:
                _rescope_principal_spaces(conn, body.principal_id, "entitlement_added")
    return {"ok": True}


@app.get("/v1/principals")
def list_principals(q: str = "", ids: str = "", limit: int = 50, _=ServiceCaller) -> list[dict]:
    """The people directory: names only. Groups are never listed, and non-human service principals are excluded."""
    if ids.strip():
        wanted = [i.strip() for i in ids.split(",") if i.strip()][:500]
        return db.all(
            "select principal_id, display_name from principal where principal_id = any(%s) order by display_name",
            wanted,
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


@app.get("/v1/principals/{principal_id}")
def get_principal(principal_id: str, _=ServiceCaller) -> dict:
    with db.tx() as conn:
        row = conn.execute(
            "select principal_id, display_name, barrier, can_act, is_compliance, active from principal where principal_id = %s",
            (principal_id,),
        ).fetchone()
        if not row:
            raise HTTPException(404, "unknown principal")
        row["roles"] = principal_roles(conn, principal_id)
        if row.get("is_compliance") and not any(r["role"] == "compliance_admin" for r in row["roles"]):
            row["roles"].append({"role": "compliance_admin", "scope_id": "*"})
        return row


class EntraRoleSpec(BaseModel):
    role: Literal["platform_admin", "compliance_admin", "division_admin"]
    scope_id: str = "*"


class EntraSyncIn(BaseModel):
    principal_id: str = Field(min_length=1, max_length=120)
    display_name: str = Field(min_length=1, max_length=160)
    external_oid: str = Field(min_length=1, max_length=120)
    upn: str | None = Field(default=None, max_length=240)
    acg_groups: list[str] = Field(default_factory=list, max_length=2000)
    barrier: str | None = None
    sync_barrier: bool = False
    roles: list[EntraRoleSpec] = Field(default_factory=list, max_length=50)
    sync_roles: bool = False
    allow_unknown_groups: bool = False
    token_iat: int = Field(default=0, ge=0)


def _advisory_lock_key(tag: str) -> int:
    return int.from_bytes(hashlib.sha256(tag.encode("utf-8")).digest()[:8], "big", signed=True)


@app.post("/v1/auth/entra-sync")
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
    if body.sync_barrier and body.barrier not in (None, "public", "private"):
        raise HTTPException(400, f"invalid barrier class {body.barrier!r}")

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
            # H2: Never allow Entra token sync to clear an existing non-null barrier to NULL.
            if body.sync_barrier and prior.get("barrier") and body.barrier is None:
                raise HTTPException(403, "cannot clear an existing information barrier via Entra token sync")
            prior_groups = {
                r["group_id"]
                for r in conn.execute(
                    "select group_id from principal_group where principal_id = %s", (pid,)
                ).fetchall()
            }
            new_barrier = body.barrier if body.sync_barrier else prior.get("barrier")
        else:
            prior_groups = set()
            new_barrier = body.barrier if body.sync_barrier else None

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
        barrier_changed = bool(prior is not None and body.sync_barrier and prior.get("barrier") != new_barrier)

        desired_roles: set[tuple[str, str]] = set()
        if body.sync_roles:
            for rs in body.roles:
                scope = "*" if rs.role in ("platform_admin", "compliance_admin") else rs.scope_id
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
                if prior.get("external_oid") is None or (norm_upn and prior.get("upn") is None):
                    conn.execute(
                        "update principal set external_oid = coalesce(external_oid, %s), upn = coalesce(upn, %s) where principal_id = %s",
                        (ext_oid, norm_upn, pid),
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
                        still_comp = bool(
                            conn.execute(
                                "select 1 from principal_role where principal_id = %s and role = 'compliance_admin' limit 1",
                                (pid,),
                            ).fetchone()
                        )
                        if bool(prior.get("is_compliance")) != still_comp:
                            conn.execute(
                                "update principal set is_compliance = %s where principal_id = %s",
                                (still_comp, pid),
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
                    ):
                        conn.execute(
                            "update principal set external_oid = coalesce(external_oid, %s), upn = coalesce(upn, %s), last_entra_iat = %s where principal_id = %s",
                            (ext_oid, norm_upn, next_iat, pid),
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
                    insert into principal (principal_id, display_name, barrier, can_act, is_compliance, active, external_oid, upn, last_entra_iat)
                    values (%s, %s, %s, true, false, true, %s, %s, %s)
                    """,
                    (pid, clean_name, new_barrier, ext_oid, norm_upn, body.token_iat),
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
                # Zero audit noise: only UPDATE principal when at least one column actually changes.
                if (
                    prior["display_name"] != clean_name
                    or prior.get("barrier") != new_barrier
                    or prior.get("external_oid") != ext_oid
                    or prior.get("upn") != next_upn
                    or next_iat != last_iat
                ):
                    conn.execute(
                        """
                        update principal
                           set display_name = %s,
                               barrier = %s,
                               external_oid = %s,
                               upn = %s,
                               last_entra_iat = %s
                         where principal_id = %s
                        """,
                        (clean_name, new_barrier, ext_oid, next_upn, next_iat, pid),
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
                still_comp = bool(
                    conn.execute(
                        "select 1 from principal_role where principal_id = %s and role = 'compliance_admin' limit 1",
                        (pid,),
                    ).fetchone()
                )
                if bool(prior.get("is_compliance") if prior else False) != still_comp:
                    conn.execute("update principal set is_compliance = %s where principal_id = %s", (still_comp, pid))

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
                if removed or barrier_changed:
                    rescoped = _rescope_principal_spaces(
                        conn, pid, "revocation", barrier_changed=barrier_changed, stamp_entitlement_ts=False
                    )
                elif added:
                    rescoped = _rescope_principal_spaces(
                        conn, pid, "entitlement_added", stamp_entitlement_ts=False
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


def _ensure_personal_space(conn, principal_id: str) -> str:
    space_id = f"personal_{principal_id}"
    existing = conn.execute("select space_id, kind from space where space_id = %s", (space_id,)).fetchone()
    if existing:
        if existing["kind"] != "personal":
            raise HTTPException(409, f"reserved personal space id {space_id!r} corrupted")
        return space_id
    conn.execute(
        "insert into space (space_id, kind, name, created_by) values (%s, 'personal', 'My workspace', %s)",
        (space_id, principal_id),
    )
    conn.execute("insert into space_member values (%s, %s, 1)", (space_id, principal_id))
    space = _space(conn, space_id, for_update=True)
    start_new_epoch(conn, space, None)
    return space_id


# ---------------------------------------------------------------- spaces and membership


class SpaceIn(BaseModel):
    kind: Literal["personal", "private", "division"]
    name: str
    created_by: str
    members: list[str] = Field(default_factory=list)
    admission: list[list[str]] = Field(
        default_factory=list, description="division only: alternatives of required groups"
    )
    barriers: list[str] = Field(
        default_factory=list, description="optional declared barrier classes for the space"
    )
    division_id: str | None = None
    label_mode: Literal["per_person", "strict"] | None = None
    space_id: str | None = None


class SpaceUpdateIn(BaseModel):
    actor: str
    name: str | None = Field(default=None, max_length=120)
    archived: bool | None = None


class MemberIn(BaseModel):
    principal_id: str
    added_by: str


class CheckInviteIn(BaseModel):
    inviter: str
    candidate: str
    existing_members: list[str] = Field(default_factory=list)
    space_id: str | None = None


def _space(conn, space_id: str, *, for_update: bool = False) -> dict:
    if for_update:
        row = conn.execute("select * from space where space_id = %s for update", (space_id,)).fetchone()
    else:
        row = conn.execute("select * from space where space_id = %s", (space_id,)).fetchone()
    if not row:
        raise HTTPException(404, "unknown space")
    return row


def _principal(conn, principal_id: str) -> dict:
    row = conn.execute("select * from principal where principal_id = %s", (principal_id,)).fetchone()
    if not row:
        raise HTTPException(404, f"unknown principal {principal_id}")
    return row


def _space_barriers(conn, space_id: str) -> list[str]:
    return [
        r["barrier"]
        for r in conn.execute(
            "select p.barrier from space_member m join principal p using (principal_id) where m.space_id = %s",
            (space_id,),
        ).fetchall()
        if r["barrier"]
    ]


def _admit(conn, space: dict, principal_id: str) -> None:
    """Admission: active user check + Cedar barrier rules (with active wall-crossings) + declared division admission."""
    person = _principal(conn, principal_id)
    if person.get("is_service"):
        raise HTTPException(
            403, {"error": "admission_denied", "principal_id": principal_id, "reason": "service principals cannot join spaces"}
        )
    if not person.get("active", True):
        raise HTTPException(
            403, {"error": "admission_denied", "principal_id": principal_id, "reason": "account is inactive"}
        )
    barriers = _space_barriers(conn, space["space_id"])
    qualifies = (
        meets_admission(groups_of(conn, principal_id), space["admission"])
        if space["kind"] == "division"
        else True
    )
    crossed = has_active_wall_crossing(conn, principal_id, space["space_id"])
    decision = authorize_join(person, space, barriers, qualifies, has_wall_crossing=crossed)
    if not decision.allowed:
        raise HTTPException(
            403, {"error": "admission_denied", "principal_id": principal_id, "reason": decision.reason}
        )


def _event(conn, space_id: str, epoch: int, text: str, **extra: Any) -> None:
    conn.execute(
        "insert into message (message_id, space_id, epoch, author, kind, body) values (%s, %s, %s, 'system', 'event', %s)",
        (new_id("msg"), space_id, epoch, json.dumps({"text": text, **extra})),
    )


@app.post("/v1/spaces/check-invite")
def check_invite(body: CheckInviteIn, _=ServiceCaller) -> dict:
    """Check ONLY Cedar barrier rules for a specific invite (never accepts arbitrary colleague lists)."""
    with db.tx() as conn:
        candidate = _principal(conn, body.candidate)
        if body.space_id:
            expire_wall_crossings(conn, space_id=body.space_id, principal_id=body.candidate)
            space = _space(conn, body.space_id)
            if body.inviter not in members(conn, body.space_id):
                raise HTTPException(403, "inviter is not a member of this space")
            barriers = _space_barriers(conn, body.space_id)
            crossed = has_active_wall_crossing(conn, body.candidate, body.space_id)
        else:
            # When starting a new room, check ONLY against the inviter (never arbitrary caller-supplied pairs).
            space = {"space_id": "new-room", "kind": "private", "barriers": []}
            inv = _principal(conn, body.inviter)
            barriers = [inv["barrier"]] if inv.get("barrier") else []
            crossed = False
        decision = authorize_join(candidate, space, barriers, True, has_wall_crossing=crossed)
    return {"allowed": decision.allowed, "reason": decision.reason, "wall_crossed": crossed}


@app.post("/v1/spaces")
def create_space(body: SpaceIn, _=EdgeOrCoreCaller) -> dict:
    if body.space_id and body.space_id.startswith("personal_"):
        raise HTTPException(400, "space_id cannot use the reserved personal_ prefix")
    if body.kind == "personal":
        extra_members = [m for m in body.members if m != body.created_by]
        if extra_members:
            raise HTTPException(400, "personal sessions cannot include other members")
        clean_name = (body.name or "").strip()[:120] or "New session"
        title_custom = clean_name.lower() not in ("new session", "my workspace")
        space_id = body.space_id or new_id("ps")
        with db.tx() as conn:
            if body.space_id and conn.execute(
                "select 1 from space where space_id = %s", (space_id,)
            ).fetchone():
                raise HTTPException(409, "space_id already exists")
            conn.execute(
                """insert into space (space_id, kind, name, created_by, title_customized)
                   values (%s, 'personal', %s, %s, %s)""",
                (space_id, clean_name, body.created_by, title_custom),
            )
            space = _space(conn, space_id, for_update=True)
            _admit(conn, space, body.created_by)
            conn.execute("insert into space_member values (%s, %s, 1)", (space_id, body.created_by))
            info = start_new_epoch(conn, space, None)
        return {"space_id": space_id, "epoch": info["epoch"], "kind": "personal", "name": clean_name}

    if body.kind == "division" and (not body.admission or any(not alt for alt in body.admission)):
        raise HTTPException(400, "division space admission alternatives cannot be empty")
    space_id = body.space_id or new_id("sp")
    with db.tx() as conn:
        if body.space_id and conn.execute(
            "select 1 from space where space_id = %s", (space_id,)
        ).fetchone():
            raise HTTPException(409, "space_id already exists")
        conn.execute(
            """insert into space (space_id, kind, name, created_by, admission, barriers, division_id, label_mode, title_customized)
               values (%s, %s, %s, %s, %s, %s, %s, %s, true)""",
            (
                space_id,
                body.kind,
                body.name,
                body.created_by,
                json.dumps(body.admission),
                body.barriers,
                body.division_id,
                body.label_mode,
            ),
        )
        space = _space(conn, space_id, for_update=True)
        for pid in dict.fromkeys([body.created_by, *body.members]):
            _admit(conn, space, pid)
            conn.execute("insert into space_member values (%s, %s, 1)", (space_id, pid))
        info = start_new_epoch(conn, space, None)
        _event(conn, space_id, info["epoch"], f"Space created by {body.created_by}")
    return {"space_id": space_id, "epoch": info["epoch"]}


@app.patch("/v1/spaces/{space_id}")
def update_space(space_id: str, body: SpaceUpdateIn, _=EdgeOrCoreCaller) -> dict:
    """Rename or archive/unarchive an owner's personal session (strictly sole-owner; zero admin override)."""
    with db.tx() as conn:
        space = _space(conn, space_id, for_update=True)
        if space["kind"] != "personal":
            raise HTTPException(400, "only personal sessions can be renamed or archived here")
        if space["created_by"] != body.actor or body.actor not in members(conn, space_id):
            raise HTTPException(404, "unknown space")
        new_name = space["name"]
        new_custom = bool(space.get("title_customized"))
        if body.name is not None:
            cleaned = body.name.strip()[:120]
            if not cleaned:
                raise HTTPException(400, "session name cannot be empty")
            new_name = cleaned
            new_custom = True
        new_archived = space.get("archived_at")
        if body.archived is True and new_archived is None:
            # Serialize concurrent archive calls for the same owner so >= 1 active personal session always remains.
            conn.execute("select pg_advisory_xact_lock(%s)", (_advisory_lock_key(f"personal_archive:{body.actor}"),))
            others = conn.execute(
                """
                select count(*)::int as cnt
                from space s join space_member m using (space_id)
                where m.principal_id = %s and s.kind = 'personal'
                  and s.archived_at is null and s.space_id <> %s
                """,
                (body.actor, space_id),
            ).fetchone()["cnt"]
            if others < 1:
                raise HTTPException(400, "cannot archive your only active personal session")
            # Cancel any active tasks and their pending approvals when archiving a session.
            cancelled = conn.execute(
                """update task set status = 'cancelled', ended_at = now()
                   where space_id = %s and status = 'running' returning task_id""",
                (space_id,),
            ).fetchall()
            if cancelled:
                conn.execute(
                    "update approval set status = 'cancelled', decided_at = now() where task_id = any(%s) and status = 'pending'",
                    ([r["task_id"] for r in cancelled],),
                )
            conn.execute(
                "update space set name = %s, title_customized = %s, archived_at = now() where space_id = %s",
                (new_name, new_custom, space_id),
            )
        elif body.archived is False:
            conn.execute(
                "update space set name = %s, title_customized = %s, archived_at = null where space_id = %s",
                (new_name, new_custom, space_id),
            )
        else:
            conn.execute(
                "update space set name = %s, title_customized = %s where space_id = %s",
                (new_name, new_custom, space_id),
            )
        updated = conn.execute("select * from space where space_id = %s", (space_id,)).fetchone()
    return {
        "space_id": updated["space_id"],
        "kind": updated["kind"],
        "name": updated["name"],
        "archived_at": updated.get("archived_at"),
        "current_epoch": updated["current_epoch"],
    }


@app.get("/v1/spaces")
def list_spaces(principal_id: str, include_archived: bool = False, _=ServiceCaller) -> list[dict]:
    """The directory: spaces you're in (with live working/idle activity status), plus joinable division spaces."""
    with db.tx() as conn:
        person = _principal(conn, principal_id)
        if not person.get("active", True):
            raise HTTPException(403, "account is inactive")
        mine_rows = conn.execute(
            """
            select s.space_id, s.kind, s.name, s.current_epoch, s.division_id, s.archived_at, s.created_at,
                   true as member,
                   (select count(*)::int from task t
                    where t.space_id = s.space_id and t.status = 'running' and t.parent_task_id is null) as active_tasks,
                   (select count(*)::int from approval a join task t using (task_id)
                    where t.space_id = s.space_id and a.status = 'pending') as pending_approvals,
                   greatest(
                     s.created_at,
                     coalesce((select max(msg.created_at) from message msg where msg.space_id = s.space_id), s.created_at),
                     coalesce((select max(t.created_at) from task t where t.space_id = s.space_id), s.created_at)
                   ) as last_activity_at,
                   (select max(msg.created_at) from message msg
                    where msg.space_id = s.space_id and msg.kind = 'agent') as last_agent_at
            from space s join space_member m using (space_id)
            where m.principal_id = %s and (%s or s.archived_at is null)
            order by s.kind, last_activity_at desc, s.name
            """,
            (principal_id, include_archived),
        ).fetchall()
        mine = []
        for r in mine_rows:
            item = dict(r)
            active = int(item.get("active_tasks") or 0)
            pending = int(item.get("pending_approvals") or 0)
            # Parked approvals keep task.status='running', so pending_approvals takes precedence over working!
            item["activity_state"] = "needs_input" if pending > 0 else ("working" if active > 0 else "idle")
            mine.append(item)
        groups = groups_of(conn, principal_id)
        candidates = conn.execute(
            """
            select * from space s where kind = 'division' and archived_at is null
            and not exists (select 1 from space_member m where m.space_id = s.space_id and m.principal_id = %s)
            order by s.name
            """,
            (principal_id,),
        ).fetchall()
        joinable = []
        for r in candidates:
            qualifies = meets_admission(groups, r["admission"])
            if not qualifies:
                continue
            barriers = _space_barriers(conn, r["space_id"])
            crossed = has_active_wall_crossing(conn, principal_id, r["space_id"])
            if not authorize_join(person, r, barriers, qualifies, has_wall_crossing=crossed).allowed:
                continue
            joinable.append(
                {
                    "space_id": r["space_id"],
                    "kind": r["kind"],
                    "name": r["name"],
                    "current_epoch": r["current_epoch"],
                    "division_id": r.get("division_id"),
                    "member": False,
                    "active_tasks": 0,
                    "pending_approvals": 0,
                    "activity_state": "idle",
                }
            )
    return [*mine, *joinable]


@app.get("/v1/spaces/{space_id}")
def get_space(space_id: str, _=ServiceCaller) -> dict:
    with db.tx() as conn:
        space = _space(conn, space_id, for_update=False)
        return {
            "space_id": space_id,
            "kind": space["kind"],
            "name": space["name"],
            "current_epoch": space["current_epoch"],
            "division_id": space.get("division_id"),
            "label_mode": space.get("label_mode"),
            "admission": space.get("admission", []),
            "members": members(conn, space_id),
        }


@app.get("/v1/spaces/{space_id}/epochs/{epoch}", response_model=EpochInfo)
def get_epoch(space_id: str, epoch: int, _=ServiceCaller) -> Any:
    with db.tx() as conn:
        # Expire any overdue wall-crossings in this space in real time (M9).
        expire_wall_crossings(conn, space_id=space_id)
        info = epoch_info(conn, space_id, epoch)
    if not info:
        raise HTTPException(404, "unknown epoch")
    return info


@app.post("/v1/spaces/{space_id}/members")
def add_member(space_id: str, body: MemberIn, _=EdgeOrCoreCaller) -> dict:
    with db.tx() as conn:
        expire_wall_crossings(conn, space_id=space_id, principal_id=body.principal_id)
        space = _space(conn, space_id, for_update=True)
        if space["kind"] == "personal":
            raise HTTPException(400, "personal spaces have one member")
        if conn.execute(
            "select 1 from space_member where space_id=%s and principal_id=%s", (space_id, body.principal_id)
        ).fetchone():
            return {"space_id": space_id, "epoch": space["current_epoch"], "changed": False}
        _admit(conn, space, body.principal_id)
        name = _principal(conn, body.principal_id)["display_name"]
        if space["kind"] == "division":
            conn.execute(
                "insert into space_member values (%s, %s, %s)",
                (space_id, body.principal_id, space["current_epoch"]),
            )
            return {"space_id": space_id, "epoch": space["current_epoch"], "changed": False}
        conn.execute(
            "insert into space_member values (%s, %s, %s)",
            (space_id, body.principal_id, space["current_epoch"] + 1),
        )
        info = start_new_epoch(conn, space, "member_joined")
        _event(
            conn,
            space_id,
            info["epoch"],
            f"{name} joined · agents restarted for the people now here",
            kind_detail="member_joined",
            principal_id=body.principal_id,
        )
    return {"space_id": space_id, "epoch": info["epoch"], "changed": True}


@app.delete("/v1/spaces/{space_id}/members/{principal_id}")
def remove_member(space_id: str, principal_id: str, _=EdgeOrCoreCaller) -> dict:
    with db.tx() as conn:
        space = _space(conn, space_id, for_update=True)
        if space["kind"] == "personal":
            raise HTTPException(400, "cannot remove the sole owner of a personal session")
        conn.execute(
            "delete from space_member where space_id = %s and principal_id = %s", (space_id, principal_id)
        )
        disable_bindings_for_removed_member(conn, space_id, principal_id)
        if space["kind"] == "division":
            return {"space_id": space_id, "epoch": space["current_epoch"], "changed": False}
        info = start_new_epoch(conn, space, "member_left")
        _event(
            conn,
            space_id,
            info["epoch"],
            "Someone left · agents restarted for the people now here",
            kind_detail="member_left",
        )
    return {"space_id": space_id, "epoch": info["epoch"], "changed": True}


# ---------------------------------------------------------------- entitlement events (IdP / SCIM)


class EntitlementEvent(BaseModel):
    principal_id: str
    group_id: str
    op: Literal["add", "remove"]


@app.post("/v1/entitlements/events")
def entitlement_event(body: EntitlementEvent, _=EdgeOrCoreCaller) -> dict:
    """Apply a group change and re-scope every space the person is in. Revocations cancel pinned work."""
    if body.principal_id.startswith("svc:"):
        raise HTTPException(403, "service principals cannot hold IdP groups")
    with db.tx() as conn:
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
        if p and p.get("is_service"):
            raise HTTPException(403, "service principals cannot hold IdP groups")
        conn.execute(
            "insert into entitlement_event (principal_id, group_id, op) values (%s, %s, %s)",
            (body.principal_id, body.group_id, body.op),
        )
        if body.op == "add":
            conn.execute(
                "insert into principal_group values (%s, %s) on conflict do nothing",
                (body.principal_id, body.group_id),
            )
        else:
            conn.execute(
                "delete from principal_group where principal_id = %s and group_id = %s",
                (body.principal_id, body.group_id),
            )
        reason = "revocation" if body.op == "remove" else "entitlement_added"
        changed = _rescope_principal_spaces(conn, body.principal_id, reason)
    return {"changed": changed}


# ---------------------------------------------------------------- agent definitions and tasks


@app.post("/v1/agent-definitions")
def register_agent(body: AgentDefinition, _=ServiceCaller) -> dict:
    db.execute(
        """
        insert into agent_definition (role, version, tools, model, description) values (%s, %s, %s, %s, %s)
        on conflict (role, version) do nothing
        """,
        body.role,
        body.version,
        body.tools,
        body.model,
        body.description,
    )
    return {"ok": True}


def _covers(a: str, b: str) -> bool:
    """Pattern ``a`` allows everything pattern ``b`` allows."""
    return a == b or (a.endswith(".*") and b.startswith(a[:-1]))


def intersect_scope(child: list[str], parent: list[str]) -> list[str]:
    """A child's scope can only narrow its parent's. A child wildcard narrows to whatever the parent allows."""
    out: set[str] = set()
    for c in child:
        for p in parent:
            if _covers(p, c):
                out.add(c)
            elif _covers(c, p):
                out.add(p)
    return sorted(out)


class TaskIn(BaseModel):
    space_id: str | None = None
    requested_by: str | None = None
    agent_role: str
    parent_task_id: str | None = None
    thread_root_id: str | None = None
    allowed_tools: list[str] | None = None
    source_artifact_ids: list[str] = Field(default_factory=list, max_length=10)


def _task(conn, task_id: str) -> dict:
    row = conn.execute("select * from task where task_id = %s", (task_id,)).fetchone()
    if not row:
        raise HTTPException(404, "unknown task")
    return row


def _create_task_in_tx(
    conn,
    *,
    agent_role: str,
    space_id: str | None = None,
    requested_by: str | None = None,
    parent_task_id: str | None = None,
    thread_root_id: str | None = None,
    allowed_tools: list[str] | None = None,
    source_artifact_ids: list[str] | None = None,
    allow_service_requester: bool = False,
) -> dict:
    definition = conn.execute(
        "select * from agent_definition where role = %s order by version desc limit 1", (agent_role,)
    ).fetchone()
    if not definition:
        raise HTTPException(400, f"no agent definition for role {agent_role}")
    if parent_task_id:
        parent = _task(conn, parent_task_id)
        if parent["status"] != "running":
            raise HTTPException(409, "parent task is not running")
        space_id, epoch, requested_by = parent["space_id"], parent["epoch"], parent["requested_by"]
        scope = intersect_scope(definition["tools"], parent["scope"])
        root = parent["root_task_id"]
        thread_root_id = parent.get("thread_root_id")
    else:
        if not (space_id and requested_by):
            raise HTTPException(400, "a root task needs space_id and requested_by")
        expire_wall_crossings(conn, space_id=space_id)
        requester = _principal(conn, requested_by)
        if not requester.get("active", True):
            raise HTTPException(403, "account is inactive")
        space = _space(conn, space_id, for_update=True)
        if space.get("archived_at") is not None:
            raise HTTPException(409, "this session is archived; unarchive it to start new tasks")
        if requester.get("is_service"):
            if not allow_service_requester:
                raise HTTPException(403, "service principals may only be triggered via scheduled playbooks")
            if requester.get("can_act") or requester.get("is_compliance"):
                raise HTTPException(403, "service principal violates read-only invariants")
            has_groups = conn.execute(
                "select 1 from principal_group where principal_id = %s limit 1", (requested_by,)
            ).fetchone()
            if has_groups:
                raise HTTPException(403, "service principal cannot hold IdP groups")
            if space["kind"] != "division" or requested_by != service_principal_id(space_id):
                raise HTTPException(403, "service principal does not match target division space")
        elif requested_by not in members(conn, space_id):
            raise HTTPException(403, "requester is not in this space")
        # Enforce per-room concurrency ceiling (min of platform and division limits).
        pc = latest_platform_config(conn)
        cap = int(pc["max_concurrent_tasks_per_room"])
        if space.get("division_id"):
            div = conn.execute(
                "select max_concurrent_tasks_per_room from division where division_id = %s",
                (space["division_id"],),
            ).fetchone()
            if div:
                cap = min(cap, int(div["max_concurrent_tasks_per_room"]))
        active_count = conn.execute(
            "select count(*)::int as n from task where space_id = %s and parent_task_id is null and status = 'running'",
            (space_id,),
        ).fetchone()["n"]
        if active_count >= cap:
            raise HTTPException(429, f"room concurrency limit ({cap} running tasks) reached")
        if thread_root_id:
            troot = conn.execute(
                "select 1 from message where message_id = %s and space_id = %s",
                (thread_root_id, space_id),
            ).fetchone()
            if not troot:
                raise HTTPException(404, "unknown thread in this space")
        epoch = space["current_epoch"]
        scope = sorted(definition["tools"])
        if allowed_tools:
            scope = intersect_scope(allowed_tools, scope)
        root = None
    task_id = new_id("t")
    conn.execute(
        """
        insert into task (task_id, space_id, epoch, requested_by, agent_role, agent_version, parent_task_id, root_task_id, scope, thread_root_id)
        values (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
        """,
        (
            task_id,
            space_id,
            epoch,
            requested_by,
            agent_role,
            definition["version"],
            parent_task_id,
            root or task_id,
            scope,
            thread_root_id,
        ),
    )
    # C1 & C2: Atomically validate and record read_log taint for any attached/referenced source artifacts
    # (and their visible open comments) INSIDE the task-creation transaction so there is zero race window
    # and zero label laundering!
    if source_artifact_ids and not parent_task_id:
        from .uploads import _room_file_min_epoch

        sp_row = _space(conn, space_id, for_update=False)
        ep_row = epoch_info(conn, space_id, int(epoch))
        if not ep_row:
            raise HTTPException(409, "space epoch unavailable")
        permitted = set(ep_row["permitted_label_ids"])
        min_ep = _room_file_min_epoch(conn, sp_row)
        seen_aids: set[str] = set()
        for aid in source_artifact_ids[:10]:
            if not aid or aid in seen_aids:
                continue
            seen_aids.add(aid)
            art = conn.execute(
                "select * from artifact where artifact_id = %s and space_id = %s",
                (aid, space_id),
            ).fetchone()
            if not art:
                raise HTTPException(404, "unknown source artifact")
            if sp_row["kind"] == "private" and art["epoch"] < min_ep:
                raise HTTPException(
                    403,
                    "cannot reference an artifact created before newer room members joined",
                )
            if not label_set_readable(art["label_ids"], permitted):
                raise HTTPException(403, "source artifact labels exceed current room epoch")
            taint_lids = set(art["label_ids"] or [])
            # L20: Stamp ALL visible comments in the series (open or recently resolved) so a race between
            # revise-check and task creation can never leave a comment's labels unstamped!
            cmt_rows = conn.execute(
                """
                select c.label_ids, pa.label_ids as parent_label_ids
                from artifact_comment c
                join artifact pa on pa.artifact_id = c.artifact_id
                where c.space_id = %s and c.series_id = %s
                  and c.epoch >= %s and pa.epoch >= %s
                """,
                (space_id, art["series_id"], min_ep, min_ep),
            ).fetchall()
            for cr in cmt_rows:
                if label_set_readable(cr["label_ids"], permitted) and label_set_readable(
                    cr["parent_label_ids"], permitted
                ):
                    taint_lids |= set(cr["label_ids"] or [])
                    taint_lids |= set(cr["parent_label_ids"] or [])
            if not taint_lids:
                taint_lids.add(int(intern_label(conn, Label.of([], []))))
            for idx, lid in enumerate(sorted(taint_lids)):
                conn.execute(
                    """
                    insert into read_log (task_id, root_task_id, label_id, server, object_ref, evidence)
                    values (%s, %s, %s, 'artifacts', %s, %s)
                    """,
                    (
                        task_id,
                        root or task_id,
                        int(lid),
                        aid,
                        json.dumps({"kind": "artifact", "title": art.get("title") or art["name"]})
                        if idx == 0
                        else "{}",
                    ),
                )
    return _task(conn, task_id)


def _post_task_message_in_tx(conn, *, space_id: str, epoch: int, author: str, task_id: str, body: dict) -> str:
    message_id = new_id("msg")
    conn.execute(
        """insert into message (message_id, space_id, epoch, author, kind, body, task_id)
           values (%s, %s, %s, %s, 'task', %s, %s)""",
        (message_id, space_id, epoch, author, json.dumps(body), task_id),
    )
    return message_id


@app.post("/v1/tasks", response_model=TaskRecord)
def create_task(body: TaskIn, _=ServiceCaller) -> Any:
    with db.tx() as conn:
        return _create_task_in_tx(
            conn,
            agent_role=body.agent_role,
            space_id=body.space_id,
            requested_by=body.requested_by,
            parent_task_id=body.parent_task_id,
            thread_root_id=body.thread_root_id,
            allowed_tools=body.allowed_tools,
            source_artifact_ids=body.source_artifact_ids,
        )


@app.get("/v1/tasks/{task_id}", response_model=TaskRecord)
def get_task(task_id: str, viewer: str | None = None, _=ServiceCaller) -> Any:
    with db.tx() as conn:
        t = _task(conn, task_id)
        # Real-time wall-crossing expiry check for ANY member of this space (not only task requester — M9).
        if t["status"] == "running":
            expired = expire_wall_crossings(conn, space_id=t["space_id"])
            if expired:
                t = _task(conn, task_id)
        if viewer:
            space = _space(conn, t["space_id"], for_update=False)
            mem = conn.execute(
                "select joined_epoch from space_member where space_id = %s and principal_id = %s",
                (t["space_id"], viewer),
            ).fetchone()
            if not mem or (space["kind"] == "private" and t["epoch"] < mem["joined_epoch"]):
                raise HTTPException(404, "unknown task")
        return t


def _task_sources(conn, root_task_id: str) -> list[dict]:
    """Deduplicated source citations read by a task tree (real evidence ranked ahead of pins; never label IDs)."""
    rows = conn.execute(
        """
        select server, object_ref, evidence
        from (
          select distinct on (server, object_ref)
                 server, object_ref, evidence
          from read_log
          where root_task_id = %s
            and object_ref is not null
            and object_ref <> ''
            and object_ref <> 'derived'
            and server not in ('skills', 'history')
          order by server, object_ref, (evidence <> '{}'::jsonb) desc, id desc
        ) dedup
        order by (server = 'memory') asc, server asc, object_ref asc
        limit 30
        """,
        (root_task_id,),
    ).fetchall()
    out: list[dict] = []
    for r in rows:
        ev = r.get("evidence") if isinstance(r.get("evidence"), dict) else {}
        item: dict[str, Any] = {"server": r["server"], "object_ref": r["object_ref"]}
        if ev.get("kind"):
            item["kind"] = str(ev["kind"])
        if ev.get("title"):
            item["title"] = str(ev["title"])[:140]
        out.append(item)
    return out


@app.get("/v1/tasks/{task_id}/sources")
def get_task_sources(task_id: str, _=ServiceCaller) -> list[dict]:
    with db.tx() as conn:
        task = _task(conn, task_id)
        return _task_sources(conn, task["root_task_id"])


_ALLOWED_CITATION_SERVERS = frozenset({"store1", "docs", "room_files", "memory", "crm", "sandbox", "artifacts"})


def _validate_citation_params(server: str, object_ref: str) -> tuple[str, str]:
    srv = (server or "").strip()
    ref = (object_ref or "").strip()
    if srv not in _ALLOWED_CITATION_SERVERS:
        raise HTTPException(400, "unsupported citation server")
    if (
        not ref
        or len(ref) > 256
        or ref in (".", "..")
        or ".." in ref.split("/")
        or any(ord(ch) < 32 or ord(ch) == 127 for ch in ref)
    ):
        raise HTTPException(400, "invalid citation object_ref")
    return srv, ref


def _load_citation_evidence(
    server: str,
    object_ref: str,
    viewer: str,
    message_id: str | None = None,
    task_id: str | None = None,
) -> dict:
    """Click-to-Verify Citation Drawer: return exact passage, SQL row, CRM note, or sandbox cell + inputs,
    re-checked LIVE against `viewer_permitted`, space membership, message label set, same-space task binding,
    and strict zero private-room god-mode (`joined_epoch`)."""
    srv, ref = _validate_citation_params(server, object_ref)
    with db.tx() as conn:
        person = _principal(conn, viewer)
        if not person.get("active", True):
            raise HTTPException(403, "account is inactive")
        expire_wall_crossings(conn, principal_id=viewer)
        is_comp = has_role(conn, viewer, "compliance_admin")

        root_task_id: str | None = None
        space_id: str | None = None
        target_epoch: int | None = None
        msg_label_ids: list[int] | None = None
        if message_id:
            msg = conn.execute("select * from message where message_id = %s", (message_id,)).fetchone()
            if not msg or not msg.get("task_id"):
                raise HTTPException(404, "citation not found")
            t = conn.execute("select * from task where task_id = %s", (msg["task_id"],)).fetchone()
            # H3: Shared or redirected messages MUST NOT expose another space's task tree reads or artifacts!
            if not t or t["space_id"] != msg["space_id"]:
                raise HTTPException(404, "citation not found")
            root_task_id = t["root_task_id"]
            space_id = msg["space_id"]
            target_epoch = msg["epoch"]
            msg_label_ids = list(msg.get("label_ids") or [])
        elif task_id:
            t = conn.execute("select * from task where task_id = %s", (task_id,)).fetchone()
            if not t:
                raise HTTPException(404, "citation not found")
            root_task_id = t["root_task_id"]
            space_id = t["space_id"]
            target_epoch = t["epoch"]
        else:
            raise HTTPException(400, "provide message_id or task_id")

        space = _space(conn, space_id, for_update=False)
        mine = viewer_permitted(conn, viewer)
        mem = conn.execute(
            "select joined_epoch from space_member where space_id = %s and principal_id = %s",
            (space_id, viewer),
        ).fetchone()
        # M5: Strict zero private/personal god-mode — even compliance_admin must be an explicit member!
        if space["kind"] in ("private", "personal"):
            if not mem or (space["kind"] == "private" and (target_epoch or 0) < mem["joined_epoch"]):
                raise HTTPException(404, "citation not found")
            allow_comp_override = False
        elif not mem:
            if not is_comp:
                raise HTTPException(404, "citation not found")
            allow_comp_override = True
            conn.execute(
                "insert into audit_event (stream, record_id, op, record) values ('citation_access', %s, 'read', %s)",
                (
                    f"{srv}:{ref}",
                    json.dumps({"viewer": viewer, "message_id": message_id, "task_id": task_id}),
                ),
            )
        else:
            allow_comp_override = False

        # H2: On message_id path, viewer must ALSO be entitled to read the message's own label set!
        if msg_label_ids is not None and not allow_comp_override and not label_set_readable(msg_label_ids, mine):
            raise HTTPException(404, "citation not found")

        rows = conn.execute(
            """
            select id, task_id, label_id, server, object_ref, evidence, read_at
            from read_log
            where root_task_id = %s and server = %s and object_ref = %s
            order by (evidence <> '{}'::jsonb) desc, read_at desc
            """,
            (root_task_id, srv, ref),
        ).fetchall()
        if not rows:
            raise HTTPException(404, "citation not found")

        # Live entitlement re-check: viewer must STILL be permitted to read every label on this source
        # (and for sandbox cells, every label in the task tree's context since sandbox outputs carry the union).
        required_labels = {r["label_id"] for r in rows}
        if srv == "sandbox":
            required_labels |= set(_context_label_set(conn, {"root_task_id": root_task_id}))
        if not allow_comp_override and not label_set_readable(sorted(required_labels), mine):
            raise HTTPException(404, "citation not found")

        evidence: dict[str, Any] = {}
        for r in rows:
            ev = r.get("evidence")
            if isinstance(ev, dict) and ev:
                evidence = dict(ev)
                break

        related_artifacts: list[dict[str, Any]] = []
        seen_art_ids: set[str] = set()
        if srv == "sandbox" or evidence.get("artifact_id"):
            tids = [
                r["task_id"]
                for r in conn.execute("select task_id from task where root_task_id = %s", (root_task_id,)).fetchall()
            ]
            arts = conn.execute(
                "select artifact_id, name, kind, size_bytes, label_ids, epoch, space_id, created_at from artifact where task_id = any(%s) order by created_at desc",
                (tids,),
            ).fetchall()
            ev_art_id = evidence.get("artifact_id")
            if isinstance(ev_art_id, str) and ev_art_id:
                extra_art = conn.execute(
                    "select artifact_id, name, kind, size_bytes, label_ids, epoch, space_id, created_at from artifact where artifact_id = %s and space_id = %s",
                    (ev_art_id, space_id),
                ).fetchone()
                if extra_art:
                    arts = [extra_art, *arts]
            for a in arts:
                if a["artifact_id"] in seen_art_ids:
                    continue
                if space["kind"] == "private" and mem and a["epoch"] < mem["joined_epoch"]:
                    continue
                if allow_comp_override or label_set_readable(a["label_ids"], mine):
                    seen_art_ids.add(a["artifact_id"])
                    related_artifacts.append(
                        {
                            "artifact_id": a["artifact_id"],
                            "name": a["name"],
                            "kind": a["kind"],
                            "size_bytes": a["size_bytes"],
                        }
                    )

        return {
            "server": srv,
            "object_ref": ref,
            "kind": evidence.get("kind") or ("sandbox_cell" if srv == "sandbox" else "record"),
            "title": evidence.get("title") or ref,
            "verified_live": True,
            "space_id": space_id,
            "space_name": space["name"],
            "epoch": target_epoch,
            "task_id": rows[0]["task_id"],
            "root_task_id": root_task_id,
            "read_at": rows[0]["read_at"],
            "evidence": evidence,
            "related_artifacts": related_artifacts,
        }


@app.get("/v1/citations")
def get_citation_evidence_query(
    server: str,
    object_ref: str,
    viewer: str,
    message_id: str | None = None,
    task_id: str | None = None,
    _=EdgeOrCoreCaller,
) -> dict:
    """Query-parameter citation lookup (C1: immune to URL path-traversal/normalization)."""
    return _load_citation_evidence(server, object_ref, viewer, message_id=message_id, task_id=task_id)


@app.get("/v1/citations/{server}/{object_ref:path}")
def get_citation_evidence(
    server: str,
    object_ref: str,
    viewer: str,
    message_id: str | None = None,
    task_id: str | None = None,
    _=EdgeOrCoreCaller,
) -> dict:
    return _load_citation_evidence(server, object_ref, viewer, message_id=message_id, task_id=task_id)


@app.get("/v1/tasks/{task_id}/details")
def get_task_details(task_id: str, viewer: str, _=ServiceCaller) -> dict:
    """Rich view of a task for the Task Detail screen: children, sources, artifacts and approvals."""
    with db.tx() as conn:
        task = _task(conn, task_id)
        space = _space(conn, task["space_id"], for_update=False)
        member = conn.execute(
            "select joined_epoch from space_member where space_id = %s and principal_id = %s",
            (task["space_id"], viewer),
        ).fetchone()
        if not member:
            raise HTTPException(403, "not a member")
        if space["kind"] == "private" and task["epoch"] < member["joined_epoch"]:
            raise HTTPException(404, "unknown task")
        children = conn.execute(
            "select task_id, agent_role, status, scope, created_at, ended_at from task where root_task_id = %s order by created_at",
            (task["root_task_id"],),
        ).fetchall()
        mine = viewer_permitted(conn, viewer)
        artifacts = [
            a
            for a in conn.execute(
                "select * from artifact where task_id = any(%s) order by created_at",
                ([c["task_id"] for c in children],),
            ).fetchall()
            if label_set_readable(a["label_ids"], mine)
        ]
        label_ids = _context_label_set(conn, task)
        can_read_context = label_set_readable(label_ids, mine)
        viewer_row = conn.execute(
            "select is_compliance, active from principal where principal_id = %s", (viewer,)
        ).fetchone()
        viewer_is_comp = bool(
            viewer_row and viewer_row.get("is_compliance") and viewer_row.get("active", True)
        )
        raw_approvals = (
            conn.execute(
                "select approval_id, task_id, approver, tool, summary, status, policy_id, stages, current_stage, created_at, decided_at from approval where task_id = any(%s) order by created_at",
                ([c["task_id"] for c in children],),
            ).fetchall()
            if (can_read_context or viewer_is_comp)
            else []
        )
        # C1: strip full draft `body` from task-details approvals unless viewer is the approver,
        # an eligible current-stage approver, or active Compliance.
        approvals = []
        for ap in raw_approvals:
            summary = dict(ap["summary"]) if isinstance(ap["summary"], dict) else {}
            ok_stage, _ = can_decide_approval_stage(conn, ap, viewer)
            if ap["approver"] != viewer and not ok_stage and not viewer_is_comp:
                summary.pop("body", None)
            approvals.append({**ap, "summary": summary})
        prompt_msg = conn.execute(
            "select body from message where task_id = %s and kind = 'task' order by created_at limit 1",
            (task["root_task_id"],),
        ).fetchone()
        ep = epoch_info(conn, task["space_id"], task["epoch"])
        # Only expose sources if the viewer can read the task's entire label set.
        sources = _task_sources(conn, task["root_task_id"]) if can_read_context else []
    return {
        "task": task,
        "prompt": (prompt_msg["body"].get("prompt") if prompt_msg else None),
        "space": {"space_id": space["space_id"], "kind": space["kind"], "name": space["name"]},
        "participants": ep["participants"] if ep else [],
        "children": children,
        "sources": sources,
        "artifacts": artifacts,
        "approvals": approvals,
    }


@app.get("/v1/spaces/{space_id}/tasks")
def list_space_tasks(space_id: str, viewer: str, limit: int = 25, _=ServiceCaller) -> list[dict]:
    with db.tx() as conn:
        space = _space(conn, space_id, for_update=False)
        member = conn.execute(
            "select joined_epoch from space_member where space_id = %s and principal_id = %s",
            (space_id, viewer),
        ).fetchone()
        if not member:
            raise HTTPException(403, "not a member")
        min_epoch = member["joined_epoch"] if space["kind"] == "private" else 0
        return conn.execute(
            """
            select t.task_id, t.epoch, t.requested_by, t.agent_role, t.status, t.created_at, t.ended_at,
                   (select m.body->>'prompt' from message m where m.task_id = t.task_id and m.kind = 'task' order by m.created_at limit 1) as prompt
            from task t
            where t.space_id = %s and t.parent_task_id is null and t.epoch >= %s
            order by t.created_at desc
            limit %s
            """,
            (space_id, min_epoch, max(1, min(limit, 100))),
        ).fetchall()


class StatusIn(BaseModel):
    status: Literal["done", "cancelled", "failed"]


@app.post("/v1/tasks/{task_id}/status")
def set_status(task_id: str, body: StatusIn, _=ServiceCaller) -> dict:
    with db.tx() as conn:
        tree_rows = conn.execute(
            """
            with recursive tree as (
              select task_id, root_task_id, space_id, epoch from task where task_id = %s
              union all select t.task_id, t.root_task_id, t.space_id, t.epoch from task t join tree on t.parent_task_id = tree.task_id
            )
            select task_id, root_task_id, space_id, epoch from tree order by task_id
            """,
            (task_id,),
        ).fetchall()
        tree_ids = [r["task_id"] for r in tree_rows]
        if tree_ids:
            # Lock task rows before touching playbook_run (consistent lock order with deliver()).
            conn.execute(
                "update task set status = %s, ended_at = now() where task_id = any(%s) and status = 'running'",
                (body.status, tree_ids),
            )
            root_row = tree_rows[0]
            hub.clear_task(
                root_row["space_id"],
                root_row["root_task_id"],
                int(root_row["epoch"]),
                terminal=True,
                conn=conn,
            )
            hub.publish_space_event(
                root_row["space_id"],
                "status",
                epoch=int(root_row["epoch"]),
                task_id=root_row["root_task_id"],
                conn=conn,
            )
            if body.status in ("cancelled", "failed"):
                conn.execute(
                    "update approval set status = 'cancelled', decided_at = now() where task_id = any(%s) and status = 'pending'",
                    (tree_ids,),
                )
                for tid in tree_ids:
                    finalize_playbook_run(conn, tid, status=body.status)
    return {"ok": True}


class ReadItem(BaseModel):
    label_id: int
    object_ref: str | None = None
    evidence: dict[str, Any] = Field(default_factory=dict)


class ReadsIn(BaseModel):
    server: str
    items: list[ReadItem]


def _cap_evidence(ev: dict[str, Any]) -> str:
    if not ev:
        return "{}"
    raw = json.dumps(ev, default=str)
    if len(raw) <= 16_000:
        return raw
    slim: dict[str, Any] = {}
    for k, v in ev.items():
        if isinstance(v, str) and len(v) > 2000:
            slim[k] = v[:2000] + "…"
        else:
            slim[k] = v
    raw2 = json.dumps(slim, default=str)
    return raw2 if len(raw2) <= 16_000 else json.dumps({"kind": ev.get("kind"), "title": str(ev.get("title", ""))[:200]})


@app.post("/v1/tasks/{task_id}/reads")
def record_reads(task_id: str, body: ReadsIn, _=ServiceCaller) -> dict:
    """Data servers report what they returned; this is the context's label high-water mark + citation evidence."""
    with db.tx() as conn:
        task = _task(conn, task_id)
        with conn.cursor() as cur:
            cur.executemany(
                "insert into read_log (task_id, root_task_id, label_id, server, object_ref, evidence) values (%s, %s, %s, %s, %s, %s)",
                [
                    (task_id, task["root_task_id"], i.label_id, body.server, i.object_ref, _cap_evidence(i.evidence))
                    for i in body.items
                ],
            )
    return {"recorded": len(body.items)}


def _context_label_set(conn, task: dict) -> list[int]:
    rows = conn.execute(
        "select distinct label_id from read_log where root_task_id = %s order by label_id",
        (task["root_task_id"],),
    ).fetchall()
    return [r["label_id"] for r in rows]


@app.get("/v1/tasks/{task_id}/label-set")
def label_set(task_id: str, _=ServiceCaller) -> dict:
    with db.tx() as conn:
        task = _task(conn, task_id)
        ids = _context_label_set(conn, task)
        row = conn.execute(
            """select exists (
                 select 1 from read_log
                 where root_task_id = %s
                   and (server not in ('memory', 'history') or coalesce((evidence->>'untrusted')::boolean, false) = true)
               ) as tainted""",
            (task["root_task_id"],),
        ).fetchone()
        return {"label_ids": ids, "untrusted_data_read": bool(row["tainted"])}


class DeliverIn(BaseModel):
    body: dict
    author: str = "agent:lead"
    failed: bool = False


@app.post("/v1/tasks/{task_id}/deliver")
def deliver(task_id: str, payload: DeliverIn, _=ServiceCaller) -> dict:
    """Post a task's result. Same epoch: run the flow check and post to the space.

    * Cancelled tasks and tasks from revoked epochs are NEVER delivered: their context is discarded.
    * A same-epoch flow mismatch is an invariant violation: block with 403 and log a critical security alert.
    * If the epoch changed for a non-revocation reason (join/leave), deliver privately to the requester, who
      could read every source, and post a room notice offering a re-run.
    * If `failed=True`, posts the error notice to the space/requester and marks task & playbook_run as `failed`
      WITHOUT computing a diff or poisoning the run-over-run baseline (H2).
    """
    blocked_exc: HTTPException | None = None
    result: dict | None = None
    outbox: list[tuple[str, str, dict[str, Any]]] = []
    final_task_status = "failed" if payload.failed else "done"
    with db.tx() as conn:
        # Lock task BEFORE playbook_run (consistent with set_status() to prevent AB-BA deadlocks — M2).
        task = conn.execute("select * from task where task_id = %s for update", (task_id,)).fetchone()
        if not task:
            raise HTTPException(404, "unknown task")
        earlier = conn.execute(
            "select message_id, space_id, label_ids from message where task_id = %s and kind = 'agent' order by created_at limit 1",
            (task_id,),
        ).fetchone()
        if earlier:
            to = "space" if earlier["space_id"] == task["space_id"] else "requester"
            return {
                "delivered_to": to,
                "space_id": earlier["space_id"],
                "message_id": earlier["message_id"],
                "label_ids": earlier["label_ids"],
                "repeat": True,
            }
        root = _task(conn, task["root_task_id"])
        space = _space(conn, task["space_id"], for_update=True)
        info = epoch_info(conn, space["space_id"], task["epoch"])
        if task["status"] != "running" or (info and info["end_reason"] == "revocation"):
            raise HTTPException(
                409, {"error": "task_not_deliverable", "reason": "task was cancelled or revoked"}
            )
        label_ids = _context_label_set(conn, task)
        sources = _task_sources(conn, task["root_task_id"])
        enriched_body = {**payload.body}
        if sources and "sources" not in enriched_body:
            enriched_body["sources"] = sources
        same_epoch = space["current_epoch"] == task["epoch"]
        permitted = set(info["permitted_label_ids"]) if info else set()
        if same_epoch:
            if not label_set_readable(label_ids, permitted):
                log.critical(
                    "SECURITY_ALERT delivery_label_mismatch task=%s space=%s epoch=%s read_labels=%s",
                    task_id,
                    space["space_id"],
                    task["epoch"],
                    label_ids,
                )
                conn.execute(
                    "update task set status = 'failed', ended_at = now() where task_id = %s and status = 'running'",
                    (task_id,),
                )
                blocked_exc = HTTPException(
                    403, {"error": "delivery_blocked", "reason": "read log exceeds epoch scope"}
                )
            else:
                message_id = new_id("msg")
                conn.execute(
                    """insert into message (message_id, space_id, epoch, author, kind, body, label_ids, task_id, thread_root_id)
                       values (%s, %s, %s, %s, 'agent', %s, %s, %s, %s)""",
                    (
                        message_id,
                        space["space_id"],
                        task["epoch"],
                        payload.author,
                        json.dumps(enriched_body),
                        label_ids,
                        task_id,
                        root.get("thread_root_id"),
                    ),
                )
                if payload.failed:
                    pb_run = finalize_playbook_run(
                        conn,
                        task_id,
                        status="failed",
                        epoch=task["epoch"],
                    )
                else:
                    pb_run = finalize_playbook_run(
                        conn,
                        task_id,
                        status="done",
                        message_id=message_id,
                        summary_text=str(enriched_body.get("text") or ""),
                        sources=sources,
                        epoch=task["epoch"],
                        label_ids=label_ids,
                    )
                    # Publish flow-checked Adaptive Card / Slack Block Kit card to any bound Teams/Slack channels.
                    publish_space_answer_to_bridges(
                        conn,
                        space=space,
                        epoch=task["epoch"],
                        permitted_label_ids=permitted,
                        message_id=message_id,
                        text=str(enriched_body.get("text") or ""),
                        label_ids=label_ids,
                        sources=sources,
                        diff=pb_run["diff_summary"] if pb_run else None,
                        outbox=outbox,
                    )
                result = {
                    "delivered_to": "space",
                    "space_id": space["space_id"],
                    "message_id": message_id,
                    "label_ids": label_ids,
                    **(
                        {"playbook_run_id": pb_run["run_id"], "material_change": pb_run["material_change"]}
                        if pb_run
                        else {}
                    ),
                }
        else:
            requester_row = _principal(conn, root["requested_by"])
            if requester_row.get("is_service"):
                conn.execute(
                    "update task set status = 'cancelled', ended_at = now() where task_id = %s and status = 'running'",
                    (task_id,),
                )
                finalize_playbook_run(conn, task_id, status="cancelled", epoch=task["epoch"])
                blocked_exc = HTTPException(
                    409,
                    {"error": "task_not_deliverable", "reason": "division policy changed during scheduled brief"},
                )
            # Verify the requester can still read every source before delivering privately.
            elif not label_set_readable(label_ids, viewer_permitted(conn, root["requested_by"])):
                log.critical(
                    "SECURITY_ALERT private_delivery_label_mismatch task=%s requester=%s",
                    task_id,
                    root["requested_by"],
                )
                conn.execute(
                    "update task set status = 'cancelled', ended_at = now() where task_id = %s and status = 'running'",
                    (task_id,),
                )
                blocked_exc = HTTPException(
                    409,
                    {"error": "task_not_deliverable", "reason": "requester can no longer read task sources"},
                )
            else:
                active_personal = conn.execute(
                    """
                    select s.space_id, s.current_epoch
                    from space s join space_member m using (space_id)
                    where m.principal_id = %s and s.kind = 'personal' and s.archived_at is null
                    order by (s.space_id = %s) desc, s.created_at asc
                    limit 1
                    """,
                    (root["requested_by"], f"personal_{root['requested_by']}"),
                ).fetchone()
                if active_personal:
                    target_space = active_personal["space_id"]
                    personal_epoch = {"current_epoch": active_personal["current_epoch"]}
                else:
                    target_space = _ensure_personal_space(conn, root["requested_by"])
                    conn.execute("update space set archived_at = null where space_id = %s", (target_space,))
                    personal_epoch = conn.execute(
                        "select current_epoch from space where space_id = %s", (target_space,)
                    ).fetchone()
                prompt_row = conn.execute(
                    "select body->>'prompt' as prompt from message where task_id = %s and kind = 'task' order by created_at limit 1",
                    (task["root_task_id"],),
                ).fetchone()
                prompt_text = prompt_row["prompt"] if prompt_row else None
                requester_name = _principal(conn, root["requested_by"])["display_name"]
                body = {
                    **enriched_body,
                    "note": f"Started in {space['name']} before the room changed. You can run it again there.",
                    "origin_space_id": space["space_id"],
                    "origin_prompt": prompt_text,
                }
                message_id = new_id("msg")
                conn.execute(
                    """insert into message (message_id, space_id, epoch, author, kind, body, label_ids, task_id)
                       values (%s, %s, %s, %s, 'agent', %s, %s, %s)""",
                    (
                        message_id,
                        target_space,
                        personal_epoch["current_epoch"],
                        payload.author,
                        json.dumps(body),
                        label_ids,
                        task_id,
                    ),
                )
                # Finalize playbook_run as cancelled (not delivered to target division/private room) so it never stays 'running'.
                finalize_playbook_run(
                    conn, task_id, status="failed" if payload.failed else "cancelled", epoch=task["epoch"]
                )
                # Never include the pre-join prompt or task_id in the new-epoch room event (M1).
                _event(
                    conn,
                    space["space_id"],
                    space["current_epoch"],
                    f"Work started by {requester_name} for an earlier group went back to them. They can run it again here.",
                    kind_detail="earlier_epoch_finished",
                    requested_by=root["requested_by"],
                    requested_by_name=requester_name,
                )
                result = {
                    "delivered_to": "requester",
                    "space_id": target_space,
                    "message_id": message_id,
                    "label_ids": label_ids,
                }
        if blocked_exc is None:
            conn.execute(
                "update task set status = %s, ended_at = now() where task_id = %s and status = 'running'",
                (final_task_status, task_id),
            )
            hub.clear_task(space["space_id"], task_id, task["epoch"], terminal=True, conn=conn)
            if result and result.get("space_id"):
                hub.publish_space_event(result["space_id"], "message", epoch=task["epoch"], task_id=task_id, conn=conn)
            if result and result.get("space_id") != space["space_id"]:
                # Never include pre-join task_id in the current-epoch room event (L6).
                hub.publish_space_event(space["space_id"], "message", epoch=space["current_epoch"], conn=conn)
        else:
            # Always clear active streaming drafts even when delivery is blocked (M9).
            hub.clear_task(space["space_id"], task_id, task["epoch"], terminal=True, conn=conn)
            hub.publish_space_event(space["space_id"], "status", epoch=task["epoch"], conn=conn)
    if blocked_exc is not None:
        raise blocked_exc
    if outbox:
        dispatch_pending_bridge_deliveries(db, outbox)
    assert result is not None
    return result


# ---------------------------------------------------------------- messages, threads and sharing


class MessageIn(BaseModel):
    author: str
    kind: Literal["chat", "agent", "event", "task", "approval"] = "chat"
    body: dict
    task_id: str | None = None
    thread_root_id: str | None = None


@app.post("/v1/spaces/{space_id}/messages")
def post_message(space_id: str, body: MessageIn, _=ServiceCaller) -> dict:
    with db.tx() as conn:
        if body.kind == "chat":
            expire_wall_crossings(conn, space_id=space_id)
            author = _principal(conn, body.author)
            if not author.get("active", True):
                raise HTTPException(403, "account is inactive")
        space = _space(conn, space_id, for_update=False)
        if space.get("archived_at") is not None and body.kind in ("chat", "task"):
            raise HTTPException(409, "this session is archived; unarchive it to post messages")
        if body.kind == "chat" and body.author not in members(conn, space_id):
            raise HTTPException(403, "not a member")
        if body.thread_root_id:
            root = conn.execute(
                "select message_id from message where message_id = %s and space_id = %s",
                (body.thread_root_id, space_id),
            ).fetchone()
            if not root:
                raise HTTPException(404, "unknown thread")
        message_id = new_id("msg")
        conn.execute(
            """insert into message (message_id, space_id, epoch, author, kind, body, task_id, thread_root_id)
               values (%s, %s, %s, %s, %s, %s, %s, %s)""",
            (
                message_id,
                space_id,
                space["current_epoch"],
                body.author,
                body.kind,
                json.dumps(body.body),
                body.task_id,
                body.thread_root_id,
            ),
        )
        # Auto-title newly created untitled personal sessions (`ps_*`) from the user's first prompt/message.
        if (
            space["kind"] == "personal"
            and space_id != f"personal_{space['created_by']}"
            and not space.get("title_customized")
            and body.kind in ("chat", "task")
        ):
            raw_txt = str(body.body.get("text") or body.body.get("prompt") or "").strip()
            first_line = raw_txt.splitlines()[0].strip() if raw_txt else ""
            cleaned_title = re.sub(r"^(?:@[a-z0-9_-]+\s+|/[a-z0-9_-]+\s+)+", "", first_line, flags=re.IGNORECASE).strip()
            if cleaned_title:
                auto_title = cleaned_title[:56].rstrip(" .,;:-")
                if len(cleaned_title) > 56:
                    auto_title += "…"
                conn.execute(
                    "update space set name = %s, title_customized = true where space_id = %s and not title_customized",
                    (auto_title, space_id),
                )
        hub.publish_space_event(space_id, "message", epoch=space["current_epoch"], task_id=body.task_id, conn=conn)
    return {"message_id": message_id, "epoch": space["current_epoch"]}


@app.get("/v1/spaces/{space_id}/messages")
def list_messages(
    space_id: str, viewer: str, limit: int = 200, thread_root_id: str | None = None, _=ServiceCaller
) -> list[dict]:
    """Messages a viewer may see: from when they joined (private rooms), and only content they could read alone."""
    with db.tx() as conn:
        # Expire any overdue wall-crossings in this space before checking membership (M9).
        expire_wall_crossings(conn, space_id=space_id)
        viewer_row = _principal(conn, viewer)
        if not viewer_row.get("active", True):
            raise HTTPException(403, "account is inactive")
        space = _space(conn, space_id, for_update=False)
        member = conn.execute(
            "select joined_epoch, joined_at from space_member where space_id = %s and principal_id = %s",
            (space_id, viewer),
        ).fetchone()
        if not member:
            raise HTTPException(403, "not a member")
        min_epoch = member["joined_epoch"] if space["kind"] == "private" else 0
        mine = viewer_permitted(conn, viewer)
        mine_arr = sorted(mine)
        if thread_root_id:
            rows = conn.execute(
                """
                select message_id, epoch, author, kind, body, label_ids, task_id, thread_root_id, created_at, 0 as reply_count
                from message
                where space_id = %s and thread_root_id = %s and epoch >= %s
                order by created_at desc limit %s
                """,
                (space_id, thread_root_id, min_epoch, limit),
            ).fetchall()
        else:
            # Count ONLY same-space replies whose label_ids are readable by viewer (N6 + no hidden-reply counts).
            rows = conn.execute(
                """
                select m.message_id, m.epoch, m.author, m.kind, m.body, m.label_ids, m.task_id, m.thread_root_id, m.created_at,
                       (select count(*)::int from message r
                        where r.space_id = m.space_id and r.thread_root_id = m.message_id and r.epoch >= %s and r.label_ids <@ %s::int[]) as reply_count
                from message m
                where m.space_id = %s and m.thread_root_id is null and m.epoch >= %s
                order by m.created_at desc limit %s
                """,
                (min_epoch, mine_arr, space_id, min_epoch, limit),
            ).fetchall()
        viewable = [r for r in rows if label_set_readable(r["label_ids"], mine)]
    return list(reversed(viewable))


class ShareIn(BaseModel):
    target_space_id: str
    shared_by: str


@app.post("/v1/messages/{message_id}/share")
def share_message(message_id: str, body: ShareIn, _=EdgeOrCoreCaller) -> dict:
    """Share an agent answer into another space if and only if its label set fits the destination's current epoch.

    * Restricted to ``kind == 'agent'`` (never approval cards, events, or task messages — C1).
    * Refuses re-sharing compliance-released copies outside their approved target room (M7).
    * When blocked, never names who or which source caused the block.
    """
    with db.tx() as conn:
        expire_wall_crossings(conn, space_id=body.target_space_id, principal_id=body.shared_by)
        src = conn.execute("select * from message where message_id = %s", (message_id,)).fetchone()
        if not src or src["kind"] != "agent":
            raise HTTPException(404, "unknown message")
        src_space = _space(conn, src["space_id"], for_update=False)
        src_member = conn.execute(
            "select joined_epoch from space_member where space_id = %s and principal_id = %s",
            (src["space_id"], body.shared_by),
        ).fetchone()
        if not src_member or (src_space["kind"] == "private" and src["epoch"] < src_member["joined_epoch"]):
            raise HTTPException(404, "unknown message")
        if not label_set_readable(src["label_ids"], viewer_permitted(conn, body.shared_by)):
            raise HTTPException(404, "unknown message")
        if src["body"].get("released") or src["body"].get("no_reshare"):
            raise HTTPException(
                403,
                {
                    "error": "share_blocked",
                    "reason": "Compliance-released items cannot be re-shared outside their approved room.",
                },
            )
        target = _space(conn, body.target_space_id, for_update=True)
        if body.shared_by not in members(conn, body.target_space_id):
            raise HTTPException(404, "unknown space")
        target_epoch = epoch_info(conn, target["space_id"], target["current_epoch"])
        permitted = set(target_epoch["permitted_label_ids"]) if target_epoch else set()
        if not label_set_readable(src["label_ids"], permitted):
            prompt = None
            if src["task_id"]:
                prow = conn.execute(
                    """select coalesce(nullif(body->>'rendered_prompt', ''), body->>'prompt') as prompt
                       from message where task_id = %s and kind = 'task' order by created_at limit 1""",
                    (src["task_id"],),
                ).fetchone()
                prompt = prow["prompt"] if prow else None
            raise HTTPException(
                403,
                {
                    "error": "share_blocked",
                    "reason": "Not everyone in this room can access everything this answer used.",
                    "prompt": prompt,
                },
            )
        sharer = _principal(conn, body.shared_by)["display_name"]
        origin = "their workspace" if src_space["kind"] == "personal" else src_space["name"]
        copied_body = {
            k: v
            for k, v in (src["body"] or {}).items()
            if k
            not in {
                "playbook_id",
                "playbook_run_id",
                "previous_run_id",
                "playbook_slug",
                "playbook_name",
                "playbook_diff",
                "material_change",
            }
        }
        new_body = {
            **copied_body,
            "shared_by": body.shared_by,
            "shared_by_name": sharer,
            "shared_from": origin,
            "shared_from_message_id": message_id,
        }
        new_msg_id = new_id("msg")
        conn.execute(
            """insert into message (message_id, space_id, epoch, author, kind, body, label_ids, task_id)
               values (%s, %s, %s, %s, %s, %s, %s, %s)""",
            (
                new_msg_id,
                target["space_id"],
                target["current_epoch"],
                src["author"],
                src["kind"],
                json.dumps(new_body),
                src["label_ids"],
                src["task_id"],
            ),
        )
        hub.publish_space_event(target["space_id"], "message", epoch=int(target["current_epoch"]), conn=conn)
    return {"message_id": new_msg_id, "space_id": target["space_id"], "epoch": target["current_epoch"]}


# ---------------------------------------------------------------- artifacts


class ArtifactIn(BaseModel):
    space_id: str
    epoch: int
    task_id: str | None = None
    label_ids: list[int]
    uri: str
    kind: str
    name: str
    size_bytes: int | None = None
    series_id: str | None = None
    parent_artifact_id: str | None = None
    title: str | None = None
    mime_type: str | None = None
    content_sha256: str | None = None
    render_mode: str | None = None
    meta: dict[str, Any] = Field(default_factory=dict)


@app.post("/v1/artifacts")
def create_artifact(body: ArtifactIn, _=ServiceCaller) -> dict:
    from .uploads import _room_file_min_epoch

    artifact_id = new_id("art")
    rmode = body.render_mode or infer_render_mode(body.kind, body.name)
    mime = body.mime_type or infer_mime_type(rmode, body.name)
    title = (body.title or body.name).strip()[:160]
    with db.tx() as conn:
        space = _space(conn, body.space_id, for_update=False)
        min_ep = _room_file_min_epoch(conn, space)
        series_id = artifact_id
        version = 1
        parent_id: str | None = None
        lids = list(body.label_ids)
        parent: dict | None = None
        if body.parent_artifact_id:
            parent = conn.execute(
                "select artifact_id, series_id, epoch, label_ids from artifact where artifact_id = %s and space_id = %s",
                (body.parent_artifact_id, body.space_id),
            ).fetchone()
            if not parent:
                raise HTTPException(404, "unknown parent artifact")
            if space["kind"] == "private" and (parent["epoch"] < min_ep or parent["epoch"] > body.epoch):
                raise HTTPException(404, "unknown parent artifact")
        elif body.series_id:
            parent = conn.execute(
                """
                select artifact_id, series_id, epoch, label_ids
                from artifact
                where series_id = %s and space_id = %s
                order by version desc, created_at desc
                limit 1
                """,
                (body.series_id, body.space_id),
            ).fetchone()
            if not parent:
                raise HTTPException(404, "unknown artifact series")
            if space["kind"] == "private" and (parent["epoch"] < min_ep or parent["epoch"] > body.epoch):
                raise HTTPException(404, "unknown artifact series")
        if parent is not None:
            series_id = parent["series_id"]
            conn.execute("select artifact_id from artifact where series_id = %s for update", (series_id,))
            max_row = conn.execute(
                "select max(version) as mv from artifact where series_id = %s", (series_id,)
            ).fetchone()
            version = int(max_row["mv"] or 1) + 1
            parent_id = parent["artifact_id"]
            lids = sorted(set(lids) | set(parent["label_ids"] or []))
        sha = body.content_sha256 or str(body.meta.get("raw_sha256") or "")
        conn.execute(
            """insert into artifact (
                   artifact_id, space_id, epoch, task_id, label_ids, uri, kind, name, size_bytes,
                   series_id, version, parent_artifact_id, title, mime_type, content_sha256, render_mode, meta
               )
               values (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)""",
            (
                artifact_id,
                body.space_id,
                body.epoch,
                body.task_id,
                lids,
                body.uri,
                body.kind,
                body.name,
                body.size_bytes,
                series_id,
                version,
                parent_id,
                title,
                mime,
                sha,
                rmode,
                json.dumps(body.meta or {}),
            ),
        )
        hub.publish_space_event(body.space_id, "artifact", epoch=int(body.epoch), conn=conn)
    return {"artifact_id": artifact_id, "series_id": series_id, "version": version, "render_mode": rmode}


@app.get("/v1/artifacts/{artifact_id}")
def get_artifact(
    artifact_id: str,
    viewer: str | None = None,
    task_id: str | None = None,
    _=ServiceCaller,
) -> dict:
    with db.tx() as conn:
        row = conn.execute("select * from artifact where artifact_id = %s", (artifact_id,)).fetchone()
        if not row:
            raise HTTPException(404, "unknown artifact")
        if viewer:
            space = _space(conn, row["space_id"], for_update=False)
            mem = conn.execute(
                "select joined_epoch from space_member where space_id = %s and principal_id = %s",
                (row["space_id"], viewer),
            ).fetchone()
            if not mem or (space["kind"] == "private" and row["epoch"] < mem["joined_epoch"]):
                raise HTTPException(404, "unknown artifact")
            mine = viewer_permitted(conn, viewer)
            if not label_set_readable(row["label_ids"], mine):
                raise HTTPException(404, "unknown artifact")
            # L14: Null out parent_artifact_id if parent is pre-join or unreadable to viewer.
            item = dict(row)
            item["render_mode"] = effective_render_mode(item.get("render_mode"), item["kind"], item["name"])
            if item.get("parent_artifact_id"):
                par = conn.execute(
                    "select epoch, label_ids from artifact where artifact_id = %s and space_id = %s",
                    (item["parent_artifact_id"], row["space_id"]),
                ).fetchone()
                if (
                    not par
                    or (space["kind"] == "private" and par["epoch"] < mem["joined_epoch"])
                    or not label_set_readable(par["label_ids"], mine)
                ):
                    item["parent_artifact_id"] = None
            row = item
        if task_id:
            task = conn.execute("select * from task where task_id = %s", (task_id,)).fetchone()
            if not task or task["space_id"] != row["space_id"] or task["status"] != "running":
                raise HTTPException(404, "unknown artifact")
            space = _space(conn, row["space_id"], for_update=False)
            ep = epoch_info(conn, space["space_id"], task["epoch"])
            if not ep or (ep["end_reason"] == "revocation"):
                raise HTTPException(404, "unknown artifact")
            # Enforce private-room min epoch across all current members so sandbox cannot load pre-join uploads (M3).
            if space["kind"] == "private":
                min_row = conn.execute(
                    "select coalesce(max(joined_epoch), 0) as m from space_member where space_id = %s",
                    (space["space_id"],),
                ).fetchone()
                min_epoch = int(min_row["m"]) if min_row else 0
                if row["epoch"] < min_epoch or row["epoch"] > task["epoch"]:
                    raise HTTPException(404, "unknown artifact")
            if not label_set_readable(row["label_ids"], set(ep["permitted_label_ids"])):
                raise HTTPException(404, "unknown artifact")
            # Pass2-#13: Enforce room_files kill-switch on sandbox load_data artifact reads too!
            if (
                row.get("uploaded_by") is not None
                and check_tool_policy_allowed(conn, task, space, "room_files.read", check_scope=False)
                is not None
            ):
                raise HTTPException(403, "room_files is disabled by policy")
        return row


@app.get("/v1/spaces/{space_id}/artifacts")
def list_artifacts(space_id: str, viewer: str, _=ServiceCaller) -> list[dict]:
    with db.tx() as conn:
        space = _space(conn, space_id, for_update=False)
        member = conn.execute(
            "select joined_epoch from space_member where space_id = %s and principal_id = %s",
            (space_id, viewer),
        ).fetchone()
        if not member:
            raise HTTPException(403, "not a member")
        min_epoch = member["joined_epoch"] if space["kind"] == "private" else 0
        rows = conn.execute(
            "select * from artifact where space_id = %s and epoch >= %s order by created_at desc",
            (space_id, min_epoch),
        ).fetchall()
        mine = viewer_permitted(conn, viewer)
        visible_rows = [r for r in rows if label_set_readable(r["label_ids"], mine)]
        visible_ids = {r["artifact_id"] for r in visible_rows}
        out: list[dict] = []
        for r in visible_rows:
            item = dict(r)
            rmode = effective_render_mode(item.get("render_mode"), item["kind"], item["name"])
            item["render_mode"] = rmode
            item["mime_type"] = item.get("mime_type") or infer_mime_type(rmode, item["name"])
            item["title"] = item.get("title") or item["name"]
            # L14: Never leak an inaccessible pre-join/unpermitted parent_artifact_id in list output.
            if item.get("parent_artifact_id") not in visible_ids:
                item["parent_artifact_id"] = None
            # Keep compact chart JSON inline so feed cards render immediately; strip heavy HTML/SVG from list payload.
            ic = item.get("inline_content")
            if not (rmode == "chart" and isinstance(ic, str) and len(ic) <= 24_000):
                item.pop("inline_content", None)
            out.append(item)
        return out


# ---------------------------------------------------------------- labeled space memory (Pinned Room Context)


class MemoryIn(BaseModel):
    task_id: str | None = None
    source_message_id: str | None = None
    label_ids: list[int] = Field(default_factory=list)
    title: str = Field(default="", max_length=160)
    body: str = Field(default="", max_length=4000)
    created_by: str = Field(min_length=1, max_length=120)
    pinned: bool = True


_MemoryWriteCaller = require_caller_roles(
    "edge:conclave-edge-api", "core:conclave-core", "agents:conclave-agents-worker", "agents:conclave-agents-api"
)


def _clean_memory_title(raw: str) -> str:
    cleaned = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", "", raw or "")
    cleaned = re.sub(r"[\r\n\t]+", " ", cleaned)
    return re.sub(r" {2,}", " ", cleaned).strip()[:160]


@app.post("/v1/spaces/{space_id}/memories")
def create_memory(space_id: str, body: MemoryIn, _=_MemoryWriteCaller) -> dict:
    with db.tx() as conn:
        expire_wall_crossings(conn, space_id=space_id)
        space = _space(conn, space_id, for_update=False)
        creator = _principal(conn, body.created_by)
        if not creator.get("active", True):
            raise HTTPException(403, "account is inactive")
        mem = conn.execute(
            "select joined_epoch from space_member where space_id = %s and principal_id = %s",
            (space_id, body.created_by),
        ).fetchone()
        if not mem and not creator.get("is_service"):
            raise HTTPException(403, "not a member")
        mine = viewer_permitted(conn, body.created_by)
        labels = list(body.label_ids)
        task_id = body.task_id
        source_msg_id = body.source_message_id
        text_body = body.body.strip()
        title = _clean_memory_title(body.title)
        pin_untrusted = False
        pin_truncated = False

        if source_msg_id:
            src_msg = conn.execute(
                "select * from message where message_id = %s and space_id = %s",
                (source_msg_id, space_id),
            ).fetchone()
            if not src_msg:
                raise HTTPException(404, "unknown message")
            if mem and space["kind"] == "private" and src_msg["epoch"] < mem["joined_epoch"]:
                raise HTTPException(404, "unknown message")
            if not label_set_readable(src_msg["label_ids"], mine):
                raise HTTPException(404, "unknown message")
            src_body = src_msg.get("body") or {}
            # M12: Do not allow pinning compliance-released no-reshare messages (their empty labels would strip the restriction).
            if src_body.get("released") or src_body.get("no_reshare"):
                raise HTTPException(
                    403,
                    "Compliance-released items marked no-reshare cannot be pinned into room context.",
                )
            # M13: Always copy canonical body & task_id from source message so pin authorship cannot be spoofed.
            if task_id and src_msg.get("task_id") and task_id != src_msg["task_id"]:
                raise HTTPException(400, "task_id does not match source_message_id")
            labels = sorted(set(labels) | set(src_msg["label_ids"]))
            epoch = int(src_msg["epoch"])
            task_id = src_msg.get("task_id")
            raw_text = str(src_body.get("text") or "").strip()
            # Pass2-#15: Explicitly mark when a long answer was truncated at the 4,000-char memory cap.
            pin_truncated = len(raw_text) > 4000
            text_body = raw_text[:4000]
            if not title:
                first_line = (text_body.splitlines()[0] if text_body else "Pinned answer").lstrip("#*•- ").strip()
                title = _clean_memory_title(first_line)[:90] or "Pinned insight"
            # Pass2-#11: Preserve untrusted data taint when pinning an agent answer or tainted task output!
            if task_id:
                st = conn.execute("select root_task_id from task where task_id = %s", (task_id,)).fetchone()
                if st:
                    ut = conn.execute(
                        """select exists (
                             select 1 from read_log
                             where root_task_id = %s
                               and (server not in ('memory', 'history') or coalesce((evidence->>'untrusted')::boolean, false) = true)
                           ) as u""",
                        (st["root_task_id"],),
                    ).fetchone()
                    pin_untrusted = bool(ut and ut["u"])
            elif src_msg["kind"] == "agent":
                pin_untrusted = True
        elif task_id:
            task = _task(conn, task_id)
            if task["space_id"] != space_id:
                raise HTTPException(403, "task does not belong to this space")
            labels = sorted(set(labels) | set(_context_label_set(conn, task)))
            epoch = int(task["epoch"])
            ut = conn.execute(
                """select exists (
                     select 1 from read_log
                     where root_task_id = %s
                       and (server not in ('memory', 'history') or coalesce((evidence->>'untrusted')::boolean, false) = true)
                   ) as u""",
                (task["root_task_id"],),
            ).fetchone()
            pin_untrusted = bool(ut and ut["u"])
        else:
            epoch = int(space["current_epoch"])

        # Pass2-#16: Always attach division admission labels on ALL pin paths in a division space!
        if space["kind"] == "division":
            div_labels = _division_upload_labels(conn, space)
            labels = sorted(set(labels) | set(div_labels))

        if not text_body:
            raise HTTPException(400, "memory body cannot be empty")
        if labels and not label_set_readable(labels, mine):
            raise HTTPException(403, "creator lacks required label entitlements")
        ep = epoch_info(conn, space_id, epoch)
        if not ep or not label_set_readable(labels, set(ep["permitted_label_ids"])):
            raise HTTPException(403, "memory labels exceed epoch scope")
        # Also verify the space's CURRENT epoch permits the labels if pinning a message from an earlier non-revoked epoch.
        cur_ep = epoch_info(conn, space_id, int(space["current_epoch"]))
        if cur_ep and not label_set_readable(labels, set(cur_ep["permitted_label_ids"])):
            raise HTTPException(403, "memory labels exceed current room scope")

        memory_id = new_id("mem")
        conn.execute("select set_config('conclave.actor', %s, true)", (body.created_by,))
        row = conn.execute(
            """
            insert into memory (memory_id, space_id, epoch, task_id, source_message_id, label_ids, title, body, created_by, pinned, untrusted, truncated)
            values (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
            returning *
            """,
            (
                memory_id,
                space_id,
                epoch,
                task_id,
                source_msg_id,
                labels,
                title,
                text_body,
                body.created_by,
                body.pinned,
                pin_untrusted,
                pin_truncated,
            ),
        ).fetchone()
        hub.publish_space_event(space_id, "memory", epoch=epoch, conn=conn)
    return {**dict(row), "created_by_name": creator["display_name"]}


@app.get("/v1/spaces/{space_id}/memories")
def list_memories(
    space_id: str, viewer: str | None = None, epoch: int | None = None, limit: int = 50, _=ServiceCaller
) -> list[dict]:
    """Return only space memories whose label set is readable by the epoch (and active viewer if provided)."""
    with db.tx() as conn:
        expire_wall_crossings(conn, space_id=space_id)
        space = _space(conn, space_id, for_update=False)
        min_epoch = 0
        mine: set[int] | None = None
        if viewer:
            vp = conn.execute("select active from principal where principal_id = %s", (viewer,)).fetchone()
            if not vp or not vp.get("active", True):
                raise HTTPException(403, "account is inactive")
            mem = conn.execute(
                "select joined_epoch from space_member where space_id = %s and principal_id = %s",
                (space_id, viewer),
            ).fetchone()
            if not mem:
                raise HTTPException(403, "not a member")
            min_epoch = mem["joined_epoch"] if space["kind"] == "private" else 0
            mine = set(viewer_permitted(conn, viewer))
        ep = epoch_info(conn, space_id, epoch if epoch is not None else space["current_epoch"])
        if not ep:
            raise HTTPException(404, "unknown epoch")
        permitted = set(ep["permitted_label_ids"])
        if mine is not None:
            permitted &= mine
        agent_min_epoch = _room_file_min_epoch(conn, space)
        rows = conn.execute(
            """
            select m.*, coalesce(p.display_name, m.created_by) as created_by_name
            from memory m
            left join principal p on p.principal_id = m.created_by
            where m.space_id = %s and m.epoch >= %s
            order by m.created_at desc
            limit %s
            """,
            (space_id, min_epoch, max(1, min(limit, 200))),
        ).fetchall()
        return [
            {
                **dict(r),
                "agent_visible": (space["kind"] != "private" or int(r["epoch"]) >= agent_min_epoch),
            }
            for r in rows
            if label_set_readable(r["label_ids"], permitted)
        ]


@app.delete("/v1/spaces/{space_id}/memories/{memory_id}")
def delete_memory(space_id: str, memory_id: str, actor: str, _=EdgeOrCoreCaller) -> dict:
    with db.tx() as conn:
        expire_wall_crossings(conn, space_id=space_id)
        p = conn.execute("select active from principal where principal_id = %s", (actor,)).fetchone()
        if not p or not p.get("active", True):
            raise HTTPException(403, "account is inactive")
        space = _space(conn, space_id, for_update=False)
        mem_ship = conn.execute(
            "select joined_epoch from space_member where space_id = %s and principal_id = %s",
            (space_id, actor),
        ).fetchone()
        if not mem_ship:
            raise HTTPException(404, "unknown memory")
        row = conn.execute(
            "select * from memory where memory_id = %s and space_id = %s",
            (memory_id, space_id),
        ).fetchone()
        if not row:
            raise HTTPException(404, "unknown memory")
        if space["kind"] == "private" and row["epoch"] < mem_ship["joined_epoch"]:
            raise HTTPException(404, "unknown memory")
        if not label_set_readable(row["label_ids"], viewer_permitted(conn, actor)):
            raise HTTPException(404, "unknown memory")
        if space["kind"] == "division":
            div_id = space.get("division_id")
            can_unpin = (
                row["created_by"] == actor
                or has_role(conn, actor, "platform_admin")
                or (div_id is not None and has_role(conn, actor, "division_admin", div_id))
            )
            if not can_unpin:
                raise HTTPException(403, "only the author or a division admin can unpin this item")
        elif space["kind"] == "private" and row["created_by"] != actor:
            raise HTTPException(403, "only the author of this pin can unpin it in a private room")
        conn.execute("select set_config('conclave.actor', %s, true)", (actor,))
        conn.execute("delete from memory where memory_id = %s", (memory_id,))
        hub.publish_space_event(space_id, "memory", epoch=int(space["current_epoch"]), conn=conn)
    return {"deleted": True, "memory_id": memory_id}


def _record_memory_taint(conn, task: dict, mem_row: dict) -> None:
    from conclave_labels import Label

    lids = list(mem_row["label_ids"] or [])
    if not lids:
        lids = [int(intern_label(conn, Label.of([], [])))]
    ev = {
        "kind": "passage",
        "title": mem_row["title"] or "Pinned room context",
        "text": mem_row["body"][:2000],
        "created_by": mem_row["created_by_name"],
        "untrusted": bool(mem_row.get("untrusted", False)),
    }
    for idx, lid in enumerate(lids):
        exists = conn.execute(
            """
            select 1 from read_log
            where task_id = %s and label_id = %s and server = 'memory' and object_ref = %s
            limit 1
            """,
            (task["task_id"], int(lid), mem_row["memory_id"]),
        ).fetchone()
        if not exists:
            conn.execute(
                """
                insert into read_log (task_id, root_task_id, label_id, server, object_ref, evidence)
                values (%s, %s, %s, 'memory', %s, %s)
                """,
                (
                    task["task_id"],
                    task["root_task_id"],
                    int(lid),
                    mem_row["memory_id"],
                    json.dumps(ev) if idx == 0 else "{}",
                ),
            )


@app.get("/v1/tasks/{task_id}/memories")
def list_task_memories(task_id: str, limit: int = 10, _=_AgentsOrCoreCaller) -> dict:
    """Return pinned room memories safe for an active task's current epoch, tainting ONLY those returned."""
    cap = max(1, min(limit, 15))
    with db.tx() as conn:
        task = conn.execute("select * from task where task_id = %s", (task_id,)).fetchone()
        if not task:
            raise HTTPException(404, "unknown task")
        space = _space(conn, task["space_id"], for_update=False)
        info = epoch_info(conn, space["space_id"], task["epoch"])
        if (
            task["status"] != "running"
            or task["epoch"] != space["current_epoch"]
            or (info and info["end_reason"] == "revocation")
        ):
            raise HTTPException(409, "task is no longer active in the current epoch")
        # Pass2-#13: Enforce platform/connector kill-switches on memory reads!
        if check_tool_policy_allowed(conn, task, space, "memory.read", check_scope=False) is not None:
            return {"memories": [], "total_count": 0, "truncated": False}
        permitted = set(info["permitted_label_ids"]) if info else set()
        min_epoch = _room_file_min_epoch(conn, space)
        rows = conn.execute(
            """
            select m.memory_id, m.title, m.body, m.label_ids, m.epoch, m.created_by, m.created_at,
                   m.untrusted, m.truncated,
                   coalesce(p.display_name, m.created_by) as created_by_name
            from memory m
            left join principal p on p.principal_id = m.created_by
            where m.space_id = %s and m.pinned = true and m.epoch >= %s and m.epoch <= %s
            order by m.created_at desc
            limit 50
            """,
            (space["space_id"], min_epoch, task["epoch"]),
        ).fetchall()
        visible = [r for r in rows if label_set_readable(r["label_ids"], permitted)]
        selected = visible[:cap]
        for r in selected:
            _record_memory_taint(conn, task, r)
        return {
            "memories": [
                {
                    "memory_id": r["memory_id"],
                    "title": r["title"],
                    "body": r["body"],
                    "created_by": r["created_by"],
                    "created_by_name": r["created_by_name"],
                    "created_at": r["created_at"],
                    "truncated": bool(r.get("truncated", False)),
                }
                for r in selected
            ],
            "total_count": len(visible),
            "truncated": len(visible) > len(selected) or any(bool(r.get("truncated")) for r in selected),
        }


@app.get("/v1/tasks/{task_id}/memories/{memory_id}")
def read_task_memory(task_id: str, memory_id: str, _=_AgentsOrCoreCaller) -> dict:
    """Read the full unclipped text of one pinned room memory visible to an active task, recording taint."""
    with db.tx() as conn:
        task = conn.execute("select * from task where task_id = %s", (task_id,)).fetchone()
        if not task:
            raise HTTPException(404, "unknown task")
        space = _space(conn, task["space_id"], for_update=False)
        info = epoch_info(conn, space["space_id"], task["epoch"])
        if (
            task["status"] != "running"
            or task["epoch"] != space["current_epoch"]
            or (info and info["end_reason"] == "revocation")
        ):
            raise HTTPException(409, "task is no longer active in the current epoch")
        blocked = check_tool_policy_allowed(conn, task, space, "memory.read", check_scope=False)
        if blocked is not None:
            raise HTTPException(403, blocked)
        permitted = set(info["permitted_label_ids"]) if info else set()
        min_epoch = _room_file_min_epoch(conn, space)
        row = conn.execute(
            """
            select m.memory_id, m.title, m.body, m.label_ids, m.epoch, m.created_by, m.created_at,
                   m.untrusted, m.truncated,
                   coalesce(p.display_name, m.created_by) as created_by_name
            from memory m
            left join principal p on p.principal_id = m.created_by
            where m.memory_id = %s and m.space_id = %s and m.pinned = true and m.epoch >= %s and m.epoch <= %s
            """,
            (memory_id, space["space_id"], min_epoch, task["epoch"]),
        ).fetchone()
        if not row or not label_set_readable(row["label_ids"], permitted):
            raise HTTPException(404, "unknown memory")
        _record_memory_taint(conn, task, row)
        return {
            "memory_id": row["memory_id"],
            "title": row["title"],
            "body": row["body"],
            "created_by": row["created_by"],
            "created_by_name": row["created_by_name"],
            "created_at": row["created_at"],
            "truncated": bool(row.get("truncated", False)),
        }


def _record_history_taint(
    conn,
    task: dict,
    msg_row: dict,
    *,
    untrusted: bool,
    extra_label_ids: list[int] | None = None,
) -> None:
    """Stamp every label (and untrusted integrity flag) from a prior chat turn into read_log for IFC soundness."""
    lids = sorted({int(x) for x in (msg_row.get("label_ids") or [])} | {int(x) for x in (extra_label_ids or [])})
    if not lids and not untrusted:
        return
    if not lids:
        lids = [int(intern_label(conn, Label.of([], [])))]
    ev = {
        "kind": "history",
        "message_id": msg_row["message_id"],
        "untrusted": bool(untrusted),
    }
    for idx, lid in enumerate(lids):
        exists = conn.execute(
            """
            select 1 from read_log
            where task_id = %s and label_id = %s and server = 'history' and object_ref = %s
            limit 1
            """,
            (task["task_id"], lid, msg_row["message_id"]),
        ).fetchone()
        if not exists:
            conn.execute(
                """
                insert into read_log (task_id, root_task_id, label_id, server, object_ref, evidence)
                values (%s, %s, %s, 'history', %s, %s)
                """,
                (
                    task["task_id"],
                    task["root_task_id"],
                    lid,
                    msg_row["message_id"],
                    json.dumps(ev) if idx == 0 else "{}",
                ),
            )


@app.get("/v1/tasks/{task_id}/history")
def list_task_history(task_id: str, limit: int = 16, _=_AgentsOrCoreCaller) -> dict:
    """Return recent same-epoch conversation turns for multi-turn chat, propagating IFC labels and FIDES taint."""
    cap = max(1, min(limit, 24))
    max_turn_chars = 2_400
    max_total_chars = 12_000
    with db.tx() as conn:
        task = conn.execute("select * from task where task_id = %s", (task_id,)).fetchone()
        if not task:
            raise HTTPException(404, "unknown task")
        space = _space(conn, task["space_id"], for_update=False)
        info = epoch_info(conn, space["space_id"], task["epoch"])
        if (
            task["status"] != "running"
            or task["epoch"] != space["current_epoch"]
            or (info and info["end_reason"] == "revocation")
        ):
            raise HTTPException(409, "task is no longer active in the current epoch")
        # MEDIUM-2: Scheduled briefs & playbook runs must NEVER ingest arbitrary room chat history.
        if str(task.get("requested_by") or "").startswith("svc:"):
            return {"turns": [], "truncated": False}
        if conn.execute(
            "select 1 from playbook_run where task_id in (%s, %s) limit 1",
            (task["task_id"], task["root_task_id"]),
        ).fetchone():
            return {"turns": [], "truncated": False}
        # LOW: Respect platform/division kill-switches on history reads (`history.read` / `history.*`).
        if check_tool_policy_allowed(conn, task, space, "history.read", check_scope=False) is not None:
            return {"turns": [], "truncated": False}

        permitted = set(info["permitted_label_ids"]) if info else set()
        # HIGH-2: Division room chat carries the division admission label (matching pin/upload semantics).
        div_labels = _division_upload_labels(conn, space) if space["kind"] == "division" else []
        thread_root = task.get("thread_root_id")
        if thread_root:
            rows = conn.execute(
                """
                select m.message_id, m.kind, m.author, m.body, m.label_ids, m.task_id, m.created_at,
                       coalesce(p.display_name, m.author) as author_name,
                       ht.status as msg_task_status
                from message m
                left join principal p on p.principal_id = m.author
                left join task ht on ht.task_id = m.task_id
                where m.space_id = %s
                  and m.epoch = %s
                  and m.kind in ('chat', 'task', 'agent')
                  and (m.message_id = %s or m.thread_root_id = %s)
                  and coalesce(m.task_id, '') not in (%s, %s)
                  and m.created_at <= %s
                order by m.created_at desc
                limit 48
                """,
                (
                    space["space_id"],
                    task["epoch"],
                    thread_root,
                    thread_root,
                    task["task_id"],
                    task["root_task_id"],
                    task["created_at"],
                ),
            ).fetchall()
        else:
            rows = conn.execute(
                """
                select m.message_id, m.kind, m.author, m.body, m.label_ids, m.task_id, m.created_at,
                       coalesce(p.display_name, m.author) as author_name,
                       ht.status as msg_task_status
                from message m
                left join principal p on p.principal_id = m.author
                left join task ht on ht.task_id = m.task_id
                where m.space_id = %s
                  and m.epoch = %s
                  and m.kind in ('chat', 'task', 'agent')
                  and m.thread_root_id is null
                  and coalesce(m.task_id, '') not in (%s, %s)
                  and m.created_at <= %s
                order by m.created_at desc
                limit 48
                """,
                (
                    space["space_id"],
                    task["epoch"],
                    task["task_id"],
                    task["root_task_id"],
                    task["created_at"],
                ),
            ).fetchall()

        def _extract_turn(r: dict) -> str | None:
            if not label_set_readable(r["label_ids"], permitted):
                return None
            body = r["body"] if isinstance(r["body"], dict) else {}
            # HIGH-1: Never pull compliance-released or no_reshare messages into history (prevents re-share/pin laundering).
            if body.get("released") or body.get("no_reshare"):
                return None
            # LOW: Skip failed assistant fallback notices so error boilerplate isn't replayed as chat history.
            if r["kind"] == "agent" and r.get("msg_task_status") == "failed":
                return None
            if r["kind"] == "task":
                raw_text = str(body.get("prompt") or "").strip()
            else:
                raw_text = str(body.get("text") or "").strip()
            return raw_text or None

        # Select the most recent permitted turns within the turn and character budget (newest first, then reverse).
        chosen: list[tuple[dict, str]] = []
        total_chars = 0
        truncated = False
        for r in rows:
            raw_text = _extract_turn(r)
            if not raw_text:
                continue
            if len(chosen) >= cap:
                truncated = True
                break
            clipped = raw_text[:max_turn_chars] + ("…" if len(raw_text) > max_turn_chars else "")
            if total_chars + len(clipped) > max_total_chars and chosen:
                truncated = True
                break
            chosen.append((r, clipped))
            total_chars += len(clipped)

        # LOW: Preserve the thread root topic on long threads (> cap replies) so context isn't lost.
        if thread_root and not any(r["message_id"] == thread_root for r, _ in chosen):
            root_row = conn.execute(
                """
                select m.message_id, m.kind, m.author, m.body, m.label_ids, m.task_id, m.created_at,
                       coalesce(p.display_name, m.author) as author_name,
                       ht.status as msg_task_status
                from message m
                left join principal p on p.principal_id = m.author
                left join task ht on ht.task_id = m.task_id
                where m.message_id = %s
                  and m.space_id = %s
                  and m.epoch = %s
                  and m.kind in ('chat', 'task', 'agent')
                  and m.created_at <= %s
                """,
                (thread_root, space["space_id"], task["epoch"], task["created_at"]),
            ).fetchone()
            if root_row:
                root_text = _extract_turn(root_row)
                if root_text:
                    root_clipped = root_text[:1200] + ("…" if len(root_text) > 1200 else "")
                    chosen.append((root_row, root_clipped))

        chosen.reverse()
        turns: list[dict[str, Any]] = []
        for r, clipped in chosen:
            body = r["body"] if isinstance(r["body"], dict) else {}
            is_untrusted = False
            # MEDIUM-1: Bridged messages, messages written by other room members, and taskless/shared agent messages
            # are treated as untrusted for FIDES approval-gate enforcement.
            if body.get("via_bridge"):
                is_untrusted = True
            elif r["kind"] != "agent":
                if r["author"] != task["requested_by"]:
                    is_untrusted = True
            else:
                if body.get("untrusted") or body.get("shared_from") or not r.get("task_id"):
                    is_untrusted = True
                else:
                    ut = conn.execute(
                        """
                        select exists (
                          select 1
                          from task ht
                          join read_log rl on rl.root_task_id = ht.root_task_id
                          where ht.task_id = %s
                            and (rl.server not in ('memory', 'history') or coalesce((rl.evidence->>'untrusted')::boolean, false) = true)
                        ) as u
                        """,
                        (r["task_id"],),
                    ).fetchone()
                    is_untrusted = bool(ut and ut["u"])
            _record_history_taint(conn, task, r, untrusted=is_untrusted, extra_label_ids=div_labels)
            turns.append(
                {
                    "message_id": r["message_id"],
                    "role": "assistant" if r["kind"] == "agent" else "user",
                    "author": r["author"],
                    "author_name": r["author_name"],
                    "text": clipped,
                    "created_at": r["created_at"],
                }
            )
        return {"turns": turns, "truncated": truncated}


# ---------------------------------------------------------------- approvals and inbox


class ApprovalIn(BaseModel):
    task_id: str
    tool: str
    args_digest: str
    summary: dict


class DecisionIn(BaseModel):
    principal_id: str
    allow: bool


@app.post("/v1/approvals")
def request_approval(body: ApprovalIn, _=ServiceCaller) -> dict:
    """The approver is always the person whose request started the work: it goes out with their authority.

    Also evaluates declarative `approval_policy` rules server-side so direct MCP calls can never downgrade a
    multi-stage policy to single-stage. Full draft body stays strictly on the approval row (C1).
    """
    outbox: list[tuple[str, str, dict[str, Any]]] = []
    with db.tx() as conn:
        task = _task(conn, body.task_id)
        if task["status"] != "running":
            raise HTTPException(409, f"task is {task['status']}")
        approver = _task(conn, task["root_task_id"])["requested_by"]
        label_ids = _context_label_set(conn, task)
        space = _space(conn, task["space_id"], for_update=False)
        untrusted = body.summary.get("integrity") == "untrusted_data_read" or bool(label_ids)
        ev = evaluate_approval_policies(
            conn,
            space=space,
            tool=body.tool,
            label_ids=label_ids,
            untrusted_data_read=untrusted,
            args=body.summary,
        )
        policy_id = ev["matched_policies"][0]["policy_id"] if ev["matched_policies"] else None
        stages_init = [
            {
                "stage": i + 1,
                "role": st["role"],
                **({"division_id": st["division_id"]} if st.get("division_id") else {}),
                "status": "pending",
                "decided_by": None,
                "decided_at": None,
            }
            for i, st in enumerate(ev["stages"])
        ]
        summary_doc = dict(body.summary)
        if stages_init and "stages" not in summary_doc:
            summary_doc["stages"] = stages_init
            summary_doc["matched_policies"] = [p["name"] for p in ev["matched_policies"]]
        row = conn.execute(
            """
            insert into approval (approval_id, task_id, approver, tool, args_digest, summary, policy_id, stages, current_stage)
            values (%s, %s, %s, %s, %s, %s, %s, %s, 0)
            on conflict (task_id, tool, args_digest) do update set summary = approval.summary
            returning *
            """,
            (
                new_id("apr"),
                body.task_id,
                approver,
                body.tool,
                body.args_digest,
                json.dumps(summary_doc),
                policy_id,
                json.dumps(stages_init),
            ),
        ).fetchone()
        row = ensure_approval_satisfies_stages(
            conn,
            row,
            required_stages=ev["stages"],
            policy_id=policy_id,
            summary_doc=summary_doc,
        )
        if row["status"] == "pending":
            existing_msg = conn.execute(
                "select message_id from message where task_id = %s and kind = 'approval' and body->>'approval_id' = %s",
                (body.task_id, row["approval_id"]),
            ).fetchone()
            card_summary = {k: v for k, v in summary_doc.items() if k != "body"}
            if row.get("stages"):
                card_summary["stages"] = row["stages"]
            card_body = json.dumps({"approval_id": row["approval_id"], "approver": approver, **card_summary})
            if not existing_msg:
                conn.execute(
                    """insert into message (message_id, space_id, epoch, author, kind, body, label_ids, task_id)
                       values (%s, %s, %s, 'system', 'approval', %s, %s, %s)""",
                    (
                        new_id("msg"),
                        task["space_id"],
                        task["epoch"],
                        card_body,
                        label_ids,
                        body.task_id,
                    ),
                )
            else:
                conn.execute(
                    "update message set body = %s where message_id = %s",
                    (card_body, existing_msg["message_id"]),
                )
            publish_approval_to_bridges(
                conn,
                space=space,
                epoch=task["epoch"],
                approval=row,
                task_label_ids=label_ids,
                outbox=outbox,
            )
    if outbox:
        dispatch_pending_bridge_deliveries(db, outbox)
    return row


@app.get("/v1/approvals/{approval_id}")
def get_approval(approval_id: str, viewer: str | None = None, _=ServiceCaller) -> dict:
    with db.tx() as conn:
        row = conn.execute("select * from approval where approval_id = %s", (approval_id,)).fetchone()
        if not row:
            raise HTTPException(404, "unknown approval")
        if viewer and row["approver"] != viewer:
            ok_stage, _ = can_decide_approval_stage(conn, row, viewer)
            p = conn.execute(
                "select is_compliance, active from principal where principal_id = %s", (viewer,)
            ).fetchone()
            is_comp = bool(p and p["is_compliance"] and p.get("active", True))
            if not ok_stage and not is_comp:
                raise HTTPException(403, "only an authorized approver may inspect this approval draft")
        return row


@app.get("/v1/approvals")
def list_approvals(principal_id: str, status: str = "pending", _=ServiceCaller) -> list[dict]:
    with db.tx() as conn:
        rows = conn.execute(
            """
            select a.*, t.space_id, t.status as task_status, s.name as space_name
            from approval a
            join task t using (task_id)
            join space s using (space_id)
            where a.status = %s and (%s <> 'pending' or t.status = 'running')
            order by a.created_at
            """,
            (status, status),
        ).fetchall()
        if status != "pending":
            return [r for r in rows if r["approver"] == principal_id]
        eligible: list[dict] = []
        for r in rows:
            ok, _ = can_decide_approval_stage(conn, r, principal_id)
            if ok:
                eligible.append(r)
        return eligible


def _decide_approval_in_tx(conn, approval_id: str, principal_id: str, allow: bool) -> dict:
    from datetime import UTC, datetime

    row = conn.execute(
        "select * from approval where approval_id = %s for update", (approval_id,)
    ).fetchone()
    if not row:
        raise HTTPException(404, "unknown approval")
    if row["status"] != "pending":
        return row
    task = _task(conn, row["task_id"])
    if task["status"] != "running":
        raise HTTPException(409, f"cannot decide approval for task in status {task['status']!r}")
    ok, reason = can_decide_approval_stage(conn, row, principal_id)
    if not ok:
        raise HTTPException(403, reason or "not authorized to decide this approval stage")
    stages = list(row.get("stages") or [])
    idx = int(row.get("current_stage") or 0)
    if not stages:
        status = "approved" if allow else "declined"
        updated = conn.execute(
            "update approval set status = %s, decided_at = now() where approval_id = %s returning *",
            (status, approval_id),
        ).fetchone()
    else:
        now_iso = datetime.now(UTC).isoformat()
        stages[idx] = {
            **stages[idx],
            "status": "approved" if allow else "declined",
            "decided_by": principal_id,
            "decided_at": now_iso,
        }
        if not allow:
            updated = conn.execute(
                """update approval set status = 'declined', stages = %s, decided_at = now()
                   where approval_id = %s returning *""",
                (json.dumps(stages), approval_id),
            ).fetchone()
        elif idx + 1 < len(stages):
            updated = conn.execute(
                """update approval set stages = %s, current_stage = %s
                   where approval_id = %s returning *""",
                (json.dumps(stages), idx + 1, approval_id),
            ).fetchone()
        else:
            updated = conn.execute(
                """update approval set status = 'approved', stages = %s, current_stage = %s, decided_at = now()
                   where approval_id = %s returning *""",
                (json.dumps(stages), len(stages), approval_id),
            ).fetchone()
    return updated


@app.post("/v1/approvals/{approval_id}/decide")
def decide(approval_id: str, body: DecisionIn, _=EdgeOrCoreCaller) -> dict:
    outbox: list[tuple[str, str, dict[str, Any]]] = []
    with db.tx() as conn:
        prev = conn.execute(
            "select status, current_stage from approval where approval_id = %s", (approval_id,)
        ).fetchone()
        updated = _decide_approval_in_tx(conn, approval_id, body.principal_id, body.allow)
        # M3: Only emit approval_update bridge cards when status/stage actually transitioned!
        if not prev or prev["status"] != updated["status"] or prev["current_stage"] != updated.get("current_stage"):
            task = _task(conn, updated["task_id"])
            space = _space(conn, task["space_id"], for_update=False)
            publish_approval_to_bridges(
                conn, space=space, epoch=task["epoch"], approval=updated, is_update=True, outbox=outbox
            )
    if outbox:
        dispatch_pending_bridge_deliveries(db, outbox)
    return updated


@app.get("/v1/inbox")
def inbox(principal_id: str, _=ServiceCaller) -> dict:
    """Cross-space inbox: pending approvals (including multi-stage), recently finished tasks, and mentions."""
    with db.tx() as conn:
        person = _principal(conn, principal_id)
        if not person.get("active", True):
            raise HTTPException(403, "account is inactive")
        if not person.get("active", True):
            raise HTTPException(403, "account is inactive")
        expire_wall_crossings(conn, principal_id=principal_id)
        mine = viewer_permitted(conn, principal_id)
        # Pass2-#27: Filter candidate approvals BEFORE limiting so >50 firmwide approvals never hide mine!
        is_comp_approver = bool(person.get("is_compliance")) or has_role(conn, principal_id, "compliance_admin")
        div_admin_scopes = [
            r["scope_id"]
            for r in conn.execute(
                "select scope_id from principal_role where principal_id = %s and role = 'division_admin'",
                (principal_id,),
            ).fetchall()
        ]
        if is_comp_approver or "*" in div_admin_scopes:
            all_pending = conn.execute(
                """
                select a.approval_id, a.task_id, a.approver, a.tool, a.summary, a.status, a.stages, a.current_stage,
                       a.created_at, t.space_id, s.name as space_name, s.kind as space_kind
                from approval a
                join task t using (task_id)
                join space s using (space_id)
                where a.status = 'pending' and t.status = 'running'
                order by a.created_at desc
                limit 500
                """
            ).fetchall()
        elif div_admin_scopes:
            all_pending = conn.execute(
                """
                select a.approval_id, a.task_id, a.approver, a.tool, a.summary, a.status, a.stages, a.current_stage,
                       a.created_at, t.space_id, s.name as space_name, s.kind as space_kind
                from approval a
                join task t using (task_id)
                join space s using (space_id)
                where a.status = 'pending' and t.status = 'running'
                  and (
                    a.approver = %s
                    or s.division_id = any(%s)
                    or exists (
                      select 1
                      from jsonb_array_elements(coalesce(a.stages, '[]'::jsonb)) st
                      where st->>'role' = 'division_admin'
                        and st->>'division_id' = any(%s)
                    )
                  )
                order by a.created_at desc
                limit 200
                """,
                (principal_id, div_admin_scopes, div_admin_scopes),
            ).fetchall()
        else:
            all_pending = conn.execute(
                """
                select a.approval_id, a.task_id, a.approver, a.tool, a.summary, a.status, a.stages, a.current_stage,
                       a.created_at, t.space_id, s.name as space_name, s.kind as space_kind
                from approval a
                join task t using (task_id)
                join space s using (space_id)
                where a.status = 'pending' and t.status = 'running'
                  and a.approver = %s
                order by a.created_at desc
                limit 50
                """,
                (principal_id,),
            ).fetchall()
        approvals = [a for a in all_pending if can_decide_approval_stage(conn, a, principal_id)[0]][:20]
        finished_rows = conn.execute(
            """
            select m.message_id, m.space_id, s.name as space_name, s.kind as space_kind,
                   m.author, m.body, m.label_ids, m.task_id, m.created_at, m.epoch, sm.joined_epoch
            from message m
            join space s using (space_id)
            join space_member sm on sm.space_id = m.space_id and sm.principal_id = %s
            where m.kind = 'agent' and (s.kind <> 'private' or m.epoch >= sm.joined_epoch)
            order by m.created_at desc limit 25
            """,
            (principal_id,),
        ).fetchall()
        finished = [
            {
                "message_id": r["message_id"],
                "space_id": r["space_id"],
                "space_name": r["space_name"],
                "space_kind": r["space_kind"],
                "author": r["author"],
                "task_id": r["task_id"],
                "text": (r["body"].get("text") or "")[:180],
                "note": r["body"].get("note"),
                "created_at": r["created_at"],
            }
            for r in finished_rows
            if label_set_readable(r["label_ids"], mine)
        ][:10]
        name_parts = (person["display_name"] or "").split()
        first_name = name_parts[0] if name_parts else principal_id
        mention_rows = conn.execute(
            """
            select m.message_id, m.space_id, s.name as space_name, s.kind as space_kind,
                   m.author, p.display_name as author_name, m.body, m.label_ids, m.created_at
            from message m
            join space s using (space_id)
            join space_member sm on sm.space_id = m.space_id and sm.principal_id = %s
            left join principal p on p.principal_id = m.author
            where m.kind = 'chat' and m.author <> %s
              and (s.kind <> 'private' or m.epoch >= sm.joined_epoch)
              and (m.body->>'text' ilike %s or m.body->>'text' ilike %s)
            order by m.created_at desc limit 15
            """,
            (principal_id, principal_id, f"%{first_name}%", f"%@{principal_id}%"),
        ).fetchall()
        mentions = [
            {
                "message_id": r["message_id"],
                "space_id": r["space_id"],
                "space_name": r["space_name"],
                "space_kind": r["space_kind"],
                "author": r["author"],
                "author_name": r["author_name"] or r["author"],
                "text": (r["body"].get("text") or "")[:200],
                "created_at": r["created_at"],
            }
            for r in mention_rows
            if label_set_readable(r["label_ids"], mine)
        ][:10]
        # Material-change escalations from scheduled & manual desk playbooks (strictly filtered by membership, epoch & labels).
        alert_rows = conn.execute(
            """
            select r.run_id, r.previous_run_id, r.playbook_id, r.playbook_slug, p.name as playbook_name,
                   r.space_id, s.name as space_name, r.task_id, r.trigger_kind,
                   r.delivered_message_id, r.diff_summary, r.completed_at,
                   m.label_ids as label_ids, m.body->>'text' as text
            from playbook_run r
            join playbook p on p.playbook_id = r.playbook_id
            join space s on s.space_id = r.space_id
            join space_member sm on sm.space_id = r.space_id and sm.principal_id = %s
            join message m on m.message_id = r.delivered_message_id
            where r.status = 'done'
              and r.material_change = true
              and r.completed_at >= now() - interval '72 hours'
              and (s.kind <> 'private' or m.epoch >= sm.joined_epoch)
            order by r.completed_at desc
            limit 20
            """,
            (principal_id,),
        ).fetchall()
        alerts = [
            {
                "run_id": r["run_id"],
                "previous_run_id": r["previous_run_id"],
                "playbook_id": r["playbook_id"],
                "playbook_slug": r["playbook_slug"],
                "playbook_name": r["playbook_name"],
                "space_id": r["space_id"],
                "space_name": r["space_name"],
                "task_id": r["task_id"],
                "trigger_kind": r["trigger_kind"],
                "message_id": r["delivered_message_id"],
                "diff": r["diff_summary"],
                "text": (r["text"] or "")[:220],
                "completed_at": r["completed_at"],
            }
            for r in alert_rows
            if label_set_readable(r["label_ids"], mine)
        ][:10]
    return {"approvals": approvals, "alerts": alerts, "finished": finished, "mentions": mentions}


app.include_router(build_compliance_router(db))
app.include_router(build_audit_router(db))
app.include_router(build_scim_router(db, _ensure_personal_space, _rescope_principal_spaces))
app.include_router(build_config_router(db))
app.include_router(build_scheduler_router(db, _create_task_in_tx, _post_task_message_in_tx))
app.include_router(build_bridge_router(db, _decide_approval_in_tx))
app.include_router(build_uploads_router(db, _space))
app.include_router(build_artifacts_router(db, _space))
app.include_router(build_skills_router(db, _space))
app.include_router(build_diffs_router(db, _space))


# ---------------------------------------------------------------- live streaming, presence & typing


class PresenceIn(BaseModel):
    principal_id: str = Field(min_length=1, max_length=120)
    online: bool = True
    client_id: str = Field(default="default", min_length=1, max_length=64)


class TypingIn(BaseModel):
    principal_id: str = Field(min_length=1, max_length=120)
    typing: bool = True


@app.post("/v1/spaces/{space_id}/presence")
def update_space_presence(space_id: str, body: PresenceIn, _=EdgeOrCoreCaller) -> dict:
    with db.tx() as conn:
        if body.online:
            mem = conn.execute(
                "select 1 from space_member where space_id = %s and principal_id = %s",
                (space_id, body.principal_id),
            ).fetchone()
            if not mem:
                raise HTTPException(404, "unknown space")
        p = conn.execute(
            "select display_name, active from principal where principal_id = %s", (body.principal_id,)
        ).fetchone()
        if body.online and (not p or not p.get("active", True)):
            raise HTTPException(403, "account is inactive")
        dname = p["display_name"] if p else body.principal_id
        hub.update_presence(
            space_id, body.principal_id, dname, online=body.online, client_id=body.client_id, conn=conn
        )
    return {"ok": True, "viewers": hub.active_presence(space_id)}


@app.post("/v1/spaces/{space_id}/typing")
def update_space_typing(space_id: str, body: TypingIn, _=EdgeOrCoreCaller) -> dict:
    with db.tx() as conn:
        mem = conn.execute(
            "select 1 from space_member where space_id = %s and principal_id = %s",
            (space_id, body.principal_id),
        ).fetchone()
        if not mem:
            if body.typing:
                raise HTTPException(404, "unknown space")
            return {"ok": True}
        p = conn.execute(
            "select display_name, active from principal where principal_id = %s", (body.principal_id,)
        ).fetchone()
        if body.typing and (not p or not p.get("active", True)):
            raise HTTPException(403, "account is inactive")
        dname = p["display_name"] if p else body.principal_id
        hub.update_typing(space_id, body.principal_id, dname, typing=body.typing, conn=conn)
    return {"ok": True}


class StreamEventIn(BaseModel):
    kind: Literal["token", "thinking", "activity", "clear"]
    seq: int = Field(default=0, ge=0)
    role: str = Field(default="lead", max_length=40)
    text: str | None = Field(default=None, max_length=131_072)
    delta: str | None = Field(default=None, max_length=16_384)
    thinking: str | None = Field(default=None, max_length=131_072)
    reset: bool = False
    step_id: str | None = Field(default=None, max_length=120)
    tool: str | None = Field(default=None, max_length=120)
    label: str | None = Field(default=None, max_length=240)
    status: str | None = Field(default=None, max_length=32)


@app.post("/v1/tasks/{task_id}/stream")
def push_task_stream(task_id: str, body: StreamEventIn, _=ServiceCaller) -> dict:
    """Ephemeral live streaming update from an active agent task (never written to WORM audit)."""
    with db.tx() as conn:
        # FOR SHARE serializes cleanly against deliver()/set_status() exclusive task UPDATEs (M9).
        t = conn.execute(
            "select task_id, root_task_id, space_id, epoch, status from task where task_id = %s for share",
            (task_id,),
        ).fetchone()
        if not t:
            raise HTTPException(404, "unknown task")
        if body.kind != "clear":
            if t["status"] != "running":
                return {"ignored": True, "status": t["status"]}
            if t["root_task_id"] != task_id:
                rt = conn.execute(
                    "select status from task where task_id = %s for share", (t["root_task_id"],)
                ).fetchone()
                if not rt or rt["status"] != "running":
                    return {"ignored": True, "status": rt["status"] if rt else "missing"}
        space = _space(conn, t["space_id"], for_update=False)
        if body.kind != "clear" and t["epoch"] != space["current_epoch"]:
            return {"ignored": True, "status": "stale_epoch"}
        hub.publish_stream(
            space_id=t["space_id"],
            task_id=t["root_task_id"],
            epoch=int(t["epoch"]),
            kind=body.kind,
            seq=body.seq,
            role=body.role,
            text=body.text,
            delta=body.delta,
            thinking=body.thinking,
            reset=body.reset,
            step_id=body.step_id,
            tool=body.tool,
            label=body.label,
            status=body.status,
            conn=conn,
        )
    return {"ok": True}


@app.get("/v1/spaces/{space_id}/live-stream")
async def space_live_stream(space_id: str, viewer: str, _=EdgeOrCoreCaller):
    """Per-viewer SSE stream of active task token/activity drafts and space refresh events."""
    with db.tx() as conn:
        space = _space(conn, space_id, for_update=False)
        mem = conn.execute(
            "select joined_epoch from space_member where space_id = %s and principal_id = %s",
            (space_id, viewer),
        ).fetchone()
        if not mem:
            raise HTTPException(404, "unknown space")
        min_epoch = int(mem["joined_epoch"]) if space["kind"] == "private" else 0
        initial = hub.active_snapshots(space_id, min_epoch=min_epoch)
        initial_presence = hub.active_presence(space_id)

    def _still_member() -> tuple[bool, int]:
        with db.tx() as conn:
            sp = conn.execute("select kind from space where space_id = %s", (space_id,)).fetchone()
            m = conn.execute(
                "select joined_epoch from space_member where space_id = %s and principal_id = %s",
                (space_id, viewer),
            ).fetchone()
            if not sp or not m:
                return False, 0
            return True, (int(m["joined_epoch"]) if sp["kind"] == "private" else 0)

    q, unsub = hub.subscribe(space_id)

    async def _gen():
        cur_min_epoch = min_epoch
        last_check = time.monotonic()
        last_keepalive = last_check
        check_interval = 2.0
        keepalive_interval = 10.0
        try:
            for snap in initial:
                yield f"data: {json.dumps(snap, separators=(',', ':'))}\n\n"
            if initial_presence:
                yield f"data: {json.dumps({'type': 'presence', 'space_id': space_id, 'viewers': initial_presence}, separators=(',', ':'))}\n\n"
            while True:
                now = time.monotonic()
                # Recheck membership on a 2s wall-clock cadence even while tokens stream continuously (M7).
                if now - last_check >= check_interval:
                    ok, cur_min_epoch = await asyncio.to_thread(_still_member)
                    last_check = time.monotonic()
                    if not ok:
                        yield f"data: {json.dumps({'type': 'revoked', 'space_id': space_id})}\n\n"
                        return
                wait_for_s = max(0.05, check_interval - (time.monotonic() - last_check))
                try:
                    ev = await asyncio.wait_for(q.get(), timeout=wait_for_s)
                except TimeoutError:
                    now = time.monotonic()
                    ok, cur_min_epoch = await asyncio.to_thread(_still_member)
                    last_check = now
                    if not ok:
                        yield f"data: {json.dumps({'type': 'revoked', 'space_id': space_id})}\n\n"
                        return
                    if now - last_keepalive >= keepalive_interval:
                        last_keepalive = now
                        yield ": keepalive\n\n"
                    continue
                if ev.get("type") == "space_event" and ev.get("kind") == "epoch":
                    ok, cur_min_epoch = await asyncio.to_thread(_still_member)
                    last_check = time.monotonic()
                    if not ok:
                        yield f"data: {json.dumps({'type': 'revoked', 'space_id': space_id})}\n\n"
                        return
                ev_epoch = ev.get("epoch")
                if space["kind"] == "private" and isinstance(ev_epoch, int) and ev_epoch < cur_min_epoch:
                    continue
                last_keepalive = time.monotonic()
                yield f"data: {json.dumps(ev, separators=(',', ':'))}\n\n"
        finally:
            unsub()

    return StreamingResponse(
        _gen(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )
