from __future__ import annotations

import logging
from collections.abc import Callable

import psycopg
from conclave_db import Database
from conclave_service import EdgeOrCoreCaller
from fastapi import APIRouter, HTTPException

from session_svc.identity.scim.barriers import _normalize_scim_barriers, _sync_scim_barriers
from session_svc.identity.scim.provisioning import (
    _deactivate_user,
    _prelock_spaces_for,
    _reject_service_principal,
    _sync_compliance_role,
)
from session_svc.identity.scim.schemas import ReconcileIn
from session_svc.spaces.membership.rescoping import group_add_is_revocation

log = logging.getLogger("conclave.scim")


def add_reconcile_routes(
    router: APIRouter, db: Database, ensure_personal_space: Callable, rescope_principal: Callable
) -> None:
    @router.post("/v1/entitlements/reconcile")
    def reconcile_entitlements(body: ReconcileIn, _=EdgeOrCoreCaller) -> dict:
        """Authoritative IdP snapshot sync: detects and fixes any drift from missed webhooks atomically."""
        added_memberships: list[dict] = []
        removed_memberships: list[dict] = []
        rescoped: list[dict] = []
        errors: list[dict] = []
        with db.tx() as conn:
            for item in body.principals:
                _reject_service_principal(conn, item.principal_id)
            rec_pids = sorted({item.principal_id for item in body.principals})
            _prelock_spaces_for(conn, rec_pids)
            if rec_pids:
                conn.execute(
                    "select 1 from principal where principal_id = any(%s) order by principal_id for no key update",
                    (rec_pids,),
                ).fetchall()
            for item in body.principals:
                item_added: list[dict] = []
                item_removed: list[dict] = []
                item_rescoped: list[dict] = []
                try:
                    with conn.transaction():
                        prior = conn.execute(
                            "select barrier, active, can_act from principal where principal_id = %s",
                            (item.principal_id,),
                        ).fetchone()
                        prior_groups = (
                            {
                                r["group_id"]
                                for r in conn.execute(
                                    "select group_id from principal_group where principal_id = %s",
                                    (item.principal_id,),
                                ).fetchall()
                            }
                            if prior
                            else set()
                        )
                        init_can_act = (
                            bool(prior["can_act"]) and bool(item.can_act)
                            if prior is not None and item.active
                            else item.can_act
                        )
                        conn.execute(
                            """insert into principal (principal_id, display_name, can_act, active)
                               values (%s, %s, %s, %s)
                               on conflict (principal_id) do update
                                 set display_name = excluded.display_name,
                                     can_act = excluded.can_act, active = excluded.active""",
                            (
                                item.principal_id,
                                item.display_name,
                                init_can_act,
                                item.active,
                            ),
                        )
                        ensure_personal_space(conn, item.principal_id)
                        if not item.active:
                            item_rescoped.extend(_deactivate_user(conn, item.principal_id))
                            try:
                                with conn.transaction():
                                    desired_barriers = _normalize_scim_barriers(item.barrier, item.barriers)
                                    _sync_scim_barriers(
                                        conn, item.principal_id, desired_barriers, op="replace"
                                    )
                            except HTTPException as exc:
                                if prior is None or not prior["active"]:
                                    raise
                                log.warning(
                                    "reconcile barrier error for deactivated principal %s: %s",
                                    item.principal_id,
                                    exc.detail,
                                )
                                errors.append(
                                    {
                                        "principal_id": item.principal_id,
                                        "status": exc.status_code,
                                        "detail": exc.detail,
                                    }
                                )
                        else:
                            desired = set(item.groups)
                            to_remove = sorted(prior_groups - desired)
                            to_add = sorted(desired - prior_groups)
                            for gid in to_remove:
                                conn.execute(
                                    "delete from principal_group where principal_id = %s and group_id = %s",
                                    (item.principal_id, gid),
                                )
                                conn.execute(
                                    "insert into entitlement_event (principal_id, group_id, op) values (%s, %s, 'remove')",
                                    (item.principal_id, gid),
                                )
                                item_removed.append({"principal_id": item.principal_id, "group_id": gid})
                            barrier_changed = False
                            barrier_failed = False
                            try:
                                with conn.transaction():
                                    desired_barriers = _normalize_scim_barriers(item.barrier, item.barriers)
                                    barrier_changed = _sync_scim_barriers(
                                        conn, item.principal_id, desired_barriers, op="replace"
                                    )
                            except HTTPException as exc:
                                if prior is None or not prior["active"]:
                                    raise
                                to_add = []
                                barrier_failed = True
                                log.warning(
                                    "reconcile barrier conflict for principal %s: %s",
                                    item.principal_id,
                                    exc.detail,
                                )
                                errors.append(
                                    {
                                        "principal_id": item.principal_id,
                                        "status": exc.status_code,
                                        "detail": exc.detail,
                                    }
                                )
                            if not barrier_failed and item.can_act != init_can_act:
                                conn.execute(
                                    "update principal set can_act = %s where principal_id = %s",
                                    (item.can_act, item.principal_id),
                                )
                            if not (barrier_failed and item.is_compliance):
                                _sync_compliance_role(conn, item.principal_id, item.is_compliance)
                            added_now: list[str] = []
                            for gid in to_add:
                                try:
                                    with conn.transaction():
                                        conn.execute(
                                            "insert into principal_group values (%s, %s) on conflict do nothing",
                                            (item.principal_id, gid),
                                        )
                                        conn.execute(
                                            "insert into entitlement_event (principal_id, group_id, op) values (%s, %s, 'add')",
                                            (item.principal_id, gid),
                                        )
                                    added_now.append(gid)
                                    item_added.append({"principal_id": item.principal_id, "group_id": gid})
                                except psycopg.IntegrityError:
                                    log.warning(
                                        "reconcile unknown group %s for principal %s", gid, item.principal_id
                                    )
                                    errors.append(
                                        {
                                            "principal_id": item.principal_id,
                                            "status": 400,
                                            "detail": f"unknown group {gid!r}",
                                        }
                                    )
                            add_is_rev = group_add_is_revocation(conn, added_now)
                            if to_remove or (prior is not None and barrier_changed) or add_is_rev:
                                item_rescoped.extend(
                                    rescope_principal(
                                        conn,
                                        item.principal_id,
                                        "revocation",
                                        barrier_changed=bool(prior is not None and barrier_changed),
                                    )
                                )
                            elif added_now:
                                item_rescoped.extend(
                                    rescope_principal(conn, item.principal_id, "entitlement_added")
                                )
                except HTTPException as exc:
                    log.warning("reconcile failed for principal %s: %s", item.principal_id, exc.detail)
                    errors.append(
                        {"principal_id": item.principal_id, "status": exc.status_code, "detail": exc.detail}
                    )
                    continue
                except psycopg.IntegrityError as exc:
                    log.warning("reconcile integrity error for principal %s: %s", item.principal_id, exc)
                    errors.append(
                        {
                            "principal_id": item.principal_id,
                            "status": 400,
                            "detail": "invalid principal or group reference",
                        }
                    )
                    continue
                added_memberships.extend(item_added)
                removed_memberships.extend(item_removed)
                rescoped.extend(item_rescoped)
        return {
            "checked": len(body.principals),
            "added": added_memberships,
            "removed": removed_memberships,
            "rescoped": rescoped,
            "errors": errors,
        }
