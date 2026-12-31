from __future__ import annotations

from fastapi import HTTPException

from session_svc.identity.entra_group_cache import _upsert_entra_group_cache_in_tx
from session_svc.identity.schemas import EntraSyncIn
from session_svc.spaces.membership.acting_for import act_as
from session_svc.spaces.membership.barriers import (
    assert_no_self_conflicting_barriers,
    seed_legacy_scalar_barrier,
    sync_principal_barriers,
    table_barriers_of,
)
from session_svc.spaces.membership.lookups import _ensure_personal_space


def _find_prior_person(body: EntraSyncIn, pid, ext_oid, norm_upn, synced_barriers, conn):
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
                    raise HTTPException(403, "principal is already bound to a different Entra ID object")
                pid = found["principal_id"]
        if found is None:
            found = conn.execute(
                "select principal_id, external_oid, upn from principal where principal_id = %s",
                (pid,),
            ).fetchone()
            if found:
                if found.get("external_oid") and found["external_oid"] != ext_oid:
                    raise HTTPException(403, "principal is already bound to a different Entra ID object")
                if found.get("upn") and norm_upn and found["upn"].lower() != norm_upn:
                    raise HTTPException(403, "principal is already bound to a different user principal name")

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
            raise HTTPException(403, "principal is already bound to a different Entra ID object")
    else:
        prior = None

    if prior:
        if prior.get("is_service"):
            raise HTTPException(403, "service principals cannot authenticate via Entra ID")
        if not prior.get("active", True):
            raise HTTPException(403, "account is inactive")
        seed_legacy_scalar_barrier(conn, pid)
        prior_barriers = table_barriers_of(conn, pid)
        if body.sync_barrier and prior_barriers and not synced_barriers:
            raise HTTPException(403, "cannot clear an existing information barrier via Entra token sync")
        prior_groups = {
            r["group_id"]
            for r in conn.execute(
                "select group_id from principal_group where principal_id = %s", (pid,)
            ).fetchall()
        }
        from session_svc.spaces.membership.barriers import effective_barriers_after_directory_sync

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
    else:
        prior_barriers = set()
        prior_groups = set()
        new_barriers = synced_barriers if body.sync_barrier else []
        if body.sync_barrier:
            assert_no_self_conflicting_barriers(conn, set(new_barriers))
    act_as(conn, "entra")
    return pid, prior, prior_barriers, prior_groups, new_barriers


def _split_known_groups(body: EntraSyncIn, conn):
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
    return requested_groups, valid_groups


def _keep_groups_for_old_token(
    body: EntraSyncIn, pid, ext_oid, norm_upn, conn, prior, prior_groups, ignored_groups, widening
) -> dict:
    if widening:
        raise HTTPException(
            401,
            "sign-in token predates a recent entitlement change; please re-authenticate",
        )
    if (
        prior.get("external_oid") is None
        or (norm_upn and prior.get("upn") is None)
        or prior.get("entry_denied")
    ):
        conn.execute(
            "update principal set external_oid = coalesce(external_oid, %s), upn = coalesce(upn, %s), entry_denied = false where principal_id = %s",
            (ext_oid, norm_upn, pid),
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
    return {
        "principal_id": pid,
        "groups": sorted(prior_groups),
        "ignored_groups": ignored_groups,
        "added_groups": [],
        "removed_groups": [],
        "rescoped": [],
    }


def _keep_groups_for_stale_token(
    body: EntraSyncIn, pid, ext_oid, norm_upn, conn, prior, prior_groups, ignored_groups, last_iat
) -> dict:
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


def _save_person(body: EntraSyncIn, pid, ext_oid, norm_upn, synced_barriers, conn, prior) -> None:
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
                raise HTTPException(409, "user principal name is already bound to a different principal")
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


def _record_changes(
    pid, conn, prior, valid_groups, removed, added, desired_roles: set[tuple[str, str]], roles_changed
) -> None:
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
        has_personal = conn.execute(
            """select 1 from space s join space_member m using (space_id)
                           where m.principal_id = %s and s.kind = 'personal' and s.archived_at is null limit 1""",
            (pid,),
        ).fetchone()
        if not has_personal:
            _ensure_personal_space(conn, pid)
