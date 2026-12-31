from __future__ import annotations

from typing import Any

from fastapi import HTTPException

from session_svc.identity.entra.sign_in import KnownPerson, SignIn
from session_svc.spaces.membership.barriers import (
    assert_no_self_conflicting_barriers,
    effective_barriers_after_directory_sync,
    seed_legacy_scalar_barrier,
    table_barriers_of,
)


def find_person(conn, sign_in: SignIn) -> tuple[SignIn, KnownPerson, list[str]]:
    """Match the sign-in to one of our people, locked for the change, with the barriers they would have after it."""
    principal_id = _match_principal(conn, sign_in)
    if principal_id is not None:
        sign_in = sign_in.as_principal(principal_id)
        row = _lock_person(conn, sign_in)
        if row:
            known = _check_known_person(conn, sign_in, row)
            return sign_in, known, _barriers_after_sync(conn, sign_in, known)
    if sign_in.body.sync_barrier:
        assert_no_self_conflicting_barriers(conn, set(sign_in.barriers))
    return sign_in, KnownPerson(), sign_in.barriers


def _match_principal(conn, sign_in: SignIn) -> str | None:
    """By Entra object first, then by user principal name, then by our own id."""
    found = _principal_where(conn, "external_oid = %s", sign_in.external_oid)
    if found:
        return found["principal_id"]
    if sign_in.upn:
        found = _principal_where(conn, "lower(upn) = %s", sign_in.upn)
        if found:
            _refuse_other_object(found, sign_in)
            return found["principal_id"]
    found = _principal_where(conn, "principal_id = %s", sign_in.principal_id)
    if found is None:
        return None
    _refuse_other_object(found, sign_in)
    if found.get("upn") and sign_in.upn and found["upn"].lower() != sign_in.upn:
        raise HTTPException(403, "principal is already bound to a different user principal name")
    return found["principal_id"]


def _principal_where(conn, condition: str, value: str) -> dict[str, Any] | None:
    return conn.execute(
        f"select principal_id, external_oid, upn from principal where {condition}", (value,)
    ).fetchone()


def _refuse_other_object(row: dict[str, Any], sign_in: SignIn) -> None:
    if row.get("external_oid") and row["external_oid"] != sign_in.external_oid:
        raise HTTPException(403, "principal is already bound to a different Entra ID object")


def _lock_person(conn, sign_in: SignIn) -> dict[str, Any] | None:
    conn.execute(
        """select s.space_id from space s join space_member m using (space_id)
           where m.principal_id = %s order by s.space_id for update of s""",
        (sign_in.principal_id,),
    ).fetchall()
    row = conn.execute(
        "select * from principal where principal_id = %s for no key update", (sign_in.principal_id,)
    ).fetchone()
    if row:
        _refuse_other_object(row, sign_in)
    return row


def _check_known_person(conn, sign_in: SignIn, row: dict[str, Any]) -> KnownPerson:
    if row.get("is_service"):
        raise HTTPException(403, "service principals cannot authenticate via Entra ID")
    if not row.get("active", True):
        raise HTTPException(403, "account is inactive")
    seed_legacy_scalar_barrier(conn, sign_in.principal_id)
    barriers = table_barriers_of(conn, sign_in.principal_id)
    if sign_in.body.sync_barrier and barriers and not sign_in.barriers:
        raise HTTPException(403, "cannot clear an existing information barrier via Entra token sync")
    groups = conn.execute(
        "select group_id from principal_group where principal_id = %s", (sign_in.principal_id,)
    ).fetchall()
    return KnownPerson(row, barriers, {group["group_id"] for group in groups})


def _barriers_after_sync(conn, sign_in: SignIn, known: KnownPerson) -> list[str]:
    if not sign_in.body.sync_barrier:
        return sorted(known.barriers)
    kept, _, _ = effective_barriers_after_directory_sync(
        conn,
        sign_in.principal_id,
        set(sign_in.barriers),
        replace_sources=("entra", "legacy"),
        displace_sources=("scim",),
    )
    barriers = kept | set(sign_in.barriers)
    assert_no_self_conflicting_barriers(conn, barriers, prior_barriers=known.barriers)
    return sorted(barriers)
