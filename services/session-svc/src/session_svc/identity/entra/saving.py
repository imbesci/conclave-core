from __future__ import annotations

from fastapi import HTTPException

from session_svc.identity.entra.changes import Changes
from session_svc.identity.entra.sign_in import KnownPerson, SignIn
from session_svc.spaces.membership.barriers import sync_principal_barriers
from session_svc.spaces.membership.lookups import _ensure_personal_space
from session_svc.spaces.membership.rescoping import _rescope_principal_spaces, group_add_is_revocation


def save_sign_in(conn, sign_in: SignIn, known: KnownPerson, changes: Changes) -> list[dict]:
    """Save the person as the token describes them, and give back the rooms whose access changed."""
    if known.row is None:
        _add_person(conn, sign_in)
    else:
        _update_person(conn, sign_in, known)
    if sign_in.body.sync_barrier and (sign_in.barriers or known.row is not None):
        sync_principal_barriers(
            conn,
            sign_in.principal_id,
            sign_in.barriers,
            source="entra",
            replace_sources=("entra", "legacy"),
            displace_sources=("scim",),
        )
    if changes.removed or changes.added:
        _save_groups(conn, sign_in.principal_id, changes)
    if sign_in.body.sync_roles and changes.roles != changes.roles_before:
        _save_roles(conn, sign_in.principal_id, changes)
    if known.row is None or not _has_personal_space(conn, sign_in.principal_id):
        _ensure_personal_space(conn, sign_in.principal_id)
    return _rescope(conn, sign_in.principal_id, changes) if known.row is not None else []


def _add_person(conn, sign_in: SignIn) -> None:
    conn.execute(
        """
        insert into principal (principal_id, display_name, can_act, active, external_oid, upn, last_entra_iat)
        values (%s, %s, true, true, %s, %s, %s)
        """,
        (
            sign_in.principal_id,
            sign_in.body.display_name.strip(),
            sign_in.external_oid,
            sign_in.upn,
            sign_in.body.token_iat,
        ),
    )


def _update_person(conn, sign_in: SignIn, known: KnownPerson) -> None:
    row, name = known.row or {}, sign_in.body.display_name.strip()
    token_iat = max(known.last_token_iat, sign_in.body.token_iat)
    upn = sign_in.upn or row.get("upn")
    if upn and upn != row.get("upn"):
        taken = conn.execute(
            "select principal_id from principal where lower(upn) = %s and principal_id <> %s",
            (upn.lower(), sign_in.principal_id),
        ).fetchone()
        if taken:
            raise HTTPException(409, "user principal name is already bound to a different principal")
    if (
        row["display_name"] != name
        or row.get("external_oid") != sign_in.external_oid
        or row.get("upn") != upn
        or token_iat != known.last_token_iat
        or row.get("entry_denied")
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
            (name, sign_in.external_oid, upn, token_iat, sign_in.principal_id),
        )


def _save_groups(conn, principal_id: str, changes: Changes) -> None:
    conn.execute("delete from principal_group where principal_id = %s", (principal_id,))
    for group in sorted(changes.groups):
        conn.execute("insert into principal_group values (%s, %s)", (principal_id, group))
    for group in changes.removed:
        conn.execute(
            "insert into entitlement_event (principal_id, group_id, op) values (%s, %s, 'remove')",
            (principal_id, group),
        )
    for group in changes.added:
        conn.execute(
            "insert into entitlement_event (principal_id, group_id, op) values (%s, %s, 'add')",
            (principal_id, group),
        )


def _save_roles(conn, principal_id: str, changes: Changes) -> None:
    conn.execute(
        "delete from principal_role where principal_id = %s and granted_by = 'entra'", (principal_id,)
    )
    for role, scope in sorted(changes.roles):
        conn.execute(
            """insert into principal_role (principal_id, role, scope_id, granted_by)
               values (%s, %s, %s, 'entra')
               on conflict (principal_id, role, scope_id) do nothing""",
            (principal_id, role, scope),
        )


def _has_personal_space(conn, principal_id: str) -> bool:
    row = conn.execute(
        """select 1 from space s join space_member m using (space_id)
           where m.principal_id = %s and s.kind = 'personal' and s.archived_at is null limit 1""",
        (principal_id,),
    ).fetchone()
    return row is not None


def _rescope(conn, principal_id: str, changes: Changes) -> list[dict]:
    if not (changes.removed or changes.added or changes.barriers):
        return []
    if group_add_is_revocation(conn, changes.added) or changes.removed or changes.barriers:
        return _rescope_principal_spaces(
            conn,
            principal_id,
            "revocation",
            barrier_changed=changes.barriers,
            stamp_entitlement_ts=False,
        )
    return _rescope_principal_spaces(conn, principal_id, "entitlement_added", stamp_entitlement_ts=False)
