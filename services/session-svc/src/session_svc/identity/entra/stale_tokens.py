from __future__ import annotations

from datetime import UTC, datetime
from enum import Enum

from fastapi import HTTPException

from session_svc.identity.entra.changes import Changes
from session_svc.identity.entra.sign_in import KnownPerson, SignIn
from session_svc.spaces.membership.rescoping import _rescope_principal_spaces


class TokenAge(Enum):
    CURRENT = "newer than everything we know"
    SEEN = "not newer than a token we already used"
    OUTDATED = "new to us, but issued before the person's access last changed"


def token_age(sign_in: SignIn, known: KnownPerson) -> TokenAge:
    issued_at = sign_in.body.token_iat
    if known.row is None or issued_at <= 0:
        return TokenAge.CURRENT
    last_seen = known.last_token_iat
    changed_at = known.row.get("entitlements_updated_at")
    predates_change = changed_at is not None and datetime.fromtimestamp(issued_at, tz=UTC) < changed_at
    if last_seen > 0 and (issued_at < last_seen or (predates_change and issued_at == last_seen)):
        return TokenAge.SEEN
    return TokenAge.OUTDATED if predates_change else TokenAge.CURRENT


def refuse_widening(changes: Changes) -> None:
    if changes.widens:
        raise HTTPException(
            401,
            "sign-in token predates a recent entitlement change; please re-authenticate",
        )


def keep_current_access(conn, sign_in: SignIn, known: KnownPerson, age: TokenAge) -> None:
    """Sign the person in with the access they have, noting only who they are in Entra ID."""
    row = known.row or {}
    is_news = (
        row.get("external_oid") is None or (sign_in.upn and row.get("upn") is None) or row.get("entry_denied")
    )
    who = (sign_in.external_oid, sign_in.upn)
    if age is TokenAge.SEEN:
        if is_news:
            conn.execute(
                "update principal set external_oid = coalesce(external_oid, %s), upn = coalesce(upn, %s), entry_denied = false where principal_id = %s",
                (*who, sign_in.principal_id),
            )
        return
    latest = max(known.last_token_iat, sign_in.body.token_iat)
    if is_news or latest != known.last_token_iat:
        conn.execute(
            "update principal set external_oid = coalesce(external_oid, %s), upn = coalesce(upn, %s), last_entra_iat = %s, entry_denied = false where principal_id = %s",
            (*who, latest, sign_in.principal_id),
        )


def apply_only_removals(conn, sign_in: SignIn, known: KnownPerson, changes: Changes) -> None:
    """Take away what an outdated token no longer has, without granting anything it adds."""
    principal_id = sign_in.principal_id
    conn.execute(
        "update principal set external_oid = coalesce(external_oid, %s), upn = coalesce(upn, %s), last_entra_iat = %s where principal_id = %s",
        (
            sign_in.external_oid,
            sign_in.upn,
            max(known.last_token_iat, sign_in.body.token_iat),
            principal_id,
        ),
    )
    for group in changes.removed:
        conn.execute(
            "delete from principal_group where principal_id = %s and group_id = %s",
            (principal_id, group),
        )
        conn.execute(
            "insert into entitlement_event (principal_id, group_id, op) values (%s, %s, 'remove')",
            (principal_id, group),
        )
    for role, scope in changes.roles_removed:
        conn.execute(
            "delete from principal_role where principal_id = %s and role = %s and scope_id = %s and granted_by = 'entra'",
            (principal_id, role, scope),
        )
    if changes.removed:
        _rescope_principal_spaces(conn, principal_id, "revocation", stamp_entitlement_ts=False)
