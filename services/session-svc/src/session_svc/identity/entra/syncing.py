from __future__ import annotations

from conclave_db import Database
from fastapi import HTTPException

from session_svc.identity.entra.changes import Changes, compare
from session_svc.identity.entra.finding_person import find_person
from session_svc.identity.entra.saving import save_sign_in
from session_svc.identity.entra.sign_in import SignIn, read_sign_in
from session_svc.identity.entra.stale_tokens import (
    TokenAge,
    apply_only_removals,
    keep_current_access,
    refuse_widening,
    token_age,
)
from session_svc.identity.schemas import EntraSyncIn
from session_svc.spaces.membership.acting_for import act_as
from session_svc.spaces.membership.lookups import _advisory_lock_key


def sync_entra_person(db: Database, body: EntraSyncIn) -> dict:
    sign_in = read_sign_in(body)
    with db.tx() as conn:
        for tag in sign_in.lock_tags:
            conn.execute("select pg_advisory_xact_lock(%s)", (_advisory_lock_key(tag),))
        result = _sync(conn, sign_in)
    if result is None:
        raise HTTPException(
            401,
            "sign-in token predates a recent entitlement change; revocations were applied, please re-authenticate",
        )
    return result


def _sync(conn, sign_in: SignIn) -> dict | None:
    """The person's groups after the sign-in, or None when only an outdated token's removals were applied."""
    sign_in, known, barriers = find_person(conn, sign_in)
    act_as(conn, "entra")
    changes = compare(conn, sign_in, known, barriers)
    age = token_age(sign_in, known)
    if age is TokenAge.OUTDATED and changes.widens and changes.narrows:
        apply_only_removals(conn, sign_in, known, changes)
        return None
    if age is TokenAge.SEEN or (age is TokenAge.OUTDATED and not changes.narrows):
        refuse_widening(changes)
        keep_current_access(conn, sign_in, known, age)
        sign_in.remember_raw_groups(conn)
        return _result(sign_in, known.groups, changes.ignored)
    rescoped = save_sign_in(conn, sign_in, known, changes)
    sign_in.remember_raw_groups(conn)
    return _result(sign_in, changes.groups, changes.ignored, changes=changes, rescoped=rescoped)


def _result(
    sign_in: SignIn,
    groups: set[str],
    ignored: list[str],
    *,
    changes: Changes | None = None,
    rescoped: list[dict] | None = None,
) -> dict:
    return {
        "principal_id": sign_in.principal_id,
        "groups": sorted(groups),
        "ignored_groups": ignored,
        "added_groups": changes.added if changes else [],
        "removed_groups": changes.removed if changes else [],
        "rescoped": rescoped or [],
    }
