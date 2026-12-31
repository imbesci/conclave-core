from __future__ import annotations

from dataclasses import dataclass

from session_svc.identity.entra.sign_in import KnownPerson, SignIn
from session_svc.identity.schemas import EntraSyncIn

Role = tuple[str, str]


@dataclass(frozen=True)
class Changes:
    """How the person's groups, barriers and roles differ between the token and what we have."""

    groups: set[str]
    ignored: list[str]
    added: list[str]
    removed: list[str]
    barriers: bool
    roles: set[Role]
    roles_before: set[Role]

    @property
    def roles_removed(self) -> list[Role]:
        return sorted(self.roles_before - self.roles)

    @property
    def widens(self) -> bool:
        return bool(self.added or self.barriers or self.roles - self.roles_before)

    @property
    def narrows(self) -> bool:
        return bool(self.removed or self.roles_removed)


def compare(conn, sign_in: SignIn, known: KnownPerson, barriers: list[str]) -> Changes:
    body = sign_in.body
    requested, groups = _split_known_groups(conn, body)
    is_known = known.row is not None
    return Changes(
        groups=groups,
        ignored=sorted(requested - groups),
        added=sorted(groups - known.groups),
        removed=sorted(known.groups - groups),
        barriers=is_known and body.sync_barrier and known.barriers != set(barriers),
        roles=_roles_in_token(conn, body),
        roles_before=_roles_from_entra(conn, sign_in.principal_id) if is_known and body.sync_roles else set(),
    )


def _split_known_groups(conn, body: EntraSyncIn) -> tuple[set[str], set[str]]:
    requested = {group.strip() for group in body.acg_groups if group and group.strip()}
    if not requested:
        return requested, set()
    if body.allow_unknown_groups:
        for group in sorted(requested):
            conn.execute(
                "insert into acg_group (group_id, display_name) values (%s, %s) on conflict do nothing",
                (group, group),
            )
        return requested, set(requested)
    rows = conn.execute(
        "select group_id from acg_group where group_id = any(%s)", (sorted(requested),)
    ).fetchall()
    return requested, {row["group_id"] for row in rows}


def _roles_in_token(conn, body: EntraSyncIn) -> set[Role]:
    roles: set[Role] = set()
    for wanted in body.roles if body.sync_roles else ():
        if wanted.role != "division_admin":
            roles.add((wanted.role, "*"))
        elif conn.execute("select 1 from division where division_id = %s", (wanted.scope_id,)).fetchone():
            roles.add((wanted.role, wanted.scope_id))
    return roles


def _roles_from_entra(conn, principal_id: str) -> set[Role]:
    rows = conn.execute(
        "select role, scope_id from principal_role where principal_id = %s and granted_by = 'entra'",
        (principal_id,),
    ).fetchall()
    return {(row["role"], row["scope_id"]) for row in rows}
