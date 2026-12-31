"""What each permission lets a person do. The names here are what admins tick when they make a role.

The database view ``principal_permission`` says who holds what (migration 0033). ``can`` asks it; nothing else decides
whether somebody is an admin. A permission held in one division (`scope_id` is its id) covers only that division;
one held for the firm (`scope_id` is '*') covers all of them. No permission lets anybody read a private room.
"""

from __future__ import annotations

from typing import NamedTuple

from fastapi import HTTPException


class Permission(NamedTuple):
    id: str
    group: str
    name: str
    detail: str
    per_division: bool = False


CATALOG: tuple[Permission, ...] = (
    Permission(
        "roles.manage",
        "People",
        "Manage roles",
        "Make roles and give people any role whose permissions you hold",
    ),
    Permission(
        "divisions.manage",
        "Divisions",
        "Manage divisions",
        "Add divisions, choose their groups and raise their limits",
    ),
    Permission(
        "divisions.settings",
        "Divisions",
        "Edit division settings",
        "Tighten a division's tools and limits",
        True,
    ),
    Permission(
        "spaces.manage", "Divisions", "Manage division spaces", "Create spaces and choose who may join", True
    ),
    Permission(
        "content.moderate",
        "Divisions",
        "Tidy division spaces",
        "Unpin notes and resolve other people's comments",
        True,
    ),
    Permission(
        "channels.manage",
        "Divisions",
        "Connect Microsoft Teams",
        "Link division spaces to chat channels",
        True,
    ),
    Permission(
        "policies.division",
        "Approvals",
        "Set division approval rules",
        "And how strictly its answers are checked",
        True,
    ),
    Permission(
        "approvals.division",
        "Approvals",
        "Approve for a division",
        "Decide requests that need a division admin",
        True,
    ),
    Permission(
        "pages.approve",
        "Approvals",
        "Check pages before they are shared",
        "Decide who beyond its session may open a page. Only pages they can read themselves",
        True,
    ),
    Permission(
        "widgets.approve",
        "Approvals",
        "Check widgets before they are shared",
        "Decide who else may add a widget with the question it asks, or open a team board. Figures are never shared",
        True,
    ),
    Permission(
        "calculators.approve",
        "Approvals",
        "Approve shared calculators",
        "Approve calculators promoted to a space, group, division, or firm library",
        True,
    ),
    Permission(
        "calculators.manage",
        "Divisions",
        "Manage calculator library",
        "Manage shared calculators and calculator promotion approval policies",
        True,
    ),
    Permission(
        "slide_packs.manage",
        "Divisions",
        "Manage corporate slide packs",
        "Upload, organize, and set default corporate PowerPoint slide packs",
        True,
    ),
    Permission(
        "memory.manage",
        "Divisions",
        "Manage division memory",
        "Approve and manage published division-level memories",
        True,
    ),
    Permission(
        "policies.platform", "Approvals", "Set firm-wide approval rules", "Rules that apply in every division"
    ),
    Permission(
        "automations.manage",
        "Automations",
        "Manage automations",
        "Workflows, playbooks and event sources",
        True,
    ),
    Permission("skills.manage", "Automations", "Manage shared skills", "Edit skills that others use", True),
    Permission(
        "models.manage",
        "Platform",
        "Choose models",
        "Models, agent instructions, run limits and answer checking",
    ),
    Permission(
        "keys.manage", "Platform", "Manage model keys", "Add or remove API keys. Keys are never shown"
    ),
    Permission(
        "connectors.manage",
        "Platform",
        "Manage connectors",
        "Outside tools and file sources, and their sign-ins",
    ),
    Permission(
        "notifications.manage", "Platform", "Manage notifications", "Which channels may be used, and for what"
    ),
    Permission(
        "features.govern",
        "Platform",
        "Manage feature flags",
        "Choose feature owners, approval rules, and toggle capabilities",
    ),
    Permission(
        "safety.pause",
        "Platform",
        "Pause agents and tools",
        "Emergency stops, blocked tools and export filters",
    ),
    Permission(
        "runs.manage",
        "Platform",
        "See and stop running agents",
        "Every run in the firm. Prompts only from rooms they can read",
    ),
    Permission("spend.view", "Spend", "See spend", "Cost by division, person, model and month", True),
    Permission("spend.manage", "Spend", "Set spending caps", "Monthly limits for the firm and each division"),
    Permission("audit.view", "Compliance", "See the audit log", "Search, verify and export the record"),
    Permission(
        "oversight.read",
        "Compliance",
        "Read division spaces",
        "For oversight, without joining. Never private rooms",
    ),
    Permission(
        "approvals.compliance",
        "Compliance",
        "Decide compliance requests",
        "Approvals and releases that need Compliance",
    ),
    Permission(
        "policies.compliance",
        "Compliance",
        "Set compliance rules",
        "Approval rules only Compliance can change",
    ),
    Permission(
        "barriers.manage",
        "Compliance",
        "Manage information barriers",
        "Conflicts between teams and temporary exceptions",
    ),
    Permission(
        "sharing.relax", "Compliance", "Loosen data sharing", "Turn off strict sharing and customize barriers"
    ),
    Permission(
        "rooms.hold", "Compliance", "Manage legal holds", "Hold closed rooms and set how long they are kept"
    ),
)
BY_ID: dict[str, Permission] = {p.id: p for p in CATALOG}


def can(conn, principal_id: str | None, permission: str, division_id: str | None = None) -> bool:
    """True when this active person holds ``permission`` for the firm, or for ``division_id`` when one is given."""
    if permission not in BY_ID:
        raise ValueError(f"unknown permission {permission!r}")
    return (
        conn.execute(
            """select 1 from principal_permission
               where principal_id = %s and permission = %s and scope_id in ('*', %s) limit 1""",
            (principal_id, permission, division_id or "*"),
        ).fetchone()
        is not None
    )


def can_any(conn, principal_id: str | None, *permissions: str, division_id: str | None = None) -> bool:
    return any(can(conn, principal_id, p, division_id) for p in permissions)


def permission_scopes(conn, principal_id: str, permission: str) -> set[str]:
    """The divisions this person holds ``permission`` in. '*' means all of them."""
    return {
        r["scope_id"]
        for r in conn.execute(
            "select distinct scope_id from principal_permission where principal_id = %s and permission = %s",
            (principal_id, permission),
        ).fetchall()
    }


def permissions_of(conn, principal_id: str) -> list[dict]:
    """Everything this person may do, for the web app to decide what to show."""
    return conn.execute(
        """select permission, array_agg(distinct scope_id order by scope_id) as scopes
           from principal_permission where principal_id = %s group by permission order by permission""",
        (principal_id,),
    ).fetchall()


def role_holders(conn, role_id: str, division_id: str | None) -> list[str]:
    """Active people who hold a role, built-in or the firm's own, for ``division_id`` or for the whole firm."""
    return [
        r["principal_id"]
        for r in conn.execute(
            "select distinct principal_id from role_holder where role_id = %s and scope_id in ('*', %s) order by 1",
            (role_id, division_id or "*"),
        ).fetchall()
    ]


def require_permission(conn, principal_id: str, *permissions: str, division_id: str | None = None) -> dict:
    """The person, if active and holding any of ``permissions``; otherwise 403."""
    from session_svc.access.viewer_access.rooms import require_active_principal

    person = require_active_principal(conn, principal_id)
    if not can_any(conn, principal_id, *permissions, division_id=division_id):
        name = BY_ID[permissions[0]].name.lower()
        raise HTTPException(
            403, f"you need the {name!r} permission" + (" for this division" if division_id else "")
        )
    return person
