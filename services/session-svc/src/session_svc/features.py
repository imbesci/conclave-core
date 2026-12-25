"""Canonical feature flag catalog, scoped evaluation, configurable ownership, and approval stage logic.

Design invariants:
- Every catalogued feature defaults to ON (``default_enabled = true``) on fresh or existing deployments.
- Emergency kill switches (``kill_switched = true``) override every allow rule immediately with no approval wait.
  Only an explicit ``lift_kill`` action clears ``kill_switched``, and never for a kill stamped after the request.
- Specificity order is ``global < division < group < space < user``; within the same tier, explicit ``deny`` wins.
- Private rooms honor either the acting user's flags or the strict intersection of all members in the room,
  configurable firm-wide in ``feature_flag_settings`` and overridable per feature on ``feature_flag``.
- Time-boxed changes snapshot ``prior_state`` + ``applied_flag_version`` at apply time so auto-revert restores
  exactly what existed before and never clobbers a newer change or bypasses an enable approval chain.
"""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from conclave_service import new_id

from .jobs import periodic
from .live import hub
from .notify import notify
from .permissions import BY_ID as PERMISSION_BY_ID
from .permissions import can

log = logging.getLogger("conclave.features")

GLOBAL_FEATURES_CHANNEL = "global:features"

VALID_CATEGORIES = ("workspaces", "automations", "room_tools", "integrations", "ai_controls")
VALID_PRIVATE_ROOM_POLICIES = ("acting_user", "intersection")
VALID_SCOPE_KINDS = ("global", "division", "space", "group", "user")
VALID_OWNER_KINDS = ("role", "permission", "group", "user")
VALID_STAGE_KINDS = ("owner", "role", "permission", "group", "user")
MAX_FUTURE_DAYS = 365

SCOPE_RANK: dict[str, int] = {
    "global": 0,
    "division": 1,
    "group": 2,
    "space": 3,
    "user": 4,
}


@dataclass(frozen=True)
class FeatureSpec:
    key: str
    category: str
    display_name: str
    description: str
    parent_key: str | None = None
    tool_patterns: tuple[str, ...] = ()
    default_owners: tuple[dict[str, str], ...] = ({"kind": "role", "id": "platform_admin"},)


FEATURE_CATALOG: tuple[FeatureSpec, ...] = (
    # Workspaces
    FeatureSpec(
        "data_rooms",
        "workspaces",
        "Data rooms",
        "Extraction grids, bulk document uploads, question sets, and structured cell review.",
        tool_patterns=("grids.*",),
    ),
    FeatureSpec(
        "calculators",
        "workspaces",
        "Calculators",
        "Interactive scenario models, sensitivity tables, charts, and workbook export.",
        tool_patterns=("scenarios.*",),
    ),
    FeatureSpec(
        "calculators.agents",
        "workspaces",
        "Agent calculator use & discovery",
        "Allow agents to discover, list, run, create, and update calculators.",
        parent_key="calculators",
        tool_patterns=("scenarios.*",),
    ),
    FeatureSpec(
        "calculators.user_authoring",
        "workspaces",
        "User-created calculators",
        "Allow users to create calculators from scratch, edit formulas and structure, and submit calculators for shared approval.",
        parent_key="calculators",
    ),
    FeatureSpec(
        "diagrams",
        "workspaces",
        "Diagrams",
        "Collaborative whiteboard and architecture diagrams embedded in rooms or standalone.",
        tool_patterns=("diagrams.*",),
    ),
    FeatureSpec(
        "digest",
        "workspaces",
        "Daily digest & morning brief",
        "Ranked daily digest feed and scheduled morning brief summaries.",
        tool_patterns=("digest.*",),
    ),
    # Automations
    FeatureSpec(
        "automations",
        "automations",
        "Automations suite",
        "Master switch for autonomous workflows, scheduled playbooks, monitors, and shared skills.",
    ),
    FeatureSpec(
        "automations.workflows",
        "automations",
        "Autonomous workflows",
        "Cron and event-driven workflow agents, webhook event sources, and workflow state.",
        parent_key="automations",
        tool_patterns=("workflow_state.*", "events.*"),
    ),
    FeatureSpec(
        "automations.playbooks",
        "automations",
        "Scheduled playbooks",
        "Recurring Temporal-scheduled desk playbooks with materiality diff alerts.",
        parent_key="automations",
    ),
    FeatureSpec(
        "automations.monitors",
        "automations",
        "Monitors & watchers",
        "Continuous metric monitors, threshold alerts, and background watcher runs.",
        parent_key="automations",
        tool_patterns=("monitors.*",),
    ),
    FeatureSpec(
        "automations.skills",
        "automations",
        "Skills & templates",
        "Reusable slash-command prompt templates and procedural agent skills.",
        parent_key="automations",
        tool_patterns=("skills.*",),
    ),
    # In-room & document tools
    FeatureSpec(
        "sandbox",
        "room_tools",
        "Isolated sandbox",
        "Master switch for isolated task sandboxes (Python execution and Office deliverables).",
        tool_patterns=("sandbox.*",),
    ),
    FeatureSpec(
        "sandbox.python",
        "room_tools",
        "Python & shell execution",
        "Run Python analysis scripts, shell commands, and background jobs in a task sandbox.",
        parent_key="sandbox",
        tool_patterns=("sandbox.python", "sandbox.exec", "sandbox.job_status"),
    ),
    FeatureSpec(
        "sandbox.office_deliverables",
        "room_tools",
        "Office deliverables & live editing",
        "Create, mutate, and live-edit Word, Excel, PowerPoint, and PDF deliverables.",
        parent_key="sandbox",
        tool_patterns=(
            "sandbox.office_create",
            "sandbox.office_mutate",
            "sandbox.render_deliverable",
            "sandbox.office_inspect",
            "sandbox.office_export_html",
        ),
    ),
    FeatureSpec(
        "document_review",
        "room_tools",
        "Document co-review",
        "PDF and text co-review workflows, tracked changes, and anchored review comments.",
    ),
    FeatureSpec(
        "verification",
        "room_tools",
        "Answer & workbook verification",
        "Automated claim checking, room verification policies, workbook formula checks, and model quality.",
    ),
    FeatureSpec(
        "desk_signoff",
        "room_tools",
        "Desk approval sign-off",
        "Four-eyes desk approval stamps on agent answers and room artifacts.",
    ),
    FeatureSpec(
        "pinned_memory",
        "room_tools",
        "Pinned room context",
        "Pin labeled notes and deal assumptions to a room's sidebar for future agent runs.",
        tool_patterns=("memory.*",),
    ),
    FeatureSpec(
        "diff_viewer",
        "room_tools",
        "Document & run diff viewer",
        "Side-by-side and unified comparison of document versions and playbook runs.",
    ),
    FeatureSpec(
        "ocr_scans",
        "room_tools",
        "Scanned document OCR",
        "On-box OCR extraction and line-level citation highlights for scanned PDFs.",
    ),
    # Integrations & outbound actions
    FeatureSpec(
        "external_file_sources",
        "integrations",
        "External file sources",
        "Browse and import files from SharePoint, OneDrive, and mounted network folders.",
    ),
    FeatureSpec(
        "chat_bridges",
        "integrations",
        "Slack & Teams bridges",
        "Bind spaces to Slack or Microsoft Teams channels with interactive approval cards.",
    ),
    FeatureSpec(
        "external_notifications",
        "integrations",
        "External notification channels",
        "Deliver notifications outside the app over email, browser push, Slack, or Teams DMs.",
    ),
    FeatureSpec(
        "outbound_actions",
        "integrations",
        "Outbound agent actions",
        "Allow agents to trigger external write actions such as sending email via actions-mcp.",
        tool_patterns=("actions.*",),
    ),
    FeatureSpec(
        "custom_connectors",
        "integrations",
        "Custom MCP connectors",
        "Configure and use external custom MCP servers beyond built-in firm data stores.",
    ),
    # AI power controls
    FeatureSpec(
        "model_picker",
        "ai_controls",
        "Model & thinking-level picker",
        "Let users override the default model or reasoning effort per conversation.",
    ),
    FeatureSpec(
        "agent_modes",
        "ai_controls",
        "Agent focus modes",
        "Explicit Sandbox, Research, and Audit mode switcher in the room composer.",
    ),
    FeatureSpec(
        "inline_visuals",
        "ai_controls",
        "Inline charts, Mermaid & HTML frames",
        "Render interactive inline SVG charts, Mermaid diagrams, and sandboxed HTML previews.",
    ),
)

CATALOG_BY_KEY: dict[str, FeatureSpec] = {spec.key: spec for spec in FEATURE_CATALOG}

DEFAULT_APPROVAL_POLICY: dict[str, Any] = {
    "enable_stages": [{"kind": "owner", "label": "Feature owner"}],
    "disable_requires_approval": False,
    "allow_owner_self_approve": True,
    "reminder_hours": 24,
    "ttl_hours": 168,
}


def ensure_feature_catalog(conn) -> None:
    """Idempotently ensure every catalogued feature exists in ``feature_flag`` (called at startup/writes)."""
    existing = {r["feature_key"] for r in conn.execute("select feature_key from feature_flag").fetchall()}
    missing = [spec for spec in FEATURE_CATALOG if spec.key not in existing]
    if not missing:
        return
    parents = [s for s in missing if s.parent_key is None]
    children = [s for s in missing if s.parent_key is not None]
    for spec in (*parents, *children):
        conn.execute(
            """
            insert into feature_flag (
              feature_key, parent_key, category, display_name, description,
              default_enabled, owners, approval_policy
            )
            values (%s, %s, %s, %s, %s, true, %s::jsonb, %s::jsonb)
            on conflict (feature_key) do nothing
            """,
            (
                spec.key,
                spec.parent_key,
                spec.category,
                spec.display_name,
                spec.description,
                json.dumps(list(spec.default_owners)),
                json.dumps(DEFAULT_APPROVAL_POLICY),
            ),
        )


def get_feature_settings(conn) -> dict[str, Any]:
    row = conn.execute("select * from feature_flag_settings where only_row = true").fetchone()
    if row:
        return row
    return {"only_row": True, "private_room_policy": "acting_user", "updated_by": "system", "updated_at": None}


def _principal_context(conn, principal_id: str) -> tuple[set[str], set[str]]:
    """Return ``(groups, division_ids)`` for ``principal_id``."""
    groups = {
        r["group_id"]
        for r in conn.execute("select group_id from principal_group where principal_id = %s", (principal_id,)).fetchall()
    }
    divisions: set[str] = set()
    if groups:
        for d in conn.execute("select division_id, group_ids from division").fetchall():
            if set(d["group_ids"] or []) & groups:
                divisions.add(d["division_id"])
    return groups, divisions


def _eval_single_flag_for_actor(
    flag: dict[str, Any],
    rules: list[dict[str, Any]],
    *,
    principal_id: str,
    groups: set[str],
    divisions: set[str],
    space_id: str | None = None,
    space_division_id: str | None = None,
) -> bool:
    if flag.get("kill_switched"):
        return False

    best_rank = -1
    best_effects: list[str] = []

    eff_divisions = {space_division_id} if space_division_id else divisions
    for r in rules:
        sk = r["scope_kind"]
        sid = r["scope_id"]
        matched = (
            (sk == "global" and sid == "*")
            or (sk == "division" and sid in eff_divisions)
            or (sk == "group" and sid in groups)
            or (sk == "space" and space_id is not None and sid == space_id)
            or (sk == "user" and sid == principal_id)
        )
        if not matched:
            continue
        rank = SCOPE_RANK.get(sk, -1)
        if rank > best_rank:
            best_rank = rank
            best_effects = [r["effect"]]
        elif rank == best_rank:
            best_effects.append(r["effect"])

    if best_rank >= 0:
        return "deny" not in best_effects and "allow" in best_effects

    return bool(flag.get("default_enabled", True))


def _apply_parent_cascade(flags_by_key: dict[str, dict[str, Any]], raw: dict[str, bool]) -> dict[str, bool]:
    out = dict(raw)
    for key, flag in flags_by_key.items():
        cur_parent = flag.get("parent_key")
        while cur_parent:
            if not out.get(cur_parent, True):
                out[key] = False
                break
            parent_row = flags_by_key.get(cur_parent)
            cur_parent = parent_row.get("parent_key") if parent_row else None
    return out


def evaluate_features(
    conn,
    principal_id: str,
    *,
    space_id: str | None = None,
) -> dict[str, bool]:
    """Resolve the effective boolean flag map for ``principal_id`` (optionally scoped to ``space_id``).

    Pure read-only query path; fast-paths when all flags are default-ON with no active rules or kills.
    """
    flags = conn.execute(
        "select feature_key, parent_key, default_enabled, kill_switched, private_room_policy from feature_flag"
    ).fetchall()
    if not flags:
        return {spec.key: True for spec in FEATURE_CATALOG}
    flags_by_key = {f["feature_key"]: f for f in flags}

    active_rules = conn.execute(
        """
        select feature_key, scope_kind, scope_id, effect
        from feature_flag_rule
        where expires_at is null or expires_at > now()
        """
    ).fetchall()

    # Fast path: when every flag is default_enabled=True, none are kill_switched, and no overrides exist,
    # skip principal_group / division / member intersection queries altogether.
    if not active_rules and all(f["default_enabled"] and not f["kill_switched"] for f in flags):
        return {f["feature_key"]: True for f in flags}

    settings = get_feature_settings(conn)
    rules_by_key: dict[str, list[dict[str, Any]]] = {}
    for r in active_rules:
        rules_by_key.setdefault(r["feature_key"], []).append(r)

    space = (
        conn.execute("select space_id, kind, division_id from space where space_id = %s", (space_id,)).fetchone()
        if space_id
        else None
    )
    space_div = space.get("division_id") if (space and space.get("kind") == "division") else None

    groups, divisions = _principal_context(conn, principal_id)
    acting_raw = {
        key: _eval_single_flag_for_actor(
            flag,
            rules_by_key.get(key, ()),
            principal_id=principal_id,
            groups=groups,
            divisions=divisions,
            space_id=space["space_id"] if space else None,
            space_division_id=space_div,
        )
        for key, flag in flags_by_key.items()
    }
    acting_resolved = _apply_parent_cascade(flags_by_key, acting_raw)

    if not space or space.get("kind") != "private":
        return acting_resolved

    firm_policy = settings.get("private_room_policy") or "acting_user"
    intersection_keys = [
        key
        for key, flag in flags_by_key.items()
        if (flag.get("private_room_policy") or firm_policy) == "intersection"
        and acting_resolved.get(key, False)
    ]
    if not intersection_keys:
        return acting_resolved

    member_rows = conn.execute(
        """
        select sm.principal_id
        from space_member sm
        join principal p on p.principal_id = sm.principal_id
        where sm.space_id = %s and p.active and not p.is_service and sm.principal_id <> %s
        """,
        (space["space_id"], principal_id),
    ).fetchall()
    if not member_rows:
        return acting_resolved

    result = dict(acting_resolved)
    for m in member_rows:
        mid = m["principal_id"]
        m_groups, m_divs = _principal_context(conn, mid)
        m_raw = {
            key: _eval_single_flag_for_actor(
                flag,
                rules_by_key.get(key, ()),
                principal_id=mid,
                groups=m_groups,
                divisions=m_divs,
                space_id=space["space_id"],
            )
            for key, flag in flags_by_key.items()
        }
        m_resolved = _apply_parent_cascade(flags_by_key, m_raw)
        for key in intersection_keys:
            if not m_resolved.get(key, False):
                result[key] = False
    return _apply_parent_cascade(flags_by_key, result)


def is_feature_enabled(
    conn,
    feature_key: str,
    principal_id: str,
    *,
    space_id: str | None = None,
) -> bool:
    eff = evaluate_features(conn, principal_id, space_id=space_id)
    return bool(eff.get(feature_key, True))


def is_firm_feature_enabled(conn, feature_key: str) -> bool:
    """Fast firm-wide check for background workers/schedulers (respects kill switch, parent cascade, global rules)."""
    rows = conn.execute(
        "select feature_key, parent_key, default_enabled, kill_switched from feature_flag"
    ).fetchall()
    if not rows:
        return True
    by_key = {r["feature_key"]: r for r in rows}
    cur: str | None = feature_key
    while cur:
        row = by_key.get(cur)
        if not row:
            break
        if row["kill_switched"]:
            return False
        g_rule = conn.execute(
            """
            select effect from feature_flag_rule
            where feature_key = %s and scope_kind = 'global' and scope_id = '*'
              and (expires_at is null or expires_at > now())
            limit 1
            """,
            (cur,),
        ).fetchone()
        if g_rule:
            if g_rule["effect"] == "deny":
                return False
        elif not row["default_enabled"]:
            # If globally default-off, still allow background runner only if at least one active scoped allow exists.
            has_allow = conn.execute(
                """
                select 1 from feature_flag_rule
                where feature_key = %s and effect = 'allow' and (expires_at is null or expires_at > now())
                limit 1
                """,
                (cur,),
            ).fetchone()
            if not has_allow:
                return False
        cur = row.get("parent_key")
    return True


def globally_disabled_feature_tools(conn) -> list[str]:
    """Tool patterns disabled firm-wide (kill-switched or default_enabled=false with no allow overrides)."""
    flags = {f["feature_key"]: f for f in conn.execute("select * from feature_flag").fetchall()}
    if not flags:
        return []
    allow_rules = {
        r["feature_key"]
        for r in conn.execute(
            """
            select distinct feature_key
            from feature_flag_rule
            where effect = 'allow' and (expires_at is null or expires_at > now())
            """
        ).fetchall()
    }
    global_denies = {
        r["feature_key"]
        for r in conn.execute(
            """
            select distinct feature_key
            from feature_flag_rule
            where scope_kind = 'global' and scope_id = '*' and effect = 'deny'
              and (expires_at is null or expires_at > now())
            """
        ).fetchall()
    }
    patterns: set[str] = set()
    for spec in FEATURE_CATALOG:
        if not spec.tool_patterns:
            continue
        f = flags.get(spec.key)
        p = flags.get(spec.parent_key) if spec.parent_key else None
        killed = bool((f and f.get("kill_switched")) or (p and p.get("kill_switched")))
        off_everywhere = (
            bool(f and (not f.get("default_enabled", True) or spec.key in global_denies) and spec.key not in allow_rules)
            or bool(
                p
                and (not p.get("default_enabled", True) or spec.parent_key in global_denies)
                and spec.parent_key not in allow_rules
            )
        )
        if killed or off_everywhere:
            patterns.update(spec.tool_patterns)
    return sorted(patterns)


def disabled_tools_for_task(conn, task: dict[str, Any], space: dict[str, Any] | None) -> list[str]:
    """Tool patterns blocked for ``task`` because their owning feature flag is disabled for this requester/space."""
    requester = task.get("requested_by") or ""
    space_id = space.get("space_id") if space else task.get("space_id")
    eff = evaluate_features(conn, requester, space_id=space_id)
    disabled: list[str] = []
    for spec in FEATURE_CATALOG:
        if spec.tool_patterns and not eff.get(spec.key, True):
            disabled.extend(spec.tool_patterns)
    return disabled


# ---------------------------------------------------------------- ownership & stage authz


def _normalize_target(raw: dict[str, Any], *, allow_owner: bool = False) -> dict[str, str]:
    kind = str(raw.get("kind") or "").strip().lower()
    allowed = VALID_STAGE_KINDS if allow_owner else VALID_OWNER_KINDS
    if kind not in allowed:
        raise ValueError(f"invalid target kind {kind!r} (expected one of {', '.join(allowed)})")
    tid = str(raw.get("id") or "").strip()
    label = str(raw.get("label") or "").strip()[:80]
    if kind != "owner" and not tid:
        raise ValueError(f"target of kind {kind!r} requires a non-empty id")
    if kind == "permission" and tid not in PERMISSION_BY_ID:
        raise ValueError(f"unknown permission {tid!r}")
    out: dict[str, str] = {"kind": kind}
    if tid:
        out["id"] = tid
    if label:
        out["label"] = label
    return out


def validate_owners(conn, owners: list[dict[str, Any]]) -> list[dict[str, str]]:
    if not owners or len(owners) > 20:
        raise ValueError("owners must contain between 1 and 20 entries")
    out: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for item in owners:
        norm = _normalize_target(item, allow_owner=False)
        k, tid = norm["kind"], norm["id"]
        if k == "role":
            if not conn.execute("select 1 from access_role where role_id = %s", (tid,)).fetchone():
                raise ValueError(f"unknown role {tid!r}")
        elif k == "group":
            if not conn.execute("select 1 from acg_group where group_id = %s", (tid,)).fetchone():
                raise ValueError(f"unknown group {tid!r}")
        elif k == "user" and not conn.execute(
            "select 1 from principal where principal_id = %s and not is_service", (tid,)
        ).fetchone():
            raise ValueError(f"unknown user {tid!r}")
        key = (k, tid)
        if key not in seen:
            seen.add(key)
            out.append(norm)
    return out


def validate_approval_policy(conn, policy: dict[str, Any]) -> dict[str, Any]:
    raw_stages = policy.get("enable_stages")
    if raw_stages is None:
        raw_stages = DEFAULT_APPROVAL_POLICY["enable_stages"]
    if not isinstance(raw_stages, list) or len(raw_stages) > 4:
        raise ValueError("enable_stages must be a list of 0 to 4 stages")
    stages: list[dict[str, str]] = []
    for item in raw_stages:
        if not isinstance(item, dict):
            raise TypeError("each stage must be an object")
        norm = _normalize_target(item, allow_owner=True)
        if norm["kind"] == "role":
            if not conn.execute("select 1 from access_role where role_id = %s", (norm["id"],)).fetchone():
                raise ValueError(f"unknown stage role {norm['id']!r}")
        elif norm["kind"] == "group":
            if not conn.execute("select 1 from acg_group where group_id = %s", (norm["id"],)).fetchone():
                raise ValueError(f"unknown stage group {norm['id']!r}")
        elif norm["kind"] == "user" and not conn.execute(
            "select 1 from principal where principal_id = %s and not is_service", (norm["id"],)
        ).fetchone():
            raise ValueError(f"unknown stage user {norm['id']!r}")
        stages.append(norm)
    reminder_hours = int(policy.get("reminder_hours", 24))
    ttl_hours = int(policy.get("ttl_hours", 168))
    if not (1 <= reminder_hours <= 720):
        raise ValueError("reminder_hours must be between 1 and 720")
    if not (1 <= ttl_hours <= 2160):
        raise ValueError("ttl_hours must be between 1 and 2160")
    return {
        "enable_stages": stages,
        "disable_requires_approval": bool(policy.get("disable_requires_approval", False)),
        "allow_owner_self_approve": bool(policy.get("allow_owner_self_approve", True)),
        "reminder_hours": reminder_hours,
        "ttl_hours": ttl_hours,
    }


def principal_matches_target(conn, principal_id: str, target: dict[str, Any], owners: list[dict[str, Any]]) -> bool:
    kind = target.get("kind")
    tid = str(target.get("id") or "")
    if kind == "owner":
        return any(principal_matches_target(conn, principal_id, o, owners) for o in owners)
    if kind == "user":
        return principal_id == tid
    if kind == "group":
        return (
            conn.execute(
                "select 1 from principal_group where principal_id = %s and group_id = %s",
                (principal_id, tid),
            ).fetchone()
            is not None
        )
    if kind == "permission":
        if tid not in PERMISSION_BY_ID:
            return False
        return can(conn, principal_id, tid)
    if kind == "role":
        return (
            conn.execute(
                "select 1 from principal_permission where principal_id = %s and role_id = %s limit 1",
                (principal_id, tid),
            ).fetchone()
            is not None
        )
    return False


def is_feature_owner(conn, principal_id: str, flag: dict[str, Any]) -> bool:
    owners = flag.get("owners") or []
    return any(principal_matches_target(conn, principal_id, o, owners) for o in owners)


def resolve_target_principals(conn, target: dict[str, Any], owners: list[dict[str, Any]]) -> list[str]:
    """Return active non-service principal_ids matching a stage target (for notifications)."""
    kind = target.get("kind")
    tid = str(target.get("id") or "")
    if kind == "owner":
        found: set[str] = set()
        for o in owners:
            found.update(resolve_target_principals(conn, o, owners))
        return sorted(found)
    if kind == "user":
        row = conn.execute(
            "select principal_id from principal where principal_id = %s and active and not is_service",
            (tid,),
        ).fetchone()
        return [row["principal_id"]] if row else []
    if kind == "group":
        rows = conn.execute(
            """
            select pg.principal_id from principal_group pg
            join principal p on p.principal_id = pg.principal_id
            where pg.group_id = %s and p.active and not p.is_service
            """,
            (tid,),
        ).fetchall()
        return sorted({r["principal_id"] for r in rows})
    if kind == "permission":
        rows = conn.execute(
            "select distinct principal_id from principal_permission where permission = %s and scope_id = '*'",
            (tid,),
        ).fetchall()
        return sorted({r["principal_id"] for r in rows})
    if kind == "role":
        rows = conn.execute(
            "select distinct principal_id from principal_permission where role_id = %s",
            (tid,),
        ).fetchall()
        return sorted({r["principal_id"] for r in rows})
    return []


def can_decide_feature_stage(
    conn,
    req_row: dict[str, Any],
    flag: dict[str, Any],
    principal_id: str,
) -> tuple[bool, str | None]:
    person = conn.execute(
        "select active, is_service from principal where principal_id = %s",
        (principal_id,),
    ).fetchone()
    if not person or not person.get("active", True) or person.get("is_service"):
        return False, "account is inactive"
    if req_row.get("status") != "pending":
        return False, f"request is already {req_row.get('status')}"
    stages = req_row.get("stages") or []
    idx = int(req_row.get("current_stage") or 0)
    if idx >= len(stages):
        return False, "request has no pending stage"

    stage = stages[idx]
    policy = flag.get("approval_policy") or DEFAULT_APPROVAL_POLICY
    allow_self = bool(policy.get("allow_owner_self_approve", True))

    prior_deciders = {s.get("decided_by") for s in stages[:idx] if s.get("decided_by")}
    if principal_id in prior_deciders:
        return False, "separation of duties: you already decided an earlier stage"
    if principal_id == req_row.get("requested_by") and not (
        allow_self and idx == 0 and len(stages) == 1 and stage.get("kind") == "owner"
    ):
        return False, "separation of duties: requester cannot approve their own feature change"

    owners = flag.get("owners") or []
    if not principal_matches_target(conn, principal_id, stage, owners):
        label = stage.get("label") or stage.get("id") or stage.get("kind") or "approver"
        return False, f"stage requires {label} authority"
    return True, None


def publish_features_changed(conn) -> None:
    """Broadcast a lightweight flag-change signal to every connected browser tab across all replicas."""
    hub.publish_space_event(GLOBAL_FEATURES_CHANNEL, "features", conn=conn)


def _serialize_rule_snapshot(rule: dict[str, Any] | None) -> dict[str, Any] | None:
    if not rule:
        return None
    exp = rule.get("expires_at")
    return {
        "scope_kind": rule["scope_kind"],
        "scope_id": rule["scope_id"],
        "effect": rule["effect"],
        "expires_at": exp.isoformat() if hasattr(exp, "isoformat") else exp,
        "request_id": rule.get("request_id"),
        "created_by": rule.get("created_by") or "system",
    }


def apply_feature_change_in_tx(conn, req_row: dict[str, Any], *, actor: str = "system") -> dict[str, Any]:
    """Atomically apply a feature change request's ``desired_state``, snapshotting ``prior_state`` for safe revert.

    Security invariants:
    - H2/H3: Captures exact pre-change state + resulting ``applied_flag_version`` so auto-revert restores exactly what
      existed beforehand and never clobbers a subsequent manual decision.
    - H4: ``enable`` and ``set_rule`` NEVER clear ``kill_switched``; only an explicit ``lift_kill`` request clears it,
      and a newer emergency kill (``killed_at > request.created_at``) blocks lifting until a fresh request is approved.
    - M8: ``lift_kill`` ONLY clears ``kill_switched``/``kill_reason``/``killed_by``/``killed_at`` without mutating
      ``default_enabled`` or scoped rules.
    """
    fkey = req_row["feature_key"]
    action = req_row["action"]
    desired = dict(req_row.get("desired_state") or {})
    expires_at = req_row.get("expires_at")

    flag = conn.execute("select * from feature_flag where feature_key = %s for update", (fkey,)).fetchone()
    if not flag:
        raise ValueError(f"unknown feature {fkey!r}")

    prior_state: dict[str, Any] = {}
    new_version = int(flag["version"])

    if action == "lift_kill":
        if (
            flag.get("kill_switched")
            and flag.get("killed_at")
            and req_row.get("created_at")
            and flag["killed_at"] > req_row["created_at"]
        ):
            raise ValueError("a newer emergency kill switch was activated after this request was created")
        prior_state = {
            "kill_switched": bool(flag["kill_switched"]),
            "kill_reason": flag.get("kill_reason") or "",
        }
        res = conn.execute(
            """
            update feature_flag
            set kill_switched = false,
                kill_reason = '',
                killed_by = null,
                killed_at = null,
                version = version + 1,
                updated_by = %s,
                updated_at = now()
            where feature_key = %s
            returning version
            """,
            (actor, fkey),
        ).fetchone()
        new_version = int(res["version"])
    elif action == "enable":
        prev_global = conn.execute(
            "select * from feature_flag_rule where feature_key = %s and scope_kind = 'global' and scope_id = '*'",
            (fkey,),
        ).fetchone()
        prior_state = {
            "default_enabled": bool(flag["default_enabled"]),
            "global_rule": _serialize_rule_snapshot(prev_global),
        }
        # Never clear an active emergency kill switch via plain `enable` (H4).
        res = conn.execute(
            """
            update feature_flag
            set default_enabled = true,
                version = version + 1,
                updated_by = %s,
                updated_at = now()
            where feature_key = %s
            returning version
            """,
            (actor, fkey),
        ).fetchone()
        new_version = int(res["version"])
        conn.execute(
            "delete from feature_flag_rule where feature_key = %s and scope_kind = 'global' and scope_id = '*' and effect = 'deny'",
            (fkey,),
        )
    elif action == "disable":
        prev_global = conn.execute(
            "select * from feature_flag_rule where feature_key = %s and scope_kind = 'global' and scope_id = '*'",
            (fkey,),
        ).fetchone()
        prior_state = {
            "default_enabled": bool(flag["default_enabled"]),
            "global_rule": _serialize_rule_snapshot(prev_global),
        }
        res = conn.execute(
            """
            update feature_flag
            set default_enabled = false,
                version = version + 1,
                updated_by = %s,
                updated_at = now()
            where feature_key = %s
            returning version
            """,
            (actor, fkey),
        ).fetchone()
        new_version = int(res["version"])
        conn.execute(
            "delete from feature_flag_rule where feature_key = %s and scope_kind = 'global' and scope_id = '*' and effect = 'allow'",
            (fkey,),
        )
    elif action == "set_rule":
        scope_kind = str(desired.get("scope_kind") or "global")
        scope_id = str(desired.get("scope_id") or "*")
        effect = str(desired.get("effect") or "allow")
        prev_rule = conn.execute(
            "select * from feature_flag_rule where feature_key = %s and scope_kind = %s and scope_id = %s",
            (fkey, scope_kind, scope_id),
        ).fetchone()
        prior_state = {"rule": _serialize_rule_snapshot(prev_rule)}
        conn.execute(
            """
            insert into feature_flag_rule (rule_id, feature_key, scope_kind, scope_id, effect, expires_at, request_id, created_by)
            values (%s, %s, %s, %s, %s, %s, %s, %s)
            on conflict (feature_key, scope_kind, scope_id) do update
              set effect = excluded.effect,
                  expires_at = excluded.expires_at,
                  request_id = excluded.request_id,
                  created_by = excluded.created_by,
                  updated_at = now()
            """,
            (new_id("ffr"), fkey, scope_kind, scope_id, effect, expires_at, req_row["request_id"], actor),
        )
        res = conn.execute(
            "update feature_flag set version = version + 1, updated_by = %s, updated_at = now() where feature_key = %s returning version",
            (actor, fkey),
        ).fetchone()
        new_version = int(res["version"])
    elif action == "remove_rule":
        scope_kind = str(desired.get("scope_kind") or "")
        scope_id = str(desired.get("scope_id") or "")
        prev_rule = conn.execute(
            "select * from feature_flag_rule where feature_key = %s and scope_kind = %s and scope_id = %s",
            (fkey, scope_kind, scope_id),
        ).fetchone()
        prior_state = {"rule": _serialize_rule_snapshot(prev_rule)}
        conn.execute(
            "delete from feature_flag_rule where feature_key = %s and scope_kind = %s and scope_id = %s",
            (fkey, scope_kind, scope_id),
        )
        res = conn.execute(
            "update feature_flag set version = version + 1, updated_by = %s, updated_at = now() where feature_key = %s returning version",
            (actor, fkey),
        ).fetchone()
        new_version = int(res["version"])

    updated = conn.execute(
        """
        update feature_change_request
        set status = 'applied',
            prior_state = %s::jsonb,
            applied_flag_version = %s,
            applied_at = now(),
            updated_at = now()
        where request_id = %s
        returning *
        """,
        (json.dumps(prior_state), new_version, req_row["request_id"]),
    ).fetchone()
    publish_features_changed(conn)
    return updated


def _restore_rule_in_tx(conn, fkey: str, rule_snap: dict[str, Any] | None) -> None:
    if not rule_snap:
        return
    exp_raw = rule_snap.get("expires_at")
    exp_dt = datetime.fromisoformat(exp_raw) if isinstance(exp_raw, str) and exp_raw else None
    if exp_dt is not None and exp_dt <= datetime.now(UTC):
        return  # Prior temporary rule had already expired on its own.
    conn.execute(
        """
        insert into feature_flag_rule (rule_id, feature_key, scope_kind, scope_id, effect, expires_at, request_id, created_by)
        values (%s, %s, %s, %s, %s, %s, %s, %s)
        on conflict (feature_key, scope_kind, scope_id) do update
          set effect = excluded.effect,
              expires_at = excluded.expires_at,
              request_id = excluded.request_id,
              created_by = excluded.created_by,
              updated_at = now()
        """,
        (
            new_id("ffr"),
            fkey,
            rule_snap["scope_kind"],
            rule_snap["scope_id"],
            rule_snap["effect"],
            exp_dt,
            rule_snap.get("request_id"),
            rule_snap.get("created_by") or "system",
        ),
    )


def revert_feature_change_in_tx(conn, req_row: dict[str, Any]) -> dict[str, Any]:
    """Safely revert a time-boxed feature change using its recorded ``prior_state`` snapshot.

    - Skips mutation if the feature's ``version`` advanced since apply (never overwrites newer decisions, H3).
    - Restores exact pre-change ``default_enabled`` / prior rule (never turns an already-disabled feature ON, H2).
    """
    fkey = req_row["feature_key"]
    action = req_row["action"]
    desired = dict(req_row.get("desired_state") or {})
    prior = req_row.get("prior_state")

    flag = conn.execute("select * from feature_flag where feature_key = %s for update", (fkey,)).fetchone()
    if not flag:
        return req_row

    applied_ver = req_row.get("applied_flag_version")
    if applied_ver is not None and int(flag["version"]) != int(applied_ver):
        # A newer manual/approved change superseded this time-boxed request; record as closed without clobbering it.
        return conn.execute(
            """
            update feature_change_request
            set reverted_at = now(),
                decision_reason = coalesce(decision_reason, 'Auto-revert skipped: feature was modified after apply'),
                updated_at = now()
            where request_id = %s
            returning *
            """,
            (req_row["request_id"],),
        ).fetchone()

    if action == "set_rule":
        scope_kind = str(desired.get("scope_kind") or "")
        scope_id = str(desired.get("scope_id") or "")
        conn.execute(
            "delete from feature_flag_rule where feature_key = %s and scope_kind = %s and scope_id = %s and request_id = %s",
            (fkey, scope_kind, scope_id, req_row["request_id"]),
        )
        if isinstance(prior, dict) and prior.get("rule"):
            _restore_rule_in_tx(conn, fkey, prior["rule"])
        conn.execute(
            "update feature_flag set version = version + 1, updated_by = 'system', updated_at = now() where feature_key = %s",
            (fkey,),
        )
    elif action == "remove_rule":
        if isinstance(prior, dict) and prior.get("rule"):
            _restore_rule_in_tx(conn, fkey, prior["rule"])
        conn.execute(
            "update feature_flag set version = version + 1, updated_by = 'system', updated_at = now() where feature_key = %s",
            (fkey,),
        )
    elif action in ("enable", "disable"):
        if isinstance(prior, dict) and "default_enabled" in prior:
            restore_enabled = bool(prior["default_enabled"])
            # Defense-in-depth (H2): a disable request that skipped enable approval can never restore to True if prior wasn't True.
            conn.execute(
                "update feature_flag set default_enabled = %s, version = version + 1, updated_by = 'system', updated_at = now() where feature_key = %s",
                (restore_enabled, fkey),
            )
            if prior.get("global_rule"):
                _restore_rule_in_tx(conn, fkey, prior["global_rule"])
    elif action == "lift_kill" and isinstance(prior, dict) and prior.get("kill_switched"):
        conn.execute(
            """
            update feature_flag
            set kill_switched = true, kill_reason = %s, killed_by = 'system', killed_at = now(),
                version = version + 1, updated_by = 'system', updated_at = now()
            where feature_key = %s
            """,
            (str(prior.get("kill_reason") or "Time-boxed kill lift expired"), fkey),
        )

    updated = conn.execute(
        """
        update feature_change_request
        set reverted_at = now(), updated_at = now()
        where request_id = %s
        returning *
        """,
        (req_row["request_id"],),
    ).fetchone()
    publish_features_changed(conn)
    return updated


def notify_feature_stage_in_tx(
    conn,
    req_row: dict[str, Any],
    flag: dict[str, Any],
    *,
    reminder: bool = False,
) -> list[str]:
    """Notify eligible approvers for the current pending stage of ``req_row``."""
    stages = req_row.get("stages") or []
    idx = int(req_row.get("current_stage") or 0)
    if req_row.get("status") != "pending" or idx >= len(stages):
        return []
    stage = stages[idx]
    candidates = resolve_target_principals(conn, stage, flag.get("owners") or [])
    eligible = [pid for pid in candidates if can_decide_feature_stage(conn, req_row, flag, pid)[0]]
    if not eligible:
        return []
    prefix = "Reminder: " if reminder else ""
    title = f"{prefix}Feature approval needed: {flag['display_name']}"
    body = f"{req_row['requested_by']} requested '{req_row['action']}' on {flag['display_name']}."
    if req_row.get("reason"):
        body += f" Reason: {req_row['reason']}"
    dedupe = (
        f"feat_req_rem:{req_row['request_id']}:s{idx}:{datetime.now(UTC).strftime('%Y%m%d%H')}"
        if reminder
        else f"feat_req:{req_row['request_id']}:s{idx}"
    )
    return notify(
        conn,
        eligible,
        kind="feature.approval_requested",
        severity="action",
        title=title,
        safe_title=title,
        body=body,
        link="/inbox",
        dedupe_key=dedupe,
        source={"feature_request_id": req_row["request_id"], "feature_key": flag["feature_key"], "stage": idx + 1},
    )


@periodic("feature-flags-sweep", seconds=15)
def sweep_feature_flags(conn) -> dict[str, int]:
    """Core backstop for scheduled rollouts, time-boxed auto-reverts, and expired rules/requests (M5)."""
    applied = 0
    reverted = 0
    expired = 0
    now = datetime.now(UTC)

    # 1. Apply any due scheduled requests (backstop if Temporal workflow wasn't started or lagged).
    due_sched = conn.execute(
        """
        select * from feature_change_request
        where status = 'scheduled' and scheduled_for is not null and scheduled_for <= now()
        for update skip locked
        """
    ).fetchall()
    for req in due_sched:
        try:
            stages = req.get("stages") or []
            actor = (stages[-1].get("decided_by") if stages else None) or req["requested_by"]
            apply_feature_change_in_tx(conn, req, actor=actor)
            applied += 1
        except ValueError as exc:
            conn.execute(
                "update feature_change_request set status = 'cancelled', decision_reason = %s, updated_at = now() where request_id = %s",
                (str(exc)[:500], req["request_id"]),
            )

    # 2. Revert any time-boxed applied requests whose expires_at elapsed.
    due_reverts = conn.execute(
        """
        select * from feature_change_request
        where status = 'applied' and expires_at is not null and expires_at <= now() and reverted_at is null
        for update skip locked
        """
    ).fetchall()
    for req in due_reverts:
        revert_feature_change_in_tx(conn, req)
        reverted += 1

    # 3. Expire overdue pending requests whose approval TTL elapsed.
    pending_rows = conn.execute(
        """
        select r.*, f.approval_policy
        from feature_change_request r
        join feature_flag f using (feature_key)
        where r.status = 'pending'
        for update of r skip locked
        """
    ).fetchall()
    for req in pending_rows:
        policy = req.get("approval_policy") or DEFAULT_APPROVAL_POLICY
        ttl_h = int(policy.get("ttl_hours") or 168)
        if req["created_at"] + timedelta(hours=ttl_h) <= now:
            conn.execute(
                """
                update feature_change_request
                set status = 'expired', decision_reason = 'Approval window expired', updated_at = now()
                where request_id = %s
                """,
                (req["request_id"],),
            )
            expired += 1

    # 4. Prune naturally expired rules and broadcast a live features event so browsers update promptly.
    pruned = conn.execute(
        "delete from feature_flag_rule where expires_at is not null and expires_at <= now() returning rule_id"
    ).fetchall()
    if pruned:
        publish_features_changed(conn)

    return {"applied": applied, "reverted": reverted, "expired": expired, "pruned_rules": len(pruned)}
