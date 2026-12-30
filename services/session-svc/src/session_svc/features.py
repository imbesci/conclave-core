"""Canonical feature flag catalog, scoped evaluation, configurable ownership, and approval stage logic.

Design invariants:
- A catalogued feature defaults to ON (``default_enabled = true``) on fresh or existing deployments, unless its spec says
  otherwise. Only ``verification.answers`` does.
- Emergency kill switches (``kill_switched = true``) override every allow rule immediately with no approval wait.
  Only an explicit ``lift_kill`` action clears ``kill_switched``, and never for a kill stamped after the request.
- Specificity order is ``global < division < group < space < user``; within the same tier, explicit ``deny`` wins.
- Private rooms honor either the acting user's flags or the strict intersection of all members in the room,
  configurable firm-wide (``platform_config.feature_private_room_policy``) and overridable per feature on ``feature_flag``.
- Time-boxed changes snapshot ``prior_state`` + ``applied_flag_version`` at apply time so auto-revert restores
  exactly what existed before and never clobbers a newer change or bypasses an enable approval chain.
"""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from conclave_service import new_id

from .jobs import periodic
from .live import hub
from .notify import notify
from .stage_approval import (
    can_decide_staged_request,
    validate_target_list,
)
from .stage_approval import (
    principal_matches_target as _stage_matches_target,
)
from .stage_approval import (
    resolve_target_principals as _stage_resolve_principals,
)
from .supervised import supervise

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
    default_enabled: bool = True


FEATURE_CATALOG: tuple[FeatureSpec, ...] = (
    # Workspaces & analytical suites
    FeatureSpec(
        "data_rooms",
        "workspaces",
        "Data rooms",
        "Extraction grids, bulk/ZIP uploads, question sets, split-screen cell review, and Excel export.",
        tool_patterns=("grids.*", "question_sets.*"),
    ),
    FeatureSpec(
        "calculators",
        "workspaces",
        "Calculators & scenario modeler",
        "Interactive scenario models, sensitivity tables, visual calculator builder, governed library, and agent calculator tools.",
        tool_patterns=("scenarios.*", "calculators.*"),
    ),
    FeatureSpec(
        "diagrams",
        "workspaces",
        "Collaborative diagrams",
        "Multiplayer Excalidraw whiteboards embedded in rooms or standalone, with cursors, templates, and AI revisions.",
        tool_patterns=("diagrams.*",),
    ),
    FeatureSpec(
        "memory",
        "workspaces",
        "Memory",
        "Governed Memories hub, pinned room context, autonomous extraction and graduation, peer sharing, publishing, and Pre-Flight Inspector.",
        tool_patterns=("memory.*",),
    ),
    FeatureSpec(
        "pages",
        "workspaces",
        "Pages",
        "Publish interactive web pages from a session and share them by link, with a second person approving wider access.",
        tool_patterns=("pages.*",),
    ),
    FeatureSpec(
        "pages.store",
        "workspaces",
        "Saving on pages",
        "Let pages keep what people do on them, such as ticked tasks, votes and sign-ups, shared by everybody who can open the page.",
        parent_key="pages",
        # No tool has this name. It tells the harness to leave out what `description_if` in the manifest says about saving.
        tool_patterns=("pages.store",),
    ),
    FeatureSpec(
        "pages.libraries",
        "workspaces",
        "Libraries on pages",
        "Let agents build pages with a fixed set of common libraries, such as three.js, PDF.js and D3, that Conclave comes with.",
        parent_key="pages",
        tool_patterns=("pages.libraries",),
    ),
    FeatureSpec(
        "board",
        "workspaces",
        "Board",
        "A home page for each person, made of widgets that read the firm's data with that person's own access.",
        tool_patterns=("widgets.*",),
    ),
    # Documents, sandbox & visuals
    FeatureSpec(
        "sandbox_python",
        "room_tools",
        "Sandboxed Python & shell workbench",
        "Run Python analysis scripts, shell commands, and persistent workbenches in isolated microVMs.",
        tool_patterns=("sandbox.python", "sandbox.exec", "sandbox.job_status"),
    ),
    FeatureSpec(
        "office_deliverables",
        "room_tools",
        "Office deliverables & brand kits",
        "Generate and revise Word, Excel, PowerPoint, and PDF deliverables with Corporate Brand Kits, Slide Packs, and Geometric QA (disable Sandboxed Python separately to block arbitrary Python file generation).",
        tool_patterns=(
            "sandbox.office_create",
            "sandbox.office_mutate",
            "sandbox.render_deliverable",
            "sandbox.office_inspect",
            "sandbox.office_preview_slides",
            "sandbox.office_export_html",
            "sandbox.office_slide_packs",
            "sandbox.office_slide_pack_inspect",
        ),
    ),
    FeatureSpec(
        "in_browser_editing",
        "room_tools",
        "In-browser document editing",
        "Live WASM editing for Word, Excel, and PowerPoint files plus the direct Markdown, HTML, CSV, JSON, and chart editor.",
    ),
    FeatureSpec(
        "document_review",
        "room_tools",
        "Document co-review & tracked changes",
        "Anchored co-review comments across PDFs, Office files, and text, Word tracked changes, AI Apply Comments, and Quick-Revise.",
        tool_patterns=("comments.*", "reviews.*"),
    ),
    FeatureSpec(
        "verification.answers",
        "room_tools",
        "Answer claim checks",
        "Check agents' answers claim by claim, on request or automatically, and mark in the text what could not be confirmed.",
        parent_key="verification",
        default_enabled=False,
    ),
    FeatureSpec(
        "ocr_scans",
        "room_tools",
        "Scanned document OCR",
        "On-box OCR extraction and bounding-box citation highlights for scanned PDFs.",
    ),
    FeatureSpec(
        "inline_visuals",
        "room_tools",
        "Inline visuals & interactive frames",
        "Render interactive inline charts, Mermaid diagrams, and sandboxed HTML/SVG previews.",
    ),
    # Automations & briefings
    FeatureSpec(
        "monitors",
        "automations",
        "Monitors & watchlists",
        "Continuous metric monitors, watchlists, threshold alerts, and background watcher runs.",
        tool_patterns=("monitors.*",),
    ),
    FeatureSpec(
        "workflows",
        "automations",
        "Autonomous workflows & event bus",
        "Cron and webhook-driven workflow agents, event sources, and workflow state.",
        tool_patterns=("workflows.*", "workflow_state.*", "events.*"),
    ),
    FeatureSpec(
        "playbooks",
        "automations",
        "Scheduled playbooks",
        "Recurring Temporal-scheduled desk playbooks with materiality diff alerts.",
        tool_patterns=("playbooks.*",),
    ),
    FeatureSpec(
        "skills",
        "automations",
        "Slash-command skills",
        "Reusable slash-command prompt templates with typed parameters and composer autocomplete.",
        tool_patterns=("skills.*",),
    ),
    FeatureSpec(
        "digest",
        "automations",
        "Daily digest & morning brief",
        "AI-curated daily digest feed and scheduled morning brief summaries.",
        tool_patterns=("digest.*", "conclave.morning_brief"),
    ),
    # AI & quality controls
    FeatureSpec(
        "parallel_subagents",
        "ai_controls",
        "Parallel subagents",
        "Allow lead agents to delegate work to parallel subagents with nested progress cards and Gantt swimlane views.",
        tool_patterns=("delegate",),
    ),
    FeatureSpec(
        "agent_questions",
        "ai_controls",
        "Interactive agent questions",
        "Allow agents to pause at key decisions, ask structured multi-type questions in the room, and resume with the answer.",
        tool_patterns=("questions.*",),
    ),
    FeatureSpec(
        "platform_tools",
        "ai_controls",
        "Agent platform actions",
        "Allow agents to search across a person's rooms, summarize what needs them, manage notifications, and create or copy items across rooms with confirmation.",
        tool_patterns=("conclave.*", "notifications.*"),
    ),
    FeatureSpec(
        "model_picker",
        "ai_controls",
        "Model & reasoning-effort picker",
        "Let users override the default model or reasoning effort per conversation or in personal preferences.",
    ),
    FeatureSpec(
        "verification",
        "ai_controls",
        "Automated verification & formula audits",
        "Claim-by-claim Proof Drawer checks, room verification policies, pre-send gates, workbook formula audits, and model quality telemetry.",
        tool_patterns=("verification.*",),
    ),
    # Sign-off, releases & integrations
    FeatureSpec(
        "desk_signoff",
        "integrations",
        "Desk approval sign-off",
        "Four-eyes desk approval stamps on agent answers and room artifacts.",
        tool_patterns=("signoff.*",),
    ),
    FeatureSpec(
        "redacted_releases",
        "integrations",
        "Controlled declassification",
        "Allow users to request redacted releases of restricted messages to wider rooms for Compliance approval.",
    ),
    FeatureSpec(
        "external_file_sources",
        "integrations",
        "External file sources",
        "Browse and import files from SharePoint, OneDrive, and mounted network folders.",
        tool_patterns=("file_sources.*",),
    ),
    FeatureSpec(
        "custom_connectors",
        "integrations",
        "Custom MCP connectors",
        "Configure and use external custom MCP servers and OBO OAuth integrations beyond built-in firm data stores.",
    ),
    FeatureSpec(
        "outbound_actions",
        "integrations",
        "Outbound agent actions",
        "Allow agents to trigger external write actions such as sending email via actions-mcp.",
        tool_patterns=("actions.*",),
    ),
    FeatureSpec(
        "microsoft_teams",
        "integrations",
        "Microsoft Teams integration",
        "Teams bot account linking, interactive Adaptive Card approvals, and room-to-Teams channel bridges.",
        tool_patterns=("actions.teams_send",),
    ),
    FeatureSpec(
        "external_notifications",
        "integrations",
        "External notification channels",
        "Deliver notifications outside the app over email, browser push, or Teams DMs.",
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
    """Idempotently ensure every catalogued feature exists in ``feature_flag`` (called when they are listed or changed)."""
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
            values (%s, %s, %s, %s, %s, %s, %s::jsonb, %s::jsonb)
            on conflict (feature_key) do nothing
            """,
            (
                spec.key,
                spec.parent_key,
                spec.category,
                spec.display_name,
                spec.description,
                spec.default_enabled,
                json.dumps(list(spec.default_owners)),
                json.dumps(DEFAULT_APPROVAL_POLICY),
            ),
        )


def get_feature_settings(conn, *, who: bool = False) -> dict[str, Any]:
    """The firm-wide feature settings, in the shape the API has always given them.

    There is one, the private-room policy, and it is a column of ``platform_config``: changing it writes the next
    version of the platform settings. ``who`` also finds out who gave it its present value and when, which is the
    first version since it last had another one.
    """
    row = conn.execute(
        "select version, feature_private_room_policy as policy from platform_config order by version desc limit 1"
    ).fetchone()
    out = {
        "only_row": True, "private_room_policy": row["policy"] if row else "acting_user",
        "updated_by": "system", "updated_at": None,
    }  # fmt: skip
    if row and who:
        since = conn.execute(
            """select p.changed_by, p.created_at from platform_config p
               where p.version > coalesce((select max(d.version) from platform_config d
                                           where d.feature_private_room_policy <> %s), 0)
               order by p.version limit 1""",
            (row["policy"],),
        ).fetchone()
        # A firm that never chose has what it started with, which nobody set.
        if since and since["changed_by"] != "system":
            out |= {"updated_by": since["changed_by"], "updated_at": since["created_at"]}
        elif since:
            out["updated_at"] = since["created_at"]
    return out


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

    Pure read-only query path; fast-paths when no rule is active, as the answer is then the same for everybody.
    """
    flags = conn.execute(
        "select feature_key, parent_key, default_enabled, kill_switched, private_room_policy from feature_flag"
    ).fetchall()
    if not flags:
        return {spec.key: spec.default_enabled for spec in FEATURE_CATALOG}
    flags_by_key = {f["feature_key"]: f for f in flags}

    active_rules = conn.execute(
        """
        select feature_key, scope_kind, scope_id, effect
        from feature_flag_rule
        where expires_at is null or expires_at > now()
        """
    ).fetchall()

    # Fast path: without overrides a flag depends on nobody's groups, divisions or rooms, so skip those queries.
    if not active_rules:
        firm = {f["feature_key"]: bool(f["default_enabled"] and not f["kill_switched"]) for f in flags}
        return _apply_parent_cascade(flags_by_key, firm)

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
    spec = CATALOG_BY_KEY.get(feature_key)
    return bool(eff.get(feature_key, spec.default_enabled if spec else True))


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
                has_allow = conn.execute(
                    """
                    select 1 from feature_flag_rule
                    where feature_key = %s and scope_kind <> 'global' and effect = 'allow'
                      and (expires_at is null or expires_at > now())
                    limit 1
                    """,
                    (cur,),
                ).fetchone()
                if not has_allow:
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
    def _is_globally_off(key: str) -> bool:
        f = flags.get(key)
        p = flags.get(f.get("parent_key")) if (f and f.get("parent_key")) else None
        killed = bool((f and f.get("kill_switched")) or (p and p.get("kill_switched")))
        off_everywhere = (
            bool(f and (not f.get("default_enabled", True) or key in global_denies) and key not in allow_rules)
            or bool(
                p
                and (not p.get("default_enabled", True) or f.get("parent_key") in global_denies)
                and f.get("parent_key") not in allow_rules
            )
        )
        return killed or off_everywhere

    patterns: set[str] = set()
    for spec in FEATURE_CATALOG:
        if not spec.tool_patterns:
            continue
        if _is_globally_off(spec.key):
            patterns.update(spec.tool_patterns)
    # When both Python execution and Office deliverables are globally disabled, disable the entire sandbox server.
    if _is_globally_off("sandbox_python") and _is_globally_off("office_deliverables"):
        patterns.add("sandbox.*")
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
    if not eff.get("sandbox_python", True) and not eff.get("office_deliverables", True):
        disabled.append("sandbox.*")
    return sorted(set(disabled))


# ---------------------------------------------------------------- ownership & stage authz


def validate_owners(conn, owners: list[dict[str, Any]]) -> list[dict[str, str]]:
    return validate_target_list(
        conn, owners, allowed_kinds=VALID_OWNER_KINDS, min_items=1, max_items=20, dedupe=True, list_name="owners"
    )


def validate_approval_policy(conn, policy: dict[str, Any]) -> dict[str, Any]:
    raw_stages = policy.get("enable_stages")
    if raw_stages is None:
        raw_stages = DEFAULT_APPROVAL_POLICY["enable_stages"]
    stages = validate_target_list(
        conn,
        raw_stages,
        allowed_kinds=VALID_STAGE_KINDS,
        min_items=0,
        max_items=4,
        id_optional_kinds=("owner",),
        entity_prefix="stage",
        list_name="enable_stages",
    )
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
    return _stage_matches_target(conn, principal_id, target, owners=owners)


def is_feature_owner(conn, principal_id: str, flag: dict[str, Any]) -> bool:
    owners = flag.get("owners") or []
    return any(principal_matches_target(conn, principal_id, o, owners) for o in owners)


def resolve_target_principals(conn, target: dict[str, Any], owners: list[dict[str, Any]]) -> list[str]:
    return _stage_resolve_principals(conn, target, owners=owners)


def can_decide_feature_stage(
    conn,
    req_row: dict[str, Any],
    flag: dict[str, Any],
    principal_id: str,
) -> tuple[bool, str | None]:
    policy = flag.get("approval_policy") or DEFAULT_APPROVAL_POLICY
    return can_decide_staged_request(
        conn,
        req_row,
        principal_id,
        allow_self_approve=bool(policy.get("allow_owner_self_approve", True)),
        self_approve_owner_only=True,
        owners=flag.get("owners") or [],
        self_deny_msg="separation of duties: requester cannot approve their own feature change",
    )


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


def _open_requests(conn) -> list[dict]:
    """Requests that still wait for a decision, for their start, or for the end of a time-boxed change."""
    return conn.execute(
        """select request_id as id, status || ':' || current_stage as rev from feature_change_request
           where status in ('pending', 'approved', 'scheduled')
              or (status = 'applied' and expires_at is not null and reverted_at is null)
           order by created_at"""
    ).fetchall()


supervise("feature", open=_open_requests)


@periodic("feature-rules-prune", seconds=15)
def prune_expired_rules(conn) -> int:
    """Remove rules that ran out and tell open browsers. The rules stopped counting at that moment already."""
    pruned = conn.execute(
        "delete from feature_flag_rule where expires_at is not null and expires_at <= now() returning rule_id"
    ).fetchall()
    if pruned:
        publish_features_changed(conn)
    return len(pruned)
