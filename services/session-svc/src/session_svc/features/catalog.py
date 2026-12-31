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

import logging
from dataclasses import dataclass
from typing import Any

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
