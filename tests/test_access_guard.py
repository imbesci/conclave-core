"""Structural guard ensuring every core viewer/room endpoint uses the shared viewer_access helper.

If someone adds a new FastAPI route that takes a viewer/actor parameter or exposes room content
without going through ``session_svc.viewer_access``, this test fails immediately and points to
the missing route.
"""

from __future__ import annotations

import ast
import inspect
import pathlib
from typing import Any

from fastapi.routing import APIRoute

SESSION_SVC_DIR = (
    pathlib.Path(__file__).resolve().parents[1] / "services" / "session-svc" / "src" / "session_svc"
)

VIEWER_ACCESS_PACKAGE = "access.viewer_access"

VIEWER_ACCESS_FUNCTIONS = frozenset(
    {
        "require_active_principal",
        "room_scope",
        "own_rooms_scope",
        "thread_root_visible",
        "hidden_thread_roots",
        "live_thread_visibility",
        "effective_thread_visibility",
        "visible_thread",
        "message_visible_in_scope",
        "visible_message",
        "visible_task",
        "visible_artifact_scope",
        "visible_artifact",
        "approval_has_compliance_stage",
        "compliance_may_see_space_item",
        "viewer_may_read_approval",
        "cancel_member_work_in_space",
        "approval_still_authorized_to_send",
    }
)

ROLE_CHECK_STRINGS = frozenset(
    {"is_compliance", "super_admin", "compliance_admin", "platform_admin", "division_admin"}
)
ROLE_CHECK_CALLS = frozenset({"can", "can_any", "require_permission", "permission_scopes", "permissions_of"})
CENTRAL_ROLE_HELPERS = frozenset(
    {
        ("access.viewer_access.approvals", "compliance_may_see_space_item"),
        ("access.viewer_access.approvals", "viewer_may_read_approval"),
        ("access.viewer_access.cancelling", "approval_still_authorized_to_send"),
        ("approvals.stages", "can_decide_approval_stage"),
        ("approvals.confirmations", "stage_key"),
        ("approvals.confirmations", "stage_spec"),
        ("features.validation", "can_decide_feature_stage"),
        ("calculators.library.promotion_stages", "can_decide_promotion_stage"),
        ("memory.change_stages", "can_decide_memory_change_stage"),
        ("pages.sharing", "can_decide_page_share"),
        ("widgets.sharing.rules", "can_decide_widget_share"),
        ("notifications.event_notices.settling", "deciders"),
        ("config.playbook_access", "can_view_playbook"),
    }
)

ROLE_CHECK_ALLOWLIST: dict[tuple[str, str], str] = {
    (
        "GET",
        "/v1/admin/runs",
    ): "runs.manage opens the list; prompts and room names in it only by viewer_access rules",
    ("POST", "/v1/admin/runs/{task_id}/stop"): "Ends a run and returns nothing of it; needs runs.manage",
    ("GET", "/v1/audit/entitlements"): "compliance audit stream (C1 allow-list redacted)",
    ("GET", "/v1/audit/events"): "compliance audit stream (C1 allow-list redacted)",
    ("GET", "/v1/audit/token-mints"): "compliance audit stream (C1 allow-list redacted)",
    ("GET", "/v1/wall-crossings"): "compliance wall-crossing governance queue",
    ("POST", "/v1/wall-crossings/{crossing_id}/decide"): "compliance wall-crossing decision",
    ("POST", "/v1/wall-crossings/{crossing_id}/revoke"): "compliance wall-crossing revocation",
    ("GET", "/v1/releases"): "compliance controlled-release queue",
    ("POST", "/v1/releases/{release_id}/decide"): "compliance controlled-release decision",
    (
        "GET",
        "/v1/features/effective",
    ): "effective feature flags return booleans only (checks approvals.compliance for redacted_releases pilot)",
    ("GET", "/v1/barriers/conflicts"): "compliance/platform barrier conflict list",
    ("POST", "/v1/barriers/conflicts"): "compliance barrier conflict upsert",
    ("DELETE", "/v1/barriers/conflicts"): "compliance barrier conflict delete",
    ("GET", "/v1/approval-policies"): "approval policy catalog filtered by role",
    ("GET", "/v1/approval-policies/roles"): "roles an approval rule can name, for people who may set rules",
    ("POST", "/v1/approval-policies"): "approval policy upsert by platform/compliance/division admin",
    ("PATCH", "/v1/approval-policies/{policy_id}"): "approval policy toggle by owner tier",
    ("DELETE", "/v1/approval-policies/{policy_id}"): "approval policy delete by owner tier",
    ("PUT", "/v1/approval-policies/{policy_id}/outside"): "outside-app decision toggle by policy owner",
    (
        "POST",
        "/v1/policies/simulate-approval",
    ): "policy simulation returns policy IDs/stages only (no room content)",
    ("GET", "/v1/send-checks/{kind}/{subject_id}"): "verification gate for approval/release deciders",
    ("POST", "/v1/send-checks/{kind}/{subject_id}/accept"): "claim acceptance for approval/release deciders",
    ("POST", "/v1/send-checks/{kind}/{subject_id}/retry"): "check retry for approval/release deciders",
    ("GET", "/v1/inbox"): "candidate narrowing before filtering every approval via can_decide_approval_stage",
    ("GET", "/v1/admin/division-spaces"): "division space admin directory (division spaces only)",
    ("GET", "/v1/divisions"): "division catalog filtered by role",
    ("POST", "/v1/divisions"): "division upsert by platform/compliance admin",
    (
        "GET",
        "/v1/divisions/{division_id}/choices",
    ): "groups and barriers to pick from for a division (divisions.* / spaces.manage)",
    ("GET", "/v1/group-names"): "group names for people who write approval rules",
    ("GET", "/v1/tool-catalog"): "tool names for admins who choose tools",
    ("GET", "/v1/tool-approvals"): "tool approval mode catalog (promote/unpromote) for policy/admin viewers",
    (
        "PUT",
        "/v1/tool-approvals/{tool}",
    ): "tool approval mode promote/unpromote restricted to policies.platform/policies.compliance",
    (
        "DELETE",
        "/v1/tool-approvals/{tool}",
    ): "tool approval mode reset restricted to policies.platform/policies.compliance",
    (
        "POST",
        "/v1/tool-approvals/batch",
    ): "batch tool approval mode update restricted to policies.platform/policies.compliance",
    ("GET", "/v1/tasks/{task_id}/workflows"): "agent task workflow listing via _can_view_workflow",
    (
        "GET",
        "/v1/tasks/{task_id}/workflows/{workflow_id}/runs",
    ): "agent task workflow run listing via _can_view_workflow",
    (
        "POST",
        "/v1/tasks/{task_id}/workflows/{workflow_id}/instantiate",
    ): "agent task personal workflow draft clone via _can_view_workflow",
    ("GET", "/v1/tasks/{task_id}/playbooks"): "agent task playbook listing via can_view_playbook",
    (
        "POST",
        "/v1/tasks/{task_id}/playbooks/{playbook_id}/diff",
    ): "agent task playbook diff via can_view_playbook",
    (
        "POST",
        "/v1/tasks/{task_id}/admin/simulate-approval",
    ): "RBAC-gated personal-session approval policy simulator",
    ("POST", "/v1/tasks/{task_id}/admin/spend-summary"): "RBAC-gated personal-session spend summary",
    (
        "GET",
        "/v1/tasks/{task_id}/admin/runs-list",
    ): "RBAC-gated personal-session runs list (viewer_access-filtered)",
    ("GET", "/v1/tasks/{task_id}/admin/model-quality"): "RBAC-gated personal-session model quality metrics",
    ("GET", "/v1/tasks/{task_id}/admin/features-status"): "RBAC-gated personal-session feature flags status",
    (
        "GET",
        "/v1/tasks/{task_id}/admin/connectors-status",
    ): "RBAC-gated personal-session connector health (no secrets)",
    (
        "POST",
        "/v1/tasks/{task_id}/compliance/audit-search",
    ): "RBAC-gated personal-session C1-redacted audit search",
    ("POST", "/v1/tasks/{task_id}/compliance/lineage"): "RBAC-gated personal-session data lineage trace",
    ("PATCH", "/v1/divisions/{division_id}"): "division settings update by admin",
    ("POST", "/v1/divisions/{division_id}/spaces"): "division space creation by admin",
    ("POST", "/v1/spaces/{space_id}/admission/preview"): "division admission preview by admin",
    ("PATCH", "/v1/spaces/{space_id}/admission"): "division admission update by admin",
    (
        "GET",
        "/v1/spaces/{space_id}/verification-setting",
    ): "room verification setting (checked after room_scope)",
    (
        "PUT",
        "/v1/spaces/{space_id}/verification-setting",
    ): "room verification setting update (checked after room_scope)",
    (
        "DELETE",
        "/v1/spaces/{space_id}/memories/{memory_id}",
    ): "division-admin unpin (strictly after room_scope)",
    (
        "GET",
        "/v1/memories",
    ): "memory governance hub listing enforces owner-only personal privacy, space membership, and scoped division memory.manage",
    (
        "POST",
        "/v1/memories",
    ): "create governed memory gated by owner/room_scope or scoped division memory.manage",
    (
        "GET",
        "/v1/memories/{memory_id}",
    ): "memory governance detail enforces owner/share/room/division visibility and scoped memory.manage",
    (
        "PATCH",
        "/v1/memories/{memory_id}",
    ): "memory governance edit restricted to owner, room author/moderator, or scoped memory.manage",
    (
        "DELETE",
        "/v1/memories/{memory_id}",
    ): "memory governance delete restricted to owner, room author/moderator, or scoped memory.manage",
    ("POST", "/v1/memories/{memory_id}/confirm"): "candidate memory graduation restricted to memory editor",
    ("POST", "/v1/memories/{memory_id}/undo"): "memory undo restricted to memory editor",
    (
        "POST",
        "/v1/memories/{memory_id}/publish",
    ): "governed memory publish/upgrade checks room_peer or division memory.manage",
    (
        "GET",
        "/v1/memory-change-requests",
    ): "memory change approval queue filtered by requester or staged can_decide_memory_change_stage",
    (
        "GET",
        "/v1/memory-change-requests/{request_id}",
    ): "memory change detail enforces requester or staged approver visibility",
    (
        "POST",
        "/v1/memory-change-requests/{request_id}/decide",
    ): "memory change decision enforces SoD and stage approver match",
    (
        "POST",
        "/v1/memory-change-requests/{request_id}/cancel",
    ): "memory change cancellation restricted to requester or division memory.manage",
    (
        "PATCH",
        "/v1/spaces/{space_id}/artifacts/{artifact_id}/comments/{comment_id}",
    ): "division-admin resolve (strictly after viewer_artifact)",
    ("GET", "/v1/playbooks"): "division playbook list via can_view_playbook",
    ("POST", "/v1/playbooks"): "division playbook creation by admin",
    ("GET", "/v1/playbooks/{playbook_id}"): "division playbook read via can_view_playbook",
    ("PATCH", "/v1/playbooks/{playbook_id}/schedule"): "division playbook schedule toggle by admin",
    (
        "GET",
        "/v1/workflows",
    ): "workflow agent catalog (user/space filtered by owner/member; division/template by role)",
    (
        "POST",
        "/v1/workflows",
    ): "workflow agent creation (user/space via room_scope; division/template by admin)",
    ("PATCH", "/v1/workflows/{workflow_id}"): "workflow agent update (owner or division/platform admin)",
    ("DELETE", "/v1/workflows/{workflow_id}"): "workflow agent delete (owner or division/platform admin)",
    (
        "POST",
        "/v1/workflows/{workflow_id}/instantiate",
    ): "workflow template instantiation (room_scope or division admin)",
    (
        "POST",
        "/v1/workflows/{workflow_id}/run",
    ): "workflow manual run (owner, member, or division/platform admin)",
    ("GET", "/v1/workflows/{workflow_id}/runs"): "workflow run history (filtered by _can_view_workflow)",
    (
        "GET",
        "/v1/workflows/{workflow_id}/state",
    ): "workflow state read (filtered by _can_view_workflow + viewer_permitted)",
    ("GET", "/v1/event-sources"): "event source catalog filtered by admin role",
    ("POST", "/v1/event-sources"): "event source upsert by platform/division admin",
    ("DELETE", "/v1/event-sources/{source_id}"): "event source delete by platform/division admin",
    (
        "PUT",
        "/v1/event-sources/{source_id}/secret",
    ): "event source webhook secret write by platform/division admin",
    (
        "DELETE",
        "/v1/event-sources/{source_id}/secret",
    ): "event source webhook secret delete by platform/division admin",
    (
        "GET",
        "/v1/bus-events",
    ): "bus event log filtered by membership, viewer_permitted, and platform/compliance admin role",
    ("GET", "/v1/skills"): "skill catalog (global/division admin; personal is owner-only)",
    ("POST", "/v1/skills"): "skill creation (global/division admin; personal is owner-only)",
    ("PATCH", "/v1/skills/{skill_id}"): "skill edit (global/division admin; personal is owner-only)",
    ("DELETE", "/v1/skills/{skill_id}"): "skill delete (global/division admin; personal is owner-only)",
    ("POST", "/v1/skills/{skill_id}/render"): "skill render (global/division; personal is owner-only)",
    (
        "GET",
        "/v1/slide-packs",
    ): "slide pack catalog filtered by barrier-valid division, group, space membership, and viewer_permitted",
    ("GET", "/v1/slide-packs/authorize"): "pre-upload authorization check for slide pack management",
    ("GET", "/v1/slide-packs/{pack_id}"): "slide pack detail enforcing scope visibility and viewer_permitted",
    ("POST", "/v1/slide-packs"): "slide pack creation gated by slide_packs.manage or room_scope membership",
    (
        "PATCH",
        "/v1/slide-packs/{pack_id}",
    ): "slide pack update gated by scoped slide_packs.manage or space membership",
    (
        "DELETE",
        "/v1/slide-packs/{pack_id}",
    ): "slide pack archive gated by scoped slide_packs.manage or space membership",
    ("GET", "/v1/channel-bindings"): "bridge management (member-only on private, False on personal)",
    ("POST", "/v1/channel-bindings"): "bridge creation (member-only on private, False on personal)",
    (
        "PATCH",
        "/v1/channel-bindings/{binding_id}",
    ): "bridge update (member-only on private, False on personal)",
    (
        "DELETE",
        "/v1/channel-bindings/{binding_id}",
    ): "bridge delete (member-only on private, False on personal)",
    ("POST", "/v1/channel-bindings/{binding_id}/confirm-link"): "bridge user-link self-confirmation",
    (
        "GET",
        "/v1/channel-bindings/{binding_id}/deliveries",
    ): "bridge delivery log (member-only on private, False on personal)",
    (
        "POST",
        "/v1/channel-bindings/{binding_id}/rotate-secret",
    ): "bridge secret rotation (member-only on private, False on personal)",
    (
        "POST",
        "/v1/bridges/{provider}/callback",
    ): "bridge signed callback (stricter SoD check for platform creator)",
    (
        "GET",
        "/v1/spaces/{space_id}/channel-bindings/{binding_id}",
    ): "internal service-auth Teams bridge egress verification via _check_bridge_egress",
    ("POST", "/v1/approvals"): "agent approval creation calling bridge egress check",
    ("POST", "/v1/approvals/{approval_id}/decide"): "approval decision calling bridge egress check",
    (
        "POST",
        "/v1/chat/{provider}/events",
    ): "chat adapter event calling bridge egress check & service-account guard",
    (
        "POST",
        "/v1/tasks/{task_id}/conclave/start-session",
    ): "same task creation, for the person a run works for",
    ("POST", "/v1/tasks"): "task creation enforcing service principals cannot hold is_compliance",
    ("POST", "/v1/tasks/check-tool-approval"): "agent tool gate calling policy eval & bridge egress check",
    ("POST", "/v1/tasks/{task_id}/deliver"): "agent task delivery calling bridge egress check",
    ("POST", "/v1/config/platform"): "platform config update by platform/compliance admin",
    ("GET", "/v1/config/provider-secrets"): "provider secrets metadata (platform_admin only)",
    ("PUT", "/v1/config/provider-secrets/{provider}"): "provider secret write (platform_admin only)",
    ("DELETE", "/v1/config/provider-secrets/{provider}"): "provider secret delete (platform_admin only)",
    ("POST", "/v1/connectors"): "connector registration (platform_admin only)",
    ("DELETE", "/v1/connectors/{server_id}"): "connector deletion (platform_admin only)",
    ("PUT", "/v1/connectors/{server_id}/secret"): "connector bearer secret write (platform_admin only)",
    ("DELETE", "/v1/connectors/{server_id}/secret"): "connector bearer secret delete (platform_admin only)",
    ("POST", "/v1/connectors/{server_id}/refresh"): "connector tool catalog refresh (platform_admin only)",
    ("GET", "/v1/model-quality"): "verification quality metrics (platform_admin only)",
    ("GET", "/v1/notification-channels"): "notification channel admin status",
    ("PATCH", "/v1/notification-channels/{channel}"): "notification channel config (platform_admin only)",
    ("GET", "/v1/access/roles"): "roles, their permissions and who holds them (roles.manage)",
    ("POST", "/v1/access/roles"): "make a role from permissions the maker holds",
    ("PUT", "/v1/access/roles/{role_id}"): "change a role whose permissions the editor holds",
    ("DELETE", "/v1/access/roles/{role_id}"): "delete a role whose permissions the editor holds",
    ("POST", "/v1/access/roles/{role_id}/members"): "give a role whose permissions the giver holds",
    ("DELETE", "/v1/access/roles/{role_id}/members"): "take back a role whose permissions the remover holds",
    (
        "GET",
        "/v1/features/catalog",
    ): "feature governance catalog scoped to governors, safety admins, and feature owners",
    ("PUT", "/v1/features/settings"): "firm-wide feature-flag settings update (features.govern)",
    (
        "PUT",
        "/v1/features/{feature_key}/governance",
    ): "feature ownership and approval-policy governance (features.govern / compliance)",
    (
        "POST",
        "/v1/features/{feature_key}/kill",
    ): "emergency feature kill-switch toggle (features.govern / safety.pause / owner)",
    ("GET", "/v1/feature-requests"): "feature-flag change-request queue filtered by viewer authority",
    ("GET", "/v1/feature-requests/count"): "actionable pending feature-request badge count for viewer",
    (
        "POST",
        "/v1/feature-requests",
    ): "feature-flag change request creation restricted to authorized governors/owners/division admins",
    (
        "POST",
        "/v1/feature-requests/{request_id}/decide",
    ): "feature-flag approval-stage decision with SoD check",
    (
        "POST",
        "/v1/feature-requests/{request_id}/cancel",
    ): "feature-flag change-request cancellation by requester or governor",
    (
        "POST",
        "/v1/feature-requests/{request_id}/notify",
    ): "Temporal worker approval reminder/escalation dispatch for eligible approvers",
    (
        "GET",
        "/v1/calculators",
    ): "calculator library listing enforces personal owner-only privacy and scoped division/global management",
    ("POST", "/v1/calculators"): "create personal calculator (returns own promotion metadata)",
    (
        "GET",
        "/v1/calculators/{calc_id}",
    ): "calculator library detail enforces personal owner-only privacy and scoped visibility",
    (
        "PATCH",
        "/v1/calculators/{calc_id}",
    ): "calculator library metadata edit restricted to owner or scoped manager",
    (
        "POST",
        "/v1/calculators/{calc_id}/versions",
    ): "calculator library new version restricted to owner or scoped manager",
    (
        "POST",
        "/v1/calculators/{calc_id}/promotions",
    ): "calculator promotion request creation with scope eligibility check",
    (
        "GET",
        "/v1/calculators/approval-policies",
    ): "calculator promotion approval-policy catalog (scoped to calculators.manage / compliance)",
    (
        "PUT",
        "/v1/calculators/approval-policies/{target_scope}",
    ): "calculator promotion approval-policy update (calculators.manage / compliance)",
    (
        "GET",
        "/v1/calculator-promotions",
    ): "calculator promotion approval queue filtered by viewer authority & SoD",
    (
        "GET",
        "/v1/calculator-promotions/{request_id}",
    ): "calculator promotion detail enforces requester/approver/scoped-governance visibility",
    (
        "POST",
        "/v1/calculator-promotions/{request_id}/cancel",
    ): "calculator promotion cancellation by requester or scoped manager",
    (
        "POST",
        "/v1/tasks/{task_id}/scenarios",
    ): "agent scenario creation checks library calculator division/scope eligibility via viewer_divisions",
    ("GET", "/v1/spaces/{space_id}"): "whether the person already in the room may close it",
    ("POST", "/v1/spaces/{space_id}/close"): "division rooms are closed by whoever manages them",
    ("POST", "/v1/spaces/{space_id}/reopen"): "division rooms are reopened by whoever manages them",
    ("GET", "/v1/closed-rooms"): "names and dates of closed rooms (rooms.hold)",
    ("PUT", "/v1/closed-rooms/keeping"): "how long closed rooms are kept (rooms.hold)",
    ("PUT", "/v1/closed-rooms/{space_id}/hold"): "legal hold (rooms.hold)",
    ("GET", "/v1/spend"): "cost totals in the divisions the viewer may see (spend.view)",
    ("PUT", "/v1/spend/caps"): "spending caps (spend.manage)",
    ("GET", "/v1/admin/file-sources"): "file source settings, never secrets (connectors.manage)",
    ("GET", "/v1/admin/file-sources/groups"): "group names to offer a source to (connectors.manage)",
    ("POST", "/v1/admin/file-sources"): "add a file source (connectors.manage)",
    ("PUT", "/v1/admin/file-sources/{source_id}"): "change a file source (connectors.manage)",
    ("DELETE", "/v1/admin/file-sources/{source_id}"): "remove a file source (connectors.manage)",
    ("POST", "/v1/roles"): "RBAC role grant (platform/compliance admin)",
    ("DELETE", "/v1/roles"): "RBAC role revoke (platform/compliance admin)",
    ("POST", "/v1/entitlements/reconcile"): "compliance entitlement reconciliation",
    ("POST", "/v1/auth/entra-sync"): "IdP JIT user/role sync",
    ("POST", "/v1/principals"): "service-authenticated principal seed/upsert",
    ("POST", "/v1/groups"): "group creation/DLP rule update (service or divisions.manage/compliance admin)",
    (
        "POST",
        "/v1/spaces",
    ): "room creation checks compliance permission before permitting multi-group admission outside creator groups",
    ("GET", "/v1/principals/{principal_id}"): "service-authenticated principal profile lookup",
    ("GET", "/scim/v2/Users"): "SCIM user list",
    ("POST", "/scim/v2/Users"): "SCIM user create",
    ("GET", "/scim/v2/Users/{principal_id}"): "SCIM user read",
    ("PATCH", "/scim/v2/Users/{principal_id}"): "SCIM user patch",
    ("PUT", "/scim/v2/Users/{principal_id}"): "SCIM user replace",
}

VIEWER_PARAM_NAMES = frozenset(
    {
        "viewer",
        "actor",
        "principal_id",
        "requested_by",
        "created_by",
        "author",
        "uploaded_by",
        "added_by",
        "decided_by",
        "approver",
        "reviewer",
        "sender",
        "confirmed_by",
        "saved_by",
    }
)

ROOM_CONTENT_PATH_MARKERS = (
    "/spaces",
    "/messages",
    "/artifacts",
    "/tasks",
    "/grids",
    "/monitors",
    "/scenarios",
    "/reviews",
    "/verification",
    "/signoff",
    "/memories",
    "/files",
    "/uploads",
    "/search",
    "/inbox",
    "/approvals",
    "/lineage",
    "/diffs",
    "/notifications",
    "/brief",
    "/question-sets",
    "/skills",
    "/playbooks",
    "/sandbox",
    "/threads",
    "/citations",
    "/channels",
    "/wall-crossings",
    "/audit",
)

EXEMPT_ROUTES: dict[tuple[str, str], str] = {
    ("DELETE", "/scim/v2/Users/{principal_id}"): "SCIM user deprovisioning",
    ("GET", "/scim/v2/Users/{principal_id}"): "SCIM user read",
    ("PATCH", "/scim/v2/Users/{principal_id}"): "SCIM user patch",
    ("PUT", "/scim/v2/Users/{principal_id}"): "SCIM user replace",
    ("POST", "/v1/auth/entra-sync"): "IdP JIT user sync",
    ("POST", "/v1/auth/entra-groups/lookup"): "L2 shared Entra group cache lookup (no room content)",
    (
        "POST",
        "/v1/auth/entra-groups/store",
    ): "L2 shared Entra group cache write / lease release (no room content)",
    ("GET", "/v1/auth/evictions/stream"): "cluster-wide auth cache eviction SSE stream for edge replicas",
    ("POST", "/v1/entitlements/events"): "IdP/HR entitlement event ingestion",
    ("POST", "/v1/principals"): "service-authenticated principal seed/upsert",
    ("POST", "/v1/groups"): "group creation/DLP rule update (service or divisions.manage/compliance admin)",
    (
        "POST",
        "/v1/spaces",
    ): "room creation checks compliance permission before permitting multi-group admission outside creator groups",
    ("GET", "/v1/principals/{principal_id}"): "service-authenticated principal profile lookup",
    ("GET", "/v1/roles/{principal_id}"): "service-authenticated role lookup",
    (
        "POST",
        "/v1/spaces/{space_id}/members",
    ): "member join validates candidate via expire_wall_crossings + _admit",
    ("DELETE", "/v1/spaces/{space_id}/members/{principal_id}"): "member removal mutation",
    ("POST", "/v1/wall-crossings"): "checks active and non-service on both principal_id and requested_by",
    (
        "GET",
        "/v1/approval-policies",
    ): "filtered admin policy list checks active inline and returns [] for inactive",
    ("GET", "/v1/divisions"): "filtered division list checks active inline and returns [] for inactive",
    ("GET", "/v1/playbooks"): "filtered via can_view_playbook (checks active + expire_wall_crossings)",
    (
        "GET",
        "/v1/playbooks/{playbook_id}",
    ): "filtered via can_view_playbook (checks active + expire_wall_crossings)",
    ("POST", "/v1/approvals"): "agent runtime approval request creation",
    ("GET", "/v1/approvals/{approval_id}/send-check"): "outbound relay send gate verification",
    ("POST", "/v1/approvals/{approval_id}/delivery"): "outbound relay reports an email that was not sent",
    ("POST", "/v1/artifacts"): "internal service artifact registration",
    ("POST", "/v1/audit/export"): "internal/compliance WORM bundle export trigger",
    ("GET", "/v1/audit/exports"): "internal/compliance WORM bundle listing",
    ("GET", "/v1/audit/verify"): "internal/compliance WORM chain verification",
    ("POST", "/v1/notifications/unsubscribe"): "signed HMAC unsubscribe token redemption",
    (
        "POST",
        "/v1/push-subscriptions/remove",
    ): "removes browser push subscription for principal+endpoint (safe on logout/deactivation)",
    ("POST", "/v1/playbooks/{playbook_id}/trigger"): "scheduler service playbook trigger",
    ("POST", "/v1/reviews/{review_id}/apply-text"): "edge worker callback applying stored review edits",
    ("POST", "/v1/sandbox-audit"): "sandbox runtime lifecycle audit (ids only; scope from the task row)",
    ("POST", "/v1/sandbox-scopes/check"): "sandbox runtime scope verification",
    (
        "GET",
        "/v1/scenarios/templates",
    ): "static built-in scenario templates (gated in edge by _require_active_user)",
    (
        "GET",
        "/v1/spaces/{space_id}/epochs/{epoch}",
    ): "internal epoch metadata lookup (expires wall-crossings)",
    (
        "GET",
        "/v1/spaces/{space_id}/channel-bindings/{binding_id}",
    ): "internal service-auth channel binding verification for outbound Teams relay",
    ("POST", "/v1/tasks/check-tool-approval"): "agent runtime tool-approval gate",
    ("POST", "/v1/tasks/{task_id}/artifacts"): "agent task artifact creation",
    (
        "POST",
        "/v1/tasks/{task_id}/reopen",
    ): "agents-worker-only: a lead gives a subagent that is done more to do",
    ("POST", "/v1/tasks/{task_id}/auto-title"): "agents-worker-only solo LLM personal session auto-title",
    ("GET", "/v1/tasks/{task_id}/artifacts/{artifact_id}"): "agent task artifact read",
    ("POST", "/v1/tasks/{task_id}/artifacts/{artifact_id}/revise"): "agent task artifact revision",
    (
        "POST",
        "/v1/tasks/{task_id}/conclave/find-work",
    ): "agent task search tool, for the person the run is for",
    ("POST", "/v1/tasks/{task_id}/conclave/needs-me"): "agent task inbox tool, for the person the run is for",
    (
        "POST",
        "/v1/tasks/{task_id}/conclave/start-session",
    ): "agent task tool, only for what that person has confirmed",
    (
        "POST",
        "/v1/tasks/{task_id}/conclave/copy-to-room",
    ): "agent task tool, only for what that person has confirmed",
    (
        "POST",
        "/v1/tasks/{task_id}/conclave/create-grid",
    ): "agent task tool, only for what that person has confirmed",
    (
        "POST",
        "/v1/tasks/{task_id}/conclave/post-to-room",
    ): "agent task tool, only for what that person has confirmed",
    ("POST", "/v1/tasks/{task_id}/grids/list"): "agent task grid list tool",
    ("POST", "/v1/tasks/{task_id}/grids/read"): "agent task grid read tool",
    ("GET", "/v1/tasks/{task_id}/history"): "agent task chat history read",
    ("GET", "/v1/tasks/{task_id}/label-set"): "agent task label-set read",
    ("GET", "/v1/tasks/{task_id}/memories"): "agent task pinned memories read",
    ("GET", "/v1/tasks/{task_id}/memories/{memory_id}"): "agent task single memory read",
    (
        "GET",
        "/v1/tasks/{task_id}/memories/extract-context",
    ): "agents-worker-only post-turn memory extraction transcript context",
    ("POST", "/v1/internal/memories/embeddings"): "internal worker memory embedding vector upsert",
    ("GET", "/v1/tasks/{task_id}/monitors"): "agent task monitor list",
    ("POST", "/v1/tasks/{task_id}/monitors"): "agent task monitor creation",
    ("POST", "/v1/tasks/{task_id}/monitors/{monitor_id}/pause"): "agent task monitor pause",
    ("POST", "/v1/tasks/{task_id}/reads"): "agent task read_log recording",
    ("POST", "/v1/tasks/{task_id}/result"): "agent background task result submission",
    ("GET", "/v1/tasks/{task_id}/room-files"): "agent task room-files listing",
    ("POST", "/v1/tasks/{task_id}/room-files/read"): "agent task room-files read",
    ("POST", "/v1/tasks/{task_id}/room-files/search"): "agent task room-files search",
    ("POST", "/v1/tasks/{task_id}/sandbox-scope"): "agent task sandbox scope mint",
    ("POST", "/v1/tasks/{task_id}/scenarios"): "agent task scenario creation",
    ("GET", "/v1/tasks/{task_id}/scenarios/{scenario_id}"): "agent task scenario read",
    ("POST", "/v1/tasks/{task_id}/scenarios/{scenario_id}/update"): "agent task scenario update",
    ("GET", "/v1/tasks/{task_id}/skills"): "agent task skills list",
    ("POST", "/v1/tasks/{task_id}/skills/load"): "agent task skill load",
    ("GET", "/v1/tasks/{task_id}/sources"): "agent task cited sources list",
    ("POST", "/v1/tasks/{task_id}/status"): "agent task status transition",
    ("POST", "/v1/tasks/at-work"): "agents ask which runs should have a workflow; returns ids only",
    ("POST", "/v1/tasks/lost"): "agents name runs whose workflow is gone; returns ids only",
    (
        "POST",
        "/v1/tasks/stopped",
    ): "agents ask which of the runs they name were stopped; returns ids and seconds only",
    (
        "GET",
        "/v1/tasks/{task_id}/workflow-state",
    ): "agent task persistent workflow state list (epoch-checked)",
    (
        "GET",
        "/v1/tasks/{task_id}/workflow-state/{state_key}",
    ): "agent task persistent workflow state read (epoch + read_log taint)",
    (
        "PUT",
        "/v1/tasks/{task_id}/workflow-state/{state_key}",
    ): "agent task persistent workflow state write (label-stamped)",
    (
        "DELETE",
        "/v1/tasks/{task_id}/workflow-state/{state_key}",
    ): "agent task persistent workflow state delete",
    ("POST", "/v1/tasks/{task_id}/digest"): "agent task daily digest item publish (label-stamped)",
    ("GET", "/v1/tasks/{task_id}/digest/feedback"): "agent task daily digest feedback read (epoch-checked)",
    (
        "GET",
        "/v1/internal/connector-user-secrets/{server_id}",
    ): "agents-worker-only per-user OAuth token fetch (task-owner + shared-room guarded)",
    ("POST", "/v1/wall-crossings/expire"): "manual/cron trigger for wall-crossing expiry job",
    (
        "GET",
        "/v1/agent-tools/manifest",
    ): "internal agent tool schema manifest (no human viewer or room content)",
}


def _collect_routes(obj: Any, prefix: str = "") -> list[tuple[str, APIRoute]]:
    out: list[tuple[str, APIRoute]] = []
    for r in getattr(obj, "routes", []):
        if isinstance(r, APIRoute):
            out.append((prefix + r.path, r))
        elif hasattr(r, "original_router"):
            sub_prefix = prefix + getattr(getattr(r, "include_context", None), "prefix", "")
            out.extend(_collect_routes(r.original_router, sub_prefix))
    return out


def _module_name(path: pathlib.Path) -> str:
    parts = path.relative_to(SESSION_SVC_DIR).with_suffix("").parts
    return ".".join(parts[:-1] if parts[-1] == "__init__" else parts)


def _is_viewer_access(mod: str) -> bool:
    return mod == VIEWER_ACCESS_PACKAGE or mod.startswith(f"{VIEWER_ACCESS_PACKAGE}.")


def _build_call_graph() -> tuple[dict[tuple[str, str], set[str]], dict[str, dict[str, tuple[str, str]]]]:
    func_calls: dict[tuple[str, str], set[str]] = {}
    mod_imports: dict[str, dict[str, tuple[str, str]]] = {}

    for py in sorted(SESSION_SVC_DIR.rglob("*.py")):
        tree = ast.parse(py.read_text(), filename=str(py))
        mod = _module_name(py)
        imp = mod_imports.setdefault(mod, {})
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom) and (node.module or "").startswith("session_svc."):
                tmod = node.module.removeprefix("session_svc.")
                for alias in node.names:
                    imp[alias.asname or alias.name] = (tmod, alias.name)

        class _Visitor(ast.NodeVisitor):
            def __init__(self, module_name: str) -> None:
                self._mod = module_name

            def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
                calls = func_calls.setdefault((self._mod, node.name), set())
                for sub in ast.walk(node):
                    if isinstance(sub, ast.Call):
                        f = sub.func
                        if isinstance(f, ast.Name):
                            calls.add(f.id)
                        elif isinstance(f, ast.Attribute):
                            calls.add(f.attr)
                self.generic_visit(node)

            visit_AsyncFunctionDef = visit_FunctionDef

        _Visitor(mod).visit(tree)

    return func_calls, mod_imports


def _uses_viewer_access(
    mod: str,
    fn_name: str,
    func_calls: dict[tuple[str, str], set[str]],
    mod_imports: dict[str, dict[str, tuple[str, str]]],
    *,
    depth: int = 0,
    seen: set[tuple[str, str]] | None = None,
) -> set[str]:
    seen = seen if seen is not None else set()
    if (mod, fn_name) in seen or depth > 8:
        return set()
    seen.add((mod, fn_name))
    direct = func_calls.get((mod, fn_name), set())
    found = set(direct & VIEWER_ACCESS_FUNCTIONS)

    def _resolve(cur_mod: str, sym: str, hops: int = 0) -> tuple[str, str] | None:
        if hops > 4:
            return None
        if _is_viewer_access(cur_mod) and sym in VIEWER_ACCESS_FUNCTIONS:
            return (cur_mod, sym)
        if (cur_mod, sym) in func_calls:
            return (cur_mod, sym)
        imp = mod_imports.get(cur_mod, {})
        if sym in imp:
            tmod, tname = imp[sym]
            return _resolve(tmod, tname, hops + 1)
        return None

    for callee in direct:
        target = _resolve(mod, callee)
        if target:
            tmod, tname = target
            if _is_viewer_access(tmod) and tname in VIEWER_ACCESS_FUNCTIONS:
                found.add(tname)
            else:
                found |= _uses_viewer_access(tmod, tname, func_calls, mod_imports, depth=depth + 1, seen=seen)
    return found


def test_guard_reads_the_whole_service():
    func_calls, mod_imports = _build_call_graph()
    names = {name for mod, name in func_calls if _is_viewer_access(mod)}
    assert VIEWER_ACCESS_FUNCTIONS <= names
    assert CENTRAL_ROLE_HELPERS <= set(func_calls)
    assert len(mod_imports) > 400


def test_every_viewer_and_room_route_uses_shared_viewer_access_helper(apps):
    """Fail if any new viewer-facing or room-content endpoint bypasses session_svc.viewer_access."""
    from session_svc.app import app

    func_calls, mod_imports = _build_call_graph()
    routes = _collect_routes(app)
    assert len(routes) > 200, f"Expected full session_svc route table, found only {len(routes)}"

    for mod, fn in (
        ("files.text.storage", "readable_file"),
        ("documents.artifacts.versions", "viewer_artifact"),
        ("grids.reading", "open_grid"),
        ("search.sources.viewer", "load_viewer"),
        ("config.roles", "_require_active"),
        ("notifications.access", "_me"),
    ):
        assert _uses_viewer_access(mod, fn, func_calls, mod_imports), (
            f"Shared wrapper {mod}.{fn} no longer delegates to viewer_access!"
        )

    violations: list[str] = []
    for full_path, route in sorted(routes, key=lambda x: (x[0], sorted(x[1].methods))):
        ep = route.endpoint
        mod = ep.__module__.removeprefix("session_svc.")
        fn = ep.__name__
        sig = inspect.signature(ep)
        params = set(sig.parameters.keys())
        body_fields: set[str] = set()
        g = inspect.getmodule(ep).__dict__ if inspect.getmodule(ep) else {}
        for p in sig.parameters.values():
            ann = p.annotation
            if isinstance(ann, str):
                ann = g.get(ann, ann)
            if hasattr(ann, "model_fields"):
                body_fields |= set(ann.model_fields.keys())
        all_fields = params | body_fields
        vfields = sorted(all_fields & VIEWER_PARAM_NAMES)
        is_room_path = any(marker in full_path for marker in ROOM_CONTENT_PATH_MARKERS)
        if not vfields and not is_room_path:
            continue

        if _uses_viewer_access(mod, fn, func_calls, mod_imports):
            continue

        for method in sorted(route.methods):
            if (method, full_path) not in EXEMPT_ROUTES:
                violations.append(f"{method} {full_path} ({mod}.{fn}, fields={vfields})")

    assert not violations, (
        "Endpoints exposing room content or taking a viewer/actor parameter must call session_svc.viewer_access:\n- "
        + "\n- ".join(violations)
    )


def test_guard_catches_unprotected_synthetic_handler():
    """Self-test: verify the AST call-graph guard rejects a new handler that skips viewer_access."""
    func_calls = {("synthetic_api", "get_secret_notes"): {"execute", "fetchall"}}
    mod_imports = {"synthetic_api": {}}
    assert not _uses_viewer_access("synthetic_api", "get_secret_notes", func_calls, mod_imports)

    func_calls_ok = {("synthetic_api", "get_secret_notes"): {"room_scope", "execute"}}
    mod_imports_ok = {"synthetic_api": {"room_scope": ("access.viewer_access.rooms", "room_scope")}}
    assert "room_scope" in _uses_viewer_access(
        "synthetic_api", "get_secret_notes", func_calls_ok, mod_imports_ok
    )


def _collect_role_checks() -> dict[tuple[str, str], set[str]]:
    """Map ``(module, function)`` -> direct Compliance/admin role checks found in its AST."""
    out: dict[tuple[str, str], set[str]] = {}
    for py in sorted(SESSION_SVC_DIR.rglob("*.py")):
        tree = ast.parse(py.read_text(), filename=str(py))
        mod = _module_name(py)

        class _RoleVisitor(ast.NodeVisitor):
            def __init__(self, module_name: str) -> None:
                self._mod = module_name

            def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
                hits: set[str] = set()
                for sub in ast.walk(node):
                    if (
                        isinstance(sub, ast.Constant)
                        and isinstance(sub.value, str)
                        and sub.value in ROLE_CHECK_STRINGS
                    ):
                        hits.add(sub.value)
                    elif isinstance(sub, ast.Attribute) and sub.attr == "is_compliance":
                        hits.add("is_compliance")
                    elif isinstance(sub, ast.Call):
                        f = sub.func
                        name = (
                            f.id
                            if isinstance(f, ast.Name)
                            else (f.attr if isinstance(f, ast.Attribute) else "")
                        )
                        if name in ROLE_CHECK_CALLS:
                            hits.add(name)
                if hits:
                    out[(self._mod, node.name)] = hits
                self.generic_visit(node)

            visit_AsyncFunctionDef = visit_FunctionDef

        _RoleVisitor(mod).visit(tree)
    return out


def _direct_role_checks(
    mod: str,
    fn_name: str,
    func_calls: dict[tuple[str, str], set[str]],
    mod_imports: dict[str, dict[str, tuple[str, str]]],
    role_hits: dict[tuple[str, str], set[str]],
    *,
    depth: int = 0,
    seen: set[tuple[str, str]] | None = None,
) -> set[str]:
    """Return any Compliance/admin role checks reachable from ``(mod, fn_name)`` outside centralized helpers."""
    seen = seen if seen is not None else set()
    if (
        (mod, fn_name) in seen
        or depth > 6
        or _is_viewer_access(mod)
        or (mod, fn_name) in CENTRAL_ROLE_HELPERS
    ):
        return set()
    seen.add((mod, fn_name))
    found: set[str] = set()
    if (mod, fn_name) in role_hits:
        found.add(f"{mod}.{fn_name}:{sorted(role_hits[(mod, fn_name)])}")
    for callee in func_calls.get((mod, fn_name), set()):
        target = (mod, callee) if (mod, callee) in func_calls else mod_imports.get(mod, {}).get(callee)
        if target:
            found |= _direct_role_checks(
                target[0], target[1], func_calls, mod_imports, role_hits, depth=depth + 1, seen=seen
            )
    return found


def test_room_content_routes_do_not_bypass_viewer_access_with_role_checks(apps):
    """Fail if any endpoint (especially one that calls viewer_access) performs an unlisted direct Compliance or
    admin role check that could skip room/item visibility rules (Findings 2 & 3)."""
    from session_svc.app import app

    func_calls, mod_imports = _build_call_graph()
    role_hits = _collect_role_checks()
    routes = _collect_routes(app)

    for forbidden in (
        ("GET", "/v1/approvals"),
        ("GET", "/v1/approvals/{approval_id}"),
        ("GET", "/v1/lineage"),
        ("GET", "/v1/citations"),
        ("GET", "/v1/tasks/{task_id}/details"),
        ("GET", "/v1/spaces/{space_id}/messages"),
        ("GET", "/v1/spaces/{space_id}/messages/page"),
        ("GET", "/v1/spaces/{space_id}/messages/{message_id}"),
        ("GET", "/v1/spaces/{space_id}/memories"),
        ("GET", "/v1/artifacts/{artifact_id}"),
        ("POST", "/v1/search"),
    ):
        assert forbidden not in ROLE_CHECK_ALLOWLIST, (
            f"Content read route {forbidden} must not bypass viewer_access!"
        )

    violations: list[str] = []
    for full_path, route in sorted(routes, key=lambda x: (x[0], sorted(x[1].methods))):
        ep = route.endpoint
        mod = ep.__module__.removeprefix("session_svc.")
        fn = ep.__name__
        hits = _direct_role_checks(mod, fn, func_calls, mod_imports, role_hits)
        if not hits:
            continue
        for method in sorted(route.methods):
            if (method, full_path) not in ROLE_CHECK_ALLOWLIST:
                violations.append(f"{method} {full_path} ({mod}.{fn}) -> {sorted(hits)}")

    assert not violations, (
        "Routes may not inspect Compliance/admin roles outside session_svc.viewer_access "
        "(use compliance_may_see_space_item / viewer_may_read_approval instead):\n- "
        + "\n- ".join(violations)
    )


def test_guard_catches_role_bypass_after_calling_viewer_access():
    """Self-test: a handler that calls require_active_principal AND THEN checks is_compliance to skip
    membership/visibility checks passes the basic helper check but FAILS the role-bypass guard."""
    func_calls = {("leaky_api", "read_private_draft"): {"require_active_principal", "execute"}}
    mod_imports = {
        "leaky_api": {"require_active_principal": ("access.viewer_access.rooms", "require_active_principal")}
    }
    role_hits = {("leaky_api", "read_private_draft"): {"is_compliance"}}

    assert _uses_viewer_access("leaky_api", "read_private_draft", func_calls, mod_imports)
    assert _direct_role_checks("leaky_api", "read_private_draft", func_calls, mod_imports, role_hits), (
        "Guard failed to catch a handler that called viewer_access and then checked is_compliance!"
    )

    safe_calls = {
        ("safe_api", "read_private_draft"): {"require_active_principal", "compliance_may_see_space_item"}
    }
    safe_imports = {
        "safe_api": {
            "require_active_principal": ("access.viewer_access.rooms", "require_active_principal"),
            "compliance_may_see_space_item": ("access.viewer_access.rooms", "compliance_may_see_space_item"),
        }
    }
    assert not _direct_role_checks("safe_api", "read_private_draft", safe_calls, safe_imports, {})


def test_agent_tools_manifest_pinned_hash_and_routes():
    """Guard against accidental drift between core's agent_tools_manifest.json and conclave-agents."""
    import hashlib
    import json

    manifest_path = SESSION_SVC_DIR / "agents" / "agent_tools_manifest.json"
    raw = manifest_path.read_bytes()
    assert (
        hashlib.sha256(raw).hexdigest() == "72af6e8e0a860aeef9920c63e14f5c28861ca64bafb1299995265f25c6d23282"
    )
    tools = json.loads(raw.decode("utf-8"))
    assert len(tools) == 105
    assert any(t["name"] == "events.emit" and t["path"] == "/v1/bus-events/emit" for t in tools)
