from __future__ import annotations

ACCESS_FIELDS: dict[str, frozenset[str]] = {
    "approval": frozenset(
        {
            "approval_id",
            "task_id",
            "approver",
            "tool",
            "args_digest",
            "status",
            "decided_at",
            "created_at",
            "policy_id",
            "stages",
            "current_stage",
            "expires_at",
            "delivery_outbox_id",
            "delivery_status",
            "delivery_reported_at",
        }
    ),
    "read_log": frozenset(
        {
            "id",
            "task_id",
            "root_task_id",
            "label_id",
            "server",
            "read_at",
        }
    ),
    "sandbox_audit_event": frozenset(
        {
            "event_id",
            "space_id",
            "epoch",
            "task_id",
            "root_task_id",
            "session_id",
            "session_kind",
            "sandbox_id",
            "parent_session_id",
            "event_kind",
            "occurred_at",
            "created_at",
        }
    ),
    "approval_policy": frozenset(
        {
            "policy_id",
            "owner_tier",
            "division_id",
            "space_kind",
            "space_id",
            "tool_pattern",
            "require_when_untrusted_only",
            "enabled",
            "version",
            "created_by",
            "created_at",
            "updated_at",
            "ttl_minutes",
            "decide_outside_app",
        }
    ),
}
