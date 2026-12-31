from __future__ import annotations

CHECKS_FIELDS: dict[str, frozenset[str]] = {
    "content_check": frozenset(
        {
            "check_id",
            "subject_kind",
            "subject_id",
            "space_id",
            "epoch",
            "label_ids",
            "content_sha256",
            "root_task_id",
            "requested_by",
            "required",
            "status",
            "agent_task_id",
            "claims_total",
            "claims_passed",
            "claims_by_agent",
            "current",
            "created_at",
            "finished_at",
        }
    ),
    "content_claim": frozenset(
        {
            "check_id",
            "n",
            "start_at",
            "end_at",
            "kind",
            "verdict",
            "method",
            "accepted_by",
            "accepted_at",
        }
    ),
    "claim_acceptance": frozenset(
        {
            "acceptance_id",
            "check_id",
            "n",
            "accepted_by",
            "created_at",
        }
    ),
    "desk_approval": frozenset(
        {
            "desk_approval_id",
            "subject_kind",
            "subject_id",
            "series_id",
            "space_id",
            "epoch",
            "label_ids",
            "content_sha256",
            "approved_by",
            "created_at",
            "withdrawn_at",
            "withdrawn_by",
            "withdrawn_reason",
        }
    ),
    "citation_report": frozenset(
        {
            "report_id",
            "message_id",
            "task_id",
            "space_id",
            "epoch",
            "label_ids",
            "claim_n",
            "server",
            "reported_by",
            "created_at",
        }
    ),
    "space_verification": frozenset(
        {
            "space_id",
            "mode",
            "changed_by",
            "changed_at",
        }
    ),
}
