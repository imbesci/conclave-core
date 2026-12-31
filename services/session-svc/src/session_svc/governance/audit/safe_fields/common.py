from __future__ import annotations

_GLOBAL_GOVERNANCE_STREAMS: frozenset[str] = frozenset(
    {
        "platform_config",
        "division",
        "connector_config",
        "principal",
        "principal_role",
        "access_role",
        "access_role_member",
        "spend_cap",
        "room_keeping",
        "feature_flag_settings",
        "legal_hold",
        "room_export",
        "file_source",
        "entitlement_event",
        "barrier_conflict",
        "notification_channel",
        "notification_delivery",
        "chat_account",
        "wall_crossing",
        "release_request",
        "token_mint_log",
        "lineage_access",
        "citation_access",
        "calculator_approval_policy",
    }
)


_DEFAULT_SAFE_FIELDS: frozenset[str] = frozenset(
    {
        "space_id",
        "epoch",
        "label_ids",
        "status",
        "kind",
        "op",
        "version",
        "created_by",
        "updated_by",
        "actor",
        "author",
        "principal_id",
        "requested_by",
        "approved_by",
        "created_at",
        "updated_at",
        "ended_at",
        "finished_at",
        "started_at",
        "deleted_at",
        "task_id",
        "root_task_id",
        "message_id",
        "artifact_id",
        "series_id",
    }
)


_SAFE_MESSAGE_BODY_FIELDS: frozenset[str] = frozenset(
    {
        "kind_detail",
        "role",
        "release_id",
        "released",
        "no_reshare",
        "shared_by",
        "shared_from_message_id",
        "forked_from_space_id",
        "forked_from_message_id",
    }
)
