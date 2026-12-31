from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from session_svc.automation.jobs import periodic
from session_svc.features.changes import publish_features_changed
from session_svc.features.validation import can_decide_feature_stage, resolve_target_principals
from session_svc.notifications.notify import notify
from session_svc.tasks.supervised import supervise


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
        source={
            "feature_request_id": req_row["request_id"],
            "feature_key": flag["feature_key"],
            "stage": idx + 1,
        },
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
