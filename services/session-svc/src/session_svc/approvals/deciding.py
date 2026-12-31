from __future__ import annotations

import json
import re
from datetime import UTC, datetime

from fastapi import HTTPException

from session_svc.approvals.approval_cards import update_bare_card
from session_svc.approvals.policy_matching import expire_pending_approvals
from session_svc.approvals.stages import can_decide_approval_stage
from session_svc.approvals.who_decides import nobody_for
from session_svc.governance.compliance.wall_crossings import expire_wall_crossings
from session_svc.live.hub.live_hub import hub
from session_svc.notifications.event_notices.common import principal_name
from session_svc.notifications.event_notices.settling import settle_approval
from session_svc.spaces.membership.lookups import _space
from session_svc.verification.send_gate.requesting import require_passed_approval

_PG_REGEX_META_RE = re.compile(r"([\\.^$|?*+()\[\]{}])")


def _escape_pg_regex(value: str) -> str:
    """Escape POSIX ARE regex metacharacters so principal IDs and names match literally in Postgres."""
    return _PG_REGEX_META_RE.sub(r"\\\1", value)


def _mention_regex(principal_id: str, display_name: str | None) -> str:
    """Whole-token, case-insensitive explicit @mention pattern for `@<principal_id>` or `@<display_name>`."""
    targets: list[str] = [principal_id]
    cleaned_name = (display_name or "").strip()
    if cleaned_name and cleaned_name.lower() != principal_id.lower():
        targets.append(cleaned_name)
    targets.sort(key=len, reverse=True)
    alt = "|".join(_escape_pg_regex(t) for t in targets)
    return rf"(?:^|[^[:alnum:]_.+@-])@(?:{alt})(?![[:alnum:]_@]|[.+@-][[:alnum:]_])"


def _record_stage_approval(
    conn, approval_id: str, principal_id: str, allow: bool, person, task, row, clean_reason
) -> dict:
    stages = list(row.get("stages") or [])
    idx = int(row.get("current_stage") or 0)
    if not stages:
        status = "approved" if allow else "declined"
        auth_by = principal_id if (allow and person.get("can_act", False)) else None
        updated = conn.execute(
            "update approval set status = %s, decision_reason = %s, authorized_by = coalesce(%s, authorized_by), decided_at = now() where approval_id = %s returning *",
            (status, clean_reason, auth_by, approval_id),
        ).fetchone()
    else:
        now_iso = datetime.now(UTC).isoformat()
        stage_role = str(stages[idx].get("role") or "requester")
        stage_entry = {
            **stages[idx],
            "status": "approved" if allow else "declined",
            "decided_by": principal_id,
            "decided_at": now_iso,
        }
        if clean_reason:
            stage_entry["reason"] = clean_reason
        stages[idx] = stage_entry
        auth_by = (
            principal_id
            if (
                allow
                and person.get("can_act", False)
                and stage_role in ("requester", "space_member", "division_admin", "peer", "access_role")
            )
            else None
        )
        if not allow:
            updated = conn.execute(
                """update approval set status = 'declined', stages = %s, decision_reason = %s, decided_at = now()
                   where approval_id = %s returning *""",
                (json.dumps(stages), clean_reason, approval_id),
            ).fetchone()
        elif idx + 1 < len(stages):
            nobody = nobody_for(
                conn, {**row, "stages": stages, "authorized_by": row["authorized_by"] or auth_by}, task=task
            )
            if nobody:
                raise HTTPException(409, nobody)
            updated = conn.execute(
                """update approval set stages = %s, current_stage = %s,
                       authorized_by = coalesce(authorized_by, %s),
                       decision_reason = coalesce(%s, decision_reason)
                   where approval_id = %s returning *""",
                (json.dumps(stages), idx + 1, auth_by, clean_reason, approval_id),
            ).fetchone()
        else:
            updated = conn.execute(
                """update approval set status = 'approved', stages = %s, current_stage = %s,
                       authorized_by = coalesce(authorized_by, %s),
                       decision_reason = coalesce(%s, decision_reason), decided_at = now()
                   where approval_id = %s returning *""",
                (json.dumps(stages), len(stages), auth_by, clean_reason, approval_id),
            ).fetchone()
    update_bare_card(conn, updated)
    decider = principal_name(conn, principal_id)
    if updated["status"] == "pending":
        settle_approval(
            conn,
            updated,
            f"{decider} approved this step",
            before_stage=int(updated["current_stage"] or 0),
            notify_users=(principal_id,),
        )
    else:
        words = "Approved" if updated["status"] == "approved" else "Declined"
        settle_approval(conn, updated, f"{words} by {decider}", notify_users=(principal_id,))
    hub.publish_space_event(
        task["space_id"],
        "approval",
        epoch=int(task["epoch"]),
        thread_root_id=task.get("thread_root_id"),
        conn=conn,
    )
    return updated


def _decide_approval_in_tx(
    conn, approval_id: str, principal_id: str, allow: bool, *, reason: str | None = None
) -> dict:
    from session_svc.access.viewer_access.approvals import viewer_may_read_approval
    from session_svc.access.viewer_access.rooms import require_active_principal

    person = require_active_principal(conn, principal_id)
    meta = conn.execute(
        """select a.task_id, t.space_id from approval a
           join task t using (task_id) where a.approval_id = %s""",
        (approval_id,),
    ).fetchone()
    if not meta:
        raise HTTPException(404, "unknown approval")
    expire_wall_crossings(conn, space_id=meta["space_id"], principal_id=principal_id)
    task = conn.execute("select * from task where task_id = %s for share", (meta["task_id"],)).fetchone()
    if not task:
        raise HTTPException(404, "unknown approval")
    expire_pending_approvals(conn, approval_id=approval_id)
    row = conn.execute("select * from approval where approval_id = %s for update", (approval_id,)).fetchone()
    if not row:
        raise HTTPException(404, "unknown approval")
    if row["status"] != "pending":
        if not viewer_may_read_approval(conn, row, principal_id, person=person, include_future_stages=True):
            raise HTTPException(403, "not authorized to decide this approval stage")
        if row["status"] == "expired":
            raise HTTPException(409, "approval has expired")
        said = "approved" if allow else "declined"
        by_them = [s["status"] for s in row.get("stages") or [] if s.get("decided_by") == principal_id]
        if not row.get("stages") and row["approver"] == principal_id:
            by_them = [row["status"]]
        if said not in by_them:
            raise HTTPException(409, f"This was already {row['status']}, so your decision was not recorded.")
        return row
    if task["status"] != "running":
        raise HTTPException(409, f"cannot decide approval for task in status {task['status']!r}")
    ok, deny_reason = can_decide_approval_stage(conn, row, principal_id)
    if not ok:
        raise HTTPException(403, deny_reason or "not authorized to decide this approval stage")
    if allow:
        require_passed_approval(conn, row, task)
    clean_reason = reason.strip()[:1000] if isinstance(reason, str) and reason.strip() else None
    if clean_reason:
        from session_svc.governance.content_guard.checking import classify_and_check_room_content

        sp_row = _space(conn, task["space_id"], for_update=False)
        classify_and_check_room_content(
            conn,
            space=sp_row,
            actor=principal_id,
            texts=[clean_reason],
            existing_label_ids=[],
            epoch=int(task["epoch"]),
            enforce_actor=True,
            enforce_epoch=True,
        )
    return _record_stage_approval(conn, approval_id, principal_id, allow, person, task, row, clean_reason)
