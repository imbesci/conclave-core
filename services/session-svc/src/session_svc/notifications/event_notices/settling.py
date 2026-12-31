from __future__ import annotations

from collections.abc import Iterable

from session_svc.approvals.stages import can_decide_approval_stage
from session_svc.approvals.who_decides import people_for
from session_svc.live.hub.live_hub import hub
from session_svc.notifications.event_notices.common import MAX_DECIDERS
from session_svc.notifications.notify import user_channel


def load_approval(conn, approval_id: str) -> dict | None:
    return conn.execute(
        """select a.*, t.space_id, t.epoch, t.root_task_id, t.status as task_status, s.name as space_name,
                  s.kind as space_kind
           from approval a join task t using (task_id) join space s using (space_id) where a.approval_id = %s""",
        (approval_id,),
    ).fetchone()


def deciders(conn, a: dict) -> list[str]:
    """Everyone who may decide the approval's current stage."""
    stages, i = a["stages"] or [], int(a["current_stage"] or 0)
    stage = stages[i] if i < len(stages) else {}
    ids = (
        [a["approver"]]
        if stage.get("role", "requester") == "requester"
        else people_for(conn, stage, a["space_id"])
    )
    return [p for p in ids if can_decide_approval_stage(conn, a, p)[0]][:MAX_DECIDERS]


def _last_decider(a: dict) -> str | None:
    if not a["stages"]:
        return a["approver"] if a["status"] in ("approved", "declined") else None
    done = [s.get("decided_by") for s in a["stages"] if s.get("decided_by")]
    return done[-1] if done else None


def _publish_settled(conn, rows: list[dict], notify_users: Iterable[str] = ()) -> None:
    for pid in dict.fromkeys([*(r["principal_id"] for r in rows), *(p for p in notify_users if p)]):
        hub.publish_space_event(user_channel(pid), "notification", conn=conn)


def settle_approval(
    conn,
    a: dict,
    why: str,
    *,
    before_stage: int | None = None,
    notify_users: Iterable[str] = (),
) -> None:
    """Nothing is left to do here: mark everyone's "waiting" notification read and say why."""
    rows = conn.execute(
        """update notification set settled = %s, read_at = coalesce(read_at, now())
           where source ->> 'approval_id' = %s and source ? 'approval_id' and kind = 'approval.waiting' and settled = ''
             and (%s::int is null or coalesce((source ->> 'stage')::int, 0) < %s)
           returning principal_id""",
        (why[:200], a["approval_id"], before_stage, before_stage),
    ).fetchall()
    _publish_settled(conn, rows, notify_users)


def settle_feature_request(
    conn,
    request_id: str,
    why: str,
    *,
    up_to_stage: int | None = None,
    notify_users: Iterable[str] = (),
) -> None:
    """Mark waiting feature-approval notifications read and settled for completed stages (or all stages)."""
    rows = conn.execute(
        """update notification set settled = %s, read_at = coalesce(read_at, now())
           where kind = 'feature.approval_requested'
             and source ->> 'feature_request_id' = %s and source ? 'feature_request_id'
             and settled = ''
             and (%s::int is null or coalesce((source ->> 'stage')::int, 1) <= %s)
           returning principal_id""",
        (why[:200], request_id, up_to_stage, up_to_stage),
    ).fetchall()
    _publish_settled(conn, rows, notify_users)


def settle_calculator_promotion(
    conn,
    request_id: str,
    why: str,
    *,
    up_to_stage: int | None = None,
    notify_users: Iterable[str] = (),
) -> None:
    """Mark waiting calculator-promotion approval notifications read and settled for completed stages (or all stages)."""
    rows = conn.execute(
        """update notification set settled = %s, read_at = coalesce(read_at, now())
           where kind = 'calculator.approval_requested'
             and source ->> 'calculator_promotion_id' = %s and source ? 'calculator_promotion_id'
             and settled = ''
             and (%s::int is null or coalesce((source ->> 'stage')::int, 1) <= %s)
           returning principal_id""",
        (why[:200], request_id, up_to_stage, up_to_stage),
    ).fetchall()
    _publish_settled(conn, rows, notify_users)


def settle_page_share(conn, share_id: str, why: str, *, notify_users: Iterable[str] = ()) -> None:
    """A request to share a page was decided or ended: nobody has to look at it any more."""
    rows = conn.execute(
        """update notification set settled = %s, read_at = coalesce(read_at, now())
           where kind = 'page.approval_requested' and source ->> 'page_share_id' = %s and settled = ''
           returning principal_id""",
        (why[:200], share_id),
    ).fetchall()
    _publish_settled(conn, rows, notify_users)


def settle_widget_share(conn, share_id: str, why: str, *, notify_users: Iterable[str] = ()) -> None:
    """The same for a request to share a widget."""
    rows = conn.execute(
        """update notification set settled = %s, read_at = coalesce(read_at, now())
           where kind = 'widget.approval_requested' and source ->> 'widget_share_id' = %s and settled = ''
           returning principal_id""",
        (why[:200], share_id),
    ).fetchall()
    _publish_settled(conn, rows, notify_users)


def settle_monitor_attention(
    conn,
    monitor_id: str,
    why: str,
    *,
    notify_users: Iterable[str] = (),
) -> None:
    """Mark waiting monitor-attention notifications read and settled once the monitor is acted on."""
    rows = conn.execute(
        """update notification set settled = %s, read_at = coalesce(read_at, now())
           where kind = 'monitor.attention'
             and source ->> 'monitor_id' = %s and source ? 'monitor_id'
             and settled = ''
           returning principal_id""",
        (why[:200], monitor_id),
    ).fetchall()
    _publish_settled(conn, rows, notify_users)
