from __future__ import annotations

from typing import Any

from conclave_labels import label_set_readable
from conclave_policy import viewer_permitted

APPROVAL_REQUEST_KINDS = frozenset(
    {
        "approval.waiting",
        "feature.approval_requested",
        "calculator.approval_requested",
        "page.approval_requested",
        "widget.approval_requested",
    }
)


def _stage_matches(source: dict[str, Any], expected_stage: int) -> bool:
    stage = source.get("stage")
    if stage is None:
        return True
    try:
        return int(stage) == expected_stage
    except (TypeError, ValueError):
        return True


def approval_notification_visible(
    conn,
    n: dict,
    *,
    for_delivery: bool = False,
    cache: dict[tuple[Any, ...], bool] | None = None,
) -> bool:
    """An approval-request notification is shown and sent only while the person can still decide that stage
    (or, once settled in-app, only if they requested or decided a stage)."""
    kind = n["kind"]
    if kind not in APPROVAL_REQUEST_KINDS:
        return True
    source = n.get("source") if isinstance(n.get("source"), dict) else {}
    pid = n["principal_id"]
    settled = bool(n.get("settled"))
    ref_key = {
        "approval.waiting": "approval_id",
        "feature.approval_requested": "feature_request_id",
        "calculator.approval_requested": "calculator_promotion_id",
        "page.approval_requested": "page_share_id",
        "widget.approval_requested": "widget_share_id",
    }[kind]
    ref_id = str(source.get(ref_key) or "")
    if not ref_id:
        return True

    stage_val = source.get("stage")
    cache_key = (kind, ref_id, str(stage_val) if stage_val is not None else None, settled, pid, for_delivery)
    if cache is not None and cache_key in cache:
        return cache[cache_key]

    result = _eval_approval_notification_visible(
        conn, kind, ref_id, source, pid, settled, for_delivery=for_delivery
    )
    if cache is not None:
        cache[cache_key] = result
    return result


def _eval_other_approval_kinds(
    conn, kind: str, ref_id: str, source: dict[str, Any], pid: str, settled: bool, for_delivery: bool
) -> bool:
    if kind == "feature.approval_requested":
        from session_svc.features.validation import can_decide_feature_stage

        req = conn.execute(
            "select * from feature_change_request where request_id = %s",
            (ref_id,),
        ).fetchone()
        if not req:
            return False
        if for_delivery or not settled:
            if (
                settled
                or req["status"] != "pending"
                or not _stage_matches(source, int(req.get("current_stage") or 0) + 1)
            ):
                return False
            flag = conn.execute(
                "select * from feature_flag where feature_key = %s",
                (req["feature_key"],),
            ).fetchone()
            return bool(flag and can_decide_feature_stage(conn, req, flag, pid)[0])
        stages = req.get("stages") or []
        if any(isinstance(s, dict) and s.get("decided_by") == pid for s in stages):
            return True
        return req["requested_by"] == pid

    if kind == "page.approval_requested":
        from session_svc.pages.sharing import can_decide_page_share

        share = conn.execute("select * from shared_page_share where share_id = %s", (ref_id,)).fetchone()
        if not share:
            return False
        if for_delivery or not settled:
            return (
                not settled
                and share["status"] == "pending"
                and can_decide_page_share(conn, dict(share), pid)[0]
            )
        return pid in (share["decided_by"], share["requested_by"])

    if kind == "widget.approval_requested":
        from session_svc.widgets.sharing.rules import can_decide_widget_share

        share = conn.execute("select * from widget_share where share_id = %s", (ref_id,)).fetchone()
        if not share:
            return False
        if for_delivery or not settled:
            return (
                not settled
                and share["status"] == "pending"
                and can_decide_widget_share(conn, dict(share), pid)[0]
            )
        return pid in (share["decided_by"], share["requested_by"])

    from session_svc.calculators.library.promotion_stages import can_decide_promotion_stage
    from session_svc.features.evaluation import is_feature_enabled

    req = conn.execute(
        """select request_id, target_scope, target_space_id, target_group_id, target_division_id,
                  requested_by, stages, current_stage, allow_self_approve, status
           from calculator_promotion_request where request_id = %s""",
        (ref_id,),
    ).fetchone()
    if not req:
        return False
    if for_delivery or not settled:
        return (
            not settled
            and req["status"] == "pending"
            and _stage_matches(source, int(req.get("current_stage") or 0) + 1)
            and is_feature_enabled(conn, "calculators", pid)
            and can_decide_promotion_stage(conn, dict(req), pid)[0]
        )
    stages = req.get("stages") or []
    if any(isinstance(s, dict) and s.get("decided_by") == pid for s in stages):
        return True
    return req["requested_by"] == pid


def _eval_approval_notification_visible(
    conn,
    kind: str,
    ref_id: str,
    source: dict[str, Any],
    pid: str,
    settled: bool,
    *,
    for_delivery: bool,
) -> bool:
    if kind == "approval.waiting":
        from session_svc.approvals.stages import can_decide_approval_stage
        from session_svc.notifications.event_notices.settling import load_approval

        a = load_approval(conn, ref_id)
        if not a:
            return False
        if for_delivery or not settled:
            return (
                not settled
                and a["status"] == "pending"
                and a["task_status"] == "running"
                and _stage_matches(source, int(a.get("current_stage") or 0))
                and can_decide_approval_stage(conn, a, pid)[0]
            )
        stages = a.get("stages") or []
        if any(isinstance(s, dict) and s.get("decided_by") == pid for s in stages):
            return True
        return a["approver"] == pid

    return _eval_other_approval_kinds(conn, kind, ref_id, source, pid, settled, for_delivery)


def visible(conn, n: dict) -> bool:
    """The same rule as ``read_state.VISIBLE_SQL``, for one row right before external delivery."""
    if n["space_id"]:
        from session_svc.governance.compliance.wall_crossings import expire_wall_crossings

        expire_wall_crossings(conn, space_id=n["space_id"], principal_id=n["principal_id"])
        m = conn.execute(
            """select m.joined_epoch, s.kind from space_member m join space s using (space_id)
               where m.space_id = %s and m.principal_id = %s""",
            (n["space_id"], n["principal_id"]),
        ).fetchone()
        if not m or (m["kind"] == "private" and n["epoch"] is not None and n["epoch"] < m["joined_epoch"]):
            return False
    if not label_set_readable(n["label_ids"], viewer_permitted(conn, n["principal_id"])):
        return False
    return approval_notification_visible(conn, n, for_delivery=True)
