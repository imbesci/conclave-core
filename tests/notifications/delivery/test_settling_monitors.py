from __future__ import annotations

from tests.conftest import ok
from tests.notifications.delivery.helpers import _approval


def test_resuming_or_deleting_monitor_settles_attention_notification(w):
    """Resuming or deleting a paused monitor marks its monitor.attention notification read & settled immediately."""
    from session_svc.monitors.checks import lifecycle

    mon = ok(
        w.s.post(
            f"/v1/spaces/{w.room}/monitors",
            json={
                "created_by": w.ada,
                "name": f"Watch {w.tag}",
                "subjects": ["Acme"],
                "figures": [{"name": "Leverage", "unit": "x"}],
                "conditions": [{"type": "above", "limit": "4x"}],
                "schedule": {"every": "weekday", "time": "08:00"},
                "on_changes": ["files"],
            },
        ),
        201,
    )
    mid = mon["monitor_id"]
    try:
        with w.tx() as conn:
            row = conn.execute("select * from monitor where monitor_id = %s", (mid,)).fetchone()
            lifecycle.pause(conn, row, "Needs owner review")
        assert ok(w.s.get("/v1/unread", params={"principal_id": w.ben}))["notifications"] == 1

        ok(w.s.post(f"/v1/monitors/{mid}/resume", json={"actor": w.ada}))
        assert ok(w.s.get("/v1/unread", params={"principal_id": w.ben}))["notifications"] == 0
        items = ok(w.s.get("/v1/notifications", params={"principal_id": w.ben}))["items"]
        att = next(n for n in items if n["kind"] == "monitor.attention")
        assert att["read"] is True and att["settled"] == f"Resumed by Ada {w.tag}"

        with w.tx() as conn:
            row = conn.execute("select * from monitor where monitor_id = %s", (mid,)).fetchone()
            lifecycle.pause(conn, row, "Owner away")
        assert ok(w.s.get("/v1/unread", params={"principal_id": w.ben}))["notifications"] == 1
        ok(w.s.delete(f"/v1/monitors/{mid}", params={"actor": w.ada}))
        assert ok(w.s.get("/v1/unread", params={"principal_id": w.ben}))["notifications"] == 0
    finally:
        w.s.delete(f"/v1/monitors/{mid}", params={"actor": w.ada})


def test_monitor_attention_settles_on_pause_edit_recovery_and_never_merges_settled_group(w):
    """M1 + L3: attention state settles on user pause, edit, and clean recovery; settled rows never absorb new failures."""
    from session_svc.monitors.checks import alerts, finishing
    from session_svc.tasks.launches.outcomes import Outcome

    def make_mon(name: str) -> str:
        return ok(
            w.s.post(
                f"/v1/spaces/{w.room}/monitors",
                json={
                    "created_by": w.ada,
                    "name": name,
                    "subjects": ["Acme"],
                    "figures": [{"name": "Leverage", "unit": "x"}],
                    "conditions": [{"type": "above", "limit": "4x"}],
                    "schedule": {"every": "weekday", "time": "08:00"},
                    "on_changes": ["files"],
                },
            ),
            201,
        )["monitor_id"]

    mid_pause = make_mon(f"Pause {w.tag}")
    mid_edit = make_mon(f"Edit {w.tag}")
    mid_rec = make_mon(f"Recover {w.tag}")
    try:
        with w.tx() as conn:
            row = conn.execute("select * from monitor where monitor_id = %s", (mid_pause,)).fetchone()
            finishing._count_failure(
                conn, row, "Source missing", at_once=True, retry=False, labels=[], epoch=row["epoch"]
            )
        assert ok(w.s.get("/v1/unread", params={"principal_id": w.ada}))["notifications"] == 1
        ok(w.s.post(f"/v1/monitors/{mid_pause}/pause", json={"actor": w.ada}))
        assert ok(w.s.get("/v1/unread", params={"principal_id": w.ada}))["notifications"] == 0
        row_n = w.sql(
            "select notification_id, read_at, settled from notification where principal_id = %s and kind = 'monitor.attention' and source->>'monitor_id' = %s",
            w.ada,
            mid_pause,
        )[0]
        assert row_n["read_at"] is not None and row_n["settled"] == f"Paused by Ada {w.tag}"

        w.sql(
            "update notification set read_at = null, fanned_out_at = null where notification_id = %s",
            row_n["notification_id"],
        )
        ok(w.s.post(f"/v1/monitors/{mid_pause}/resume", json={"actor": w.ada}))
        with w.tx() as conn:
            row = conn.execute("select * from monitor where monitor_id = %s", (mid_pause,)).fetchone()
            finishing._count_failure(
                conn, row, "Second failure", at_once=True, retry=False, labels=[], epoch=row["epoch"]
            )
        att_rows = w.sql(
            "select notification_id, settled, group_count from notification where principal_id = %s and kind = 'monitor.attention' and source->>'monitor_id' = %s order by created_at asc",
            w.ada,
            mid_pause,
        )
        assert len(att_rows) == 2
        assert (
            att_rows[0]["notification_id"] == row_n["notification_id"]
            and att_rows[0]["settled"] == f"Paused by Ada {w.tag}"
        )
        assert att_rows[1]["settled"] == ""
        ok(w.s.post("/v1/notifications/mark", json={"principal_id": w.ada, "all": True, "action": "clear"}))

        with w.tx() as conn:
            row = conn.execute("select * from monitor where monitor_id = %s", (mid_edit,)).fetchone()
            finishing._count_failure(
                conn, row, "Could not find Leverage", at_once=True, retry=False, labels=[], epoch=row["epoch"]
            )
        assert ok(w.s.get("/v1/unread", params={"principal_id": w.ada}))["notifications"] == 1
        ok(
            w.s.put(
                f"/v1/monitors/{mid_edit}",
                json={
                    "actor": w.ada,
                    "name": f"Edit {w.tag} v2",
                    "subjects": ["Acme"],
                    "figures": [{"name": "Leverage", "unit": "x"}],
                    "conditions": [{"type": "above", "limit": "5x"}],
                    "schedule": {"every": "weekday", "time": "08:00"},
                    "on_changes": ["files"],
                },
            )
        )
        assert ok(w.s.get("/v1/unread", params={"principal_id": w.ada}))["notifications"] == 0
        edit_n = w.sql(
            "select read_at, settled from notification where principal_id = %s and kind = 'monitor.attention' and source->>'monitor_id' = %s",
            w.ada,
            mid_edit,
        )[0]
        assert edit_n["read_at"] is not None and edit_n["settled"] == f"Updated by Ada {w.tag}"

        with w.tx() as conn:
            row = conn.execute("select * from monitor where monitor_id = %s", (mid_rec,)).fetchone()
            finishing._count_failure(
                conn, row, "Temporary outage", at_once=True, retry=False, labels=[], epoch=row["epoch"]
            )
        assert ok(w.s.get("/v1/unread", params={"principal_id": w.ada}))["notifications"] == 1
        rec_task = w.task(w.ada)
        with w.tx() as conn:
            row = conn.execute("select * from monitor where monitor_id = %s", (mid_rec,)).fetchone()
            chk = conn.execute(
                "select * from monitor_check where monitor_id = %s and status = 'running'", (mid_rec,)
            ).fetchone()
            assert chk is not None
            subj_id = row["subjects"][0]["id"]
            fig_id = row["figures"][0]["id"]
            from decimal import Decimal

            from session_svc.monitors.rules.values import Typed

            orig_confirm = finishing.confirm
            finishing.confirm = lambda *a, **kw: alerts.Found(
                status="value",
                typed=Typed(kind="multiple", value=Decimal("3.0")),
            )
            try:
                finishing._on_check(
                    conn,
                    Outcome(
                        purpose="monitor.check",
                        purpose_ref=chk["check_id"],
                        status="done",
                        space_id=w.room,
                        requested_by=w.ada,
                        task_id=rec_task,
                        epoch=row["epoch"],
                        result={
                            "readings": [
                                {
                                    "subject": subj_id,
                                    "figure": fig_id,
                                    "value": 3.0,
                                    "unit": "x",
                                    "shown": "3.0x",
                                    "status": "value",
                                }
                            ]
                        },
                    ),
                )
            finally:
                finishing.confirm = orig_confirm
        assert ok(w.s.get("/v1/unread", params={"principal_id": w.ada}))["notifications"] == 0
        rec_n = w.sql(
            "select read_at, settled from notification where principal_id = %s and kind = 'monitor.attention' and source->>'monitor_id' = %s",
            w.ada,
            mid_rec,
        )[0]
        assert rec_n["read_at"] is not None and rec_n["settled"] == "Working again"
    finally:
        for mid in (mid_pause, mid_edit, mid_rec):
            w.s.delete(f"/v1/monitors/{mid}", params={"actor": w.ada})


def test_reopened_approval_notifies_approver_again_and_counts_approval_notifications(w):
    """M2 + M4: reopening an approved outbound approval re-notifies the approver; /v1/unread splits approval_notifications."""
    from session_svc.verification.send_gate import requesting

    task_id = w.task(w.ada)
    aid = _approval(w, task_id, key=f"reopen-{w.tag}")
    w.settle()
    unread = ok(w.s.get("/v1/unread", params={"principal_id": w.ada}))
    assert unread["notifications"] == 1
    assert unread["approval_notifications"] == 1

    ok(w.s.post(f"/v1/approvals/{aid}/decide", json={"principal_id": w.ada, "allow": True}))
    unread_after = ok(w.s.get("/v1/unread", params={"principal_id": w.ada}))
    assert unread_after["notifications"] == 0
    assert unread_after["approval_notifications"] == 0

    orig_modes = requesting.room_modes
    orig_check = requesting.check_approval
    orig_problem = requesting._problem
    requesting.room_modes = lambda conn, sid: {"effective": "required"}
    requesting.check_approval = lambda conn, a, t, again=False: {}
    requesting._problem = lambda conn, kind, sid, sha: "needs check"
    try:
        with w.tx() as conn:
            a_row = conn.execute("select * from approval where approval_id = %s", (aid,)).fetchone()
            t_row = conn.execute("select * from task where task_id = %s", (task_id,)).fetchone()
            reopened = requesting.approval_requested(conn, a_row, t_row)
            assert reopened["status"] == "pending"
    finally:
        requesting.room_modes = orig_modes
        requesting.check_approval = orig_check
        requesting._problem = orig_problem

    w.settle()
    reopened_unread = ok(w.s.get("/v1/unread", params={"principal_id": w.ada}))
    assert reopened_unread["notifications"] == 1
    assert reopened_unread["approval_notifications"] == 1
    items = ok(w.s.get("/v1/notifications", params={"principal_id": w.ada, "unread": True}))["items"]
    assert len(items) == 1 and items[0]["kind"] == "approval.waiting" and items[0]["settled"] == ""

    ok(w.s.post(f"/v1/approvals/{aid}/decide", json={"principal_id": w.ada, "allow": True}))
    final_unread = ok(w.s.get("/v1/unread", params={"principal_id": w.ada}))
    assert final_unread["notifications"] == 0
    assert final_unread["approval_notifications"] == 0


def test_calculator_notification_hidden_when_calculators_disabled_and_settle_indexes_used(w):
    """L7 + L1: disabling calculators hides unsettled calculator.approval_requested; settle queries use partial indexes."""
    plat = w.f.principal("cdisplat", "Calc Dis Plat")
    apr = w.f.principal("cdisapr", "Calc Dis Apr")
    author = w.f.principal("cdisauth", "Calc Dis Auth")
    w.f.role(plat, "platform_admin")
    w.f.role(apr, "platform_admin")
    div_id = f"cdisdiv_{w.tag}"
    grp_id = f"cdisgrp_{w.tag}"
    w.f.group(grp_id, "Calc Dis Group", raw=True)
    for pid in (plat, apr, author):
        w.sql(
            "insert into principal_group (principal_id, group_id) values (%s, %s) on conflict do nothing",
            pid,
            grp_id,
        )
    ok(
        w.s.post(
            "/v1/divisions",
            json={
                "actor": "system",
                "division_id": div_id,
                "display_name": "Calc Dis Div",
                "group_ids": [grp_id],
            },
        )
    )

    doc = {
        "title": "Quick Ratio",
        "description": "Quick ratio",
        "inputs": [{"name": "a", "label": "A", "type": "number", "default": 10.0}],
        "formulas": [{"name": "b", "label": "B", "formula": "a * 2", "format": "number", "decimals": 2}],
        "outputs": [{"name": "b", "label": "B", "format": "number", "decimals": 2, "headline": True}],
    }
    tests = [{"name": "Base", "inputs": {"a": 10.0}, "expect": {"b": {"value": 20.0, "tolerance": 0.01}}}]
    calc = ok(
        w.s.post(
            "/v1/calculators",
            json={"actor": author, "slug": f"qr-{w.tag}", "document": doc, "test_cases": tests},
        )
    )
    ok(
        w.s.put(
            "/v1/calculators/approval-policies/division",
            json={
                "actor": plat,
                "division_id": div_id,
                "stages": [{"kind": "user", "id": apr, "label": "Approver"}],
                "allow_self_approve": False,
            },
        )
    )
    ok(
        w.s.post(
            f"/v1/calculators/{calc['calc_id']}/promotions",
            json={
                "actor": author,
                "target_scope": "division",
                "target_division_id": div_id,
                "target_slug": f"qrp-{w.tag}",
            },
        )
    )
    before = ok(w.s.get("/v1/unread", params={"principal_id": apr}))
    assert before["notifications"] == 1 and before["approval_notifications"] == 1

    prior_enabled = w.sql("select default_enabled from feature_flag where feature_key = 'calculators'")[0][
        "default_enabled"
    ]
    try:
        w.sql("update feature_flag set default_enabled = false where feature_key = 'calculators'")
        off_unread = ok(w.s.get("/v1/unread", params={"principal_id": apr}))
        assert off_unread["notifications"] == 0
        assert off_unread["approval_notifications"] == 0
        assert ok(w.s.get("/v1/notifications", params={"principal_id": apr, "unread": True}))["items"] == []
    finally:
        w.sql("update feature_flag set default_enabled = %s where feature_key = 'calculators'", prior_enabled)

    with w.tx() as conn:
        conn.execute("set local enable_seqscan = off")
        for key, idx_name in (
            ("feature_request_id", "notification_feature_request_idx"),
            ("calculator_promotion_id", "notification_calculator_promotion_idx"),
            ("monitor_id", "notification_monitor_idx"),
        ):
            plan_rows = conn.execute(
                f"explain select notification_id from notification where source ->> '{key}' = 'probe' and source ? '{key}'",
            ).fetchall()
            plan = "\n".join(next(iter(r.values())) for r in plan_rows)
            assert idx_name in plan, f"expected {idx_name} in plan:\n{plan}"
