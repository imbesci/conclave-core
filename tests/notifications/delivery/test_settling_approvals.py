from __future__ import annotations

import json

from tests.conftest import ok
from tests.notifications.delivery.helpers import _approval


def test_actioning_tool_approval_marks_notification_read_synchronously(w):
    """Deciding a tool approval immediately marks its waiting notification read & settled without waiting for background drain."""
    apr = _approval(w, w.task(w.ada), key=f"sync-{w.tag}")
    w.settle()
    assert ok(w.s.get("/v1/unread", params={"principal_id": w.ada}))["notifications"] == 1

    ok(w.s.post(f"/v1/approvals/{apr}/decide", json={"principal_id": w.ada, "allow": True}))
    assert ok(w.s.get("/v1/unread", params={"principal_id": w.ada}))["notifications"] == 0
    items = ok(w.s.get("/v1/notifications", params={"principal_id": w.ada}))["items"]
    waiting = next(n for n in items if n["kind"] == "approval.waiting" and n["link"] == f"/inbox/{apr}")
    assert waiting["read"] is True and waiting["settled"] == f"Approved by Ada {w.tag}"
    assert ok(w.s.get("/v1/notifications", params={"principal_id": w.ada, "unread": True}))["items"] == []

    w.settle()
    assert ok(w.s.get("/v1/unread", params={"principal_id": w.ada}))["notifications"] == 0

    apr_exp = _approval(w, w.task(w.ada), key=f"sync-exp-{w.tag}")
    w.settle()
    assert ok(w.s.get("/v1/unread", params={"principal_id": w.ada}))["notifications"] == 1
    w.sql("update approval set expires_at = now() - interval '1 minute' where approval_id = %s", apr_exp)
    ok(w.s.get(f"/v1/approvals/{apr_exp}", params={"viewer": w.ada}))
    assert ok(w.s.get("/v1/unread", params={"principal_id": w.ada}))["notifications"] == 0
    row = w.sql(
        "select read_at, settled from notification where principal_id = %s and source->>'approval_id' = %s and kind = 'approval.waiting'",
        w.ada,
        apr_exp,
    )[0]
    assert row["read_at"] is not None and row["settled"] == "Ran out of time"


def test_actioning_feature_approval_marks_notifications_read_and_clears_indicators(w):
    """Feature approval requests settle & mark read on approve, stage-advance, decline, cancel, expire, and hide stale/revoked rows."""
    from session_svc.notifications.delivery import visibility

    sup = w.f.principal("fsup", "Feature Super")
    owner1 = w.f.principal("fown1", "Owner One")
    owner2 = w.f.principal("fown2", "Owner Two")
    comp = w.f.principal("fcomp", "Feature Comp", is_compliance=True)
    reqr = w.f.principal("freqr", "Feature Req")
    w.f.role(sup, "super_admin")
    w.f.role(reqr, "platform_admin")
    w.f.role(comp, "compliance_admin")

    prior_gov = w.sql(
        "select owners, approval_policy, default_enabled from feature_flag where feature_key = 'diagrams'"
    )[0]
    try:
        ok(
            w.s.put(
                "/v1/features/diagrams/governance",
                json={
                    "actor": sup,
                    "owners": [{"kind": "user", "id": owner1}, {"kind": "user", "id": owner2}],
                    "approval_policy": {
                        "enable_stages": [{"kind": "owner"}, {"kind": "user", "id": comp}],
                        "disable_requires_approval": True,
                        "allow_owner_self_approve": False,
                    },
                },
            )
        )
        created = ok(
            w.s.post(
                "/v1/feature-requests",
                json={"actor": reqr, "feature_key": "diagrams", "action": "disable", "reason": "Stage test"},
            )
        )
        rid = created["request"]["request_id"]
        ok(w.s.post(f"/v1/feature-requests/{rid}/notify", json={"reminder": True}))
        assert ok(w.s.get("/v1/unread", params={"principal_id": owner1}))["notifications"] == 2
        assert ok(w.s.get("/v1/unread", params={"principal_id": owner2}))["notifications"] == 2
        assert ok(w.s.get("/v1/unread", params={"principal_id": comp}))["notifications"] == 0

        ok(w.s.post(f"/v1/feature-requests/{rid}/decide", json={"principal_id": owner1, "allow": True}))
        assert ok(w.s.get("/v1/unread", params={"principal_id": owner1}))["notifications"] == 0
        assert ok(w.s.get("/v1/unread", params={"principal_id": owner2}))["notifications"] == 0
        assert ok(w.s.get("/v1/unread", params={"principal_id": comp}))["notifications"] == 1
        own1_items = ok(w.s.get("/v1/notifications", params={"principal_id": owner1}))["items"]
        assert all(n["read"] and "Owner One approved this step" in n["settled"] for n in own1_items)
        assert ok(w.s.get("/v1/notifications", params={"principal_id": owner2}))["items"] == []

        ok(
            w.s.post(
                f"/v1/feature-requests/{rid}/decide",
                json={"principal_id": comp, "allow": False, "reason": "Hold"},
            )
        )
        assert ok(w.s.get("/v1/unread", params={"principal_id": comp}))["notifications"] == 0
        comp_items = ok(w.s.get("/v1/notifications", params={"principal_id": comp}))["items"]
        assert (
            len(comp_items) == 1
            and comp_items[0]["read"] is True
            and comp_items[0]["settled"] == "Declined by Feature Comp"
        )
        assert any(
            n["kind"] == "approval.decided"
            for n in ok(w.s.get("/v1/notifications", params={"principal_id": reqr}))["items"]
        )

        ok(
            w.s.put(
                "/v1/features/diagrams/governance",
                json={
                    "actor": sup,
                    "owners": [{"kind": "user", "id": owner1}],
                    "approval_policy": {
                        "enable_stages": [{"kind": "owner"}],
                        "disable_requires_approval": True,
                        "allow_owner_self_approve": False,
                    },
                },
            )
        )
        single_req = ok(
            w.s.post(
                "/v1/feature-requests",
                json={"actor": reqr, "feature_key": "diagrams", "action": "disable", "reason": "Single test"},
            )
        )["request"]["request_id"]
        assert ok(w.s.get("/v1/unread", params={"principal_id": owner1}))["notifications"] == 1
        ok(
            w.s.post(
                f"/v1/feature-requests/{single_req}/decide", json={"principal_id": owner1, "allow": True}
            )
        )
        assert ok(w.s.get("/v1/unread", params={"principal_id": owner1}))["notifications"] == 0
        assert (
            ok(w.s.get("/v1/notifications", params={"principal_id": owner1, "unread": True}))["items"] == []
        )

        self_req = ok(
            w.s.post(
                "/v1/feature-requests",
                json={"actor": owner1, "feature_key": "diagrams", "action": "enable", "reason": "Self test"},
            )
        )["request"]["request_id"]
        ok(
            w.s.put(
                "/v1/features/diagrams/governance",
                json={
                    "actor": sup,
                    "owners": [{"kind": "user", "id": owner1}],
                    "approval_policy": {
                        "enable_stages": [{"kind": "owner"}],
                        "disable_requires_approval": True,
                        "allow_owner_self_approve": True,
                    },
                },
            )
        )
        ok(w.s.post(f"/v1/feature-requests/{self_req}/notify", json={"reminder": False}))
        assert ok(w.s.get("/v1/unread", params={"principal_id": owner1}))["notifications"] == 1
        ok(w.s.post(f"/v1/feature-requests/{self_req}/decide", json={"principal_id": owner1, "allow": True}))
        assert ok(w.s.get("/v1/unread", params={"principal_id": owner1}))["notifications"] == 0
        assert (
            ok(w.s.get("/v1/notifications", params={"principal_id": owner1, "unread": True}))["items"] == []
        )

        ok(
            w.s.put(
                "/v1/features/diagrams/governance",
                json={
                    "actor": sup,
                    "owners": [{"kind": "user", "id": owner1}],
                    "approval_policy": {
                        "enable_stages": [{"kind": "owner"}],
                        "disable_requires_approval": True,
                        "allow_owner_self_approve": False,
                    },
                },
            )
        )
        cancel_req = ok(
            w.s.post(
                "/v1/feature-requests",
                json={"actor": reqr, "feature_key": "diagrams", "action": "disable", "reason": "Cancel test"},
            )
        )["request"]["request_id"]
        assert ok(w.s.get("/v1/unread", params={"principal_id": owner1}))["notifications"] == 1
        ok(
            w.s.post(
                f"/v1/feature-requests/{cancel_req}/cancel", json={"actor": reqr, "reason": "Never mind"}
            )
        )
        assert ok(w.s.get("/v1/unread", params={"principal_id": owner1}))["notifications"] == 0

        exp_req = ok(
            w.s.post(
                "/v1/feature-requests",
                json={"actor": reqr, "feature_key": "diagrams", "action": "disable", "reason": "Expire test"},
            )
        )["request"]["request_id"]
        assert ok(w.s.get("/v1/unread", params={"principal_id": owner1}))["notifications"] == 1
        ok(w.s.post(f"/v1/feature-requests/{exp_req}/expire"))
        assert ok(w.s.get("/v1/unread", params={"principal_id": owner1}))["notifications"] == 0
        exp_row = w.sql(
            "select read_at, settled from notification where principal_id = %s and kind = 'feature.approval_requested' and source->>'feature_request_id' = %s",
            owner1,
            exp_req,
        )[0]
        assert exp_row["read_at"] is not None and exp_row["settled"] == "Ran out of time"

        w.sql(
            "update notification set settled = '', read_at = null where principal_id = %s and kind = 'feature.approval_requested' and source->>'feature_request_id' = %s",
            owner1,
            cancel_req,
        )
        assert ok(w.s.get("/v1/unread", params={"principal_id": owner1}))["notifications"] == 0
        with w.tx() as conn:
            stale = conn.execute(
                "select * from notification where principal_id = %s and kind = 'feature.approval_requested' and source->>'feature_request_id' = %s",
                (owner1, cancel_req),
            ).fetchone()
            assert not visibility.approval_notification_visible(conn, stale, for_delivery=False)
            assert not visibility.approval_notification_visible(conn, stale, for_delivery=True)
    finally:
        w.sql(
            "update feature_flag set owners = %s::jsonb, approval_policy = %s::jsonb, default_enabled = %s where feature_key = 'diagrams'",
            json.dumps(prior_gov["owners"]),
            json.dumps(prior_gov["approval_policy"]),
            prior_gov["default_enabled"],
        )


def test_actioning_calculator_promotion_marks_notifications_read_and_clears_indicators(w):
    """Calculator promotion approvals settle & mark read on stage-advance, approve, decline, cancel, expire, and self-approve."""
    from session_svc.notifications.delivery import visibility

    plat = w.f.principal("cplat", "Calc Plat")
    apr1 = w.f.principal("capr1", "Calc Approver 1")
    apr2 = w.f.principal("capr2", "Calc Approver 2")
    author = w.f.principal("cauth", "Calc Author")
    w.f.role(plat, "platform_admin")
    w.f.role(apr1, "platform_admin")
    w.f.role(apr2, "compliance_admin")
    div_id = f"cdiv_{w.tag}"
    grp_id = f"cgrp_{w.tag}"
    w.f.group(grp_id, "Calc Group", raw=True)
    for pid in (plat, apr1, apr2, author):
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
                "display_name": "Calc Div",
                "group_ids": [grp_id],
            },
        )
    )

    doc = {
        "title": "Simple Margin",
        "description": "Gross margin",
        "inputs": [
            {"name": "rev", "label": "Revenue", "type": "number", "default": 100.0},
            {"name": "cost", "label": "Cost", "type": "number", "default": 60.0},
        ],
        "formulas": [
            {"name": "margin", "label": "Margin", "formula": "rev - cost", "format": "number", "decimals": 2}
        ],
        "outputs": [
            {"name": "margin", "label": "Margin", "format": "number", "decimals": 2, "headline": True}
        ],
    }
    tests = [
        {
            "name": "Base",
            "inputs": {"rev": 100.0, "cost": 60.0},
            "expect": {"margin": {"value": 40.0, "tolerance": 0.01}},
        }
    ]
    calc = ok(
        w.s.post(
            "/v1/calculators",
            json={"actor": author, "slug": f"m-{w.tag}", "document": doc, "test_cases": tests},
        )
    )
    cid = calc["calc_id"]

    ok(
        w.s.put(
            "/v1/calculators/approval-policies/division",
            json={
                "actor": plat,
                "division_id": div_id,
                "stages": [
                    {"kind": "user", "id": apr1, "label": "First"},
                    {"kind": "user", "id": apr2, "label": "Second"},
                ],
                "allow_self_approve": False,
            },
        )
    )
    promo = ok(
        w.s.post(
            f"/v1/calculators/{cid}/promotions",
            json={
                "actor": author,
                "target_scope": "division",
                "target_division_id": div_id,
                "target_slug": f"p1-{w.tag}",
            },
        )
    )["request"]
    req_id = promo["request_id"]
    sha = promo["document_sha256"]
    assert ok(w.s.get("/v1/unread", params={"principal_id": apr1}))["notifications"] == 1
    assert ok(w.s.get("/v1/unread", params={"principal_id": apr2}))["notifications"] == 0

    ok(
        w.s.post(
            f"/v1/calculator-promotions/{req_id}/decide",
            json={"principal_id": apr1, "allow": True, "reviewed_sha256": sha},
        )
    )
    assert ok(w.s.get("/v1/unread", params={"principal_id": apr1}))["notifications"] == 0
    assert ok(w.s.get("/v1/unread", params={"principal_id": apr2}))["notifications"] == 1
    apr1_items = ok(w.s.get("/v1/notifications", params={"principal_id": apr1}))["items"]
    assert (
        len(apr1_items) == 1
        and apr1_items[0]["read"] is True
        and apr1_items[0]["settled"] == "Calc Approver 1 approved this step"
    )

    ok(
        w.s.post(
            f"/v1/calculator-promotions/{req_id}/decide",
            json={"principal_id": apr2, "allow": True, "reviewed_sha256": sha},
        )
    )
    assert ok(w.s.get("/v1/unread", params={"principal_id": apr2}))["notifications"] == 0
    apr2_items = ok(w.s.get("/v1/notifications", params={"principal_id": apr2}))["items"]
    assert (
        len(apr2_items) == 1
        and apr2_items[0]["read"] is True
        and apr2_items[0]["settled"] == "Approved by Calc Approver 2"
    )
    assert any(
        n["kind"] == "approval.decided"
        for n in ok(w.s.get("/v1/notifications", params={"principal_id": author}))["items"]
    )

    ok(
        w.s.put(
            "/v1/calculators/approval-policies/division",
            json={
                "actor": plat,
                "division_id": div_id,
                "stages": [{"kind": "user", "id": apr1, "label": "Single"}],
                "allow_self_approve": False,
            },
        )
    )
    decl_promo = ok(
        w.s.post(
            f"/v1/calculators/{cid}/promotions",
            json={
                "actor": author,
                "target_scope": "division",
                "target_division_id": div_id,
                "target_slug": f"p2-{w.tag}",
            },
        )
    )["request"]
    assert ok(w.s.get("/v1/unread", params={"principal_id": apr1}))["notifications"] == 1
    ok(
        w.s.post(
            f"/v1/calculator-promotions/{decl_promo['request_id']}/decide",
            json={"principal_id": apr1, "allow": False, "reason": "Needs review"},
        )
    )
    assert ok(w.s.get("/v1/unread", params={"principal_id": apr1}))["notifications"] == 0

    cancel_promo = ok(
        w.s.post(
            f"/v1/calculators/{cid}/promotions",
            json={
                "actor": author,
                "target_scope": "division",
                "target_division_id": div_id,
                "target_slug": f"p3-{w.tag}",
            },
        )
    )["request"]
    assert ok(w.s.get("/v1/unread", params={"principal_id": apr1}))["notifications"] == 1
    ok(
        w.s.post(
            f"/v1/calculator-promotions/{cancel_promo['request_id']}/cancel",
            json={"actor": author, "reason": "Withdrawn"},
        )
    )
    assert ok(w.s.get("/v1/unread", params={"principal_id": apr1}))["notifications"] == 0
    cancel_row = w.sql(
        "select read_at, settled from notification where principal_id = %s and kind = 'calculator.approval_requested' and source->>'calculator_promotion_id' = %s",
        apr1,
        cancel_promo["request_id"],
    )[0]
    assert cancel_row["read_at"] is not None and cancel_row["settled"] == "No longer needed"

    exp_promo = ok(
        w.s.post(
            f"/v1/calculators/{cid}/promotions",
            json={
                "actor": author,
                "target_scope": "division",
                "target_division_id": div_id,
                "target_slug": f"p4-{w.tag}",
            },
        )
    )["request"]
    assert ok(w.s.get("/v1/unread", params={"principal_id": apr1}))["notifications"] == 1
    ok(w.s.post(f"/v1/internal/calculator-promotions/{exp_promo['request_id']}/expire"))
    assert ok(w.s.get("/v1/unread", params={"principal_id": apr1}))["notifications"] == 0

    ok(w.s.post("/v1/notifications/mark", json={"principal_id": author, "all": True, "action": "read"}))
    ok(
        w.s.put(
            "/v1/calculators/approval-policies/division",
            json={
                "actor": plat,
                "division_id": div_id,
                "stages": [{"kind": "permission", "id": "calculators.approve", "label": "Approver"}],
                "allow_self_approve": True,
            },
        )
    )
    self_promo = ok(
        w.s.post(
            f"/v1/calculators/{cid}/promotions",
            json={
                "actor": author,
                "target_scope": "division",
                "target_division_id": div_id,
                "target_slug": f"p5-{w.tag}",
            },
        )
    )["request"]
    w.f.role(author, "division_admin", div_id)
    ok(
        w.s.post(
            f"/v1/internal/calculator-promotions/{self_promo['request_id']}/notify", json={"reminder": False}
        )
    )
    assert ok(w.s.get("/v1/unread", params={"principal_id": author}))["notifications"] == 1
    ok(
        w.s.post(
            f"/v1/calculator-promotions/{self_promo['request_id']}/decide",
            json={"principal_id": author, "allow": True, "reviewed_sha256": self_promo["document_sha256"]},
        )
    )
    assert ok(w.s.get("/v1/unread", params={"principal_id": author}))["notifications"] == 0

    w.sql(
        "update notification set settled = '', read_at = null where principal_id = %s and kind = 'calculator.approval_requested' and source->>'calculator_promotion_id' = %s",
        apr1,
        cancel_promo["request_id"],
    )
    assert ok(w.s.get("/v1/unread", params={"principal_id": apr1}))["notifications"] == 0
    with w.tx() as conn:
        stale = conn.execute(
            "select * from notification where principal_id = %s and kind = 'calculator.approval_requested' and source->>'calculator_promotion_id' = %s",
            (apr1, cancel_promo["request_id"]),
        ).fetchone()
        assert not visibility.approval_notification_visible(conn, stale, for_delivery=False)
        assert not visibility.approval_notification_visible(conn, stale, for_delivery=True)
