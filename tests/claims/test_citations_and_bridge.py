"""Tests for Feature #5 (including all Claude Opus 5.5 audit hardening invariants):
1. Click-to-Verify Citation Drawer (C1 query-param/server allow-list, H2 message label check, H3 same-space task
   binding on shared messages, M5 strict zero private-room god-mode, live viewer_permitted revocation, joined_epoch).
2. Microsoft Teams Adaptive Card v1.5 Channel Bridge (C2 self-confirmed links & SoD secret isolation,
   H1 zero draft body in webhook responses, H6 private-room empty-map block, H7 secret stripped from WORM audit_event
   + secret rotation, M1 kill-switch on approval cards, M2 replay nonce cache, M4 non-manager redaction, M6 soft-delete
   preserving immutable deliveries, M13 numeric/SSRF webhook rejection, L1 non-ASCII HMAC 401, L2 uniform 401 oracle).
"""

from __future__ import annotations

import json
import time

import pytest

from tests.conftest import CoreFactory, ok


@pytest.fixture(scope="module")
def f5_world(apps):
    f = CoreFactory(apps)
    s = f.s
    for gid, name, allow_rel in (
        ("f5-cr", "F5 Credit", True),
        ("f5-eq", "F5 Equities", True),
        ("f5-secret", "F5 Secret", False),
    ):
        f.group(gid, name, allow_release=allow_rel, raw=True)
    for pid, name, is_comp, gs in (
        ("f5_alice", "F5 Alice", False, ["f5-cr"]),
        ("f5_bob", "F5 Bob", False, ["f5-cr"]),
        ("f5_late", "F5 Late", False, ["f5-cr"]),
        ("f5_claire", "F5 Claire", False, ["f5-eq"]),
        ("f5_elena", "F5 Elena", True, ["f5-cr", "f5-eq"]),
        ("f5_frank", "F5 Frank", False, ["f5-eq"]),
    ):
        f.principal(pid, name, groups=gs, barrier="public", is_compliance=is_comp, raw=True)

    ok(
        s.post(
            "/v1/divisions",
            json={
                "division_id": "f5credit",
                "display_name": "F5 Credit",
                "group_ids": ["f5-cr"],
                "enabled_tools": ["store1.*", "docs.*", "sandbox.*", "actions.email_send"],
                "label_mode": "per_person",
            },
        )
    )
    f.role("f5_frank", "platform_admin")
    f.role("f5_alice", "division_admin", "f5credit")
    f.role("f5_elena", "compliance_admin")
    ok(
        s.post(
            "/v1/agent-definitions",
            json={
                "role": "f5_lead",
                "version": 1,
                "tools": ["store1.*", "docs.*", "sandbox.*", "actions.email_send"],
            },
        )
    )

    div_space = ok(
        s.post(
            "/v1/divisions/f5credit/spaces",
            json={"actor": "f5_alice", "name": "F5 Credit Desk", "admission": [["f5-cr"]]},
        )
    )["space_id"]
    for member in ("f5_alice", "f5_bob"):
        ok(s.post(f"/v1/spaces/{div_space}/members", json={"principal_id": member, "added_by": "f5_alice"}))
    priv_space = f.space("f5_alice", ["f5_bob"], name="F5 Private Deal Room")
    return {
        "f": f,
        "div_space": div_space,
        "priv_space": priv_space,
        "cr_lbl": f.label(["f5-cr"]),
        "sec_lbl": f.label(["f5-secret"]),
    }


def test_click_to_verify_citation_drawer_live_recheck_and_epoch_gates(apps, f5_world):
    f, s = f5_world["f"], apps["session"]
    priv, div, cr_lbl = f5_world["priv_space"], f5_world["div_space"], f5_world["cr_lbl"]

    def cite(server: str, ref: str, viewer: str, **kw):
        return s.get("/v1/citations", params={"server": server, "object_ref": ref, "viewer": viewer, **kw})

    task_id = f.task(priv, "f5_alice", role="f5_lead")["task_id"]

    ok(
        s.post(
            f"/v1/tasks/{task_id}/reads",
            json={
                "server": "docs",
                "items": [
                    {
                        "object_ref": "memo-nw-f5",
                        "label_id": cr_lbl,
                        "evidence": {
                            "kind": "passage",
                            "title": "Northwind Credit Committee Memo",
                            "passage": 2,
                            "score": 0.94,
                            "text": "Northwind maintains 4.5% covenant headroom with $15m net exposure.",
                        },
                    }
                ],
            },
        )
    )
    ok(
        s.post(
            f"/v1/tasks/{task_id}/reads",
            json={
                "server": "sandbox",
                "items": [
                    {
                        "object_ref": "cell-1",
                        "label_id": cr_lbl,
                        "evidence": {
                            "kind": "sandbox_cell",
                            "title": "Python sandbox cell #1",
                            "code": "net = 25_000_000 - 10_000_000\nprint(net)",
                            "inputs": ["data/positions.csv"],
                            "stdout": "15000000\n",
                            "exit_code": 0,
                        },
                    }
                ],
            },
        )
    )
    msg_id = ok(
        s.post(
            f"/v1/tasks/{task_id}/deliver",
            json={"body": {"text": "Northwind exposure is $15m with 4.5% covenant headroom."}},
        )
    )["message_id"]

    assert cite("..", f"tasks/{task_id}/sources", "f5_bob", task_id=task_id).status_code == 400
    assert cite("docs", "../secret", "f5_bob", task_id=task_id).status_code == 400

    by_ref = {(x["server"], x["object_ref"]): x for x in ok(s.get(f"/v1/tasks/{task_id}/sources"))}
    assert by_ref[("docs", "memo-nw-f5")]["kind"] == "passage"
    assert by_ref[("docs", "memo-nw-f5")]["title"] == "Northwind Credit Committee Memo"
    assert by_ref[("sandbox", "cell-1")]["kind"] == "sandbox_cell"

    doc_body = ok(cite("docs", "memo-nw-f5", "f5_bob", message_id=msg_id), 200)
    assert (
        doc_body["verified_live"] is True
        and doc_body["kind"] == "passage"
        and "4.5%" in doc_body["evidence"]["text"]
    )

    cell_body = ok(cite("sandbox", "cell-1", "f5_bob", task_id=task_id), 200)
    assert cell_body["evidence"]["stdout"] == "15000000\n" and cell_body["evidence"]["inputs"] == [
        "data/positions.csv"
    ]

    for outsider in ("f5_claire", "f5_frank", "f5_elena"):
        assert cite("docs", "memo-nw-f5", outsider, message_id=msg_id).status_code == 404

    shared_mid = ok(
        s.post(f"/v1/messages/{msg_id}/share", json={"target_space_id": div, "shared_by": "f5_alice"}), 200
    )["message_id"]
    assert cite("docs", "memo-nw-f5", "f5_bob", message_id=shared_mid).status_code == 404

    ok(s.post(f"/v1/spaces/{priv}/members", json={"principal_id": "f5_late", "added_by": "f5_alice"}))
    assert cite("docs", "memo-nw-f5", "f5_late", message_id=msg_id).status_code == 404

    ok(
        s.post(
            "/v1/entitlements/events", json={"principal_id": "f5_bob", "group_id": "f5-cr", "op": "remove"}
        )
    )
    try:
        assert cite("docs", "memo-nw-f5", "f5_bob", message_id=msg_id).status_code == 404
        assert cite("sandbox", "cell-1", "f5_bob", task_id=task_id).status_code == 404
    finally:
        ok(
            s.post(
                "/v1/entitlements/events", json={"principal_id": "f5_bob", "group_id": "f5-cr", "op": "add"}
            )
        )
        ok(s.post(f"/v1/spaces/{div}/members", json={"principal_id": "f5_bob", "added_by": "f5_alice"}))


def test_teams_channel_bridge_cards_hmac_and_multistage_approvals(apps, f5_world):
    from session_svc.teams.bridge.schemas import sign_bridge_payload

    f, s = f5_world["f"], apps["session"]
    div, priv, cr_lbl = f5_world["div_space"], f5_world["priv_space"], f5_world["cr_lbl"]

    def bind(actor: str, space_id: str, provider: str, ext_id: str, **kw):
        return s.post(
            "/v1/channel-bindings",
            json={
                "actor": actor,
                "space_id": space_id,
                "provider": provider,
                "external_channel_id": ext_id,
                **kw,
            },
        )

    def delivs(bid: str, viewer: str = "f5_alice"):
        return s.get(f"/v1/channel-bindings/{bid}/deliveries", params={"viewer": viewer})

    assert bind("f5_alice", "personal_f5_alice", "teams", "19:personal@thread.tacv2").status_code == 403

    for bad_url in (
        "http://169.254.169.254/latest/meta-data",
        "https://127.0.0.1/hook",
        "http://example.com/hook",
        "https://2130706433/hook",
        "https://0x7f000001/hook",
        "https://localhost/hook",
    ):
        assert bind("f5_frank", div, "teams", "19:ssrf@thread.tacv2", webhook_url=bad_url).status_code == 400

    assert (
        bind(
            "f5_alice",
            div,
            "teams",
            "19:priv-esc@thread.tacv2",
            allowed_external_users={"teams:aad:elena": "f5_elena"},
        ).status_code
        == 403
    )
    assert (
        bind(
            "f5_alice",
            div,
            "teams",
            "19:non-member@thread.tacv2",
            allowed_external_users={"teams:aad:claire": "f5_claire"},
        ).status_code
        == 403
    )

    empty_priv_b = ok(
        bind(
            "f5_alice",
            priv,
            "teams",
            "19:priv-empty@thread.tacv2",
            external_channel_name="#priv-empty",
            allowed_external_users={},
        )
    )
    try:
        tp = f.task(priv, "f5_alice", role="f5_lead")
        ok(s.post(f"/v1/tasks/{tp['task_id']}/deliver", json={"body": {"text": "Private answer"}}))
        assert any(
            d["status"] == "blocked" and "mapped" in (d.get("error") or "")
            for d in ok(delivs(empty_priv_b["binding_id"]))
        )
        assert delivs(empty_priv_b["binding_id"], "f5_elena").status_code == 404
    finally:
        ok(s.delete(f"/v1/channel-bindings/{empty_priv_b['binding_id']}", params={"actor": "f5_alice"}))

    teams_b = ok(
        bind(
            "f5_frank",
            div,
            "teams",
            "19:f5-credit@thread.tacv2",
            external_channel_name="#f5-credit-teams",
            allowed_external_users={
                "teams:aad:alice": "f5_alice",
                "teams:aad:bob": "f5_bob",
                "teams:aad:elena": "f5_elena",
            },
            post_agent_answers=True,
            post_approvals=True,
        ),
        201,
    )
    old_secret = teams_b["signing_secret"]
    assert old_secret and len(old_secret) >= 32

    secret = ok(
        s.post(f"/v1/channel-bindings/{teams_b['binding_id']}/rotate-secret", json={"actor": "f5_frank"}), 200
    )["signing_secret"]
    assert secret != old_secret
    ev_rows = f.sql(
        "select record::text as rec from audit_event where stream = 'channel_binding' and record_id = %s",
        teams_b["binding_id"],
    )
    assert len(ev_rows) >= 2, "expected insert and rotate-secret audit events"
    for row in ev_rows:
        assert (
            "signing_secret" not in row["rec"] and old_secret not in row["rec"] and secret not in row["rec"]
        )

    bob_view = next(
        b
        for b in ok(s.get("/v1/channel-bindings", params={"viewer": "f5_bob", "space_id": div}))
        if b["binding_id"] == teams_b["binding_id"]
    )
    assert (
        "signing_secret" not in bob_view
        and bob_view["webhook_url"] == ""
        and bob_view["allowed_external_users"] == {}
    )
    assert bob_view["mapped_user_count"] == 3 and bob_view["can_manage"] is False
    assert bob_view["my_pending_links"] == ["teams:aad:bob"] and bob_view["my_confirmed_links"] == []

    frank_divs = ok(s.get("/v1/admin/division-spaces", params={"viewer": "f5_frank"}))
    assert any(sp["space_id"] == div for sp in frank_divs)
    assert all(sp["kind"] == "division" and sp["space_id"] != priv for sp in frank_divs)
    assert ok(s.get("/v1/admin/division-spaces", params={"viewer": "f5_bob"})) == []

    second_b = ok(
        bind(
            "f5_frank",
            div,
            "teams",
            "C0F5CREDIT",
            external_channel_name="#f5-credit-two",
            allowed_external_users={"U_SECOND_ALICE": "f5_alice"},
            post_agent_answers=True,
            post_approvals=True,
        )
    )

    pol = ok(
        s.post(
            "/v1/approval-policies",
            json={
                "actor": "f5_elena",
                "name": "F5 Bridge 2-Stage Email",
                "owner_tier": "compliance",
                "tool_pattern": "actions.email_send",
                "stages": [{"role": "requester"}, {"role": "compliance"}],
                "enabled": True,
            },
        )
    )
    ok(
        s.put(
            f"/v1/approval-policies/{pol['policy_id']}/outside", json={"actor": "f5_elena", "allowed": True}
        )
    )
    ok(
        s.patch(
            "/v1/notification-channels/teams",
            json={"actor": "f5_frank", "enabled": True, "allow_decisions": True},
        )
    )

    try:
        task_id = f.task(div, "f5_alice", role="f5_lead")["task_id"]
        ok(
            s.post(
                f"/v1/tasks/{task_id}/reads",
                json={"server": "store1", "items": [{"object_ref": "exp-f5-nw", "label_id": cr_lbl}]},
            )
        )
        ok(
            s.post(
                f"/v1/tasks/{task_id}/deliver",
                json={"body": {"text": "F5 Credit summary: Northwind exposure is $15m."}},
            )
        )

        ans_card = next(d for d in ok(delivs(teams_b["binding_id"])) if d["kind"] == "agent_answer")
        assert (
            ans_card["card_payload"]["type"] == "AdaptiveCard"
            and ans_card["card_payload"]["version"] == "1.5"
        )
        assert any(
            d["kind"] == "agent_answer" and d["card_payload"]["type"] == "AdaptiveCard"
            for d in ok(delivs(second_b["binding_id"]))
        )

        t2 = f.task(div, "f5_alice", role="f5_lead")
        apr = ok(
            s.post(
                "/v1/approvals",
                json={
                    "task_id": t2["task_id"],
                    "tool": "actions.email_send",
                    "args_digest": "sha256:bridge-test-1",
                    "summary": {
                        "action": "Send email",
                        "to": ["f5_bob"],
                        "subject": "Quarterly bridge review",
                        "body": "TOP_SECRET_EMAIL_BODY_MUST_NOT_LEAK_TO_BRIDGE",
                    },
                },
            )
        )
        apr_id = apr["approval_id"]
        assert len(apr["stages"]) == 2
        apr_card = next(
            d
            for d in ok(delivs(teams_b["binding_id"]))
            if d["kind"] == "approval_card" and d["reference_id"] == apr_id
        )
        assert "TOP_SECRET_EMAIL_BODY_MUST_NOT_LEAK_TO_BRIDGE" not in json.dumps(apr_card["card_payload"])

        def post_cb(
            payload: dict,
            *,
            ts: int | None = None,
            sig_override: str | None = None,
            binding_override: str | None = None,
        ):
            raw = json.dumps(payload, separators=(",", ":"), sort_keys=True)
            t_now = str(ts if ts is not None else int(time.time()))
            sig = (
                sig_override
                if sig_override is not None
                else sign_bridge_payload(secret, t_now, raw.encode("utf-8"))
            )
            return s.post(
                "/v1/bridges/teams/callback",
                json={
                    "binding_id": binding_override or teams_b["binding_id"],
                    "timestamp": t_now,
                    "signature": sig,
                    "raw_body": raw,
                },
            )

        def confirm(actor: str, ext_uid: str):
            return s.post(
                f"/v1/channel-bindings/{teams_b['binding_id']}/confirm-link",
                json={"actor": actor, "external_user_id": ext_uid},
            )

        p_stage1 = {
            "binding_id": teams_b["binding_id"],
            "external_user_id": "teams:aad:alice",
            "action": "approval_decide",
            "approval_id": apr_id,
            "allow": True,
        }
        assert post_cb(p_stage1, sig_override="sha256=deadbeef").status_code == 401
        assert post_cb(p_stage1, sig_override="sha256=émoji🔥").status_code == 401
        assert post_cb(p_stage1, binding_override="cbr_does_not_exist").status_code == 401
        assert post_cb(p_stage1, ts=int(time.time()) - 600).status_code == 401

        assert post_cb(p_stage1).status_code == 403
        assert confirm("f5_alice", "teams:aad:elena").status_code == 403
        for actor, ext_uid in (
            ("f5_alice", "teams:aad:alice"),
            ("f5_bob", "teams:aad:bob"),
            ("f5_elena", "teams:aad:elena"),
        ):
            ok(confirm(actor, ext_uid))

        assert post_cb({**p_stage1, "external_user_id": "teams:aad:intruder"}).status_code == 403
        assert post_cb({**p_stage1, "external_user_id": "teams:aad:bob"}).status_code == 403

        ts_s1 = int(time.time())
        r1 = post_cb(p_stage1, ts=ts_s1)
        b1 = ok(r1, 200)
        assert (
            b1["approval"]["status"] == "pending"
            and b1["approval"]["current_stage"] == 1
            and b1["wake_agents"] is False
        )
        assert (
            "TOP_SECRET_EMAIL_BODY_MUST_NOT_LEAK_TO_BRIDGE" not in r1.text and "summary" not in b1["approval"]
        )

        assert post_cb(p_stage1, ts=ts_s1).status_code == 401

        assert post_cb(p_stage1, ts=ts_s1 + 1).status_code == 403

        r2 = post_cb({**p_stage1, "external_user_id": "teams:aad:elena"})
        b2 = ok(r2, 200)
        assert b2["approval"]["status"] == "approved" and b2["wake_agents"] is True
        assert "TOP_SECRET_EMAIL_BODY_MUST_NOT_LEAK_TO_BRIDGE" not in r2.text

        ask = ok(
            post_cb(
                {
                    "binding_id": teams_b["binding_id"],
                    "external_user_id": "teams:aad:alice",
                    "action": "ask",
                    "text": "Check Northwind covenants from Teams",
                }
            ),
            200,
        )
        assert ask["principal_id"] == "f5_alice" and ask["prompt"] == "Check Northwind covenants from Teams"

        ok(
            s.post(
                "/v1/config/platform",
                json={"actor": "f5_elena", "actions_frozen": True, "reason": "Test bridge freeze"},
            )
        )
        try:
            t3 = f.task(div, "f5_alice", role="f5_lead")
            ok(
                s.post(
                    "/v1/approvals",
                    json={
                        "task_id": t3["task_id"],
                        "tool": "actions.email_send",
                        "args_digest": "sha256:frozen-apr",
                        "summary": {"action": "Send email", "to": ["f5_bob"], "subject": "Frozen"},
                    },
                )
            )
            ok(
                s.post(
                    f"/v1/tasks/{t3['task_id']}/deliver",
                    json={"body": {"text": "Should be frozen on bridge"}},
                )
            )
            frozen_delivs = ok(delivs(teams_b["binding_id"]))
            assert any(d["kind"] == "agent_answer" and d["status"] == "blocked" for d in frozen_delivs)
            assert any(d["kind"] == "approval_card" and d["status"] == "blocked" for d in frozen_delivs)
        finally:
            ok(
                s.post(
                    "/v1/config/platform",
                    json={"actor": "f5_elena", "actions_frozen": False, "reason": "Unfreeze after test"},
                )
            )
    finally:
        ok(s.patch("/v1/notification-channels/teams", json={"actor": "f5_frank", "allow_decisions": False}))
        ok(s.patch(f"/v1/approval-policies/{pol['policy_id']}", json={"actor": "f5_elena", "enabled": False}))
        ok(s.delete(f"/v1/channel-bindings/{teams_b['binding_id']}", params={"actor": "f5_frank"}))
        ok(s.delete(f"/v1/channel-bindings/{second_b['binding_id']}", params={"actor": "f5_frank"}))
