from __future__ import annotations

from datetime import UTC, datetime, timedelta

from tests.conftest import ok


def test_custom_mcp_connector_label_groups_and_shared_room_user_oauth_controls(mp):
    cf, s, b = mp["cf"], mp["s"], mp["b"]
    alice, bob, carol, admin = mp["alice"], mp["bob"], mp["carol"], mp["admin"]
    g_titan, g_team = mp["g_titan"], mp["g_team"]

    ok(
        s.post(
            "/v1/agent-definitions",
            json={
                "role": "lead",
                "version": 0,
                "tools": [
                    "store1.*",
                    "docs.*",
                    "crm.*",
                    "actions.*",
                    "sandbox.*",
                    "artifacts.*",
                    "memory.*",
                    "history.*",
                    "room_files.*",
                    "skills.*",
                ],
                "description": "lead",
            },
        )
    )
    room_ab = cf.space(alice, name="MCP AB", kind="private", members=[bob])
    room_ac = cf.space(alice, name="MCP AC", kind="private", members=[carol])
    div_sp = cf.space(alice, name="MCP Div", kind="division", admission=[[g_team]])

    srv_titan = f"erp_{mp['tag']}"
    ok(
        s.post(
            "/v1/connectors",
            json={
                "actor": admin,
                "server_id": srv_titan,
                "display_name": "Titan ERP",
                "url": "https://titan-erp.example/mcp",
                "auth_type": "bearer_secret",
                "label_groups": [g_titan],
                "enabled": True,
            },
        ),
        200,
    )
    ok(
        s.put(
            f"/v1/connectors/{srv_titan}/secret",
            json={"actor": admin, "token": "titan-erp-bearer-secret-9999"},
        ),
        200,
    )
    try:
        t_ab = cf.task(room_ab, alice)
        t_ac = cf.task(room_ac, alice)
        assert f"{srv_titan}.*" in t_ab["scope"]
        assert f"{srv_titan}.*" not in t_ac["scope"]
        assert (
            b.post(
                "/v1/task-tokens", json={"task_id": t_ab["task_id"], "tool": f"{srv_titan}.list"}
            ).status_code
            == 200
        )
        assert (
            ok(
                s.get(f"/v1/internal/connector-secrets/{srv_titan}", params={"task_id": t_ab["task_id"]}), 200
            )["configured"]
            is True
        )
        sec_ac = ok(
            s.get(f"/v1/internal/connector-secrets/{srv_titan}", params={"task_id": t_ac["task_id"]}), 200
        )
        assert sec_ac["configured"] is False and sec_ac["blocked_reason"] == "connector_label_not_permitted"
        ok(
            s.post(
                f"/v1/tasks/{t_ab['task_id']}/reads",
                json={"server": srv_titan, "items": [{"object_ref": "inv-1"}]},
            ),
            200,
        )
        t_ab_labels = ok(s.get(f"/v1/tasks/{t_ab['task_id']}/label-set"), 200)["label_ids"]
        assert (
            ok(mp["p"].post("/v1/flow-check", json={"label_ids": t_ab_labels, "readers": [carol]}), 200)[
                "allowed"
            ]
            is False
        )
        assert (
            ok(mp["p"].post("/v1/flow-check", json={"label_ids": t_ab_labels, "readers": [alice, bob]}), 200)[
                "allowed"
            ]
            is True
        )
        ok(s.post(f"/v1/tasks/{t_ab['task_id']}/status", json={"status": "cancelled"}), 200)
        ok(s.post(f"/v1/tasks/{t_ac['task_id']}/status", json={"status": "cancelled"}), 200)
    finally:
        s.delete(f"/v1/connectors/{srv_titan}", params={"actor": admin})

    srv_oauth = f"oauth_{mp['tag']}"
    assert (
        s.post(
            "/v1/connectors",
            json={
                "actor": admin,
                "server_id": srv_oauth,
                "display_name": "Shared OAuth",
                "url": "https://oauth-mcp.example/mcp",
                "auth_type": "user_oauth",
                "allow_shared_room_reads": True,
                "enabled": True,
            },
        ).status_code
        == 400
    )
    ok(
        s.post(
            "/v1/connectors",
            json={
                "actor": admin,
                "server_id": srv_oauth,
                "display_name": "Shared OAuth",
                "url": "https://oauth-mcp.example/mcp",
                "auth_type": "user_oauth",
                "access_mode": "read_only",
                "allow_shared_room_reads": True,
                "read_only_tools": ["list", "search"],
                "enabled": True,
            },
        ),
        200,
    )
    try:
        ok(
            s.put(
                f"/v1/connectors/{srv_oauth}/user-secret",
                json={"actor": alice, "token": "alice-oauth-tok-1234567890"},
            ),
            200,
        )

        t_div = cf.task(div_sp, alice)
        res_div = ok(
            s.get(
                f"/v1/internal/connector-user-secrets/{srv_oauth}",
                params={"task_id": t_div["task_id"], "principal_id": alice},
            ),
            200,
        )
        assert (
            res_div["configured"] is False
            and res_div["blocked_reason"] == "shared_room_oauth_requires_private_room"
        )
        assert (
            b.post(
                "/v1/task-tokens", json={"task_id": t_div["task_id"], "tool": f"{srv_oauth}.list"}
            ).status_code
            == 403
        )
        ok(s.post(f"/v1/tasks/{t_div['task_id']}/status", json={"status": "cancelled"}), 200)

        t_priv = cf.task(room_ab, alice)
        res_one = ok(
            s.get(
                f"/v1/internal/connector-user-secrets/{srv_oauth}",
                params={"task_id": t_priv["task_id"], "principal_id": alice},
            ),
            200,
        )
        assert res_one["configured"] is False and res_one["blocked_reason"] == "all_members_must_connect"
        assert (
            b.post(
                "/v1/task-tokens", json={"task_id": t_priv["task_id"], "tool": f"{srv_oauth}.list"}
            ).status_code
            == 403
        )

        ok(
            s.put(
                f"/v1/connectors/{srv_oauth}/user-secret",
                json={"actor": bob, "token": "bob-oauth-tok-0987654321"},
            ),
            200,
        )
        res_both = ok(
            s.get(
                f"/v1/internal/connector-user-secrets/{srv_oauth}",
                params={"task_id": t_priv["task_id"], "principal_id": alice},
            ),
            200,
        )
        assert res_both["configured"] is True
        assert res_both["tokens_by_member"] == {
            alice: "alice-oauth-tok-1234567890",
            bob: "bob-oauth-tok-0987654321",
        }
        assert (
            b.post(
                "/v1/task-tokens", json={"task_id": t_priv["task_id"], "tool": f"{srv_oauth}.list"}
            ).status_code
            == 200
        )

        ok(
            s.post(
                f"/v1/tasks/{t_priv['task_id']}/reads",
                json={"server": srv_oauth, "items": [{"object_ref": "mail-1"}]},
            ),
            200,
        )
        oauth_lids = ok(s.get(f"/v1/tasks/{t_priv['task_id']}/label-set"), 200)["label_ids"]
        assert (
            ok(mp["p"].post("/v1/flow-check", json={"label_ids": oauth_lids, "readers": [alice, bob]}), 200)[
                "allowed"
            ]
            is True
        )
        assert (
            ok(mp["p"].post("/v1/flow-check", json={"label_ids": oauth_lids, "readers": [carol]}), 200)[
                "allowed"
            ]
            is False
        )

        expired_at = (datetime.now(UTC) - timedelta(minutes=2)).isoformat()
        ok(
            s.put(
                f"/v1/connectors/{srv_oauth}/user-secret",
                json={"actor": bob, "token": "bob-expired-tok-0987654321", "expires_at": expired_at},
            ),
            200,
        )
        res_exp = ok(
            s.get(
                f"/v1/internal/connector-user-secrets/{srv_oauth}",
                params={"task_id": t_priv["task_id"], "principal_id": alice},
            ),
            200,
        )
        assert res_exp["configured"] is False and res_exp["blocked_reason"] == "all_members_must_connect"
        ok(s.post(f"/v1/tasks/{t_priv['task_id']}/status", json={"status": "cancelled"}), 200)
    finally:
        s.delete(f"/v1/connectors/{srv_oauth}", params={"actor": admin})
