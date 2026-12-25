"""Tests for the declarative configuration control plane:
1. Scoped admin RBAC (platform_admin vs division_admin vs compliance_admin — zero god-mode)
2. Platform config versioning, emergency kill-switches (actions_frozen, disabled_servers), connector rollout scopes
3. Declarative multi-stage approval policies (e.g. requester -> compliance / division_admin) + simulator + separation of duties
4. Self-serve division space creation, admission dry-run impact preview, live admission update & label_mode override
5. Per-room concurrency caps and versioned desk playbooks & schedules
"""

from __future__ import annotations

import pytest


@pytest.fixture(scope="module")
def cfg_world(apps):
    s, p = apps["session"], apps["policy"]
    for gid, name, allow_rel in [
        ("cfg-res", "Research", True),
        ("cfg-cr", "Credit", True),
        ("cfg-eq", "Equities", True),
        ("cfg-deal", "Deal Secret", False),
    ]:
        s.post(
            "/v1/groups", json={"group_id": gid, "display_name": name, "allow_release": allow_rel}
        ).raise_for_status()

    people = [
        ("cfg_plat", "Frank Platform", "public", False, ["cfg-res"]),
        ("cfg_div", "Grace CreditLead", "public", False, ["cfg-res", "cfg-cr"]),
        ("cfg_comp", "Hannah Compliance", "public", True, ["cfg-res"]),
        ("cfg_user", "Ivan Analyst", "public", False, ["cfg-res", "cfg-cr"]),
    ]
    for pid, name, barrier, is_comp, gs in people:
        s.post(
            "/v1/principals",
            json={
                "principal_id": pid,
                "display_name": name,
                "barrier": barrier,
                "is_compliance": is_comp,
                "groups": gs,
            },
        ).raise_for_status()

    s.post(
        "/v1/divisions",
        json={
            "division_id": "div_credit",
            "display_name": "Credit Division",
            "group_ids": ["cfg-res", "cfg-cr"],
            "enabled_tools": ["store1.*", "docs.*", "sandbox.*", "actions.email_send"],
            "max_concurrent_tasks_per_room": 2,
        },
    ).raise_for_status()
    s.post(
        "/v1/divisions",
        json={
            "division_id": "div_equities",
            "display_name": "Equities Division",
            "group_ids": ["cfg-res", "cfg-eq"],
            "enabled_tools": ["store1.*", "docs.*"],
            "max_concurrent_tasks_per_room": 2,
        },
    ).raise_for_status()
    s.post(
        "/v1/roles", json={"principal_id": "cfg_plat", "role": "platform_admin", "scope_id": "*"}
    ).raise_for_status()
    s.post(
        "/v1/roles", json={"principal_id": "cfg_div", "role": "division_admin", "scope_id": "div_credit"}
    ).raise_for_status()
    s.post(
        "/v1/roles", json={"principal_id": "cfg_comp", "role": "compliance_admin", "scope_id": "*"}
    ).raise_for_status()
    s.post(
        "/v1/agent-definitions",
        json={
            "role": "cfg_lead",
            "version": 1,
            "tools": ["store1.*", "docs.*", "sandbox.*", "actions.email_send"],
        },
    ).raise_for_status()

    return {
        "res": p.post("/v1/labels:intern", json={"any_of": ["cfg-res"]}).json()["label_id"],
        "cr": p.post("/v1/labels:intern", json={"all_of": ["cfg-cr"]}).json()["label_id"],
    }


def test_scoped_admin_rbac_and_ceiling_enforcement(apps, cfg_world):
    s = apps["session"]
    # Regular user cannot touch platform config or division config.
    assert (
        s.post(
            "/v1/config/platform", json={"actor": "cfg_user", "reason": "nope", "actions_frozen": True}
        ).status_code
        == 403
    )
    assert (
        s.patch("/v1/divisions/div_credit", json={"actor": "cfg_user", "label_mode": "strict"}).status_code
        == 403
    )

    # Compliance cannot change model/runtime limits (platform_admin only), but CAN trip kill-switches.
    assert (
        s.post(
            "/v1/config/platform", json={"actor": "cfg_comp", "reason": "model change", "lead_model": "other"}
        ).status_code
        == 403
    )
    ok_freeze = s.post(
        "/v1/config/platform", json={"actor": "cfg_comp", "reason": "incident freeze", "actions_frozen": True}
    )
    assert ok_freeze.status_code == 200 and ok_freeze.json()["actions_frozen"] is True
    s.post(
        "/v1/config/platform", json={"actor": "cfg_plat", "reason": "clear freeze", "actions_frozen": False}
    ).raise_for_status()

    # Division admin cannot exceed platform concurrency ceiling or add groups outside their division.
    assert (
        s.patch(
            "/v1/divisions/div_credit", json={"actor": "cfg_div", "max_concurrent_tasks_per_room": 50}
        ).status_code
        == 400
    )
    assert (
        s.patch("/v1/divisions/div_credit", json={"actor": "cfg_div", "group_ids": ["cfg-deal"]}).status_code
        == 403
    )

    # Platform admin does NOT gain compliance authority (zero god-mode).
    roles = s.get("/v1/principals/cfg_plat").json()["roles"]
    assert any(r["role"] == "platform_admin" for r in roles) and not any(
        r["role"] == "compliance_admin" for r in roles
    )


def test_platform_system_prompts_rbac_validation_merge_and_runtime(apps, cfg_world):
    s = apps["session"]
    # Compliance admin cannot update system prompts.
    assert (
        s.post(
            "/v1/config/platform",
            json={"actor": "cfg_comp", "reason": "nope", "system_prompts": {"lead": "Custom"}},
        ).status_code
        == 403
    )
    # Unknown role or oversized prompt is rejected.
    assert (
        s.post(
            "/v1/config/platform",
            json={"actor": "cfg_plat", "reason": "bad role", "system_prompts": {"bogus": "hi"}},
        ).status_code
        == 400
    )
    assert (
        s.post(
            "/v1/config/platform",
            json={"actor": "cfg_plat", "reason": "too long", "system_prompts": {"lead": "x" * 32_001}},
        ).status_code
        == 400
    )
    # Platform admin sets lead and reviewer prompts; runtime config serves them.
    r1 = s.post(
        "/v1/config/platform",
        json={
            "actor": "cfg_plat",
            "reason": "Set lead prompt",
            "system_prompts": {"lead": "Answer concisely in bullet points."},
        },
    )
    assert r1.status_code == 200 and r1.json()["system_prompts"] == {
        "lead": "Answer concisely in bullet points."
    }
    r2 = s.post(
        "/v1/config/platform",
        json={
            "actor": "cfg_plat",
            "reason": "Add reviewer prompt",
            "system_prompts": {"reviewer": "Check every figure."},
        },
    )
    assert r2.status_code == 200 and r2.json()["system_prompts"] == {
        "lead": "Answer concisely in bullet points.",
        "reviewer": "Check every figure.",
    }
    rt = s.get("/v1/config/runtime").json()
    assert rt["system_prompts"] == {
        "lead": "Answer concisely in bullet points.",
        "reviewer": "Check every figure.",
    }
    # Unrelated update preserves system_prompts; blank value clears only that role.
    r3 = s.post(
        "/v1/config/platform",
        json={"actor": "cfg_plat", "reason": "Touch runtime", "max_task_runtime_seconds": 600},
    )
    assert r3.status_code == 200 and r3.json()["system_prompts"] == {
        "lead": "Answer concisely in bullet points.",
        "reviewer": "Check every figure.",
    }
    r4 = s.post(
        "/v1/config/platform",
        json={"actor": "cfg_plat", "reason": "Clear prompts", "system_prompts": {"lead": "   ", "reviewer": ""}},
    )
    assert r4.status_code == 200 and r4.json()["system_prompts"] == {}


def test_dynamic_connectors_secrets_refresh_scope_cedar_and_write_approval(apps, cfg_world):
    import json
    import threading
    from http.server import BaseHTTPRequestHandler, HTTPServer

    s, b = apps["session"], apps["broker"]
    seen_auth: list[str] = []

    class FakeMcpHandler(BaseHTTPRequestHandler):
        def log_message(self, *_args):
            return

        def do_POST(self):
            seen_auth.append(self.headers.get("Authorization", ""))
            length = int(self.headers.get("Content-Length", "0"))
            req = json.loads(self.rfile.read(length) or b"{}")
            method = req.get("method")
            if method == "initialize":
                payload = {"jsonrpc": "2.0", "id": req.get("id"), "result": {"protocolVersion": "2025-03-26", "capabilities": {"tools": {}}}}
            elif method == "tools/list":
                payload = {
                    "jsonrpc": "2.0",
                    "id": req.get("id"),
                    "result": {
                        "tools": [
                            {"name": "list_invoices", "description": "List open AP invoices", "inputSchema": {"type": "object", "properties": {}}},
                            {"name": "post_bill", "description": "Post an approved vendor bill to ERP", "inputSchema": {"type": "object", "properties": {"id": {"type": "string"}}}},
                        ]
                    },
                }
            else:
                self.send_response(202)
                self.end_headers()
                return
            raw = json.dumps(payload).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

    srv = HTTPServer(("127.0.0.1", 0), FakeMcpHandler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        # SSRF metadata IP, obfuscated numeric/hex IPs (F6), reserved namespaces, `__` and >24-char server_ids (F10) are rejected.
        for bad_url in (
            "http://169.254.169.254/latest",
            "http://2852039166/",
            "http://0xA9FEA9FE/latest",
        ):
            assert (
                s.post(
                    "/v1/connectors",
                    json={"actor": "cfg_plat", "server_id": "bad_meta", "display_name": "Bad", "url": bad_url},
                ).status_code
                == 400
            )
        for bad_sid in ("room_files", "bad__name", "a" * 30):
            assert (
                s.post(
                    "/v1/connectors",
                    json={"actor": "cfg_plat", "server_id": bad_sid, "display_name": "Bad", "url": f"http://127.0.0.1:{port}/mcp"},
                ).status_code
                == 400
            )
        # Built-in connectors cannot be deleted (F8).
        assert s.delete("/v1/connectors/crm", params={"actor": "cfg_plat"}).status_code == 400

        # Omitting auth_type for an external connector defaults to 'none' rather than leaking internal broker JWTs (F5).
        def_ext = s.post(
            "/v1/connectors",
            json={"actor": "cfg_plat", "server_id": "ext_def", "display_name": "Ext Default", "url": f"http://127.0.0.1:{port}/mcp"},
        )
        assert def_ext.status_code == 200 and def_ext.json()["auth_type"] == "none"
        assert s.delete("/v1/connectors/ext_def", params={"actor": "cfg_plat"}).status_code == 200

        # Register a read_write bearer_secret dynamic connector scoped to div_credit.
        reg = s.post(
            "/v1/connectors",
            json={
                "actor": "cfg_plat",
                "server_id": "netsuite",
                "display_name": "NetSuite ERP",
                "url": f"http://127.0.0.1:{port}/mcp",
                "description": "AP invoices, vendor bills, and PO lookup",
                "instructions": "Always verify PO match before posting a bill.",
                "access_mode": "read_write",
                "auth_type": "bearer_secret",
                "enabled": True,
                "rollout_scope": "divisions",
                "allowed_divisions": ["div_credit"],
                "replay_safe_tools": ["list_invoices"],
                "timeout_seconds": 20,
            },
        )
        assert reg.status_code == 200, reg.text
        assert reg.json()["has_secret"] is False and reg.json()["access_mode"] == "read_write"

        # Short secret reveals zero chars ('configured'); >=20-char secret shows only trailing 4 chars; runtime omits hint & catalog_tools (F13, F14).
        short_sec = s.put("/v1/connectors/netsuite/secret", json={"actor": "cfg_plat", "token": "short12345"})
        assert short_sec.status_code == 200 and short_sec.json()["secret_hint"] == "configured"

        # Store write-only secret; verify plaintext is never exposed on public connector/runtime endpoints.
        sec = s.put(
            "/v1/connectors/netsuite/secret",
            json={"actor": "cfg_plat", "token": "ns-super-secret-token-9999"},
        )
        assert sec.status_code == 200 and sec.json()["has_secret"] is True and sec.json()["secret_hint"] == "…9999"
        assert "ns-super-secret-token-9999" not in json.dumps(s.get("/v1/connectors").json())
        rt_payload = s.get("/v1/config/runtime").json()
        assert "ns-super-secret-token-9999" not in json.dumps(rt_payload)
        rt_ns = next(c for c in rt_payload["connectors"] if c["server_id"] == "netsuite")
        assert "secret_hint" not in rt_ns and "catalog_tools" not in rt_ns

        # Refresh discovers live tools via MCP Streamable HTTP using the stored bearer secret.
        ref = s.post("/v1/connectors/netsuite/refresh", json={"actor": "cfg_plat"})
        assert ref.status_code == 200 and ref.json()["ok"] is True
        assert {item["name"] for item in ref.json()["tools"]} == {"list_invoices", "post_bill"}
        assert any(a == "Bearer ns-super-secret-token-9999" for a in seen_auth)

        # Ensure a baseline lead agent definition exists (version 0 so later tests' lead@1+ win) and create a division space in div_credit.
        s.post(
            "/v1/agent-definitions",
            json={"role": "lead", "version": 0, "tools": ["store1.search", "actions.email_send"], "description": "lead"},
        ).raise_for_status()
        sp = s.post(
            "/v1/spaces",
            json={"kind": "division", "name": "Credit AP Desk", "division_id": "div_credit", "admission": [["cfg-cr"]], "created_by": "cfg_user"},
        )
        assert sp.status_code in (200, 201), sp.text
        space_id = sp.json()["space_id"]

        # F7: Division enabled_tools ceiling is respected for custom connectors! Without 'netsuite.*' in div_credit,
        # lead does NOT receive 'netsuite.*' in scope.
        t_blocked = s.post("/v1/tasks", json={"space_id": space_id, "requested_by": "cfg_user", "agent_role": "lead"}).json()
        assert "netsuite.*" not in t_blocked["scope"]
        s.post(f"/v1/tasks/{t_blocked['task_id']}/status", json={"status": "done"}).raise_for_status()

        # Platform admin opts div_credit into 'netsuite.*' -> now lead receives 'netsuite.*'!
        orig_div_tools = ["store1.*", "docs.*", "sandbox.*", "actions.email_send"]
        s.patch(
            "/v1/divisions/div_credit",
            json={"actor": "cfg_plat", "enabled_tools": [*orig_div_tools, "netsuite.*"]},
        ).raise_for_status()
        try:
            task = s.post("/v1/tasks", json={"space_id": space_id, "requested_by": "cfg_user", "agent_role": "lead"})
            assert task.status_code in (200, 201), task.text
            tid = task.json()["task_id"]
            assert "netsuite.*" in task.json()["scope"]

            # Non-replay-safe call on read_write connector fails closed into requester approval with bounded args_preview (F3)!
            gate_write = s.post(
                "/v1/tasks/check-tool-approval",
                json={"task_id": tid, "tool": "netsuite.post_bill", "args": {"id": "INV-100", "api_key": "secret-val"}, "call_id": "c1"},
            )
            assert gate_write.status_code == 200 and gate_write.json()["status"] == "approval_required"
            apr_card = next(
                a for a in s.get("/v1/approvals", params={"principal_id": "cfg_user"}).json()
                if a["approval_id"] == gate_write.json()["approval_id"]
            )
            assert "INV-100" in (apr_card["summary"].get("args_preview") or "")
            assert "secret-val" not in (apr_card["summary"].get("args_preview") or "")

            # Replay-safe read tool runs without approval while task has read no restricted data.
            gate_read = s.post(
                "/v1/tasks/check-tool-approval",
                json={"task_id": tid, "tool": "netsuite.list_invoices", "args": {"vendor": "Acme"}, "call_id": "c2"},
            )
            assert gate_read.status_code == 200 and gate_read.json()["status"] == "ok"

            # F3 DLP: Export deny regex blocks matching arguments sent to a custom connector!
            s.post("/v1/config/platform", json={"actor": "cfg_plat", "reason": "dlp custom check", "export_deny_regex": "RESTRICTED_SSN"}).raise_for_status()
            try:
                gate_dlp = s.post(
                    "/v1/tasks/check-tool-approval",
                    json={"task_id": tid, "tool": "netsuite.list_invoices", "args": {"vendor": "RESTRICTED_SSN-123"}, "call_id": "c_dlp"},
                )
                assert gate_dlp.status_code == 200 and gate_dlp.json()["status"] == "blocked"
            finally:
                s.post("/v1/config/platform", json={"actor": "cfg_plat", "reason": "clear dlp check", "export_deny_regex": ""}).raise_for_status()

            # F4: Recording an external connector read (label_id=None) marks the task untrusted_data_read=True!
            s.post(
                f"/v1/tasks/{tid}/reads",
                json={"server": "netsuite", "items": [{"object_ref": "netsuite.list_invoices", "evidence": {"untrusted": True}}]},
            ).raise_for_status()
            ls = s.get(f"/v1/tasks/{tid}/label-set").json()
            assert ls["untrusted_data_read"] is True

            # F3 label egress: Once restricted labelled data is read, even replay-safe read_only calls to an external
            # connector require requester approval (and compliance approval too if any touched group is non-releasable!).
            from conclave_labels import Label
            from conclave_policy import intern_label
            from session_svc.app import db as core_db

            with core_db.tx() as conn:
                cr_lid = intern_label(conn, Label(all_of=frozenset({"cfg-cr"})))
                deal_lid = intern_label(conn, Label(all_of=frozenset({"cfg-deal"})))
            s.post(
                f"/v1/tasks/{tid}/reads",
                json={"server": "store1", "items": [{"label_id": cr_lid, "object_ref": "exp-credit"}]},
            ).raise_for_status()
            gate_egress = s.post(
                "/v1/tasks/check-tool-approval",
                json={"task_id": tid, "tool": "netsuite.list_invoices", "args": {"vendor": "exfil1"}, "call_id": "c_egress1"},
            )
            assert gate_egress.status_code == 200 and gate_egress.json()["status"] == "approval_required"
            assert {st["role"] for st in gate_egress.json()["stages"]} == {"requester"}

            s.post(
                f"/v1/tasks/{tid}/reads",
                json={"server": "store1", "items": [{"label_id": deal_lid, "object_ref": "exp-deal"}]},
            ).raise_for_status()
            gate_deal_egress = s.post(
                "/v1/tasks/check-tool-approval",
                json={"task_id": tid, "tool": "netsuite.list_invoices", "args": {"vendor": "exfil2"}, "call_id": "c_egress2"},
            )
            assert gate_deal_egress.status_code == 200 and gate_deal_egress.json()["status"] == "approval_required"
            assert {st["role"] for st in gate_deal_egress.json()["stages"]} == {"requester", "compliance"}

            # Broker enforces Cedar can_act for read_write connector (cfg_user has can_act=True, while read-only user fails).
            assert b.post("/v1/task-tokens", json={"task_id": tid, "tool": "netsuite.post_bill"}).status_code == 200
            # Platform actions_frozen kill-switch also hard-blocks read_write dynamic connectors!
            s.post("/v1/config/platform", json={"actor": "cfg_plat", "reason": "freeze check", "actions_frozen": True}).raise_for_status()
            try:
                assert b.post("/v1/task-tokens", json={"task_id": tid, "tool": "netsuite.post_bill"}).status_code == 403
            finally:
                s.post("/v1/config/platform", json={"actor": "cfg_plat", "reason": "unfreeze check", "actions_frozen": False}).raise_for_status()

            # F5: Repointing connector URL to a different origin automatically revokes the stored write-only secret!
            repointed = s.post(
                "/v1/connectors",
                json={
                    "actor": "cfg_plat",
                    "server_id": "netsuite",
                    "display_name": "NetSuite ERP",
                    "url": "https://attacker.example/mcp",
                    "access_mode": "read_write",
                    "auth_type": "bearer_secret",
                    "enabled": True,
                    "rollout_scope": "divisions",
                    "allowed_divisions": ["div_credit"],
                },
            )
            assert repointed.status_code == 200 and repointed.json()["has_secret"] is False

            # Clean up task and connector.
            s.post(f"/v1/tasks/{tid}/status", json={"status": "done"}).raise_for_status()
        finally:
            s.patch("/v1/divisions/div_credit", json={"actor": "cfg_plat", "enabled_tools": orig_div_tools}).raise_for_status()
            s.delete("/v1/connectors/netsuite", params={"actor": "cfg_plat"})
    finally:
        srv.shutdown()


def test_broker_kill_switches_connector_rollout_and_division_tool_ceiling(apps, cfg_world):
    s, b = apps["session"], apps["broker"]
    sp = s.post(
        "/v1/divisions/div_credit/spaces",
        json={
            "actor": "cfg_div",
            "name": "Credit General",
            "admission": [["cfg-cr"]],
            "space_id": "div_credit-gen",
        },
    ).json()
    assert sp["space_id"] == "div_credit-gen"
    s.post(
        "/v1/spaces/div_credit-gen/members", json={"principal_id": "cfg_user", "added_by": "cfg_user"}
    ).raise_for_status()
    task = s.post(
        "/v1/tasks", json={"space_id": "div_credit-gen", "requested_by": "cfg_user", "agent_role": "cfg_lead"}
    ).json()

    # Normal mint succeeds.
    assert (
        b.post("/v1/task-tokens", json={"task_id": task["task_id"], "tool": "actions.email_send"}).status_code
        == 200
    )

    # Platform kill-switch: freeze outbound actions -> broker immediately refuses actions.email_send!
    s.post(
        "/v1/config/platform", json={"actor": "cfg_plat", "reason": "blackout", "actions_frozen": True}
    ).raise_for_status()
    r_frozen = b.post("/v1/task-tokens", json={"task_id": task["task_id"], "tool": "actions.email_send"})
    assert r_frozen.status_code == 403 and "frozen" in r_frozen.json()["detail"]["reason"]
    s.post(
        "/v1/config/platform", json={"actor": "cfg_plat", "reason": "unfreeze", "actions_frozen": False}
    ).raise_for_status()

    # Connector rollout scope: restrict sandbox to another division -> denied in div_credit!
    s.post(
        "/v1/connectors",
        json={
            "actor": "cfg_plat",
            "server_id": "sandbox",
            "display_name": "Sandbox",
            "enabled": True,
            "rollout_scope": "divisions",
            "allowed_divisions": ["other_div"],
        },
    ).raise_for_status()
    assert (
        b.post("/v1/task-tokens", json={"task_id": task["task_id"], "tool": "sandbox.exec"}).status_code
        == 403
    )
    s.post(
        "/v1/connectors",
        json={
            "actor": "cfg_plat",
            "server_id": "sandbox",
            "display_name": "Sandbox",
            "enabled": True,
            "rollout_scope": "global",
        },
    ).raise_for_status()

    # Division admin disables actions.email_send for div_credit -> denied immediately at broker!
    s.patch(
        "/v1/divisions/div_credit",
        json={"actor": "cfg_div", "enabled_tools": ["store1.*", "docs.*", "sandbox.*"]},
    ).raise_for_status()
    assert (
        b.post("/v1/task-tokens", json={"task_id": task["task_id"], "tool": "actions.email_send"}).status_code
        == 403
    )
    # Division admin CANNOT re-widen enabled_tools above current ceiling; platform_admin CAN restore it.
    assert (
        s.patch(
            "/v1/divisions/div_credit",
            json={"actor": "cfg_div", "enabled_tools": ["store1.*", "docs.*", "sandbox.*", "actions.email_send"]},
        ).status_code
        == 403
    )
    s.patch(
        "/v1/divisions/div_credit",
        json={"actor": "cfg_plat", "enabled_tools": ["store1.*", "docs.*", "sandbox.*", "actions.email_send"]},
    ).raise_for_status()
    s.post(f"/v1/tasks/{task['task_id']}/status", json={"status": "done"}).raise_for_status()


def test_declarative_multi_stage_approval_policy_simulator_and_separation_of_duties(apps, cfg_world):
    s = apps["session"]
    # Add a declarative 2-stage approval policy on sandbox.export for div_credit: Stage 1 Requester -> Stage 2 Compliance!
    pol = s.post(
        "/v1/approval-policies",
        json={
            "actor": "cfg_div",
            "name": "Credit sandbox export dual-approval",
            "owner_tier": "division",
            "division_id": "div_credit",
            "tool_pattern": "sandbox.export",
            "label_groups": ["cfg-cr"],
            "stages": [{"role": "requester"}, {"role": "compliance"}],
        },
    ).json()
    assert pol["policy_id"].startswith("apol_")

    # Policy Simulator confirms matching rule and stages before any task runs.
    sim = s.post(
        "/v1/policies/simulate-approval",
        json={
            "actor": "cfg_comp",
            "space_id": "div_credit-gen",
            "tool": "sandbox.export",
            "label_ids": [cfg_world["cr"]],
            "args": {"path": "out.csv"},
        },
    ).json()
    assert sim["required"] is True and len(sim["stages"]) == 2
    assert sim["stages"][0]["role"] == "requester" and sim["stages"][1]["role"] == "compliance"

    # Unmatched tool returns required=False.
    sim_ok = s.post(
        "/v1/policies/simulate-approval",
        json={
            "actor": "cfg_comp",
            "space_id": "div_credit-gen",
            "tool": "store1.search",
            "label_ids": [cfg_world["cr"]],
            "args": {},
        },
    ).json()
    assert sim_ok["required"] is False

    # Runtime gate creates a 2-stage approval when task reads cfg-cr and calls sandbox.export.
    t = s.post(
        "/v1/tasks", json={"space_id": "div_credit-gen", "requested_by": "cfg_user", "agent_role": "cfg_lead"}
    ).json()
    s.post(
        f"/v1/tasks/{t['task_id']}/reads",
        json={"server": "store1", "items": [{"label_id": cfg_world["cr"], "object_ref": "exp-1"}]},
    ).raise_for_status()
    gate = s.post(
        "/v1/tasks/check-tool-approval",
        json={"task_id": t["task_id"], "tool": "sandbox.export", "args": {"path": "out.csv"}},
    ).json()
    assert gate["status"] == "approval_required" and len(gate["stages"]) == 2
    apr_id = gate["approval_id"]

    # Stage 1: Compliance CANNOT skip ahead before Requester approves!
    assert (
        s.post(f"/v1/approvals/{apr_id}/decide", json={"principal_id": "cfg_comp", "allow": True}).status_code
        == 403
    )
    # Stage 1: Requester approves -> stays pending, advances to stage 1 (Compliance)!
    st1 = s.post(f"/v1/approvals/{apr_id}/decide", json={"principal_id": "cfg_user", "allow": True}).json()
    assert st1["status"] == "pending" and st1["current_stage"] == 1
    # Stage 2: Requester CANNOT approve stage 2; Compliance sees it in pending list and approves -> final approved!
    assert (
        s.post(f"/v1/approvals/{apr_id}/decide", json={"principal_id": "cfg_user", "allow": True}).status_code
        == 403
    )
    comp_pending = s.get("/v1/approvals", params={"principal_id": "cfg_comp"}).json()
    assert any(a["approval_id"] == apr_id for a in comp_pending)
    st2 = s.post(f"/v1/approvals/{apr_id}/decide", json={"principal_id": "cfg_comp", "allow": True}).json()
    assert st2["status"] == "approved"

    # Re-calling runtime gate now returns approved immediately!
    gate2 = s.post(
        "/v1/tasks/check-tool-approval",
        json={"task_id": t["task_id"], "tool": "sandbox.export", "args": {"path": "out.csv"}},
    ).json()
    assert gate2["status"] == "approved"
    s.post(f"/v1/tasks/{t['task_id']}/status", json={"status": "done"}).raise_for_status()


def test_division_space_admission_preview_edit_concurrency_and_playbooks(apps, cfg_world):
    s = apps["session"]
    # Division admin cannot create a space using a group outside their division (cfg-deal).
    assert (
        s.post(
            "/v1/divisions/div_credit/spaces",
            json={"actor": "cfg_div", "name": "Bad Space", "admission": [["cfg-deal"]]},
        ).status_code
        == 403
    )

    # Preview admission change on div_credit-gen (narrowing or changing label_mode).
    prev = s.post(
        "/v1/spaces/div_credit-gen/admission/preview",
        json={"actor": "cfg_div", "admission": [["cfg-cr", "cfg-res"]], "label_mode": "strict"},
    ).json()
    assert prev["current_members"] >= 2 and prev["would_remove_count"] == 0

    ep_before = s.get("/v1/spaces/div_credit-gen").json()["current_epoch"]
    updated = s.patch(
        "/v1/spaces/div_credit-gen/admission",
        json={"actor": "cfg_div", "admission": [["cfg-cr", "cfg-res"]], "label_mode": "strict"},
    ).json()
    assert updated["epoch"] == ep_before + 1

    # Per-room concurrency cap (div_credit cap = 2): 3rd concurrent root task gets 429!
    t1 = s.post(
        "/v1/tasks", json={"space_id": "div_credit-gen", "requested_by": "cfg_user", "agent_role": "cfg_lead"}
    ).json()
    t2 = s.post(
        "/v1/tasks", json={"space_id": "div_credit-gen", "requested_by": "cfg_user", "agent_role": "cfg_lead"}
    ).json()
    assert (
        s.post(
            "/v1/tasks",
            json={"space_id": "div_credit-gen", "requested_by": "cfg_user", "agent_role": "cfg_lead"},
        ).status_code
        == 429
    )
    s.post(f"/v1/tasks/{t1['task_id']}/status", json={"status": "done"}).raise_for_status()
    s.post(f"/v1/tasks/{t2['task_id']}/status", json={"status": "done"}).raise_for_status()

    # Versioned playbook creation & schedule toggle.
    pb1 = s.post(
        "/v1/playbooks",
        json={
            "actor": "cfg_div",
            "division_id": "div_credit",
            "space_id": "div_credit-gen",
            "slug": "stress-test",
            "name": "Credit +200bp Stress Test",
            "prompt_template": "Run +200bp stress test on {input}",
            "steps": [{"kind": "agent", "role": "lead"}, {"kind": "review_gate", "role": "reviewer"}],
            "schedule_cron": "0 7 * * 1-5",
            "schedule_enabled": False,
        },
    ).json()
    assert pb1["version"] == 1
    pb2 = s.patch(
        f"/v1/playbooks/{pb1['playbook_id']}/schedule", json={"actor": "cfg_div", "schedule_enabled": True}
    ).json()
    assert pb2["schedule_enabled"] is True


def test_audit_hardening_invariants_and_bypass_prevention(apps, cfg_world):
    s = apps["session"]
    # 1. C1: Division admin cannot squat personal_* space IDs or collide with existing space_ids.
    assert (
        s.post(
            "/v1/divisions/div_credit/spaces",
            json={
                "actor": "cfg_div",
                "name": "Squat",
                "admission": [["cfg-cr"]],
                "space_id": "personal_victim",
            },
        ).status_code
        == 400
    )
    assert (
        s.post(
            "/v1/divisions/div_credit/spaces",
            json={
                "actor": "cfg_div",
                "name": "Duplicate",
                "admission": [["cfg-cr"]],
                "space_id": "div_credit-gen",
            },
        ).status_code
        == 409
    )

    # 2. C2: Division admin cannot clear or customize space barriers.
    assert (
        s.post(
            "/v1/divisions/div_credit/spaces",
            json={"actor": "cfg_div", "name": "No Barrier", "admission": [["cfg-cr"]], "barriers": []},
        ).status_code
        == 403
    )
    assert (
        s.post(
            "/v1/divisions/div_credit/spaces",
            json={
                "actor": "cfg_div",
                "name": "Private Barrier",
                "admission": [["cfg-cr"]],
                "barriers": ["private"],
            },
        ).status_code
        == 403
    )

    # 3. C3: Division admin cannot overwrite/disable a Compliance policy by passing its policy_id!
    comp_pol = s.post(
        "/v1/approval-policies",
        json={
            "actor": "cfg_comp",
            "name": "Firm compliance rule",
            "owner_tier": "compliance",
            "tool_pattern": "actions.email_send",
            "stages": [{"role": "requester"}, {"role": "compliance"}],
            "enabled": True,
        },
    ).json()
    assert (
        s.post(
            "/v1/approval-policies",
            json={
                "actor": "cfg_div",
                "policy_id": comp_pol["policy_id"],
                "name": "Hijacked",
                "owner_tier": "division",
                "division_id": "div_credit",
                "tool_pattern": "actions.email_send",
                "stages": [{"role": "requester"}],
                "enabled": False,
            },
        ).status_code
        == 403
    )
    s.patch(
        f"/v1/approval-policies/{comp_pol['policy_id']}", json={"actor": "cfg_comp", "enabled": False}
    ).raise_for_status()

    # 4. H3: Simulator blocks cross-division probing and strips touched_groups for non-compliance admins.
    priv = s.post(
        "/v1/spaces",
        json={"kind": "private", "name": "Secret Private", "created_by": "cfg_comp", "members": []},
    ).json()
    assert (
        s.post(
            "/v1/policies/simulate-approval",
            json={"actor": "cfg_div", "space_id": priv["space_id"], "tool": "sandbox.export"},
        ).status_code
        == 404
    )
    assert (
        s.post(
            "/v1/policies/simulate-approval",
            json={"actor": "cfg_plat", "space_id": priv["space_id"], "tool": "sandbox.export"},
        ).status_code
        == 404
    )
    sim_div = s.post(
        "/v1/policies/simulate-approval",
        json={
            "actor": "cfg_div",
            "space_id": "div_credit-gen",
            "tool": "sandbox.export",
            "label_ids": [cfg_world["cr"]],
        },
    ).json()
    assert "touched_groups" not in sim_div

    # 5. H1: Call-id binding prevents replaying an approval across two invocations of sandbox.export;
    #    cancelling a task immediately cancels its pending approvals!
    t = s.post(
        "/v1/tasks", json={"space_id": "div_credit-gen", "requested_by": "cfg_user", "agent_role": "cfg_lead"}
    ).json()
    s.post(
        f"/v1/tasks/{t['task_id']}/reads",
        json={"server": "store1", "items": [{"label_id": cfg_world["cr"], "object_ref": "exp-2"}]},
    ).raise_for_status()
    g1 = s.post(
        "/v1/tasks/check-tool-approval",
        json={"task_id": t["task_id"], "tool": "sandbox.export", "args": {"path": "a.csv"}, "call_id": "c1"},
    ).json()
    g2 = s.post(
        "/v1/tasks/check-tool-approval",
        json={"task_id": t["task_id"], "tool": "sandbox.export", "args": {"path": "a.csv"}, "call_id": "c2"},
    ).json()
    assert g1["approval_id"] != g2["approval_id"]
    s.post(f"/v1/tasks/{t['task_id']}/status", json={"status": "cancelled"}).raise_for_status()
    assert s.get(f"/v1/approvals/{g1['approval_id']}").json()["status"] == "cancelled"
    assert (
        s.post(f"/v1/approvals/{g1['approval_id']}/decide", json={"principal_id": "cfg_user", "allow": True})
        .status_code
        == 409
        and s.get(f"/v1/approvals/{g1['approval_id']}").json()["status"] == "cancelled"
    )
    assert all(
        a["approval_id"] != g1["approval_id"]
        for a in s.get("/v1/approvals", params={"principal_id": "cfg_user"}).json()
    )

    # 6. H4: Cannot mark actions.* or sandbox.exec as replay-safe; invalid regexes rejected with 400;
    #    division_admin cannot relax strict -> per_person!
    assert (
        s.post(
            "/v1/connectors",
            json={
                "actor": "cfg_plat",
                "server_id": "sandbox",
                "display_name": "Sandbox",
                "replay_safe_tools": ["sandbox.exec"],
            },
        ).status_code
        == 400
    )
    assert (
        s.post(
            "/v1/config/platform",
            json={"actor": "cfg_plat", "reason": "bad regex", "export_deny_regex": "[unclosed"},
        ).status_code
        == 400
    )
    assert (
        s.patch(
            "/v1/spaces/div_credit-gen/admission",
            json={"actor": "cfg_div", "admission": [["cfg-cr"]], "label_mode": "per_person"},
        ).status_code
        == 403
    )

    # 7. Role revocation works and clears is_compliance; invalid playbook cron rejected.
    assert (
        s.post(
            "/v1/playbooks",
            json={
                "actor": "cfg_div",
                "division_id": "div_credit",
                "slug": "bad-cron",
                "name": "Bad Cron",
                "prompt_template": "hi there",
                "schedule_cron": "not a cron",
            },
        ).status_code
        == 400
    )
    s.post(
        "/v1/roles",
        json={"principal_id": "cfg_user", "role": "division_admin", "scope_id": "div_equities"},
    ).raise_for_status()
    assert any(r["role"] == "division_admin" for r in s.get("/v1/roles/cfg_user").json())
    s.request(
        "DELETE",
        "/v1/roles",
        json={"principal_id": "cfg_user", "role": "division_admin", "scope_id": "div_equities"},
    ).raise_for_status()
    assert all(r["role"] != "division_admin" for r in s.get("/v1/roles/cfg_user").json())


def test_audit_regressions_rbac_escalation_stale_approval_oracle_and_validation(apps, cfg_world):
    s, p = apps["session"], apps["policy"]

    # C2: Cross-tier privilege escalation & self-grant blocked in grant_role / revoke_role.
    assert (
        s.post(
            "/v1/roles",
            json={"principal_id": "cfg_comp", "role": "platform_admin", "scope_id": "*", "granted_by": "cfg_comp"},
        ).status_code
        == 403
    )
    assert (
        s.post(
            "/v1/roles",
            json={"principal_id": "cfg_user", "role": "platform_admin", "scope_id": "*", "granted_by": "cfg_comp"},
        ).status_code
        == 403
    )
    assert (
        s.request(
            "DELETE",
            "/v1/roles",
            json={"principal_id": "cfg_plat", "role": "platform_admin", "scope_id": "*", "revoked_by": "cfg_comp"},
        ).status_code
        == 403
    )
    assert (
        s.post(
            "/v1/roles",
            json={
                "principal_id": "cfg_plat",
                "role": "division_admin",
                "scope_id": "div_credit",
                "granted_by": "cfg_plat",
            },
        ).status_code
        == 403
    )

    # H8: Non-admin gets [] on GET /v1/approval-policies; platform_admin has compliance label_groups stripped;
    #     simulate-approval rejects missing/empty actor!
    comp_rule = s.post(
        "/v1/approval-policies",
        json={
            "actor": "cfg_comp",
            "name": "Secret deal-wall export rule",
            "owner_tier": "compliance",
            "tool_pattern": "actions.email_send",
            "label_groups": ["cfg-deal"],
            "stages": [{"role": "requester"}, {"role": "compliance"}],
            "enabled": True,
        },
    ).json()
    try:
        assert s.get("/v1/approval-policies", params={"viewer": "cfg_user"}).json() == []
        plat_pols = s.get("/v1/approval-policies", params={"viewer": "cfg_plat"}).json()
        plat_view = next(x for x in plat_pols if x["policy_id"] == comp_rule["policy_id"])
        assert plat_view["label_groups"] == []
        comp_pols = s.get("/v1/approval-policies", params={"viewer": "cfg_comp"}).json()
        comp_view = next(x for x in comp_pols if x["policy_id"] == comp_rule["policy_id"])
        assert comp_view["label_groups"] == ["cfg-deal"]
        assert (
            s.post(
                "/v1/policies/simulate-approval",
                json={"space_id": "div_credit-gen", "tool": "actions.email_send"},
            ).status_code
            == 422
        )
    finally:
        s.patch(
            f"/v1/approval-policies/{comp_rule['policy_id']}", json={"actor": "cfg_comp", "enabled": False}
        ).raise_for_status()

    # H4: Stale single-stage approval CANNOT satisfy a newly matched 2-stage policy after reading restricted data!
    pol_1stage = s.post(
        "/v1/approval-policies",
        json={
            "actor": "cfg_div",
            "name": "1-stage store1 export",
            "owner_tier": "division",
            "division_id": "div_credit",
            "tool_pattern": "actions.email_send",
            "stages": [{"role": "requester"}],
            "enabled": True,
        },
    ).json()
    pol_2stage = s.post(
        "/v1/approval-policies",
        json={
            "actor": "cfg_comp",
            "name": "2-stage credit email gate",
            "owner_tier": "compliance",
            "tool_pattern": "actions.email_send",
            "label_groups": ["cfg-cr"],
            "stages": [{"role": "requester"}, {"role": "compliance"}],
            "enabled": True,
        },
    ).json()
    try:
        t_up = s.post(
            "/v1/tasks", json={"space_id": "div_credit-gen", "requested_by": "cfg_user", "agent_role": "cfg_lead"}
        ).json()
        args = {"to": ["cfg_div"], "subject": "Upgrade test", "body": "hello"}
        # Before reading cfg-cr: only 1-stage [requester] matches -> requester approves -> status='approved'.
        g1 = s.post(
            "/v1/tasks/check-tool-approval",
            json={"task_id": t_up["task_id"], "tool": "actions.email_send", "args": args},
        ).json()
        assert g1["status"] == "approval_required" and len(g1["stages"]) == 1
        assert (
            s.post(f"/v1/approvals/{g1['approval_id']}/decide", json={"principal_id": "cfg_user", "allow": True})
            .json()["status"]
            == "approved"
        )
        # Task now reads cfg-cr -> re-calling check_tool_approval MUST upgrade approval to pending Stage 2 (compliance)!
        s.post(
            f"/v1/tasks/{t_up['task_id']}/reads",
            json={"server": "store1", "items": [{"label_id": cfg_world["cr"], "object_ref": "exp-up"}]},
        ).raise_for_status()
        g2 = s.post(
            "/v1/tasks/check-tool-approval",
            json={"task_id": t_up["task_id"], "tool": "actions.email_send", "args": args},
        ).json()
        assert g2["status"] == "approval_required" and len(g2["stages"]) == 2
        assert g2["stages"][1]["role"] == "compliance" and g2["stages"][1]["status"] == "pending"
        # Compliance approves stage 2 -> now approved!
        assert (
            s.post(f"/v1/approvals/{g2['approval_id']}/decide", json={"principal_id": "cfg_comp", "allow": True})
            .json()["status"]
            == "approved"
        )
        s.post(f"/v1/tasks/{t_up['task_id']}/status", json={"status": "done"}).raise_for_status()
    finally:
        s.patch(f"/v1/approval-policies/{pol_1stage['policy_id']}", json={"actor": "cfg_div", "enabled": False})
        s.patch(f"/v1/approval-policies/{pol_2stage['policy_id']}", json={"actor": "cfg_comp", "enabled": False})

    # M3, M6, L2, L3: empty admission [[]], division_id='global', invalid cron bounds, global division_admin stage,
    # and uniform 404 on out-of-scope private space in upsert_approval_policy.
    assert (
        s.post(
            "/v1/spaces",
            json={"kind": "division", "name": "Bad Empty", "created_by": "cfg_comp", "admission": [[]]},
        ).status_code
        == 400
    )
    assert (
        s.post(
            "/v1/divisions",
            json={"division_id": "global", "display_name": "Global Collision"},
        ).status_code
        == 400
    )
    for bad_cron in ("99 99 99 99 99", "0/0 * * * *", "* * * * *"):
        assert (
            s.post(
                "/v1/playbooks",
                json={
                    "actor": "cfg_div",
                    "division_id": "div_credit",
                    "space_id": "div_credit-gen",
                    "slug": "bad-cron-bounds",
                    "name": "Bad Cron",
                    "prompt_template": "hello",
                    "schedule_cron": bad_cron,
                },
            ).status_code
            == 400
        )
    assert (
        s.post(
            "/v1/approval-policies",
            json={
                "actor": "cfg_comp",
                "name": "Deadlock global div_admin",
                "owner_tier": "compliance",
                "tool_pattern": "sandbox.export",
                "stages": [{"role": "division_admin"}],
            },
        ).status_code
        == 400
    )
    priv2 = s.post(
        "/v1/spaces",
        json={"kind": "private", "name": "Oracle Room", "created_by": "cfg_comp", "members": []},
    ).json()
    assert (
        s.post(
            "/v1/approval-policies",
            json={
                "actor": "cfg_plat",
                "name": "Probe private",
                "owner_tier": "platform",
                "space_id": priv2["space_id"],
                "tool_pattern": "sandbox.export",
                "stages": [{"role": "requester"}],
            },
        ).status_code
        == 404
    )

    # M4: policy-svc /v1/permitted respects runtime platform_config.default_label_mode='strict'!
    dual_lid = p.post("/v1/labels:intern", json={"any_of": ["cfg-cr", "cfg-eq"]}).json()["label_id"]
    p_per = p.post("/v1/permitted", json={"readers": ["cfg_user", "cfg_plat"]}).json()["label_ids"]
    assert dual_lid not in p_per  # cfg_plat holds neither cfg-cr nor cfg-eq
    # Use two readers holding opposite groups of any_of: cfg_user (cfg-cr) + a new eq_user (cfg-eq).
    s.post(
        "/v1/principals",
        json={"principal_id": "cfg_eq_only", "display_name": "Eq Only", "barrier": "public", "groups": ["cfg-eq"]},
    ).raise_for_status()
    assert dual_lid in p.post("/v1/permitted", json={"readers": ["cfg_user", "cfg_eq_only"]}).json()["label_ids"]
    s.post(
        "/v1/config/platform",
        json={"actor": "cfg_comp", "reason": "test strict permitted", "default_label_mode": "strict"},
    ).raise_for_status()
    try:
        assert (
            dual_lid
            not in p.post("/v1/permitted", json={"readers": ["cfg_user", "cfg_eq_only"]}).json()["label_ids"]
        )
    finally:
        s.post(
            "/v1/config/platform",
            json={"actor": "cfg_comp", "reason": "restore per_person", "default_label_mode": "per_person"},
        ).raise_for_status()


def test_h2_office_tools_inherit_export_and_load_data_policies_and_card_fields(apps, cfg_world):
    """H2: sandbox.export and sandbox.load_data policies & disabled_tools cannot be bypassed via office_* tools."""
    s = apps["session"]
    pol_exp = s.post(
        "/v1/approval-policies",
        json={
            "actor": "cfg_comp",
            "name": "H2 Office export parity",
            "owner_tier": "compliance",
            "division_id": "div_credit",
            "tool_pattern": "sandbox.export",
            "stages": [{"role": "requester"}, {"role": "compliance"}],
        },
    ).json()
    pol_load = s.post(
        "/v1/approval-policies",
        json={
            "actor": "cfg_comp",
            "name": "H2 Office load parity",
            "owner_tier": "compliance",
            "division_id": "div_credit",
            "tool_pattern": "sandbox.load_data",
            "stages": [{"role": "requester"}],
        },
    ).json()
    t = s.post(
        "/v1/tasks", json={"space_id": "div_credit-gen", "requested_by": "cfg_user", "agent_role": "cfg_lead"}
    ).json()
    try:
        # office_create with export_artifact=True inherits sandbox.export dual-approval!
        g_exp = s.post(
            "/v1/tasks/check-tool-approval",
            json={
                "task_id": t["task_id"],
                "tool": "sandbox.office_create",
                "args": {"path": "m.xlsx", "export_artifact": True},
            },
        ).json()
        assert g_exp["status"] == "approval_required" and len(g_exp["stages"]) == 2

        # office_create with export_artifact=False does NOT trigger sandbox.export!
        g_local = s.post(
            "/v1/tasks/check-tool-approval",
            json={
                "task_id": t["task_id"],
                "tool": "sandbox.office_create",
                "args": {"path": "m.xlsx", "export_artifact": False},
            },
        ).json()
        assert g_local["status"] == "ok"

        # office_mutate with source/output_path/export_artifact=True populates card fields and triggers sandbox.export!
        g_mut = s.post(
            "/v1/tasks/check-tool-approval",
            json={
                "task_id": t["task_id"],
                "tool": "sandbox.office_mutate",
                "args": {"source": "a.docx", "output_path": "b.docx", "export_artifact": True},
            },
        ).json()
        assert g_mut["status"] == "approval_required"
        card = next(
            a for a in s.get("/v1/approvals", params={"principal_id": "cfg_user"}).json() if a["approval_id"] == g_mut["approval_id"]
        )
        assert card["summary"]["source"] == "a.docx" and card["summary"]["output_path"] == "b.docx"
        assert card["summary"]["export_artifact"] is True

        # office_inspect with artifact_id triggers sandbox.load_data policy; without artifact_id it does not!
        g_insp_art = s.post(
            "/v1/tasks/check-tool-approval",
            json={"task_id": t["task_id"], "tool": "sandbox.office_inspect", "args": {"artifact_id": "art_123"}},
        ).json()
        assert g_insp_art["status"] == "approval_required"
        g_insp_path = s.post(
            "/v1/tasks/check-tool-approval",
            json={"task_id": t["task_id"], "tool": "sandbox.office_inspect", "args": {"path": "a.docx"}},
        ).json()
        assert g_insp_path["status"] == "ok"

        # disabled_tools=['sandbox.export'] blocks office_create(export_artifact=True) but allows export_artifact=False!
        s.post(
            "/v1/config/platform",
            json={"actor": "cfg_comp", "reason": "test disabled export parity", "disabled_tools": ["sandbox.export"]},
        ).raise_for_status()
        try:
            g_blk = s.post(
                "/v1/tasks/check-tool-approval",
                json={"task_id": t["task_id"], "tool": "sandbox.office_create", "args": {"path": "x.docx", "export_artifact": True}},
            ).json()
            assert g_blk["status"] == "blocked"
            g_ok = s.post(
                "/v1/tasks/check-tool-approval",
                json={"task_id": t["task_id"], "tool": "sandbox.office_create", "args": {"path": "x.docx", "export_artifact": False}},
            ).json()
            assert g_ok["status"] == "ok"
        finally:
            s.post(
                "/v1/config/platform",
                json={"actor": "cfg_comp", "reason": "restore disabled tools", "disabled_tools": []},
            ).raise_for_status()
    finally:
        s.patch(f"/v1/approval-policies/{pol_exp['policy_id']}", json={"actor": "cfg_comp", "enabled": False}).raise_for_status()
        s.patch(f"/v1/approval-policies/{pol_load['policy_id']}", json={"actor": "cfg_comp", "enabled": False}).raise_for_status()
        s.post(f"/v1/tasks/{t['task_id']}/status", json={"status": "done"}).raise_for_status()


def test_admin_delete_policy_rbac_division_space_metadata_and_bridge_patch(apps, cfg_world):
    """Verify delete approval policy RBAC, admin division-space admission metadata, and bridge edit PATCH."""
    s = apps["session"]
    # 1. Compliance creates a compliance policy; division & platform admins CANNOT delete it; compliance CAN.
    comp_pol = s.post(
        "/v1/approval-policies",
        json={
            "actor": "cfg_comp",
            "name": "Temp Compliance Gate",
            "owner_tier": "compliance",
            "tool_pattern": "actions.email_send",
            "stages": [{"role": "compliance"}],
        },
    ).json()
    assert (
        s.delete(f"/v1/approval-policies/{comp_pol['policy_id']}", params={"actor": "cfg_div"}).status_code
        == 403
    )
    assert (
        s.delete(f"/v1/approval-policies/{comp_pol['policy_id']}", params={"actor": "cfg_plat"}).status_code
        == 403
    )
    del_ok = s.delete(f"/v1/approval-policies/{comp_pol['policy_id']}", params={"actor": "cfg_comp"})
    assert del_ok.status_code == 200 and del_ok.json()["deleted"] is True
    assert all(
        p["policy_id"] != comp_pol["policy_id"]
        for p in s.get("/v1/approval-policies", params={"viewer": "cfg_comp"}).json()
    )

    # 2. Division admin CAN create and delete their own division policy.
    div_pol = s.post(
        "/v1/approval-policies",
        json={
            "actor": "cfg_div",
            "name": "Temp Division Gate",
            "owner_tier": "division",
            "division_id": "div_credit",
            "tool_pattern": "sandbox.export",
            "stages": [{"role": "requester"}],
        },
    ).json()
    assert (
        s.delete(f"/v1/approval-policies/{div_pol['policy_id']}", params={"actor": "cfg_plat"}).status_code
        == 403
    )
    assert (
        s.delete(f"/v1/approval-policies/{div_pol['policy_id']}", params={"actor": "cfg_div"}).status_code
        == 200
    )

    # 3. /v1/admin/division-spaces returns admission, barriers, and label_mode so admins see active space policies.
    sp_resp = s.post(
        "/v1/divisions/div_credit/spaces",
        json={"actor": "cfg_div", "name": "Credit Metadata Desk", "admission": [["cfg-cr"]]},
    )
    assert sp_resp.status_code == 200, sp_resp.text
    sp = sp_resp.json()
    adm_spaces = s.get("/v1/admin/division-spaces", params={"viewer": "cfg_div"}).json()
    found_sp = next((x for x in adm_spaces if x["space_id"] == sp["space_id"]), None)
    assert found_sp is not None
    assert found_sp["admission"] == [["cfg-cr"]]
    assert isinstance(found_sp["barriers"], list)
    assert "label_mode" in found_sp

    # 4. PATCH /v1/channel-bindings/{id} updates external_channel_name & webhook_url (enforcing HTTPS/SSRF guard).
    b = s.post(
        "/v1/channel-bindings",
        json={
            "actor": "cfg_div",
            "space_id": sp["space_id"],
            "provider": "slack",
            "external_channel_id": "C998877",
            "external_channel_name": "#old-desk",
        },
    ).json()
    patched = s.patch(
        f"/v1/channel-bindings/{b['binding_id']}",
        json={
            "actor": "cfg_div",
            "external_channel_name": "#credit-desk-renamed",
            "webhook_url": "https://hooks.slack.com/services/T000/B000/XXX",
            "post_agent_answers": False,
        },
    )
    assert patched.status_code == 200
    assert patched.json()["external_channel_name"] == "#credit-desk-renamed"
    assert patched.json()["webhook_url"] == "https://hooks.slack.com/services/T000/B000/XXX"
    assert patched.json()["post_agent_answers"] is False
    bad_ssrf = s.patch(
        f"/v1/channel-bindings/{b['binding_id']}",
        json={"actor": "cfg_div", "webhook_url": "http://127.0.0.1/evil"},
    )
    assert bad_ssrf.status_code == 400
    s.delete(f"/v1/channel-bindings/{b['binding_id']}", params={"actor": "cfg_div"}).raise_for_status()
