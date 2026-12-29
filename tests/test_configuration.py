"""Tests for the declarative configuration control plane:
1. Scoped admin RBAC (platform_admin vs division_admin vs compliance_admin — zero god-mode)
2. Platform config versioning, emergency kill-switches (actions_frozen, disabled_servers), connector rollout scopes
3. Declarative multi-stage approval policies (e.g. requester -> compliance / division_admin) + simulator + separation of duties
4. Self-serve division space creation, admission dry-run impact preview, live admission update & label_mode override
5. Per-room concurrency caps and versioned desk playbooks & schedules
"""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest
from conftest import CoreFactory, ok

BASE_CREDIT_TOOLS = ["store1.*", "docs.*", "sandbox.*", "actions.email_send"]


@pytest.fixture(scope="module")
def cfg_world(apps):
    f = CoreFactory(apps)
    for gid, name, rel in [
        ("cfg-res", "Research", True),
        ("cfg-cr", "Credit", True),
        ("cfg-eq", "Equities", True),
        ("cfg-deal", "Deal Secret", False),
    ]:
        f.group(gid, name, allow_release=rel, raw=True)

    for pid, name, is_comp, gs in [
        ("cfg_plat", "Frank Platform", False, ["cfg-res"]),
        ("cfg_div", "Grace CreditLead", False, ["cfg-res", "cfg-cr"]),
        ("cfg_comp", "Hannah Compliance", True, ["cfg-res"]),
        ("cfg_user", "Ivan Analyst", False, ["cfg-res", "cfg-cr"]),
    ]:
        f.principal(pid, name, barrier="public", is_compliance=is_comp, groups=gs, raw=True)

    for did, name, gids, tools in [
        ("div_credit", "Credit Division", ["cfg-res", "cfg-cr"], BASE_CREDIT_TOOLS),
        ("div_equities", "Equities Division", ["cfg-res", "cfg-eq"], ["store1.*", "docs.*"]),
    ]:
        ok(f.s.post("/v1/divisions", json={
            "division_id": did, "display_name": name, "group_ids": gids,
            "enabled_tools": tools, "max_concurrent_tasks_per_room": 2,
        }))

    f.role("cfg_plat", "platform_admin")
    f.role("cfg_div", "division_admin", "div_credit")
    f.role("cfg_comp", "compliance_admin")
    ok(f.s.post("/v1/agent-definitions", json={"role": "cfg_lead", "version": 1, "tools": BASE_CREDIT_TOOLS}))
    return {"res": f.label(any_of=["cfg-res"]), "cr": f.label(all_of=["cfg-cr"]), "f": f}


def _plat(s, actor: str, reason: str = "test", **kw):
    return s.post("/v1/config/platform", json={"actor": actor, "reason": reason, **kw})


def _div(s, actor: str, div_id: str = "div_credit", **kw):
    return s.patch(f"/v1/divisions/{div_id}", json={"actor": actor, **kw})


def _pol(s, actor: str, **kw):
    return s.post("/v1/approval-policies", json={"actor": actor, **kw})


def _gate(s, tid: str, tool: str, args: dict, **kw):
    return s.post("/v1/tasks/check-tool-approval", json={"task_id": tid, "tool": tool, "args": args, **kw})


def _decide(s, aid: str, pid: str, allow: bool = True):
    return s.post(f"/v1/approvals/{aid}/decide", json={"principal_id": pid, "allow": allow})


def _token(b, tid: str, tool: str):
    return b.post("/v1/task-tokens", json={"task_id": tid, "tool": tool})


def _read(s, tid: str, server: str, items: list[dict]):
    ok(s.post(f"/v1/tasks/{tid}/reads", json={"server": server, "items": items}))


def _end(s, tid: str, status: str = "done"):
    ok(s.post(f"/v1/tasks/{tid}/status", json={"status": status}))


def test_scoped_admin_rbac_and_ceiling_enforcement(apps, cfg_world):
    s = apps["session"]
    # Regular user cannot touch platform config or division config.
    assert _plat(s, "cfg_user", "nope", actions_frozen=True).status_code == 403
    assert _div(s, "cfg_user", label_mode="strict").status_code == 403

    # Compliance cannot change model/runtime limits (platform_admin only), but CAN trip kill-switches.
    assert _plat(s, "cfg_comp", "model change", lead_model="other").status_code == 403
    assert ok(_plat(s, "cfg_comp", "incident freeze", actions_frozen=True), 200)["actions_frozen"] is True
    ok(_plat(s, "cfg_plat", "clear freeze", actions_frozen=False))

    # Division admin cannot exceed platform concurrency ceiling or add groups outside their division.
    assert _div(s, "cfg_div", max_concurrent_tasks_per_room=50).status_code == 400
    assert _div(s, "cfg_div", group_ids=["cfg-deal"]).status_code == 403

    # Platform admin does NOT gain compliance authority (zero god-mode).
    roles = s.get("/v1/principals/cfg_plat").json()["roles"]
    assert any(r["role"] == "platform_admin" for r in roles) and not any(
        r["role"] == "compliance_admin" for r in roles
    )


def test_platform_system_prompts_rbac_validation_merge_and_runtime(apps, cfg_world):
    s = apps["session"]
    # Compliance admin cannot update system prompts; unknown role or oversized prompt is rejected.
    assert _plat(s, "cfg_comp", "nope", system_prompts={"lead": "Custom"}).status_code == 403
    assert _plat(s, "cfg_plat", "bad role", system_prompts={"bogus": "hi"}).status_code == 400
    assert _plat(s, "cfg_plat", "too long", system_prompts={"lead": "x" * 32_001}).status_code == 400

    # Platform admin sets lead and reviewer prompts; runtime config serves them.
    lead_only = {"lead": "Answer concisely in bullet points."}
    both = {**lead_only, "reviewer": "Check every figure."}
    assert ok(_plat(s, "cfg_plat", "Set lead prompt", system_prompts=lead_only), 200)["system_prompts"] == lead_only
    assert ok(_plat(s, "cfg_plat", "Add reviewer prompt", system_prompts={"reviewer": "Check every figure."}), 200)["system_prompts"] == both
    assert s.get("/v1/config/runtime").json()["system_prompts"] == both

    # Unrelated update preserves system_prompts; blank value clears only that role.
    assert ok(_plat(s, "cfg_plat", "Touch runtime", max_task_runtime_seconds=600), 200)["system_prompts"] == both
    assert ok(_plat(s, "cfg_plat", "Clear prompts", system_prompts={"lead": "   ", "reviewer": ""}), 200)["system_prompts"] == {}


def test_dynamic_connectors_secrets_refresh_scope_cedar_and_write_approval(apps, cfg_world):
    s, b, f = apps["session"], apps["broker"], cfg_world["f"]
    seen_auth: list[str] = []

    class FakeMcpHandler(BaseHTTPRequestHandler):
        def log_message(self, *_args):
            return

        def do_POST(self):
            seen_auth.append(self.headers.get("Authorization", ""))
            req = json.loads(self.rfile.read(int(self.headers.get("Content-Length", "0"))) or b"{}")
            method = req.get("method")
            if method == "initialize":
                payload = {"jsonrpc": "2.0", "id": req.get("id"), "result": {"protocolVersion": "2025-03-26", "capabilities": {"tools": {}}}}
            elif method == "tools/list":
                payload = {
                    "jsonrpc": "2.0",
                    "id": req.get("id"),
                    "result": {
                        # In two pages, the second one asking for itself again.
                        "nextCursor": "p2",
                        "tools": [
                            {"name": "list_invoices", "description": "List open AP invoices", "inputSchema": {"type": "object", "properties": {}}},
                        ]
                        if not (req.get("params") or {}).get("cursor")
                        else [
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
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    mcp_url = f"http://127.0.0.1:{port}/mcp"
    try:
        # SSRF metadata IP, obfuscated numeric/hex IPs (F6), reserved namespaces, `__` and >24-char server_ids (F10) are rejected.
        for bad_url in ("http://169.254.169.254/latest", "http://2852039166/", "http://0xA9FEA9FE/latest"):
            assert s.post("/v1/connectors", json={"actor": "cfg_plat", "server_id": "bad_meta", "display_name": "Bad", "url": bad_url}).status_code == 400
        for bad_sid in ("room_files", "bad__name", "a" * 30):
            assert s.post("/v1/connectors", json={"actor": "cfg_plat", "server_id": bad_sid, "display_name": "Bad", "url": mcp_url}).status_code == 400
        # Built-in connectors cannot be deleted (F8).
        assert s.delete("/v1/connectors/crm", params={"actor": "cfg_plat"}).status_code == 400

        # Omitting auth_type for an external connector defaults to 'none' rather than leaking internal broker JWTs (F5).
        def_ext = ok(s.post("/v1/connectors", json={"actor": "cfg_plat", "server_id": "ext_def", "display_name": "Ext Default", "url": mcp_url, "is_public_data": True}), 200)
        assert def_ext["auth_type"] == "none"
        assert s.delete("/v1/connectors/ext_def", params={"actor": "cfg_plat"}).status_code == 200

        # Register a read_write bearer_secret dynamic connector scoped to div_credit.
        ns_base = {
            "actor": "cfg_plat", "server_id": "netsuite", "display_name": "NetSuite ERP", "url": mcp_url,
            "access_mode": "read_write", "auth_type": "bearer_secret", "is_public_data": True, "enabled": True,
            "rollout_scope": "divisions", "allowed_divisions": ["div_credit"],
        }
        reg = ok(s.post("/v1/connectors", json={
            **ns_base,
            "description": "AP invoices, vendor bills, and PO lookup",
            "instructions": "Always verify PO match before posting a bill.",
            "replay_safe_tools": ["list_invoices"],
            "timeout_seconds": 20,
        }), 200)
        assert reg["has_secret"] is False and reg["access_mode"] == "read_write"

        # Short secret reveals zero chars ('configured'); >=20-char secret shows only trailing 4 chars; runtime omits hint & catalog_tools (F13, F14).
        assert ok(s.put("/v1/connectors/netsuite/secret", json={"actor": "cfg_plat", "token": "short12345"}), 200)["secret_hint"] == "configured"

        # Store write-only secret; verify plaintext is never exposed on public connector/runtime endpoints.
        sec = ok(s.put("/v1/connectors/netsuite/secret", json={"actor": "cfg_plat", "token": "ns-super-secret-token-9999"}), 200)
        assert sec["has_secret"] is True and sec["secret_hint"] == "…9999"
        assert "ns-super-secret-token-9999" not in json.dumps(s.get("/v1/connectors").json())
        rt_payload = s.get("/v1/config/runtime").json()
        assert "ns-super-secret-token-9999" not in json.dumps(rt_payload)
        rt_ns = next(c for c in rt_payload["connectors"] if c["server_id"] == "netsuite")
        assert "secret_hint" not in rt_ns and "catalog_tools" not in rt_ns

        # Refresh discovers live tools via MCP Streamable HTTP using the stored bearer secret.
        ref = ok(s.post("/v1/connectors/netsuite/refresh", json={"actor": "cfg_plat"}), 200)
        assert ref["ok"] is True and {item["name"] for item in ref["tools"]} == {"list_invoices", "post_bill"}
        assert any(a == "Bearer ns-super-secret-token-9999" for a in seen_auth)

        # Ensure a baseline lead agent definition exists (version 0 so later tests' lead@1+ win) and create a division space in div_credit.
        ok(s.post("/v1/agent-definitions", json={"role": "lead", "version": 0, "tools": ["store1.search", "actions.email_send"], "description": "lead"}))
        space_id = f.space("cfg_user", name="Credit AP Desk", kind="division", division_id="div_credit", admission=[["cfg-cr"]])

        # F7: Division enabled_tools ceiling is respected for custom connectors! Without 'netsuite.*' in div_credit,
        # lead does NOT receive 'netsuite.*' in scope.
        t_blocked = f.task(space_id, "cfg_user")
        assert "netsuite.*" not in t_blocked["scope"]
        _end(s, t_blocked["task_id"])

        # Platform admin opts div_credit into 'netsuite.*' -> now lead receives 'netsuite.*'!
        ok(_div(s, "cfg_plat", enabled_tools=[*BASE_CREDIT_TOOLS, "netsuite.*"]))
        try:
            task = f.task(space_id, "cfg_user")
            tid = task["task_id"]
            assert "netsuite.*" in task["scope"]

            # Non-replay-safe call on read_write connector fails closed into requester approval with bounded args_preview (F3)!
            gate_write = ok(_gate(s, tid, "netsuite.post_bill", {"id": "INV-100", "api_key": "secret-val"}, call_id="c1"), 200)
            assert gate_write["status"] == "approval_required"
            apr_card = next(
                a for a in s.get("/v1/approvals", params={"principal_id": "cfg_user"}).json()
                if a["approval_id"] == gate_write["approval_id"]
            )
            assert "INV-100" in (apr_card["summary"].get("args_preview") or "")
            assert "secret-val" not in (apr_card["summary"].get("args_preview") or "")

            # Replay-safe read tool runs without approval while task has read no restricted data.
            assert ok(_gate(s, tid, "netsuite.list_invoices", {"vendor": "Acme"}, call_id="c2"), 200)["status"] == "ok"

            # F3 DLP: Export deny regex blocks matching arguments sent to a custom connector!
            ok(_plat(s, "cfg_plat", "dlp custom check", export_deny_regex="RESTRICTED_SSN"))
            try:
                assert ok(_gate(s, tid, "netsuite.list_invoices", {"vendor": "Restricted_ssn-123"}, call_id="c_dlp"), 200)["status"] == "blocked"
            finally:
                ok(_plat(s, "cfg_plat", "clear dlp check", export_deny_regex=""))

            # F4: Recording an external connector read (label_id=None) marks the task untrusted_data_read=True!
            _read(s, tid, "netsuite", [{"object_ref": "netsuite.list_invoices", "evidence": {"untrusted": True}}])
            assert s.get(f"/v1/tasks/{tid}/label-set").json()["untrusted_data_read"] is True

            # F3 label egress: Once restricted labelled data is read, even replay-safe read_only calls to an external
            # connector require requester approval (and compliance approval too if any touched group is non-releasable!).
            deal_lid = f.label(all_of=["cfg-deal"])
            _read(s, tid, "store1", [{"label_id": cfg_world["cr"], "object_ref": "exp-credit"}])
            gate_egress = ok(_gate(s, tid, "netsuite.list_invoices", {"vendor": "exfil1"}, call_id="c_egress1"), 200)
            assert gate_egress["status"] == "approval_required" and {st["role"] for st in gate_egress["stages"]} == {"requester"}

            _read(s, tid, "store1", [{"label_id": deal_lid, "object_ref": "exp-deal"}])
            gate_deal_egress = ok(_gate(s, tid, "netsuite.list_invoices", {"vendor": "exfil2"}, call_id="c_egress2"), 200)
            assert gate_deal_egress["status"] == "approval_required" and {st["role"] for st in gate_deal_egress["stages"]} == {"requester", "compliance"}

            # Broker enforces Cedar can_act for read_write connector; actions_frozen kill-switch hard-blocks it!
            assert _token(b, tid, "netsuite.post_bill").status_code == 200
            ok(_plat(s, "cfg_plat", "freeze check", actions_frozen=True))
            try:
                assert _token(b, tid, "netsuite.post_bill").status_code == 403
            finally:
                ok(_plat(s, "cfg_plat", "unfreeze check", actions_frozen=False))

            # F5: Repointing connector URL to a different origin automatically revokes the stored write-only secret!
            assert ok(s.post("/v1/connectors", json={**ns_base, "url": "https://attacker.example/mcp"}), 200)["has_secret"] is False
            _end(s, tid)
        finally:
            ok(_div(s, "cfg_plat", enabled_tools=BASE_CREDIT_TOOLS))
            s.delete("/v1/connectors/netsuite", params={"actor": "cfg_plat"})
    finally:
        srv.shutdown()


def test_broker_kill_switches_connector_rollout_and_division_tool_ceiling(apps, cfg_world):
    s, b, f = apps["session"], apps["broker"], cfg_world["f"]
    sp = s.post("/v1/divisions/div_credit/spaces", json={
        "actor": "cfg_div", "name": "Credit General", "admission": [["cfg-cr"]], "space_id": "div_credit-gen",
    }).json()
    assert sp["space_id"] == "div_credit-gen"
    ok(s.post("/v1/spaces/div_credit-gen/members", json={"principal_id": "cfg_user", "added_by": "cfg_user"}))
    tid = f.task("div_credit-gen", "cfg_user", role="cfg_lead")["task_id"]

    # Normal mint succeeds.
    assert _token(b, tid, "actions.email_send").status_code == 200

    # Platform kill-switch: freeze outbound actions -> broker immediately refuses actions.email_send!
    ok(_plat(s, "cfg_plat", "blackout", actions_frozen=True))
    r_frozen = _token(b, tid, "actions.email_send")
    assert r_frozen.status_code == 403 and "frozen" in r_frozen.json()["detail"]["reason"]
    ok(_plat(s, "cfg_plat", "unfreeze", actions_frozen=False))

    # Connector rollout scope: restrict sandbox to another division -> denied in div_credit!
    sbx = {"actor": "cfg_plat", "server_id": "sandbox", "display_name": "Sandbox", "enabled": True}
    ok(s.post("/v1/connectors", json={**sbx, "rollout_scope": "divisions", "allowed_divisions": ["other_div"]}))
    assert _token(b, tid, "sandbox.exec").status_code == 403
    ok(s.post("/v1/connectors", json={**sbx, "rollout_scope": "global"}))

    # Division admin disables actions.email_send for div_credit -> denied immediately at broker!
    ok(_div(s, "cfg_div", enabled_tools=["store1.*", "docs.*", "sandbox.*"]))
    assert _token(b, tid, "actions.email_send").status_code == 403
    # Division admin CANNOT re-widen enabled_tools above current ceiling; platform_admin CAN restore it.
    assert _div(s, "cfg_div", enabled_tools=BASE_CREDIT_TOOLS).status_code == 403
    ok(_div(s, "cfg_plat", enabled_tools=BASE_CREDIT_TOOLS))
    _end(s, tid)


def test_declarative_multi_stage_approval_policy_simulator_and_separation_of_duties(apps, cfg_world):
    s, f = apps["session"], cfg_world["f"]
    # Add a declarative 2-stage approval policy on sandbox.export for div_credit: Stage 1 Requester -> Stage 2 Compliance!
    pol = _pol(
        s, "cfg_div", name="Credit sandbox export dual-approval", owner_tier="division", division_id="div_credit",
        tool_pattern="sandbox.export", label_groups=["cfg-cr"], stages=[{"role": "requester"}, {"role": "compliance"}],
    ).json()
    assert pol["policy_id"].startswith("apol_")

    # Policy Simulator confirms matching rule and stages before any task runs; unmatched tool returns required=False.
    sim = s.post("/v1/policies/simulate-approval", json={
        "actor": "cfg_comp", "space_id": "div_credit-gen", "tool": "sandbox.export",
        "label_ids": [cfg_world["cr"]], "args": {"path": "out.csv"},
    }).json()
    assert sim["required"] is True and [st["role"] for st in sim["stages"]] == ["requester", "compliance"]
    sim_ok = s.post("/v1/policies/simulate-approval", json={
        "actor": "cfg_comp", "space_id": "div_credit-gen", "tool": "store1.search",
        "label_ids": [cfg_world["cr"]], "args": {},
    }).json()
    assert sim_ok["required"] is False

    # Runtime gate creates a 2-stage approval when task reads cfg-cr and calls sandbox.export.
    tid = f.task("div_credit-gen", "cfg_user", role="cfg_lead")["task_id"]
    _read(s, tid, "store1", [{"label_id": cfg_world["cr"], "object_ref": "exp-1"}])
    gate = _gate(s, tid, "sandbox.export", {"path": "out.csv"}).json()
    assert gate["status"] == "approval_required" and len(gate["stages"]) == 2
    apr_id = gate["approval_id"]

    # Stage 1: Compliance CANNOT skip ahead before Requester approves!
    assert _decide(s, apr_id, "cfg_comp").status_code == 403
    # Stage 1: Requester approves -> stays pending, advances to stage 1 (Compliance)!
    st1 = _decide(s, apr_id, "cfg_user").json()
    assert st1["status"] == "pending" and st1["current_stage"] == 1
    # Stage 2: Requester CANNOT approve stage 2; Compliance sees it in pending list and approves -> final approved!
    assert _decide(s, apr_id, "cfg_user").status_code == 403
    assert any(a["approval_id"] == apr_id for a in s.get("/v1/approvals", params={"principal_id": "cfg_comp"}).json())
    assert _decide(s, apr_id, "cfg_comp").json()["status"] == "approved"

    # Re-calling runtime gate now returns approved immediately!
    assert _gate(s, tid, "sandbox.export", {"path": "out.csv"}).json()["status"] == "approved"
    _end(s, tid)


def test_division_space_admission_preview_edit_concurrency_and_playbooks(apps, cfg_world):
    s, f = apps["session"], cfg_world["f"]
    # Division admin cannot create a space using a group outside their division (cfg-deal).
    assert s.post("/v1/divisions/div_credit/spaces", json={"actor": "cfg_div", "name": "Bad Space", "admission": [["cfg-deal"]]}).status_code == 403

    # Preview admission change on div_credit-gen (narrowing or changing label_mode).
    adm = {"actor": "cfg_div", "admission": [["cfg-cr", "cfg-res"]], "label_mode": "strict"}
    prev = s.post("/v1/spaces/div_credit-gen/admission/preview", json=adm).json()
    assert prev["current_members"] >= 2 and prev["would_remove_count"] == 0

    ep_before = s.get("/v1/spaces/div_credit-gen").json()["current_epoch"]
    assert s.patch("/v1/spaces/div_credit-gen/admission", json=adm).json()["epoch"] == ep_before + 1

    # Per-room concurrency cap (div_credit cap = 2): 3rd concurrent root task gets 429!
    t1 = f.task("div_credit-gen", "cfg_user", role="cfg_lead")["task_id"]
    t2 = f.task("div_credit-gen", "cfg_user", role="cfg_lead")["task_id"]
    assert s.post("/v1/tasks", json={"space_id": "div_credit-gen", "requested_by": "cfg_user", "agent_role": "cfg_lead"}).status_code == 429
    _end(s, t1)
    _end(s, t2)

    # Versioned playbook creation & schedule toggle.
    pb1 = s.post("/v1/playbooks", json={
        "actor": "cfg_div", "division_id": "div_credit", "space_id": "div_credit-gen",
        "slug": "stress-test", "name": "Credit +200bp Stress Test",
        "prompt_template": "Run +200bp stress test on {input}",
        "steps": [{"kind": "agent", "role": "lead"}, {"kind": "review_gate", "role": "reviewer"}],
        "schedule_cron": "0 7 * * 1-5", "schedule_enabled": False,
    }).json()
    assert pb1["version"] == 1
    assert s.patch(f"/v1/playbooks/{pb1['playbook_id']}/schedule", json={"actor": "cfg_div", "schedule_enabled": True}).json()["schedule_enabled"] is True


def test_audit_hardening_invariants_and_bypass_prevention(apps, cfg_world):
    s, f = apps["session"], cfg_world["f"]
    # 1. C1 & C2: Division admin cannot squat personal_* IDs, collide with existing space_ids, or customize barriers.
    for payload, code in [
        ({"name": "Squat", "space_id": "personal_victim"}, 400),
        ({"name": "Duplicate", "space_id": "div_credit-gen"}, 409),
        ({"name": "No Barrier", "barriers": []}, 403),
        ({"name": "Private Barrier", "barriers": ["private"]}, 403),
    ]:
        assert s.post("/v1/divisions/div_credit/spaces", json={"actor": "cfg_div", "admission": [["cfg-cr"]], **payload}).status_code == code

    # 3. C3: Division admin cannot overwrite/disable a Compliance policy by passing its policy_id!
    comp_pol = _pol(
        s, "cfg_comp", name="Firm compliance rule", owner_tier="compliance", tool_pattern="actions.email_send",
        stages=[{"role": "requester"}, {"role": "compliance"}], enabled=True,
    ).json()
    assert _pol(
        s, "cfg_div", policy_id=comp_pol["policy_id"], name="Hijacked", owner_tier="division",
        division_id="div_credit", tool_pattern="actions.email_send", stages=[{"role": "requester"}], enabled=False,
    ).status_code == 403
    ok(s.patch(f"/v1/approval-policies/{comp_pol['policy_id']}", json={"actor": "cfg_comp", "enabled": False}))

    # 4. H3: Simulator blocks cross-division probing and strips touched_groups for non-compliance admins.
    priv = f.space("cfg_comp", name="Secret Private")
    for actor in ("cfg_div", "cfg_plat"):
        assert s.post("/v1/policies/simulate-approval", json={"actor": actor, "space_id": priv, "tool": "sandbox.export"}).status_code == 404
    sim_div = s.post("/v1/policies/simulate-approval", json={
        "actor": "cfg_div", "space_id": "div_credit-gen", "tool": "sandbox.export", "label_ids": [cfg_world["cr"]],
    }).json()
    assert "touched_groups" not in sim_div

    # 5. H1: Call-id binding prevents replaying an approval across two invocations of sandbox.export;
    #    cancelling a task immediately cancels its pending approvals!
    tid = f.task("div_credit-gen", "cfg_user", role="cfg_lead")["task_id"]
    _read(s, tid, "store1", [{"label_id": cfg_world["cr"], "object_ref": "exp-2"}])
    g1 = _gate(s, tid, "sandbox.export", {"path": "a.csv"}, call_id="c1").json()
    g2 = _gate(s, tid, "sandbox.export", {"path": "a.csv"}, call_id="c2").json()
    assert g1["approval_id"] != g2["approval_id"]
    _end(s, tid, "cancelled")
    assert s.get(f"/v1/approvals/{g1['approval_id']}").json()["status"] == "cancelled"
    assert _decide(s, g1["approval_id"], "cfg_user").status_code == 409
    assert s.get(f"/v1/approvals/{g1['approval_id']}").json()["status"] == "cancelled"
    assert all(a["approval_id"] != g1["approval_id"] for a in s.get("/v1/approvals", params={"principal_id": "cfg_user"}).json())

    # 6. H4: Cannot mark actions.* or sandbox.exec as replay-safe; invalid regexes rejected with 400;
    #    division_admin cannot relax strict -> per_person!
    assert s.post("/v1/connectors", json={"actor": "cfg_plat", "server_id": "sandbox", "display_name": "Sandbox", "replay_safe_tools": ["sandbox.exec"]}).status_code == 400
    assert _plat(s, "cfg_plat", "bad regex", export_deny_regex="[unclosed").status_code == 400
    assert _plat(s, "cfg_plat", "stops everything", export_deny_regex="falcon| ").status_code == 400
    assert s.patch("/v1/spaces/div_credit-gen/admission", json={"actor": "cfg_div", "admission": [["cfg-cr"]], "label_mode": "per_person"}).status_code == 403

    # 7. Role revocation works and clears is_compliance; invalid playbook cron rejected.
    assert s.post("/v1/playbooks", json={
        "actor": "cfg_div", "division_id": "div_credit", "slug": "bad-cron",
        "name": "Bad Cron", "prompt_template": "hi there", "schedule_cron": "not a cron",
    }).status_code == 400
    f.role("cfg_user", "division_admin", "div_equities")
    assert any(r["role"] == "division_admin" for r in s.get("/v1/roles/cfg_user").json())
    ok(s.request("DELETE", "/v1/roles", json={"principal_id": "cfg_user", "role": "division_admin", "scope_id": "div_equities"}))
    assert all(r["role"] != "division_admin" for r in s.get("/v1/roles/cfg_user").json())


def test_audit_regressions_rbac_escalation_stale_approval_oracle_and_validation(apps, cfg_world):
    s, p, f = apps["session"], apps["policy"], cfg_world["f"]

    # C2: Cross-tier privilege escalation & self-grant blocked in grant_role / revoke_role.
    for method, body in [
        ("POST", {"principal_id": "cfg_comp", "role": "platform_admin", "scope_id": "*", "granted_by": "cfg_comp"}),
        ("POST", {"principal_id": "cfg_user", "role": "platform_admin", "scope_id": "*", "granted_by": "cfg_comp"}),
        ("DELETE", {"principal_id": "cfg_plat", "role": "platform_admin", "scope_id": "*", "revoked_by": "cfg_comp"}),
        ("POST", {"principal_id": "cfg_plat", "role": "division_admin", "scope_id": "div_credit", "granted_by": "cfg_plat"}),
    ]:
        assert s.request(method, "/v1/roles", json=body).status_code == 403

    # H8: Non-admin gets [] on GET /v1/approval-policies; platform_admin has compliance label_groups stripped;
    #     simulate-approval rejects missing/empty actor!
    comp_rule = _pol(
        s, "cfg_comp", name="Secret deal-wall export rule", owner_tier="compliance",
        tool_pattern="actions.email_send", label_groups=["cfg-deal"],
        stages=[{"role": "requester"}, {"role": "compliance"}], enabled=True,
    ).json()
    try:
        assert s.get("/v1/approval-policies", params={"viewer": "cfg_user"}).json() == []
        plat_view = next(x for x in s.get("/v1/approval-policies", params={"viewer": "cfg_plat"}).json() if x["policy_id"] == comp_rule["policy_id"])
        assert plat_view["label_groups"] == []
        comp_view = next(x for x in s.get("/v1/approval-policies", params={"viewer": "cfg_comp"}).json() if x["policy_id"] == comp_rule["policy_id"])
        assert comp_view["label_groups"] == ["cfg-deal"]
        assert s.post("/v1/policies/simulate-approval", json={"space_id": "div_credit-gen", "tool": "actions.email_send"}).status_code == 422
    finally:
        ok(s.patch(f"/v1/approval-policies/{comp_rule['policy_id']}", json={"actor": "cfg_comp", "enabled": False}))

    # H4: Stale single-stage approval CANNOT satisfy a newly matched 2-stage policy after reading restricted data!
    pol_1stage = _pol(
        s, "cfg_div", name="1-stage store1 export", owner_tier="division", division_id="div_credit",
        tool_pattern="actions.email_send", stages=[{"role": "requester"}], enabled=True,
    ).json()
    pol_2stage = _pol(
        s, "cfg_comp", name="2-stage credit email gate", owner_tier="compliance",
        tool_pattern="actions.email_send", label_groups=["cfg-cr"],
        stages=[{"role": "requester"}, {"role": "compliance"}], enabled=True,
    ).json()
    try:
        t_up = f.task("div_credit-gen", "cfg_user", role="cfg_lead")["task_id"]
        args = {"to": ["cfg_div"], "subject": "Upgrade test", "body": "hello"}
        g1 = _gate(s, t_up, "actions.email_send", args).json()
        assert g1["status"] == "approval_required" and len(g1["stages"]) == 1
        assert _decide(s, g1["approval_id"], "cfg_user").json()["status"] == "approved"
        # Task now reads cfg-cr -> re-calling check_tool_approval MUST upgrade approval to pending Stage 2 (compliance)!
        _read(s, t_up, "store1", [{"label_id": cfg_world["cr"], "object_ref": "exp-up"}])
        g2 = _gate(s, t_up, "actions.email_send", args).json()
        assert g2["status"] == "approval_required" and len(g2["stages"]) == 2
        assert g2["stages"][1]["role"] == "compliance" and g2["stages"][1]["status"] == "pending"
        assert _decide(s, g2["approval_id"], "cfg_comp").json()["status"] == "approved"
        _end(s, t_up)
    finally:
        s.patch(f"/v1/approval-policies/{pol_1stage['policy_id']}", json={"actor": "cfg_div", "enabled": False})
        s.patch(f"/v1/approval-policies/{pol_2stage['policy_id']}", json={"actor": "cfg_comp", "enabled": False})

    # M3, M6, L2, L3: empty admission [[]], division_id='global', invalid cron bounds, global division_admin stage,
    # and uniform 404 on out-of-scope private space in upsert_approval_policy.
    assert s.post("/v1/spaces", json={"kind": "division", "name": "Bad Empty", "created_by": "cfg_comp", "admission": [[]]}).status_code == 400
    assert s.post("/v1/divisions", json={"division_id": "global", "display_name": "Global Collision"}).status_code == 400
    for bad_cron in ("99 99 99 99 99", "0/0 * * * *", "* * * * *"):
        assert s.post("/v1/playbooks", json={
            "actor": "cfg_div", "division_id": "div_credit", "space_id": "div_credit-gen",
            "slug": "bad-cron-bounds", "name": "Bad Cron", "prompt_template": "hello", "schedule_cron": bad_cron,
        }).status_code == 400
    assert _pol(s, "cfg_comp", name="Deadlock global div_admin", owner_tier="compliance", tool_pattern="sandbox.export", stages=[{"role": "division_admin"}]).status_code == 400
    priv2 = f.space("cfg_comp", name="Oracle Room")
    assert _pol(s, "cfg_plat", name="Probe private", owner_tier="platform", space_id=priv2, tool_pattern="sandbox.export", stages=[{"role": "requester"}]).status_code == 404

    # M4: policy-svc /v1/permitted respects runtime platform_config.default_label_mode='strict'!
    dual_lid = f.label(any_of=["cfg-cr", "cfg-eq"])
    assert dual_lid not in p.post("/v1/permitted", json={"readers": ["cfg_user", "cfg_plat"]}).json()["label_ids"]
    f.principal("cfg_eq_only", "Eq Only", barrier="public", groups=["cfg-eq"], raw=True)
    assert dual_lid in p.post("/v1/permitted", json={"readers": ["cfg_user", "cfg_eq_only"]}).json()["label_ids"]
    ok(_plat(s, "cfg_comp", "test strict permitted", default_label_mode="strict"))
    try:
        assert dual_lid not in p.post("/v1/permitted", json={"readers": ["cfg_user", "cfg_eq_only"]}).json()["label_ids"]
    finally:
        ok(_plat(s, "cfg_comp", "restore per_person", default_label_mode="per_person"))


def test_h2_office_tools_inherit_export_and_load_data_policies_and_card_fields(apps, cfg_world):
    """H2: sandbox.export and sandbox.load_data policies & disabled_tools cannot be bypassed via office_* tools."""
    s, f = apps["session"], cfg_world["f"]
    pol_exp = _pol(
        s, "cfg_comp", name="H2 Office export parity", owner_tier="compliance", division_id="div_credit",
        tool_pattern="sandbox.export", stages=[{"role": "requester"}, {"role": "compliance"}],
    ).json()
    pol_load = _pol(
        s, "cfg_comp", name="H2 Office load parity", owner_tier="compliance", division_id="div_credit",
        tool_pattern="sandbox.load_data", stages=[{"role": "requester"}],
    ).json()
    tid = f.task("div_credit-gen", "cfg_user", role="cfg_lead")["task_id"]
    try:
        # office_create with export_artifact=True inherits sandbox.export dual-approval; False does not!
        g_exp = _gate(s, tid, "sandbox.office_create", {"path": "m.xlsx", "export_artifact": True}).json()
        assert g_exp["status"] == "approval_required" and len(g_exp["stages"]) == 2
        assert _gate(s, tid, "sandbox.office_create", {"path": "m.xlsx", "export_artifact": False}).json()["status"] == "ok"

        # office_mutate with source/output_path/export_artifact=True populates card fields and triggers sandbox.export!
        g_mut = _gate(s, tid, "sandbox.office_mutate", {"source": "a.docx", "output_path": "b.docx", "export_artifact": True}).json()
        assert g_mut["status"] == "approval_required"
        card = next(a for a in s.get("/v1/approvals", params={"principal_id": "cfg_user"}).json() if a["approval_id"] == g_mut["approval_id"])
        assert (card["summary"]["source"], card["summary"]["output_path"], card["summary"]["export_artifact"]) == ("a.docx", "b.docx", True)

        # office_inspect with artifact_id triggers sandbox.load_data policy; without artifact_id it does not!
        assert _gate(s, tid, "sandbox.office_inspect", {"artifact_id": "art_123"}).json()["status"] == "approval_required"
        assert _gate(s, tid, "sandbox.office_inspect", {"path": "a.docx"}).json()["status"] == "ok"

        # disabled_tools=['sandbox.export'] blocks office_create(export_artifact=True) but allows export_artifact=False!
        ok(_plat(s, "cfg_comp", "test disabled export parity", disabled_tools=["sandbox.export"]))
        try:
            assert _gate(s, tid, "sandbox.office_create", {"path": "x.docx", "export_artifact": True}).json()["status"] == "blocked"
            assert _gate(s, tid, "sandbox.office_create", {"path": "x.docx", "export_artifact": False}).json()["status"] == "ok"
        finally:
            ok(_plat(s, "cfg_comp", "restore disabled tools", disabled_tools=[]))
    finally:
        ok(s.patch(f"/v1/approval-policies/{pol_exp['policy_id']}", json={"actor": "cfg_comp", "enabled": False}))
        ok(s.patch(f"/v1/approval-policies/{pol_load['policy_id']}", json={"actor": "cfg_comp", "enabled": False}))
        _end(s, tid)


def test_admin_delete_policy_rbac_division_space_metadata_and_bridge_patch(apps, cfg_world):
    """Verify delete approval policy RBAC, admin division-space admission metadata, and bridge edit PATCH."""
    s = apps["session"]
    # 1. Compliance creates a compliance policy; division & platform admins CANNOT delete it; compliance CAN.
    comp_pol = _pol(
        s, "cfg_comp", name="Temp Compliance Gate", owner_tier="compliance",
        tool_pattern="actions.email_send", stages=[{"role": "compliance"}],
    ).json()
    for actor in ("cfg_div", "cfg_plat"):
        assert s.delete(f"/v1/approval-policies/{comp_pol['policy_id']}", params={"actor": actor}).status_code == 403
    assert ok(s.delete(f"/v1/approval-policies/{comp_pol['policy_id']}", params={"actor": "cfg_comp"}), 200)["deleted"] is True
    assert all(p["policy_id"] != comp_pol["policy_id"] for p in s.get("/v1/approval-policies", params={"viewer": "cfg_comp"}).json())

    # 2. Division admin CAN create and delete their own division policy.
    div_pol = _pol(
        s, "cfg_div", name="Temp Division Gate", owner_tier="division", division_id="div_credit",
        tool_pattern="sandbox.export", stages=[{"role": "requester"}],
    ).json()
    assert s.delete(f"/v1/approval-policies/{div_pol['policy_id']}", params={"actor": "cfg_plat"}).status_code == 403
    assert s.delete(f"/v1/approval-policies/{div_pol['policy_id']}", params={"actor": "cfg_div"}).status_code == 200

    # 3. /v1/admin/division-spaces returns admission, barriers, and label_mode so admins see active space policies.
    sp = ok(s.post("/v1/divisions/div_credit/spaces", json={"actor": "cfg_div", "name": "Credit Metadata Desk", "admission": [["cfg-cr"]]}), 200)
    found_sp = next((x for x in s.get("/v1/admin/division-spaces", params={"viewer": "cfg_div"}).json() if x["space_id"] == sp["space_id"]), None)
    assert found_sp is not None and found_sp["admission"] == [["cfg-cr"]] and isinstance(found_sp["barriers"], list) and "label_mode" in found_sp

    # 4. PATCH /v1/channel-bindings/{id} updates external_channel_name & webhook_url (enforcing HTTPS/SSRF guard).
    b = s.post("/v1/channel-bindings", json={
        "actor": "cfg_div", "space_id": sp["space_id"], "provider": "teams",
        "external_channel_id": "C998877", "external_channel_name": "#old-desk",
    }).json()
    patched = ok(s.patch(f"/v1/channel-bindings/{b['binding_id']}", json={
        "actor": "cfg_div", "external_channel_name": "#credit-desk-renamed",
        "webhook_url": "https://firm.webhook.office.com/webhookb2/T000/XXX", "post_agent_answers": False,
    }), 200)
    assert (patched["external_channel_name"], patched["webhook_url"], patched["post_agent_answers"]) == (
        "#credit-desk-renamed", "https://firm.webhook.office.com/webhookb2/T000/XXX", False,
    )
    assert s.patch(f"/v1/channel-bindings/{b['binding_id']}", json={"actor": "cfg_div", "webhook_url": "http://127.0.0.1/evil"}).status_code == 400
    ok(s.delete(f"/v1/channel-bindings/{b['binding_id']}", params={"actor": "cfg_div"}))


def test_a_division_takes_only_real_groups_and_tools(apps, cfg_world):
    """Groups come from the directory and tools from the catalogue. What a room still relies on can't be taken away."""
    from session_svc.app import db

    s = apps["session"]
    div = lambda: next(d for d in ok(s.get("/v1/divisions")) if d["division_id"] == "div_credit")
    before = div()

    r = _div(s, "cfg_plat", group_ids=["cfg-res", "cfg-cr", "cfg-crdit"])
    assert r.status_code == 400 and "cfg-crdit" in r.text
    r = _div(s, "cfg_plat", enabled_tools=["store1.*", "sandbx.*"])
    assert r.status_code == 400 and "sandbx.*" in r.text and "store1" not in r.text
    assert _div(s, "cfg_plat", enabled_tools=["store1.serch"]).status_code == 400
    made = s.post("/v1/divisions", json={"actor": "cfg_plat", "division_id": "div_typo", "display_name": "T", "group_ids": ["nope"]})
    assert made.status_code == 400
    assert div()["group_ids"] == before["group_ids"] and div()["enabled_tools"] == before["enabled_tools"]

    room = ok(s.post("/v1/divisions/div_credit/spaces", json={"actor": "cfg_div", "name": "Group Keeper", "admission": [["cfg-cr"]]}))
    r = _div(s, "cfg_plat", group_ids=["cfg-res"])
    assert r.status_code == 409 and "Group Keeper" in r.text
    assert ok(_div(s, "cfg_plat", group_ids=[" cfg-cr", "cfg-res", "cfg-cr", "cfg-eq"]))["group_ids"] == ["cfg-cr", "cfg-res", "cfg-eq"]
    ok(_div(s, "cfg_plat", group_ids=before["group_ids"]))

    # A name saved before the check stays, so the rest of the division can still be edited.
    with db.tx() as conn:
        conn.execute("update division set enabled_tools = enabled_tools || '{old_server.*}' where division_id = 'div_credit'")
    ok(_div(s, "cfg_plat", enabled_tools=[*before["enabled_tools"], "old_server.*", "crm.get"]))
    ok(_div(s, "cfg_plat", enabled_tools=before["enabled_tools"]))

    groups = {g["group_id"]: g for g in ok(s.get("/v1/divisions/div_credit/choices", params={"viewer": "cfg_plat"}))["groups"]}
    assert groups["cfg-cr"]["display_name"] == "Credit" and groups["cfg-cr"]["people"] == 2
    assert "Group Keeper" in groups["cfg-cr"]["rooms"] and groups["cfg-res"]["also_in"] == ["Equities Division"]
    assert "cfg-deal" in groups
    limited = ok(s.get("/v1/divisions/div_credit/choices", params={"viewer": "cfg_div"}))
    own = {g["group_id"] for g in limited["groups"]}
    assert limited["barriers"] == []
    assert {"public", "private"} <= set(ok(s.get("/v1/divisions/div_credit/choices", params={"viewer": "cfg_comp"}))["barriers"])
    assert own == set(before["group_ids"])  # a division admin doesn't get the firm's directory
    assert s.get("/v1/divisions/div_equities/choices", params={"viewer": "cfg_div"}).status_code == 403
    assert room["space_id"]


def test_the_tool_catalog_lists_every_tool_an_agent_can_have(apps, cfg_world):
    from session_svc.agent_tools_api import AGENT_TOOLS_MANIFEST

    s = apps["session"]
    listed = ok(s.get("/v1/tool-catalog", params={"viewer": "cfg_plat"}))
    names = {t["name"] for server in listed for t in server["tools"]}
    # Nothing that no list can turn off is offered.
    exempt = ("workflow_state.", "digest.", "events.")
    assert {t["name"] for t in AGENT_TOOLS_MANIFEST if not t["name"].startswith(exempt)} <= names
    assert not any(n.startswith(exempt) for n in names)
    assert {s["server_id"] for s in listed if s["firm_only"]} == {"history"}
    assert {"store1.search", "sandbox.python", "actions.email_send", "room_files.read", "memory.read"} <= names
    # A tool a division can't choose is refused there, though it is a real one.
    refused = s.patch("/v1/divisions/div_credit", json={"actor": "cfg_plat", "enabled_tools": ["history.read"]})
    assert refused.status_code == 400 and "history.read" in refused.text

    # A division's admin hears only of the connectors that division can use.
    from session_svc.app import db

    with db.tx() as conn:
        conn.execute("""insert into connector_config (server_id, display_name, url, enabled, rollout_scope, allowed_divisions) values
                          ('cat_all', 'Cat all', 'https://a.example/mcp', true, 'global', '{}'),
                          ('cat_off', 'Cat off', 'https://a.example/mcp', false, 'global', '{}'),
                          ('cat_credit', 'Cat credit', 'https://a.example/mcp', true, 'divisions', '{div_credit}'),
                          ('cat_other', 'Cat other', 'https://a.example/mcp', true, 'divisions', '{div_equities}')""")
    try:
        def cats(viewer: str) -> set[str]:
            return {x["server_id"] for x in ok(s.get("/v1/tool-catalog", params={"viewer": viewer})) if x["server_id"].startswith("cat_")}

        assert cats("cfg_plat") == {"cat_all", "cat_off", "cat_credit", "cat_other"}
        assert cats("cfg_div") == {"cat_all", "cat_credit"}
    finally:
        with db.tx() as conn:
            conn.execute("delete from connector_config where server_id like 'cat\\_%'")
    assert s.get("/v1/tool-catalog", params={"viewer": "cfg_user"}).status_code == 403


def test_group_names_are_shown_only_to_people_who_write_rules_about_them(apps, cfg_world):
    s = apps["session"]

    def names(viewer: str) -> set[str]:
        return {g["group_id"] for g in ok(s.get("/v1/group-names", params={"viewer": viewer}))}

    credit = next(d for d in ok(s.get("/v1/divisions")) if d["division_id"] == "div_credit")
    assert names("cfg_div") and names("cfg_div") <= set(credit["group_ids"])
    assert names("cfg_div") < names("cfg_comp")
    assert s.get("/v1/group-names", params={"viewer": "cfg_user"}).status_code == 403
