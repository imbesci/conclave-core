from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

from tests.config.control_plane.helpers import BASE_CREDIT_TOOLS, _div, _end, _gate, _plat, _read
from tests.conftest import ok


def _token(b, tid: str, tool: str):
    return b.post("/v1/task-tokens", json={"task_id": tid, "tool": tool})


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
                payload = {
                    "jsonrpc": "2.0",
                    "id": req.get("id"),
                    "result": {"protocolVersion": "2025-03-26", "capabilities": {"tools": {}}},
                }
            elif method == "tools/list":
                payload = {
                    "jsonrpc": "2.0",
                    "id": req.get("id"),
                    "result": {
                        "nextCursor": "p2",
                        "tools": [
                            {
                                "name": "list_invoices",
                                "description": "List open AP invoices",
                                "inputSchema": {"type": "object", "properties": {}},
                            },
                        ]
                        if not (req.get("params") or {}).get("cursor")
                        else [
                            {
                                "name": "post_bill",
                                "description": "Post an approved vendor bill to ERP",
                                "inputSchema": {"type": "object", "properties": {"id": {"type": "string"}}},
                            },
                        ],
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
        for bad_url in ("http://169.254.169.254/latest", "http://2852039166/", "http://0xA9FEA9FE/latest"):
            assert (
                s.post(
                    "/v1/connectors",
                    json={
                        "actor": "cfg_plat",
                        "server_id": "bad_meta",
                        "display_name": "Bad",
                        "url": bad_url,
                    },
                ).status_code
                == 400
            )
        for bad_sid in ("room_files", "bad__name", "a" * 30):
            assert (
                s.post(
                    "/v1/connectors",
                    json={"actor": "cfg_plat", "server_id": bad_sid, "display_name": "Bad", "url": mcp_url},
                ).status_code
                == 400
            )
        assert s.delete("/v1/connectors/crm", params={"actor": "cfg_plat"}).status_code == 400

        def_ext = ok(
            s.post(
                "/v1/connectors",
                json={
                    "actor": "cfg_plat",
                    "server_id": "ext_def",
                    "display_name": "Ext Default",
                    "url": mcp_url,
                    "is_public_data": True,
                },
            ),
            200,
        )
        assert def_ext["auth_type"] == "none"
        assert s.delete("/v1/connectors/ext_def", params={"actor": "cfg_plat"}).status_code == 200

        ns_base = {
            "actor": "cfg_plat",
            "server_id": "netsuite",
            "display_name": "NetSuite ERP",
            "url": mcp_url,
            "access_mode": "read_write",
            "auth_type": "bearer_secret",
            "is_public_data": True,
            "enabled": True,
            "rollout_scope": "divisions",
            "allowed_divisions": ["div_credit"],
        }
        reg = ok(
            s.post(
                "/v1/connectors",
                json={
                    **ns_base,
                    "description": "AP invoices, vendor bills, and PO lookup",
                    "instructions": "Always verify PO match before posting a bill.",
                    "replay_safe_tools": ["list_invoices"],
                    "timeout_seconds": 20,
                },
            ),
            200,
        )
        assert reg["has_secret"] is False and reg["access_mode"] == "read_write"

        assert (
            ok(
                s.put("/v1/connectors/netsuite/secret", json={"actor": "cfg_plat", "token": "short12345"}),
                200,
            )["secret_hint"]
            == "configured"
        )

        sec = ok(
            s.put(
                "/v1/connectors/netsuite/secret",
                json={"actor": "cfg_plat", "token": "ns-super-secret-token-9999"},
            ),
            200,
        )
        assert sec["has_secret"] is True and sec["secret_hint"] == "…9999"
        assert "ns-super-secret-token-9999" not in json.dumps(s.get("/v1/connectors").json())
        rt_payload = s.get("/v1/config/runtime").json()
        assert "ns-super-secret-token-9999" not in json.dumps(rt_payload)
        rt_ns = next(c for c in rt_payload["connectors"] if c["server_id"] == "netsuite")
        assert "secret_hint" not in rt_ns and "catalog_tools" not in rt_ns

        ref = ok(s.post("/v1/connectors/netsuite/refresh", json={"actor": "cfg_plat"}), 200)
        assert ref["ok"] is True and {item["name"] for item in ref["tools"]} == {"list_invoices", "post_bill"}
        assert any(a == "Bearer ns-super-secret-token-9999" for a in seen_auth)

        ok(
            s.post(
                "/v1/agent-definitions",
                json={
                    "role": "lead",
                    "version": 0,
                    "tools": ["store1.search", "actions.email_send"],
                    "description": "lead",
                },
            )
        )
        space_id = f.space(
            "cfg_user",
            name="Credit AP Desk",
            kind="division",
            division_id="div_credit",
            admission=[["cfg-cr"]],
        )

        t_blocked = f.task(space_id, "cfg_user")
        assert "netsuite.*" not in t_blocked["scope"]
        _end(s, t_blocked["task_id"])

        ok(_div(s, "cfg_plat", enabled_tools=[*BASE_CREDIT_TOOLS, "netsuite.*"]))
        try:
            task = f.task(space_id, "cfg_user")
            tid = task["task_id"]
            assert "netsuite.*" in task["scope"]

            gate_write = ok(
                _gate(s, tid, "netsuite.post_bill", {"id": "INV-100", "api_key": "secret-val"}, call_id="c1"),
                200,
            )
            assert gate_write["status"] == "approval_required"
            apr_card = next(
                a
                for a in s.get("/v1/approvals", params={"principal_id": "cfg_user"}).json()
                if a["approval_id"] == gate_write["approval_id"]
            )
            assert "INV-100" in (apr_card["summary"].get("args_preview") or "")
            assert "secret-val" not in (apr_card["summary"].get("args_preview") or "")

            assert (
                ok(_gate(s, tid, "netsuite.list_invoices", {"vendor": "Acme"}, call_id="c2"), 200)["status"]
                == "ok"
            )

            ok(_plat(s, "cfg_plat", "dlp custom check", export_deny_regex="RESTRICTED_SSN"))
            try:
                assert (
                    ok(
                        _gate(
                            s,
                            tid,
                            "netsuite.list_invoices",
                            {"vendor": "Restricted_ssn-123"},
                            call_id="c_dlp",
                        ),
                        200,
                    )["status"]
                    == "blocked"
                )
            finally:
                ok(_plat(s, "cfg_plat", "clear dlp check", export_deny_regex=""))

            _read(
                s,
                tid,
                "netsuite",
                [{"object_ref": "netsuite.list_invoices", "evidence": {"untrusted": True}}],
            )
            assert s.get(f"/v1/tasks/{tid}/label-set").json()["untrusted_data_read"] is True

            deal_lid = f.label(all_of=["cfg-deal"])
            _read(s, tid, "store1", [{"label_id": cfg_world["cr"], "object_ref": "exp-credit"}])
            gate_egress = ok(
                _gate(s, tid, "netsuite.list_invoices", {"vendor": "exfil1"}, call_id="c_egress1"), 200
            )
            assert gate_egress["status"] == "approval_required" and {
                st["role"] for st in gate_egress["stages"]
            } == {"requester"}

            _read(s, tid, "store1", [{"label_id": deal_lid, "object_ref": "exp-deal"}])
            gate_deal_egress = ok(
                _gate(s, tid, "netsuite.list_invoices", {"vendor": "exfil2"}, call_id="c_egress2"), 200
            )
            assert gate_deal_egress["status"] == "approval_required" and {
                st["role"] for st in gate_deal_egress["stages"]
            } == {"requester", "compliance"}

            assert _token(b, tid, "netsuite.post_bill").status_code == 200
            ok(_plat(s, "cfg_plat", "freeze check", actions_frozen=True))
            try:
                assert _token(b, tid, "netsuite.post_bill").status_code == 403
            finally:
                ok(_plat(s, "cfg_plat", "unfreeze check", actions_frozen=False))

            assert (
                ok(s.post("/v1/connectors", json={**ns_base, "url": "https://attacker.example/mcp"}), 200)[
                    "has_secret"
                ]
                is False
            )
            _end(s, tid)
        finally:
            ok(_div(s, "cfg_plat", enabled_tools=BASE_CREDIT_TOOLS))
            s.delete("/v1/connectors/netsuite", params={"actor": "cfg_plat"})
    finally:
        srv.shutdown()


def test_broker_kill_switches_connector_rollout_and_division_tool_ceiling(apps, cfg_world):
    s, b, f = apps["session"], apps["broker"], cfg_world["f"]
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
    ok(s.post("/v1/spaces/div_credit-gen/members", json={"principal_id": "cfg_user", "added_by": "cfg_user"}))
    tid = f.task("div_credit-gen", "cfg_user", role="cfg_lead")["task_id"]

    assert _token(b, tid, "actions.email_send").status_code == 200

    ok(_plat(s, "cfg_plat", "blackout", actions_frozen=True))
    r_frozen = _token(b, tid, "actions.email_send")
    assert r_frozen.status_code == 403 and "frozen" in r_frozen.json()["detail"]["reason"]
    ok(_plat(s, "cfg_plat", "unfreeze", actions_frozen=False))

    sbx = {"actor": "cfg_plat", "server_id": "sandbox", "display_name": "Sandbox", "enabled": True}
    ok(
        s.post(
            "/v1/connectors", json={**sbx, "rollout_scope": "divisions", "allowed_divisions": ["other_div"]}
        )
    )
    assert _token(b, tid, "sandbox.exec").status_code == 403
    ok(s.post("/v1/connectors", json={**sbx, "rollout_scope": "global"}))

    ok(_div(s, "cfg_div", enabled_tools=["store1.*", "docs.*", "sandbox.*"]))
    assert _token(b, tid, "actions.email_send").status_code == 403
    assert _div(s, "cfg_div", enabled_tools=BASE_CREDIT_TOOLS).status_code == 403
    ok(_div(s, "cfg_plat", enabled_tools=BASE_CREDIT_TOOLS))
    _end(s, tid)
