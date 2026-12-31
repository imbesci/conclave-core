"""Tests for multi-session Personal Workspace (working/needs_input/idle), encrypted write-only provider secrets,
live model_provider switching, and Microsoft Entra ID + ACG group atomic sync."""

from __future__ import annotations

import os
import time
from concurrent.futures import ThreadPoolExecutor

import pytest
from conftest import CoreFactory, ok


@pytest.fixture(scope="module")
def ext_world(apps):
    f = CoreFactory(apps)
    for gid in ("acg-credit", "acg-deals", "acg-equities"):
        f.group(gid, gid, raw=True)
    for pid, name, gs in [
        ("ps_ana", "PS Ana", ["acg-credit", "acg-deals"]),
        ("ps_ben", "PS Ben", ["acg-credit"]),
        ("ps_admin", "PS Admin", ["acg-credit"]),
    ]:
        f.principal(pid, name, barrier="public", groups=gs, raw=True)
    f.role("ps_admin", "platform_admin")
    ok(
        f.s.post(
            "/v1/agent-definitions",
            json={"role": "ps_lead", "version": 1, "tools": ["store1.*", "actions.*"]},
        )
    )
    return f


def _prompt(s, sid: str, author: str, prompt: str, task_id: str | None = None):
    body: dict = {"author": author, "kind": "task", "body": {"prompt": prompt}}
    if task_id:
        body["task_id"] = task_id
    return ok(s.post(f"/v1/spaces/{sid}/messages", json=body))


def test_multi_session_personal_workspace_lifecycle_and_activity_states(ext_world):
    f, s = ext_world, ext_world.s

    assert (
        s.post(
            "/v1/spaces",
            json={"kind": "personal", "name": "Shared?", "created_by": "ps_ana", "members": ["ps_ben"]},
        ).status_code
        == 400
    )

    sid = f.space("ps_ana", name="New session", kind="personal")
    assert sid.startswith("ps_")

    assert (
        s.post(f"/v1/spaces/{sid}/members", json={"principal_id": "ps_ben", "added_by": "ps_ana"}).status_code
        == 400
    )
    assert s.delete(f"/v1/spaces/{sid}/members/ps_ana").status_code == 400
    assert s.patch(f"/v1/spaces/{sid}", json={"actor": "ps_admin", "name": "Hijacked"}).status_code == 404
    assert s.patch(f"/v1/spaces/{sid}", json={"actor": "ps_admin", "archived": True}).status_code == 404

    _prompt(s, sid, "ps_ana", "@lead Analyze Northwind Q4 covenant headroom")
    assert s.get(f"/v1/spaces/{sid}").json()["name"] == "Analyze Northwind Q4 covenant headroom"
    assert (
        ok(
            s.patch(f"/v1/spaces/{sid}", json={"actor": "ps_ana", "name": "Northwind Covenant Deep-Dive"}),
            200,
        )["name"]
        == "Northwind Covenant Deep-Dive"
    )

    def state_of(target_sid: str) -> str:
        return next(
            r["activity_state"]
            for r in s.get("/v1/spaces", params={"principal_id": "ps_ana"}).json()
            if r["space_id"] == target_sid
        )

    assert state_of(sid) == "idle"
    t1 = f.task(sid, "ps_ana", role="ps_lead")["task_id"]
    assert state_of(sid) == "working"

    ap = ok(
        s.post(
            "/v1/approvals",
            json={
                "task_id": t1,
                "tool": "actions.email_send",
                "args_digest": "sha256:test123",
                "summary": {"to": ["ps_ben"]},
            },
        ),
        200,
    )["approval_id"]
    assert state_of(sid) == "needs_input"

    ok(s.post(f"/v1/approvals/{ap}/decide", json={"principal_id": "ps_ana", "allow": True}))
    assert state_of(sid) == "working"

    ok(s.post(f"/v1/tasks/{t1}/deliver", json={"body": {"text": "Headroom is 0.6x."}}))
    assert state_of(sid) == "idle"

    t2 = f.task(sid, "ps_ana", role="ps_lead")["task_id"]
    assert (
        ok(s.patch(f"/v1/spaces/{sid}", json={"actor": "ps_ana", "archived": True}), 200)["archived_at"]
        is not None
    )
    assert s.get(f"/v1/tasks/{t2}").json()["status"] == "cancelled"
    assert sid not in [r["space_id"] for r in s.get("/v1/spaces", params={"principal_id": "ps_ana"}).json()]

    assert (
        s.patch("/v1/spaces/personal_ps_ana", json={"actor": "ps_ana", "archived": True}).status_code == 400
    )


def test_personal_session_auto_title_claim_and_llm_override(ext_world):
    f, s = ext_world, ext_world.s

    sid = f.space("ps_ana", name="New session", kind="personal")
    t1 = f.task(sid, "ps_ana", role="ps_lead")
    assert t1["auto_title"] is True
    t2 = f.task(sid, "ps_ana", role="ps_lead")
    assert t2["auto_title"] is False

    _prompt(
        s, sid, "ps_ana", "Can you examine Northwind Q4 covenant headroom and maturity wall?", t1["task_id"]
    )
    assert s.get(f"/v1/spaces/{sid}").json()["name"].startswith("Can you examine Northwind")

    applied = ok(
        s.post(
            f"/v1/tasks/{t1['task_id']}/auto-title", json={"title": '  "Northwind Q4 Covenant Review."  '}
        ),
        200,
    )
    assert applied == {"updated": True, "space_id": sid, "name": "Northwind Q4 Covenant Review"}
    assert s.get(f"/v1/spaces/{sid}").json()["name"] == "Northwind Q4 Covenant Review"

    again = ok(s.post(f"/v1/tasks/{t1['task_id']}/auto-title", json={"title": "Another Title"}), 200)
    assert again == {"updated": False, "space_id": sid, "name": "Northwind Q4 Covenant Review"}

    sid_fast = f.space("ps_ana", name="New session", kind="personal")
    t_fast = f.task(sid_fast, "ps_ana", role="ps_lead")
    assert t_fast["auto_title"] is True
    fast_res = ok(
        s.post(f"/v1/tasks/{t_fast['task_id']}/auto-title", json={"title": "Credit Facility Comparison"}), 200
    )
    assert fast_res["updated"] is True
    _prompt(s, sid_fast, "ps_ana", "Compare our credit facilities side by side", t_fast["task_id"])
    assert s.get(f"/v1/spaces/{sid_fast}").json()["name"] == "Credit Facility Comparison"

    sid_manual = f.space("ps_ana", name="New session", kind="personal")
    t_manual = f.task(sid_manual, "ps_ana", role="ps_lead")
    assert t_manual["auto_title"] is True
    ok(s.patch(f"/v1/spaces/{sid_manual}", json={"actor": "ps_ana", "name": "My Custom Deal"}), 200)
    manual_res = ok(
        s.post(f"/v1/tasks/{t_manual['task_id']}/auto-title", json={"title": "LLM Should Not Win"}), 200
    )
    assert manual_res == {"updated": False, "space_id": sid_manual, "name": "My Custom Deal"}
    assert s.get(f"/v1/spaces/{sid_manual}").json()["name"] == "My Custom Deal"

    sid_retry = f.space("ps_ana", name="New session", kind="personal")
    t_cancel = f.task(sid_retry, "ps_ana", role="ps_lead")
    assert t_cancel["auto_title"] is True
    ok(s.post(f"/v1/tasks/{t_cancel['task_id']}/status", json={"status": "cancelled"}), 200)
    assert (
        ok(
            s.post(f"/v1/tasks/{t_cancel['task_id']}/auto-title", json={"title": "Stale Cancelled Title"}),
            200,
        )["updated"]
        is False
    )
    t_fail = f.task(sid_retry, "ps_ana", role="ps_lead")
    assert t_fail["auto_title"] is True
    ok(s.post(f"/v1/tasks/{t_fail['task_id']}/status", json={"status": "failed"}), 200)
    t_arch = f.task(sid_retry, "ps_ana", role="ps_lead")
    assert t_arch["auto_title"] is True
    ok(s.patch(f"/v1/spaces/{sid_retry}", json={"actor": "ps_ana", "archived": True}), 200)
    ok(s.patch(f"/v1/spaces/{sid_retry}", json={"actor": "ps_ana", "archived": False}), 200)
    t_retry = f.task(sid_retry, "ps_ana", role="ps_lead")
    assert t_retry["auto_title"] is True

    sid_roll = f.space("ps_ana", name="New session", kind="personal")
    t_roll = f.task(sid_roll, "ps_ana", role="ps_lead")
    assert t_roll["auto_title"] is True
    f.sql(
        "update space set name = 'Pre-Migration Rename', title_customized = true, title_source = 'default' where space_id = %s",
        sid_roll,
    )
    roll_res = ok(
        s.post(f"/v1/tasks/{t_roll['task_id']}/auto-title", json={"title": "Should Not Overwrite"}), 200
    )
    assert roll_res == {"updated": False, "space_id": sid_roll, "name": "Pre-Migration Rename"}

    sid_named = f.space("ps_ana", name="Project Atlas", kind="personal")
    t_named = f.task(sid_named, "ps_ana", role="ps_lead")
    assert t_named["auto_title"] is False
    assert (
        ok(s.post(f"/v1/tasks/{t_named['task_id']}/auto-title", json={"title": "Override"}), 200)["updated"]
        is False
    )

    t_primary = f.task("personal_ps_ana", "ps_ana", role="ps_lead")
    assert t_primary["auto_title"] is False
    assert s.post(f"/v1/tasks/{t_primary['task_id']}/auto-title", json={"title": "Nope"}).status_code == 400

    priv = f.space("ps_ana", ["ps_ben"], name="Deal Room")
    t_priv = f.task(priv, "ps_ana", role="ps_lead")
    assert t_priv["auto_title"] is False
    assert s.post(f"/v1/tasks/{t_priv['task_id']}/auto-title", json={"title": "Nope"}).status_code == 400

    sid_san = f.space("ps_ana", name="New session", kind="personal")
    t_san = f.task(sid_san, "ps_ana", role="ps_lead")
    for bad in (
        "   ...   ",
        "<think>unclosed reasoning",
        "I cannot help with that request",
        "\u3164\u061c",
        "New session",
    ):
        assert s.post(f"/v1/tasks/{t_san['task_id']}/auto-title", json={"title": bad}).status_code == 400
    san_ok = ok(
        s.post(f"/v1/tasks/{t_san['task_id']}/auto-title", json={"title": "-5% Rate Shock in U.S."}), 200
    )
    assert san_ok == {"updated": True, "space_id": sid_san, "name": "-5% Rate Shock in U.S."}

    from conclave_service import ServiceIdentity, _auth

    orig_mode = _auth.mode
    orig_verify = _auth.verify
    try:
        _auth.mode = "k8s"
        _auth.verify = lambda _tok, _svc: ServiceIdentity(namespace="edge", name="conclave-edge-api")
        assert (
            s.post(f"/v1/tasks/{t_retry['task_id']}/auto-title", json={"title": "Edge Blocked"}).status_code
            == 403
        )
        _auth.verify = lambda _tok, _svc: ServiceIdentity(namespace="agents", name="conclave-agents-worker")
        assert (
            s.post(f"/v1/tasks/{t_retry['task_id']}/auto-title", json={"title": "Worker Allowed"}).status_code
            == 200
        )
    finally:
        _auth.mode = orig_mode
        _auth.verify = orig_verify


def test_encrypted_write_only_provider_secrets_and_model_provider(ext_world):
    s = ext_world.s

    assert s.get("/v1/config/provider-secrets", params={"actor": "ps_ana"}).status_code == 403
    assert (
        s.put(
            "/v1/config/provider-secrets/openrouter",
            json={"actor": "ps_ana", "api_key": "sk-or-v1-secretkey9999"},
        ).status_code
        == 403
    )

    raw_key = "sk-or-v1-testsecretvalue1234567890abcd"
    put_res = s.put(
        "/v1/config/provider-secrets/openrouter",
        json={"actor": "ps_admin", "api_key": raw_key, "reason": "Enable OpenRouter testing"},
    )
    assert put_res.status_code == 200 and raw_key not in put_res.text
    assert put_res.json()["configured"] is True and put_res.json()["hint"].endswith("abcd")

    meta = s.get("/v1/config/provider-secrets", params={"actor": "ps_admin"})
    assert (
        meta.status_code == 200
        and raw_key not in meta.text
        and meta.json()["openrouter"]["source"] == "stored"
    )

    assert ok(s.get("/v1/internal/provider-secrets/openrouter"), 200)["api_key"] == raw_key

    ok(
        s.post(
            "/v1/config/platform",
            json={
                "actor": "ps_admin",
                "reason": "Switch to OpenRouter",
                "model_provider": "openrouter",
                "lead_model": "anthropic/claude-sonnet-4.5",
                "specialist_model": "google/gemini-2.5-flash",
                "model_pools": {
                    "openrouter": [
                        {"id": "anthropic/claude-sonnet-4.5", "name": "Claude Sonnet 4.5"},
                        {"id": "google/gemini-2.5-flash", "name": "Gemini 2.5 Flash"},
                    ]
                },
            },
        ),
        200,
    )
    rt = s.get("/v1/config/runtime").json()
    assert (
        rt["model_provider"],
        rt["lead_model"],
        rt["specialist_model"],
        rt["openrouter_secret_stored"],
    ) == (
        "openrouter",
        "anthropic/claude-sonnet-4.5",
        "google/gemini-2.5-flash",
        True,
    )
    assert raw_key not in str(rt)

    assert (
        ok(s.delete("/v1/config/provider-secrets/openrouter", params={"actor": "ps_admin"}), 200)[
            "configured"
        ]
        is False
    )
    assert s.get("/v1/internal/provider-secrets/openrouter").json()["configured"] is False

    assert (
        s.post(
            "/v1/config/platform",
            json={
                "actor": "ps_admin",
                "reason": "Invalid model check",
                "model_provider": "openrouter",
                "lead_model": "us.anthropic.claude-sonnet-4-5-20250929-v1:0",
            },
        ).status_code
        == 400
    )

    short_key = "sk-123"
    err422 = s.put("/v1/config/provider-secrets/openrouter", json={"actor": "ps_admin", "api_key": short_key})
    assert err422.status_code == 422 and short_key not in err422.text
    ok(
        s.post(
            "/v1/config/platform",
            json={"actor": "ps_admin", "reason": "Restore default provider", "model_provider": ""},
        )
    )


def test_entra_acg_group_sync_revocation_oid_and_fail_closed(ext_world):
    f, s = ext_world, ext_world.s
    t1, t2 = int(time.time()) - 120, int(time.time()) - 10
    sam_oid = "00000000-1111-2222-3333-444444444444"

    def sync(pid: str, oid: str, groups, iat: int, *, name: str | None = None, **kw):
        return s.post(
            "/v1/auth/entra-sync",
            json={
                "principal_id": pid,
                "display_name": name or pid,
                "external_oid": oid,
                "acg_groups": list(groups),
                "token_iat": iat,
                **kw,
            },
        )

    def scim_patch(path: str, *ops: dict):
        return s.patch(
            path, json={"schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"], "Operations": list(ops)}
        )

    def ent_event(pid: str, gid: str, op: str):
        return s.post("/v1/entitlements/events", json={"principal_id": pid, "group_id": gid, "op": op})

    d1 = ok(
        sync(
            "entra_sam",
            sam_oid,
            ["acg-credit", "acg-deals", "unregistered-random-group"],
            t1,
            name="Sam Entra",
            barrier="public",
            sync_barrier=True,
        ),
        200,
    )
    assert (d1["principal_id"], d1["groups"], d1["ignored_groups"]) == (
        "entra_sam",
        ["acg-credit", "acg-deals"],
        ["unregistered-random-group"],
    )

    assert (
        sync(
            "entra_sam", "99999999-9999-9999-9999-999999999999", ["acg-credit"], t2, name="Evil Impostor"
        ).status_code
        == 403
    )

    assert (
        sync(
            "entra_sam",
            sam_oid,
            ["acg-credit", "acg-deals"],
            t2,
            name="Sam Entra",
            barrier=None,
            sync_barrier=True,
        ).status_code
        == 403
    )

    room = f.space("entra_sam", ["ps_ana"], name="Entra Deal Room")
    ep_before = s.get(f"/v1/spaces/{room}").json()["current_epoch"]
    tid = f.task(room, "entra_sam", role="ps_lead")["task_id"]

    d2 = ok(
        sync(
            "sam_new_upn", sam_oid, ["acg-credit"], t2, name="Sam Entra", barrier="public", sync_barrier=True
        ),
        200,
    )
    assert d2["principal_id"] == "entra_sam" and d2["removed_groups"] == ["acg-deals"]
    assert s.get(f"/v1/spaces/{room}").json()["current_epoch"] > ep_before
    assert s.get(f"/v1/tasks/{tid}").json()["status"] == "cancelled"

    assert (
        sync(
            "entra_sam",
            sam_oid,
            ["acg-credit", "acg-deals"],
            t1,
            name="Sam Entra",
            barrier="public",
            sync_barrier=True,
        ).status_code
        == 401
    )

    ok(scim_patch("/scim/v2/Users/entra_sam", {"op": "replace", "path": "active", "value": False}))
    assert sync("entra_sam", sam_oid, ["acg-credit"], t2 + 60, name="Sam Entra").status_code == 403
    assert s.get("/v1/spaces", params={"principal_id": "entra_sam"}).status_code == 403

    f.group("acg-macro", "Macro", raw=True)
    t_old = int(time.time()) - 300
    t_newer = t_old + 60
    ok(
        sync(
            "entra_kim",
            "oid-kim-001",
            ["acg-macro"],
            t_old,
            name="Kim Entra",
            upn="entra_kim@firm.example",
            roles=[{"role": "platform_admin", "scope_id": "*"}],
            sync_roles=True,
        )
    )
    assert {"role": "platform_admin", "scope_id": "*"} in [
        {"role": r["role"], "scope_id": r["scope_id"]} for r in s.get("/v1/roles/entra_kim").json()
    ]
    ok(ent_event("entra_kim", "acg-credit", "add"))
    ok(ent_event("entra_kim", "acg-credit", "remove"))
    rem = ok(sync("entra_kim", "oid-kim-001", [], t_newer, name="Kim Entra", roles=[], sync_roles=True), 200)
    assert rem["removed_groups"] == ["acg-macro"] and s.get("/v1/roles/entra_kim").json() == []

    t_role = int(time.time()) - 30
    role_args = ("entra_role_u", "oid-role-u-001", [], t_role)
    role_kw = {
        "name": "Role User",
        "roles": [{"role": "platform_admin", "scope_id": "*"}],
        "sync_roles": True,
    }
    ok(sync(*role_args, **role_kw))
    ok(
        s.request(
            "DELETE",
            "/v1/roles",
            json={
                "principal_id": "entra_role_u",
                "role": "platform_admin",
                "scope_id": "*",
                "revoked_by": "system",
            },
        )
    )
    assert sync(*role_args, **role_kw).status_code == 401

    f.principal("unbound_gina", "Gina", groups=["acg-credit"], raw=True)
    ok(ent_event("unbound_gina", "acg-credit", "add"))
    assert sync("unbound_gina", "oid-gina-real", ["acg-credit"], t_old, name="Gina").status_code == 200
    assert sync("unbound_gina", "oid-gina-attacker", ["acg-credit"], t_old, name="Gina").status_code == 403

    ok(
        scim_patch(
            "/scim/v2/Users/entra_kim@firm.example", {"op": "replace", "path": "active", "value": False}
        )
    )
    assert s.get("/v1/spaces", params={"principal_id": "entra_kim"}).status_code == 403

    raw_secret = "sk-or-v1-bare-json-leak-check-9999"
    for payload in (f'"{raw_secret}"', f'["{raw_secret}"]'):
        resp = s.put(
            "/v1/config/provider-secrets/openrouter",
            content=payload,
            headers={"Content-Type": "application/json"},
        )
        assert resp.status_code == 422 and raw_secret not in resp.text

    from session_svc.config.secrets.encryption import _secret_encryption_key

    prev_enc = os.environ.get("CONCLAVE_SECRET_ENC_KEY")
    try:
        raw_32 = bytes(range(128, 160))
        os.environ["CONCLAVE_SECRET_ENC_KEY"] = os.fsdecode(raw_32)
        assert _secret_encryption_key() == raw_32
    finally:
        if prev_enc is None:
            os.environ.pop("CONCLAVE_SECRET_ENC_KEY", None)
        else:
            os.environ["CONCLAVE_SECRET_ENC_KEY"] = prev_enc

    ok(
        sync(
            "stress_u",
            "oid-stress-u",
            ["acg-credit", "acg-macro"],
            int(time.time()) - 5,
            name="Stress User",
            upn="stress_u@firm.example",
        )
    )
    f.space("stress_u", ["ps_ana"], name="Stress Room")

    def _run_scim(i: int) -> int:
        if i % 3 == 0:
            op = {
                "op": "replace",
                "path": "members",
                "value": [{"value": "stress_u@firm.example"}, {"value": "ps_ana"}],
            }
        else:
            op = {
                "op": "remove" if i % 2 == 0 else "add",
                "path": "members",
                "value": [{"value": "stress_u@firm.example"}],
            }
        return scim_patch("/scim/v2/Groups/acg-credit", op).status_code

    ops = [
        lambda i: ent_event("stress_u", "acg-macro", "remove" if i % 2 == 0 else "add").status_code,
        _run_scim,
        lambda i: (
            s.post(
                "/scim/v2/Groups",
                json={
                    "id": f"acg-stress-{i % 2}",
                    "displayName": "Stress",
                    "members": [{"value": "stress_u"}],
                },
            ).status_code
        ),
        lambda _i: (
            s.request(
                "DELETE",
                "/v1/roles",
                json={
                    "principal_id": "stress_u",
                    "role": "platform_admin",
                    "scope_id": "*",
                    "revoked_by": "system",
                },
            ).status_code
        ),
        lambda _i: (
            s.post(
                "/v1/principals",
                json={"principal_id": "stress_u", "display_name": "Stress User", "groups": ["acg-credit"]},
            ).status_code
        ),
        lambda i: (
            sync(
                "stress_u",
                "oid-stress-u",
                ["acg-credit"] if i % 2 == 0 else ["acg-credit", "acg-macro"],
                int(time.time()) + 10 + i,
                name="Stress User",
                upn="stress_u@firm.example",
            ).status_code
        ),
    ]
    with ThreadPoolExecutor(max_workers=12) as pool:
        statuses = [fut.result() for fut in [pool.submit(fn, idx) for idx in range(8) for fn in ops]]
    assert all(code in (200, 201, 401) for code in statuses), f"Unexpected 5xx/deadlock statuses: {statuses}"

    f.principal("paula", "Paula Firm", groups=["acg-credit"], raw=True)
    f.principal("omar", "Omar Firm", groups=["acg-credit"], raw=True)
    sub_uuid = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
    sub_res = ok(
        s.post(
            "/scim/v2/Users",
            json={
                "userName": "paula@subsidiary.example",
                "displayName": "Paula Sub",
                "externalId": sub_uuid,
                "active": True,
            },
        ),
        201,
    )
    assert (
        sub_res["id"] == "paula@subsidiary.example"
        and s.get("/scim/v2/Users/paula").json().get("externalId") is None
    )
    assert (
        scim_patch(
            "/scim/v2/Users/omar@subsidiary.example", {"op": "replace", "path": "active", "value": False}
        ).status_code
        == 404
    )
    assert s.get("/v1/spaces", params={"principal_id": "omar"}).status_code == 200

    u_nick1 = ok(
        s.post(
            "/scim/v2/Users",
            json={
                "userName": "nick1@firm.example",
                "displayName": "Nick One",
                "externalId": "nick",
                "active": True,
            },
        ),
        201,
    )
    u_nick2 = ok(
        s.post(
            "/scim/v2/Users",
            json={
                "userName": "nick2@firm.example",
                "displayName": "Nick Two",
                "externalId": "nick",
                "active": True,
            },
        ),
        201,
    )
    assert u_nick1["id"] != u_nick2["id"] and u_nick1.get("externalId") is None
    good_uuid1, good_uuid2 = "11111111-1111-1111-1111-111111111111", "22222222-2222-2222-2222-222222222222"
    assert (
        ok(
            s.put(
                "/scim/v2/Users/nick1@firm.example",
                json={
                    "userName": "nick1@firm.example",
                    "displayName": "Nick One",
                    "externalId": good_uuid1,
                    "active": True,
                },
            ),
            200,
        ).get("externalId")
        == good_uuid1
    )
    assert (
        ok(
            scim_patch(
                "/scim/v2/Users/nick1@firm.example",
                {"op": "replace", "path": "externalId", "value": good_uuid2},
            ),
            200,
        ).get("externalId")
        == good_uuid2
    )
    assert (
        scim_patch(
            "/scim/v2/Users/nick2@firm.example", {"op": "replace", "path": "externalId", "value": good_uuid2}
        ).status_code
        == 409
    )

    gus_uuid = "33333333-3333-3333-3333-333333333333"
    ok(
        s.post(
            "/scim/v2/Users",
            json={"userName": "gus", "displayName": "Gus", "externalId": gus_uuid, "active": True},
        )
    )
    ok(s.post("/scim/v2/Users", json={"userName": "fred", "displayName": "Fred", "active": True}))
    assert (
        s.put(
            "/scim/v2/Users/fred",
            json={"userName": "fred", "displayName": "Fred", "externalId": gus_uuid, "active": False},
        ).status_code
        == 409
    )
    assert s.get("/scim/v2/Users/gus").json()["active"] is True

    ok(
        s.post(
            "/scim/v2/Users",
            json={"userName": "prov_kim@firm.example", "displayName": "Prov Kim", "active": True},
        )
    )
    canon_pk = ok(
        sync(
            "prov_kim",
            "44444444-4444-4444-4444-444444444444",
            ["acg-credit"],
            int(time.time()) - 5,
            name="Prov Kim",
            upn="prov_kim@firm.example",
        ),
        200,
    )["principal_id"]
    rep_g = ok(
        scim_patch(
            "/scim/v2/Groups/acg-credit",
            {"op": "replace", "path": "members", "value": [{"value": "prov_kim@firm.example"}]},
        ),
        200,
    )
    assert any(m["value"] == canon_pk for m in rep_g["members"])
    ok(
        scim_patch(
            "/scim/v2/Users/prov_kim@firm.example", {"op": "replace", "path": "active", "value": False}
        )
    )
    assert s.get("/v1/spaces", params={"principal_id": canon_pk}).status_code == 403

    t_m1, m1_oid = int(time.time()) - 200, "55555555-5555-5555-5555-555555555555"
    ok(sync("m1_user", m1_oid, ["acg-macro"], t_m1, name="M1 User", upn="m1_user@firm.example"))
    ok(ent_event("m1_user", "acg-credit", "add"))
    m1_res = ok(sync("m1_user", m1_oid, ["acg-macro"], t_m1, name="M1 User", upn="m1_user@firm.example"), 200)
    assert "acg-credit" in m1_res["groups"]

    ok(ent_event("m1_user", "acg-credit", "remove"))
    assert (
        sync(
            "m1_user", m1_oid, ["acg-credit"], t_m1 + 60, name="M1 User", upn="m1_user@firm.example"
        ).status_code
        == 401
    )
    assert (
        sync("m1_user", m1_oid, ["acg-macro"], t_m1, name="M1 User", upn="m1_user@firm.example").status_code
        == 401
    )
    assert s.get("/scim/v2/Users/m1_user").json()["groups"] == []

    ksmith_old_oid = "aaaaaaaa-1111-1111-1111-111111111111"
    ksmith_new_oid = "bbbbbbbb-2222-2222-2222-222222222222"
    ok(
        sync(
            "ksmith",
            ksmith_old_oid,
            ["acg-credit"],
            int(time.time()) - 20,
            name="Original K Smith",
            upn="ksmith@firm.example",
        )
    )
    for deactivate in (False, True):
        if deactivate:
            ok(s.delete("/scim/v2/Users/ksmith"))
        assert (
            s.post(
                "/scim/v2/Users",
                json={
                    "userName": "ksmith@firm.example",
                    "displayName": "New Hire",
                    "externalId": ksmith_new_oid,
                    "active": True,
                },
            ).status_code
            == 409
        )
        assert (
            s.put(
                "/scim/v2/Users/ksmith",
                json={
                    "userName": "ksmith@firm.example",
                    "displayName": "New Hire",
                    "externalId": ksmith_new_oid,
                    "active": True,
                },
            ).status_code
            == 409
        )
        assert (
            scim_patch(
                "/scim/v2/Users/ksmith", {"op": "replace", "path": "externalId", "value": ksmith_new_oid}
            ).status_code
            == 409
        )
    assert s.get("/scim/v2/Users/ksmith").json().get("externalId") == ksmith_old_oid

    ok(
        s.post(
            "/scim/v2/Users",
            json={"userName": "rename_pre@firm.example", "displayName": "Rename Pre", "active": True},
        )
    )
    ok(
        scim_patch(
            "/scim/v2/Users/rename_pre@firm.example",
            {"op": "replace", "path": "userName", "value": "rename_post@firm.example"},
        )
    )
    assert s.get("/scim/v2/Users/rename_post@firm.example").status_code == 200
    assert (
        sync(
            "m1_user", m1_oid, [], int(time.time()) + 30, name="M1 User", upn="rename_post@firm.example"
        ).status_code
        == 409
    )


def test_task_conversation_history_taint_and_epoch_isolation(ext_world):
    """Multi-turn conversation history returns same-epoch turns chronologically, propagates IFC labels & FIDES
    untrusted taint into read_log without creating fake history source citations, and isolates pre-join epochs."""
    f, s = ext_world, ext_world.s
    agents_hdrs = {**dict(s.headers), "x-conclave-service": "agents"}

    sid = f.space("ps_ana", name="Chat history test", kind="personal")

    t1 = f.task(sid, "ps_ana", role="ps_lead")["task_id"]
    _prompt(s, sid, "ps_ana", "Hi", t1)
    assert (
        s.post(f"/v1/tasks/{t1}/deliver", json={"body": {"text": "Hey Ana! How can I help?"}}).json()[
            "label_ids"
        ]
        == []
    )

    t2 = f.task(sid, "ps_ana", role="ps_lead")["task_id"]
    _prompt(s, sid, "ps_ana", "Summarize Falcon", t2)
    turns2 = ok(s.get(f"/v1/tasks/{t2}/history", headers=agents_hdrs), 200)["turns"]
    assert [(x["role"], x["text"]) for x in turns2] == [
        ("user", "Hi"),
        ("assistant", "Hey Ana! How can I help?"),
    ]
    ls2 = s.get(f"/v1/tasks/{t2}/label-set").json()
    assert ls2["label_ids"] == [] and ls2["untrusted_data_read"] is False

    lbl = f.label(all_of=["acg-deals"])
    ok(
        s.post(
            f"/v1/tasks/{t2}/reads",
            json={
                "server": "docs",
                "items": [{"label_id": lbl, "object_ref": "doc-falcon-1", "evidence": {"kind": "passage"}}],
            },
        )
    )
    assert (
        lbl
        in s.post(
            f"/v1/tasks/{t2}/deliver", json={"body": {"text": "Falcon bid is $42/sh (doc-falcon-1)."}}
        ).json()["label_ids"]
    )

    t3 = f.task(sid, "ps_ana", role="ps_lead")["task_id"]
    _prompt(s, sid, "ps_ana", "Turn that into 2 bullets", t3)
    turns3 = ok(s.get(f"/v1/tasks/{t3}/history", headers=agents_hdrs), 200)["turns"]
    assert len(turns3) == 4 and turns3[-1]["text"] == "Falcon bid is $42/sh (doc-falcon-1)."

    ls3 = s.get(f"/v1/tasks/{t3}/label-set").json()
    assert lbl in ls3["label_ids"], (
        "Turn 3 MUST inherit acg-deals label from history to prevent label laundering!"
    )
    assert ls3["untrusted_data_read"] is True, (
        "Turn 3 MUST inherit untrusted taint from Turn 2's external read!"
    )

    d3 = s.post(f"/v1/tasks/{t3}/deliver", json={"body": {"text": "- Falcon bid: $42/sh"}}).json()
    assert lbl in d3["label_ids"]
    m3 = next(
        m
        for m in s.get(f"/v1/spaces/{sid}/messages?viewer=ps_ana").json()
        if m["message_id"] == d3["message_id"]
    )
    assert all(src["server"] != "history" for src in m3["body"].get("sources", []))

    rid = f.space("ps_ana", name="Hist Iso Room")
    f.message(rid, "ps_ana", "Pre-join private note")
    ok(s.post(f"/v1/spaces/{rid}/members", json={"principal_id": "ps_ben", "added_by": "ps_ana"}))
    f.message(rid, "ps_ben", "Post-join team note")
    t_ep2 = f.task(rid, "ps_ana", role="ps_lead")["task_id"]
    assert [
        t["text"] for t in ok(s.get(f"/v1/tasks/{t_ep2}/history", headers=agents_hdrs), 200)["turns"]
    ] == ["Post-join team note"]


def test_task_history_security_remediations(ext_world):
    """Pass 1 Opus 5.6 audit regressions:
    - HIGH-1: Compliance-released / no_reshare messages are excluded from task history.
    - HIGH-2: Division room chat inherits the division admission label through history (blocks outsider sharing).
    - MEDIUM-1: Bridged, other-person, and taskless-agent messages taint history with untrusted_data_read=True.
    - MEDIUM-2: Scheduled (`svc:`) and playbook_run tasks receive empty history (never ingest room chat).
    - LOWs: `history.read` kill-switch, failed assistant exclusion, and thread-root preservation on long threads."""
    f, s = ext_world, ext_world.s
    agents_hdrs = {**dict(s.headers), "x-conclave-service": "agents"}
    hist = lambda tid, q="": ok(s.get(f"/v1/tasks/{tid}/history{q}", headers=agents_hdrs), 200)["turns"]

    f.group("acg-hist-credit", "Hist Credit", raw=True)
    for pid, name, gs in [
        ("hist_ana", "Hist Ana", ["acg-hist-credit"]),
        ("hist_ben", "Hist Ben", ["acg-hist-credit"]),
        ("hist_out", "Hist Outsider", ["acg-equities"]),
    ]:
        f.principal(pid, name, barrier="public", groups=gs, raw=True)
    ok(
        s.post(
            "/v1/agent-definitions", json={"role": "lead", "version": 6, "tools": ["store1.*", "actions.*"]}
        )
    )
    out_room = f.space("hist_ana", ["hist_out"], name="Outsider Room")

    rel_rm = f.space("hist_ana", name="Release Hist Room")
    f.message(rel_rm, "hist_ana", "Normal room note")
    ok(
        s.post(
            f"/v1/spaces/{rel_rm}/messages",
            json={
                "author": "agent:lead",
                "kind": "agent",
                "body": {"text": "RELEASED-DO-NOT-RESHARE", "released": True, "no_reshare": True},
            },
        )
    )
    assert [x["text"] for x in hist(f.task(rel_rm, "hist_ana")["task_id"])] == ["Normal room note"]

    div_sp = f.space("hist_ana", name="Credit Hist Div", kind="division", admission=[["acg-hist-credit"]])
    f.message(div_sp, "hist_ana", "Credit desk confidential commentary")
    t_div = f.task(div_sp, "hist_ana")["task_id"]
    assert len(hist(t_div)) == 1
    ls_div = s.get(f"/v1/tasks/{t_div}/label-set").json()
    assert ls_div["label_ids"], "HIGH-2: Division chat history MUST carry division admission label!"
    d_div = s.post(
        f"/v1/tasks/{t_div}/deliver", json={"body": {"text": "Derived from credit desk commentary."}}
    ).json()
    assert d_div["label_ids"] == ls_div["label_ids"]
    assert (
        s.post(
            f"/v1/messages/{d_div['message_id']}/share",
            json={"target_space_id": out_room, "shared_by": "hist_ana"},
        ).status_code
        == 403
    )

    f.group("acg-hist-alt-b", "Hist Alt B", raw=True)
    for name, mode, note, reply, expect_turns, expect_labels in [
        (
            "Strict Multi-Alt Div",
            "strict",
            "First message in strict room",
            "Delivered cleanly in strict multi-alt division room.",
            0,
            False,
        ),
        (
            "PerPerson Multi-Alt Div",
            "per_person",
            "Per-person multi-alt note",
            "Per-person multi-alt reply",
            1,
            True,
        ),
    ]:
        sp_id = ok(
            s.post(
                "/v1/spaces",
                json={
                    "kind": "division",
                    "name": name,
                    "created_by": "hist_ana",
                    "admission": [["acg-hist-credit"], ["acg-hist-alt-b"]],
                    "label_mode": mode,
                },
            )
        )["space_id"]
        f.message(sp_id, "hist_ana", note)
        tid = f.task(sp_id, "hist_ana")["task_id"]
        assert len(hist(tid)) == expect_turns
        d_res = ok(s.post(f"/v1/tasks/{tid}/deliver", json={"body": {"text": reply}}), 200)
        if expect_labels:
            assert d_res["label_ids"]

    for case_name, msg_payload in [
        (
            "bridged",
            {"author": "hist_ana", "kind": "chat", "body": {"text": "From Teams", "via_bridge": True}},
        ),
        ("other_person", {"author": "hist_ben", "kind": "chat", "body": {"text": "Ben says hi"}}),
        (
            "taskless_agent",
            {"author": "agent:lead", "kind": "agent", "body": {"text": "Legacy agent message"}},
        ),
    ]:
        m_rm = f.space("hist_ana", ["hist_ben"], name=f"Untrusted {case_name}")
        ok(s.post(f"/v1/spaces/{m_rm}/messages", json=msg_payload))
        t_ut = f.task(m_rm, "hist_ana")["task_id"]
        assert len(hist(t_ut)) == 1
        assert s.get(f"/v1/tasks/{t_ut}/label-set").json()["untrusted_data_read"] is True, (
            f"MEDIUM-1 failed for case {case_name}"
        )

    pb_id = ok(
        s.post(
            "/v1/playbooks",
            json={
                "actor": "ps_admin",
                "space_id": div_sp,
                "slug": "hist-guard-brief",
                "name": "History Guard Brief",
                "prompt_template": "Summarize {input}",
                "role": "lead",
                "schedule_cron": "0 7 * * 1-5",
                "schedule_enabled": True,
            },
        ),
        200,
    )["playbook_id"]
    for trig_kind, trig_by in [("scheduled", None), ("manual", "hist_ana")]:
        tr = ok(
            s.post(
                f"/v1/playbooks/{pb_id}/trigger",
                headers=agents_hdrs,
                json={
                    "trigger_kind": trig_kind,
                    "triggered_by": trig_by,
                    "space_id": div_sp,
                    "input": "risk",
                },
            ),
            200,
        )
        assert hist(tr["task_id"]) == [], (
            f"MEDIUM-2: {trig_kind} playbook task must not ingest room chat history"
        )

    fail_rm = f.space("hist_ana", name="Failed Hist Room")
    t_fail = f.task(fail_rm, "hist_ana")["task_id"]
    ok(
        s.post(
            f"/v1/tasks/{t_fail}/deliver",
            json={"body": {"text": "I couldn't finish this run."}, "failed": True},
        )
    )
    assert all("couldn't finish" not in x["text"] for x in hist(f.task(fail_rm, "hist_ana")["task_id"]))

    root_msg = f.message(div_sp, "hist_ana", "THREAD-ROOT-TOPIC")["message_id"]
    for i in range(18):
        f.message(div_sp, "hist_ana", f"reply-{i}", thread_root_id=root_msg)
    t_thr = f.task(div_sp, "hist_ana", thread_root_id=root_msg)["task_id"]
    h_thr = hist(t_thr, "?limit=6")
    assert h_thr[0]["text"] == "THREAD-ROOT-TOPIC" and h_thr[-1]["text"] == "reply-17"

    prev_cfg = s.get("/v1/config/platform", params={"actor": "ps_admin"}).json()
    try:
        ok(
            s.post(
                "/v1/config/platform",
                json={
                    "actor": "ps_admin",
                    "disabled_tools": ["history.read"],
                    "reason": "Test history.read kill-switch",
                },
            )
        )
        assert hist(t_thr, "?limit=6") == []
    finally:
        ok(
            s.post(
                "/v1/config/platform",
                json={
                    "actor": "ps_admin",
                    "disabled_tools": prev_cfg.get("disabled_tools") or [],
                    "reason": "Restore platform config after history kill-switch test",
                },
            )
        )
