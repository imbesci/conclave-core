"""Tests for multi-session Personal Workspace (working/needs_input/idle), encrypted write-only provider secrets,
live model_provider switching, and Microsoft Entra ID + ACG group atomic sync."""

from __future__ import annotations

import os
import time
from concurrent.futures import ThreadPoolExecutor

import pytest


@pytest.fixture(scope="module")
def ext_world(apps):
    s, p = apps["session"], apps["policy"]
    for gid in ("acg-credit", "acg-deals", "acg-equities"):
        s.post("/v1/groups", json={"group_id": gid, "display_name": gid}).raise_for_status()
    for pid, name, gs in [
        ("ps_ana", "PS Ana", ["acg-credit", "acg-deals"]),
        ("ps_ben", "PS Ben", ["acg-credit"]),
        ("ps_admin", "PS Admin", ["acg-credit"]),
    ]:
        s.post(
            "/v1/principals",
            json={"principal_id": pid, "display_name": name, "barrier": "public", "groups": gs},
        ).raise_for_status()
    s.post(
        "/v1/roles",
        json={"principal_id": "ps_admin", "role": "platform_admin", "scope_id": "*"},
    ).raise_for_status()
    s.post(
        "/v1/agent-definitions",
        json={"role": "ps_lead", "version": 1, "tools": ["store1.*", "actions.*"]},
    ).raise_for_status()
    return s, p


def test_multi_session_personal_workspace_lifecycle_and_activity_states(ext_world):
    s, _p = ext_world

    # Cannot create a personal session with other members.
    bad = s.post(
        "/v1/spaces",
        json={"kind": "personal", "name": "Shared?", "created_by": "ps_ana", "members": ["ps_ben"]},
    )
    assert bad.status_code == 400

    # Create a new untitled personal session; auto-titles from first prompt!
    created = s.post(
        "/v1/spaces",
        json={"kind": "personal", "name": "New session", "created_by": "ps_ana"},
    )
    assert created.status_code == 200, created.text
    sid = created.json()["space_id"]
    assert sid.startswith("ps_")

    # Cannot add another member or remove sole owner from a personal session.
    assert (
        s.post(f"/v1/spaces/{sid}/members", json={"principal_id": "ps_ben", "added_by": "ps_ana"}).status_code
        == 400
    )
    assert s.delete(f"/v1/spaces/{sid}/members/ps_ana").status_code == 400

    # Platform admin has ZERO access to rename or archive another user's personal session.
    assert s.patch(f"/v1/spaces/{sid}", json={"actor": "ps_admin", "name": "Hijacked"}).status_code == 404
    assert s.patch(f"/v1/spaces/{sid}", json={"actor": "ps_admin", "archived": True}).status_code == 404

    # First prompt auto-titles the untitled session (stripping leading @mention).
    s.post(
        f"/v1/spaces/{sid}/messages",
        json={"author": "ps_ana", "kind": "task", "body": {"prompt": "@lead Analyze Northwind Q4 covenant headroom"}},
    ).raise_for_status()
    sp_info = s.get(f"/v1/spaces/{sid}").json()
    assert sp_info["name"] == "Analyze Northwind Q4 covenant headroom"

    # Explicit rename succeeds and is preserved.
    ren = s.patch(f"/v1/spaces/{sid}", json={"actor": "ps_ana", "name": "Northwind Covenant Deep-Dive"})
    assert ren.status_code == 200 and ren.json()["name"] == "Northwind Covenant Deep-Dive"

    # Activity state transitions: idle -> working (running task) -> needs_input (pending approval) -> idle (delivered).
    def state_of(target_sid: str) -> str:
        rows = s.get("/v1/spaces", params={"principal_id": "ps_ana"}).json()
        return next(r["activity_state"] for r in rows if r["space_id"] == target_sid)

    assert state_of(sid) == "idle"
    t1 = s.post(
        "/v1/tasks", json={"space_id": sid, "requested_by": "ps_ana", "agent_role": "ps_lead"}
    ).json()["task_id"]
    assert state_of(sid) == "working"

    ap_res = s.post(
        "/v1/approvals",
        json={"task_id": t1, "tool": "actions.email_send", "args_digest": "sha256:test123", "summary": {"to": ["ps_ben"]}},
    )
    assert ap_res.status_code == 200, ap_res.text
    ap = ap_res.json()["approval_id"]
    assert state_of(sid) == "needs_input"

    s.post(f"/v1/approvals/{ap}/decide", json={"principal_id": "ps_ana", "allow": True}).raise_for_status()
    assert state_of(sid) == "working"

    s.post(f"/v1/tasks/{t1}/deliver", json={"body": {"text": "Headroom is 0.6x."}}).raise_for_status()
    assert state_of(sid) == "idle"

    # Archiving cancels running tasks and hides the session from default list_spaces.
    t2 = s.post(
        "/v1/tasks", json={"space_id": sid, "requested_by": "ps_ana", "agent_role": "ps_lead"}
    ).json()["task_id"]
    arch = s.patch(f"/v1/spaces/{sid}", json={"actor": "ps_ana", "archived": True})
    assert arch.status_code == 200 and arch.json()["archived_at"] is not None
    assert s.get(f"/v1/tasks/{t2}").json()["status"] == "cancelled"
    active_ids = [r["space_id"] for r in s.get("/v1/spaces", params={"principal_id": "ps_ana"}).json()]
    assert sid not in active_ids

    # Cannot archive the last remaining active personal session.
    assert s.patch("/v1/spaces/personal_ps_ana", json={"actor": "ps_ana", "archived": True}).status_code == 400


def test_encrypted_write_only_provider_secrets_and_model_provider(ext_world):
    s, _p = ext_world

    # Non-admin cannot view or set provider secrets.
    assert s.get("/v1/config/provider-secrets", params={"actor": "ps_ana"}).status_code == 403
    assert (
        s.put(
            "/v1/config/provider-secrets/openrouter",
            json={"actor": "ps_ana", "api_key": "sk-or-v1-secretkey9999"},
        ).status_code
        == 403
    )

    # Platform admin stores OpenRouter API key; response + GET only return masked hint, NEVER plaintext.
    raw_key = "sk-or-v1-testsecretvalue1234567890abcd"
    put_res = s.put(
        "/v1/config/provider-secrets/openrouter",
        json={"actor": "ps_admin", "api_key": raw_key, "reason": "Enable OpenRouter testing"},
    )
    assert put_res.status_code == 200, put_res.text
    assert raw_key not in put_res.text
    assert put_res.json()["configured"] is True and put_res.json()["hint"].endswith("abcd")

    meta = s.get("/v1/config/provider-secrets", params={"actor": "ps_admin"})
    assert meta.status_code == 200 and raw_key not in meta.text
    assert meta.json()["openrouter"]["source"] == "stored"

    # Internal worker route decrypts accurately.
    dec = s.get("/v1/internal/provider-secrets/openrouter")
    assert dec.status_code == 200 and dec.json()["api_key"] == raw_key

    # Switch platform model_provider to openrouter + arbitrary model ID.
    upd = s.post(
        "/v1/config/platform",
        json={
            "actor": "ps_admin",
            "reason": "Switch to OpenRouter",
            "model_provider": "openrouter",
            "lead_model": "anthropic/claude-sonnet-4.5",
            "specialist_model": "google/gemini-2.5-flash",
        },
    )
    assert upd.status_code == 200, upd.text
    rt = s.get("/v1/config/runtime").json()
    assert rt["model_provider"] == "openrouter"
    assert rt["lead_model"] == "anthropic/claude-sonnet-4.5"
    assert rt["specialist_model"] == "google/gemini-2.5-flash"
    assert rt["openrouter_secret_stored"] is True
    assert raw_key not in str(rt)

    # Clean up secret & restore default provider.
    del_res = s.delete("/v1/config/provider-secrets/openrouter", params={"actor": "ps_admin"})
    assert del_res.status_code == 200 and del_res.json()["configured"] is False
    assert s.get("/v1/internal/provider-secrets/openrouter").json()["configured"] is False

    # H5: Invalid OpenRouter model ID (e.g. Bedrock format without '/') is rejected 400!
    bad_or = s.post(
        "/v1/config/platform",
        json={
            "actor": "ps_admin",
            "reason": "Invalid model check",
            "model_provider": "openrouter",
            "lead_model": "us.anthropic.claude-sonnet-4-5-20250929-v1:0",
        },
    )
    assert bad_or.status_code == 400

    # LOW: 422 validation error redacts api_key input instead of echoing it back!
    short_key = "sk-123"
    err422 = s.put(
        "/v1/config/provider-secrets/openrouter",
        json={"actor": "ps_admin", "api_key": short_key},
    )
    assert err422.status_code == 422 and short_key not in err422.text

    s.post(
        "/v1/config/platform",
        json={"actor": "ps_admin", "reason": "Restore default provider", "model_provider": ""},
    ).raise_for_status()


def test_entra_acg_group_sync_revocation_oid_and_fail_closed(ext_world):
    import time as _time

    s, _p = ext_world
    t1 = int(_time.time()) - 120
    t2 = int(_time.time()) - 10

    # 1. JIT user creation from Entra ID token claims: unknown groups ignored (fail-closed!), registered ACG groups applied.
    r1 = s.post(
        "/v1/auth/entra-sync",
        json={
            "principal_id": "entra_sam",
            "display_name": "Sam Entra",
            "external_oid": "00000000-1111-2222-3333-444444444444",
            "acg_groups": ["acg-credit", "acg-deals", "unregistered-random-group"],
            "barrier": "public",
            "sync_barrier": True,
            "token_iat": t1,
        },
    )
    assert r1.status_code == 200, r1.text
    d1 = r1.json()
    assert d1["principal_id"] == "entra_sam"
    assert d1["groups"] == ["acg-credit", "acg-deals"]
    assert d1["ignored_groups"] == ["unregistered-random-group"]

    # C1: Another Entra oid attempting to sign in with the same principal_id (`entra_sam`) MUST be refused 403!
    takeover = s.post(
        "/v1/auth/entra-sync",
        json={
            "principal_id": "entra_sam",
            "display_name": "Evil Impostor",
            "external_oid": "99999999-9999-9999-9999-999999999999",
            "acg_groups": ["acg-credit"],
            "token_iat": t2,
        },
    )
    assert takeover.status_code == 403

    # H2: Attempting to clear an existing non-null barrier to NULL MUST fail closed 403!
    clear_barrier = s.post(
        "/v1/auth/entra-sync",
        json={
            "principal_id": "entra_sam",
            "display_name": "Sam Entra",
            "external_oid": "00000000-1111-2222-3333-444444444444",
            "acg_groups": ["acg-credit", "acg-deals"],
            "barrier": None,
            "sync_barrier": True,
            "token_iat": t2,
        },
    )
    assert clear_barrier.status_code == 403

    # Create a private room and start an active task for Sam.
    room = s.post(
        "/v1/spaces",
        json={"kind": "private", "name": "Entra Deal Room", "created_by": "entra_sam", "members": ["ps_ana"]},
    ).json()["space_id"]
    ep_before = s.get(f"/v1/spaces/{room}").json()["current_epoch"]
    tid = s.post(
        "/v1/tasks", json={"space_id": room, "requested_by": "entra_sam", "agent_role": "ps_lead"}
    ).json()["task_id"]

    # 2. Removing an ACG group in a newer token (t2) immediately rotates the room epoch and cancels in-flight work!
    # Also verify external_oid correlates back to `entra_sam` even if UPN changed to `sam_new_upn`.
    r2 = s.post(
        "/v1/auth/entra-sync",
        json={
            "principal_id": "sam_new_upn",
            "display_name": "Sam Entra",
            "external_oid": "00000000-1111-2222-3333-444444444444",
            "acg_groups": ["acg-credit"],
            "barrier": "public",
            "sync_barrier": True,
            "token_iat": t2,
        },
    )
    assert r2.status_code == 200, r2.text
    d2 = r2.json()
    assert d2["principal_id"] == "entra_sam"
    assert d2["removed_groups"] == ["acg-deals"]
    assert s.get(f"/v1/spaces/{room}").json()["current_epoch"] > ep_before
    assert s.get(f"/v1/tasks/{tid}").json()["status"] == "cancelled"

    # H1: Replaying the older still-valid JWT (t1 < t2) that still carries `acg-deals` MUST NOT restore it (401)!
    replay = s.post(
        "/v1/auth/entra-sync",
        json={
            "principal_id": "entra_sam",
            "display_name": "Sam Entra",
            "external_oid": "00000000-1111-2222-3333-444444444444",
            "acg_groups": ["acg-credit", "acg-deals"],
            "barrier": "public",
            "sync_barrier": True,
            "token_iat": t1,
        },
    )
    assert replay.status_code == 401

    # 3. SCIM deactivation MUST NOT be bypassed by a still-valid Entra JWT (fail-closed 403)!
    s.patch(
        "/scim/v2/Users/entra_sam",
        json={
            "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
            "Operations": [{"op": "replace", "path": "active", "value": False}],
        },
    ).raise_for_status()
    r3 = s.post(
        "/v1/auth/entra-sync",
        json={
            "principal_id": "entra_sam",
            "display_name": "Sam Entra",
            "external_oid": "00000000-1111-2222-3333-444444444444",
            "acg_groups": ["acg-credit"],
            "token_iat": t2 + 60,
        },
    )
    assert r3.status_code == 403
    # Immediate enforcement: list_spaces rejects deactivated principal 403.
    assert s.get("/v1/spaces", params={"principal_id": "entra_sam"}).status_code == 403

    # Pass 2 HIGH-3 + MEDIUM-4 + HIGH-2 + MEDIUM-5 + LOW-2 + LOW-4 regression tests:
    # A. HIGH-3: Newer token T2 (iat > t1, even when iat < entitlements_updated_at) MUST still apply group & role removals!
    s.post("/v1/groups", json={"group_id": "acg-macro", "display_name": "Macro"}).raise_for_status()
    t_old = int(time.time()) - 300
    t_newer = t_old + 60  # still 240s BEFORE now() / entitlements_updated_at!
    s.post(
        "/v1/auth/entra-sync",
        json={
            "principal_id": "entra_kim",
            "display_name": "Kim Entra",
            "external_oid": "oid-kim-001",
            "upn": "entra_kim@firm.example",
            "acg_groups": ["acg-macro"],
            "roles": [{"role": "platform_admin", "scope_id": "*"}],
            "sync_roles": True,
            "token_iat": t_old,
        },
    ).raise_for_status()
    assert {"role": "platform_admin", "scope_id": "*"} in [
        {"role": r["role"], "scope_id": r["scope_id"]} for r in s.get("/v1/roles/entra_kim").json()
    ]
    # Simulate an out-of-band SCIM update stamping entitlements_updated_at = now() (after t_newer).
    s.post(
        "/v1/entitlements/events",
        json={"principal_id": "entra_kim", "group_id": "acg-credit", "op": "add"},
    ).raise_for_status()
    s.post(
        "/v1/entitlements/events",
        json={"principal_id": "entra_kim", "group_id": "acg-credit", "op": "remove"},
    ).raise_for_status()
    # Now T2 (t_newer > t_old, but t_newer < entitlements_updated_at) removes acg-macro & platform_admin -> MUST take effect!
    rem = s.post(
        "/v1/auth/entra-sync",
        json={
            "principal_id": "entra_kim",
            "display_name": "Kim Entra",
            "external_oid": "oid-kim-001",
            "acg_groups": [],
            "roles": [],
            "sync_roles": True,
            "token_iat": t_newer,
        },
    )
    assert rem.status_code == 200, rem.text
    assert rem.json()["removed_groups"] == ["acg-macro"]
    assert s.get("/v1/roles/entra_kim").json() == []

    # B. MEDIUM-4: Admin `DELETE /v1/roles` (`revoke_role`) stamps entitlements_updated_at so replaying same JWT -> 401!
    t_role = int(time.time()) - 30
    s.post(
        "/v1/auth/entra-sync",
        json={
            "principal_id": "entra_role_u",
            "display_name": "Role User",
            "external_oid": "oid-role-u-001",
            "acg_groups": [],
            "roles": [{"role": "platform_admin", "scope_id": "*"}],
            "sync_roles": True,
            "token_iat": t_role,
        },
    ).raise_for_status()
    s.request(
        "DELETE",
        "/v1/roles",
        json={"principal_id": "entra_role_u", "role": "platform_admin", "scope_id": "*", "revoked_by": "system"},
    ).raise_for_status()
    replay_role = s.post(
        "/v1/auth/entra-sync",
        json={
            "principal_id": "entra_role_u",
            "display_name": "Role User",
            "external_oid": "oid-role-u-001",
            "acg_groups": [],
            "roles": [{"role": "platform_admin", "scope_id": "*"}],
            "sync_roles": True,
            "token_iat": t_role,
        },
    )
    assert replay_role.status_code == 401

    # C. HIGH-2: Stale-token early-return on an unbound principal MUST still bind external_oid!
    s.post(
        "/v1/principals",
        json={"principal_id": "unbound_gina", "display_name": "Gina", "groups": ["acg-credit"]},
    ).raise_for_status()
    # Stamp entitlements_updated_at = now() via an entitlement event so t_old triggers stale_vs_ent.
    s.post(
        "/v1/entitlements/events",
        json={"principal_id": "unbound_gina", "group_id": "acg-credit", "op": "add"},
    ).raise_for_status()
    g1 = s.post(
        "/v1/auth/entra-sync",
        json={
            "principal_id": "unbound_gina",
            "display_name": "Gina",
            "external_oid": "oid-gina-real",
            "acg_groups": ["acg-credit"],
            "token_iat": t_old,
        },
    )
    assert g1.status_code == 200, g1.text
    g2 = s.post(
        "/v1/auth/entra-sync",
        json={
            "principal_id": "unbound_gina",
            "display_name": "Gina",
            "external_oid": "oid-gina-attacker",
            "acg_groups": ["acg-credit"],
            "token_iat": t_old,
        },
    )
    assert g2.status_code == 403

    # D. MEDIUM-5: SCIM deactivation using full UPN (`entra_kim@firm.example`) deactivates Entra principal `entra_kim`!
    s.patch(
        "/scim/v2/Users/entra_kim@firm.example",
        json={
            "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
            "Operations": [{"op": "replace", "path": "active", "value": False}],
        },
    ).raise_for_status()
    assert s.get("/v1/spaces", params={"principal_id": "entra_kim"}).status_code == 403

    # E. LOW-2: 422 validation errors redact bare JSON strings & lists on sensitive routes!
    raw_secret = "sk-or-v1-bare-json-leak-check-9999"
    bad_str = s.put(
        "/v1/config/provider-secrets/openrouter",
        content=f'"{raw_secret}"',
        headers={"Content-Type": "application/json"},
    )
    assert bad_str.status_code == 422 and raw_secret not in bad_str.text
    bad_lst = s.put(
        "/v1/config/provider-secrets/openrouter",
        content=f'["{raw_secret}"]',
        headers={"Content-Type": "application/json"},
    )
    assert bad_lst.status_code == 422 and raw_secret not in bad_lst.text

    # F. LOW-4: Raw 32-byte non-UTF-8 env key works via os.fsencode without UnicodeEncodeError!
    from session_svc.config_api import _secret_encryption_key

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

    # G. Pass 3 M3: Concurrent stress across entitlement_event, SCIM PATCH/POST Group (incl. replace),
    #    POST /v1/principals, DELETE /v1/roles, and entra-sync -> ZERO deadlocks (0 x 500)!
    s.post(
        "/v1/auth/entra-sync",
        json={
            "principal_id": "stress_u",
            "display_name": "Stress User",
            "external_oid": "oid-stress-u",
            "upn": "stress_u@firm.example",
            "acg_groups": ["acg-credit", "acg-macro"],
            "token_iat": int(time.time()) - 5,
        },
    ).raise_for_status()
    s.post(
        "/v1/spaces",
        json={"kind": "private", "name": "Stress Room", "created_by": "stress_u", "members": ["ps_ana"]},
    ).raise_for_status()

    def _run_event(i: int) -> int:
        op = "remove" if i % 2 == 0 else "add"
        r = s.post("/v1/entitlements/events", json={"principal_id": "stress_u", "group_id": "acg-macro", "op": op})
        return r.status_code

    def _run_scim(i: int) -> int:
        if i % 3 == 0:
            r = s.patch(
                "/scim/v2/Groups/acg-credit",
                json={
                    "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
                    "Operations": [
                        {"op": "replace", "path": "members", "value": [{"value": "stress_u@firm.example"}, {"value": "ps_ana"}]}
                    ],
                },
            )
            return r.status_code
        op = "remove" if i % 2 == 0 else "add"
        r = s.patch(
            "/scim/v2/Groups/acg-credit",
            json={
                "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
                "Operations": [{"op": op, "path": "members", "value": [{"value": "stress_u@firm.example"}]}],
            },
        )
        return r.status_code

    def _run_group_post(i: int) -> int:
        r = s.post(
            "/scim/v2/Groups",
            json={"id": f"acg-stress-{i % 2}", "displayName": "Stress", "members": [{"value": "stress_u"}]},
        )
        return r.status_code

    def _run_role_del(_i: int) -> int:
        r = s.request(
            "DELETE",
            "/v1/roles",
            json={"principal_id": "stress_u", "role": "platform_admin", "scope_id": "*", "revoked_by": "system"},
        )
        return r.status_code

    def _run_upsert_p(_i: int) -> int:
        r = s.post(
            "/v1/principals",
            json={"principal_id": "stress_u", "display_name": "Stress User", "groups": ["acg-credit"]},
        )
        return r.status_code

    def _run_sync(i: int) -> int:
        r = s.post(
            "/v1/auth/entra-sync",
            json={
                "principal_id": "stress_u",
                "display_name": "Stress User",
                "external_oid": "oid-stress-u",
                "upn": "stress_u@firm.example",
                "acg_groups": ["acg-credit"] if i % 2 == 0 else ["acg-credit", "acg-macro"],
                "token_iat": int(time.time()) + 10 + i,
            },
        )
        return r.status_code

    with ThreadPoolExecutor(max_workers=12) as pool:
        futs = []
        for idx in range(8):
            futs.append(pool.submit(_run_event, idx))
            futs.append(pool.submit(_run_scim, idx))
            futs.append(pool.submit(_run_group_post, idx))
            futs.append(pool.submit(_run_role_del, idx))
            futs.append(pool.submit(_run_upsert_p, idx))
            futs.append(pool.submit(_run_sync, idx))
        statuses = [f.result() for f in futs]
    assert all(code in (200, 201, 401) for code in statuses), f"Unexpected 5xx/deadlock statuses: {statuses}"

    # H. Pass 3 B3 + B4 + B5 + LOW-1/2/3: SCIM <-> Entra identity safety!
    #    1) B3: Legacy unbound `paula` + SCIM provisioning `paula@subsidiary.example` with a UUID externalId
    #       MUST create a separate principal and NOT hijack/bind legacy `paula`; deactivating `omar@subsidiary.example`
    #       MUST NOT deactivate `omar`!
    s.post("/v1/principals", json={"principal_id": "paula", "display_name": "Paula Firm", "groups": ["acg-credit"]}).raise_for_status()
    s.post("/v1/principals", json={"principal_id": "omar", "display_name": "Omar Firm", "groups": ["acg-credit"]}).raise_for_status()
    sub_uuid = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
    sub_res = s.post(
        "/scim/v2/Users",
        json={"userName": "paula@subsidiary.example", "displayName": "Paula Sub", "externalId": sub_uuid, "active": True},
    )
    assert sub_res.status_code == 201 and sub_res.json()["id"] == "paula@subsidiary.example"
    # Legacy `paula` is still unbound and NOT linked to `sub_uuid`!
    assert s.get("/scim/v2/Users/paula").json().get("externalId") is None
    assert s.patch(
        "/scim/v2/Users/omar@subsidiary.example",
        json={"Operations": [{"op": "replace", "path": "active", "value": False}]},
    ).status_code == 404
    assert s.get("/v1/spaces", params={"principal_id": "omar"}).status_code == 200

    #    2) B4: Default Entra SCIM `externalId` (mailNickname like "jdoe", non-UUID) MUST be ignored (no lockout / no merge),
    #       and corrective PUT & PATCH with valid UUID MUST update external_oid cleanly (colliding UUID -> 409, never 500)!
    u_nick1 = s.post(
        "/scim/v2/Users",
        json={"userName": "nick1@firm.example", "displayName": "Nick One", "externalId": "nick", "active": True},
    )
    u_nick2 = s.post(
        "/scim/v2/Users",
        json={"userName": "nick2@firm.example", "displayName": "Nick Two", "externalId": "nick", "active": True},
    )
    assert u_nick1.status_code == 201 and u_nick2.status_code == 201
    assert u_nick1.json()["id"] != u_nick2.json()["id"]
    assert u_nick1.json().get("externalId") is None
    good_uuid1 = "11111111-1111-1111-1111-111111111111"
    good_uuid2 = "22222222-2222-2222-2222-222222222222"
    # Corrective PUT sets UUID; corrective PATCH updates UUID; colliding PATCH returns 409 (not 500)!
    put_ok = s.put(
        "/scim/v2/Users/nick1@firm.example",
        json={"userName": "nick1@firm.example", "displayName": "Nick One", "externalId": good_uuid1, "active": True},
    )
    assert put_ok.status_code == 200 and put_ok.json().get("externalId") == good_uuid1
    patch_ok = s.patch(
        "/scim/v2/Users/nick1@firm.example",
        json={"Operations": [{"op": "replace", "path": "externalId", "value": good_uuid2}]},
    )
    assert patch_ok.status_code == 200 and patch_ok.json().get("externalId") == good_uuid2
    patch_dup = s.patch(
        "/scim/v2/Users/nick2@firm.example",
        json={"Operations": [{"op": "replace", "path": "externalId", "value": good_uuid2}]},
    )
    assert patch_dup.status_code == 409

    #    3) LOW-1: PUT /Users/fred carrying Gus's externalId returns 409 and MUST NOT deactivate Gus!
    gus_uuid = "33333333-3333-3333-3333-333333333333"
    s.post(
        "/scim/v2/Users",
        json={"userName": "gus", "displayName": "Gus", "externalId": gus_uuid, "active": True},
    ).raise_for_status()
    s.post(
        "/scim/v2/Users",
        json={"userName": "fred", "displayName": "Fred", "active": True},
    ).raise_for_status()
    bad_put = s.put(
        "/scim/v2/Users/fred",
        json={"userName": "fred", "displayName": "Fred", "externalId": gus_uuid, "active": False},
    )
    assert bad_put.status_code == 409
    assert s.get("/scim/v2/Users/gus").json()["active"] is True

    #    4) B5 (provision-then-sign-in) + LOW-2 (group replace with UPN):
    #       SCIM creates `prov_kim@firm.example` FIRST -> Entra signs in with `principal_id="prov_kim"`, `upn="prov_kim@firm.example"`
    #       -> correlates to the SAME principal -> SCIM group replace keeps member -> SCIM deactivation blocks them immediately!
    s.post(
        "/scim/v2/Users",
        json={"userName": "prov_kim@firm.example", "displayName": "Prov Kim", "active": True},
    ).raise_for_status()
    pk_sync = s.post(
        "/v1/auth/entra-sync",
        json={
            "principal_id": "prov_kim",
            "display_name": "Prov Kim",
            "external_oid": "44444444-4444-4444-4444-444444444444",
            "upn": "prov_kim@firm.example",
            "acg_groups": ["acg-credit"],
            "token_iat": int(time.time()) - 5,
        },
    )
    assert pk_sync.status_code == 200
    canon_pk = pk_sync.json()["principal_id"]
    # LOW-2: Group replace with UPN keeps the member!
    rep_g = s.patch(
        "/scim/v2/Groups/acg-credit",
        json={"Operations": [{"op": "replace", "path": "members", "value": [{"value": "prov_kim@firm.example"}]}]},
    )
    assert rep_g.status_code == 200
    assert any(m["value"] == canon_pk for m in rep_g.json()["members"])
    # SCIM deactivating `prov_kim@firm.example` immediately blocks `canon_pk`!
    s.patch(
        "/scim/v2/Users/prov_kim@firm.example",
        json={"Operations": [{"op": "replace", "path": "active", "value": False}]},
    ).raise_for_status()
    assert s.get("/v1/spaces", params={"principal_id": canon_pk}).status_code == 403

    # I. Pass 3 M1 (already-applied token preserves later SCIM grant) & M2 (newer drop+add commits drop BEFORE 401)!
    t_m1 = int(time.time()) - 200
    s.post(
        "/v1/auth/entra-sync",
        json={
            "principal_id": "m1_user",
            "display_name": "M1 User",
            "external_oid": "55555555-5555-5555-5555-555555555555",
            "upn": "m1_user@firm.example",
            "acg_groups": ["acg-macro"],
            "token_iat": t_m1,
        },
    ).raise_for_status()
    # SCIM grants `acg-credit` AFTER t_m1:
    s.post("/v1/entitlements/events", json={"principal_id": "m1_user", "group_id": "acg-credit", "op": "add"}).raise_for_status()
    # Re-presenting the SAME already-applied token (`token_iat == t_m1`) MUST NOT undo SCIM's `acg-credit` grant!
    m1_res = s.post(
        "/v1/auth/entra-sync",
        json={
            "principal_id": "m1_user",
            "display_name": "M1 User",
            "external_oid": "55555555-5555-5555-5555-555555555555",
            "upn": "m1_user@firm.example",
            "acg_groups": ["acg-macro"],
            "token_iat": t_m1,
        },
    )
    assert m1_res.status_code == 200 and "acg-credit" in m1_res.json()["groups"]

    # M2: Now SCIM removes `acg-credit`; then a NEWER token (t_m2 > t_m1, still < now()) arrives carrying
    # `acg-credit` (stale add) while DROPPING `acg-macro`! It MUST commit removal of `acg-macro`, advance watermark,
    # and return 401 so replaying t_m1 ALSO gets 401 and `acg-macro` stays revoked!
    s.post("/v1/entitlements/events", json={"principal_id": "m1_user", "group_id": "acg-credit", "op": "remove"}).raise_for_status()
    t_m2 = t_m1 + 60
    m2_res = s.post(
        "/v1/auth/entra-sync",
        json={
            "principal_id": "m1_user",
            "display_name": "M1 User",
            "external_oid": "55555555-5555-5555-5555-555555555555",
            "upn": "m1_user@firm.example",
            "acg_groups": ["acg-credit"],
            "token_iat": t_m2,
        },
    )
    assert m2_res.status_code == 401
    # Verify `acg-macro` is actually GONE from DB and replaying t_m1 (which had `acg-macro`) is refused 401!
    m1_replay = s.post(
        "/v1/auth/entra-sync",
        json={
            "principal_id": "m1_user",
            "display_name": "M1 User",
            "external_oid": "55555555-5555-5555-5555-555555555555",
            "upn": "m1_user@firm.example",
            "acg_groups": ["acg-macro"],
            "token_iat": t_m1,
        },
    )
    assert m1_replay.status_code == 401
    assert s.get("/scim/v2/Users/m1_user").json()["groups"] == []

    # J. Pass 4 N1: SCIM POST/PUT/PATCH MUST refuse (409) overwriting external_oid once a principal has signed in
    #    (both for active users AND deactivated leavers!), while still allowing correction before first sign-in!
    ksmith_old_oid = "aaaaaaaa-1111-1111-1111-111111111111"
    ksmith_new_oid = "bbbbbbbb-2222-2222-2222-222222222222"
    s.post(
        "/v1/auth/entra-sync",
        json={
            "principal_id": "ksmith",
            "display_name": "Original K Smith",
            "external_oid": ksmith_old_oid,
            "upn": "ksmith@firm.example",
            "acg_groups": ["acg-credit"],
            "token_iat": int(time.time()) - 20,
        },
    ).raise_for_status()
    # Active ksmith: POST / PUT / PATCH with new hire's UUID MUST ALL return 409!
    assert (
        s.post(
            "/scim/v2/Users",
            json={"userName": "ksmith@firm.example", "displayName": "New Hire", "externalId": ksmith_new_oid, "active": True},
        ).status_code
        == 409
    )
    assert (
        s.put(
            "/scim/v2/Users/ksmith",
            json={"userName": "ksmith@firm.example", "displayName": "New Hire", "externalId": ksmith_new_oid, "active": True},
        ).status_code
        == 409
    )
    assert (
        s.patch(
            "/scim/v2/Users/ksmith",
            json={"Operations": [{"op": "replace", "path": "externalId", "value": ksmith_new_oid}]},
        ).status_code
        == 409
    )
    # Deactivated leaver ksmith: POST / PUT / PATCH with new hire's UUID MUST STILL return 409!
    s.delete("/scim/v2/Users/ksmith").raise_for_status()
    assert (
        s.post(
            "/scim/v2/Users",
            json={"userName": "ksmith@firm.example", "displayName": "New Hire", "externalId": ksmith_new_oid, "active": True},
        ).status_code
        == 409
    )
    assert (
        s.put(
            "/scim/v2/Users/ksmith",
            json={"userName": "ksmith@firm.example", "displayName": "New Hire", "externalId": ksmith_new_oid, "active": True},
        ).status_code
        == 409
    )
    assert (
        s.patch(
            "/scim/v2/Users/ksmith",
            json={"Operations": [{"op": "replace", "path": "externalId", "value": ksmith_new_oid}]},
        ).status_code
        == 409
    )
    # Original oid still bound (never overwritten):
    assert s.get("/scim/v2/Users/ksmith").json().get("externalId") == ksmith_old_oid

    # Pass 4 LOW: UPN rename collision in entra-sync returns 409 (never 500), and SCIM PATCH userName updates upn!
    s.post(
        "/scim/v2/Users",
        json={"userName": "rename_pre@firm.example", "displayName": "Rename Pre", "active": True},
    ).raise_for_status()
    s.patch(
        "/scim/v2/Users/rename_pre@firm.example",
        json={"Operations": [{"op": "replace", "path": "userName", "value": "rename_post@firm.example"}]},
    ).raise_for_status()
    assert s.get("/scim/v2/Users/rename_post@firm.example").status_code == 200
    u_col = s.post(
        "/v1/auth/entra-sync",
        json={
            "principal_id": "m1_user",
            "display_name": "M1 User",
            "external_oid": "55555555-5555-5555-5555-555555555555",
            "upn": "rename_post@firm.example",
            "acg_groups": [],
            "token_iat": int(time.time()) + 30,
        },
    )
    assert u_col.status_code == 409
