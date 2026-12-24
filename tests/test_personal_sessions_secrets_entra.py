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


def test_task_conversation_history_taint_and_epoch_isolation(ext_world):
    """Multi-turn conversation history returns same-epoch turns chronologically, propagates IFC labels & FIDES
    untrusted taint into read_log without creating fake history source citations, and isolates pre-join epochs."""
    s, p = ext_world
    agents_hdrs = {**dict(s.headers), "x-conclave-service": "agents"}

    # 1. Create a personal session for ps_ana (who has acg-deals)
    sp = s.post(
        "/v1/spaces",
        json={"kind": "personal", "name": "Chat history test", "created_by": "ps_ana", "members": ["ps_ana"]},
    ).json()
    sid = sp["space_id"]

    # Turn 1: Plain conversational turn ("Hi") — no tool reads -> empty labels, trusted
    t1 = s.post("/v1/tasks", json={"space_id": sid, "requested_by": "ps_ana", "agent_role": "ps_lead"}).json()
    s.post(
        f"/v1/spaces/{sid}/messages",
        json={"author": "ps_ana", "kind": "task", "body": {"prompt": "Hi"}, "task_id": t1["task_id"]},
    ).raise_for_status()
    d1 = s.post(
        f"/v1/tasks/{t1['task_id']}/deliver",
        json={"body": {"text": "Hey Ana! How can I help?"}},
    ).json()
    assert d1["label_ids"] == []

    # Turn 2: Follows Turn 1 (trusted history -> does NOT set untrusted_data_read or spurious labels!)
    t2 = s.post("/v1/tasks", json={"space_id": sid, "requested_by": "ps_ana", "agent_role": "ps_lead"}).json()
    s.post(
        f"/v1/spaces/{sid}/messages",
        json={"author": "ps_ana", "kind": "task", "body": {"prompt": "Summarize Falcon"}, "task_id": t2["task_id"]},
    ).raise_for_status()
    h2 = s.get(f"/v1/tasks/{t2['task_id']}/history", headers=agents_hdrs)
    assert h2.status_code == 200
    turns2 = h2.json()["turns"]
    assert [x["role"] for x in turns2] == ["user", "assistant"]
    assert turns2[0]["text"] == "Hi"
    assert turns2[1]["text"] == "Hey Ana! How can I help?"
    ls2_before = s.get(f"/v1/tasks/{t2['task_id']}/label-set").json()
    assert ls2_before["label_ids"] == []
    assert ls2_before["untrusted_data_read"] is False

    # Now Turn 2 reads a restricted acg-deals source (tainting label_ids AND untrusted_data_read)
    lbl = p.post("/v1/labels:intern", json={"all_of": ["acg-deals"], "any_of": []}).json()["label_id"]
    s.post(
        f"/v1/tasks/{t2['task_id']}/reads",
        json={"server": "docs", "items": [{"label_id": lbl, "object_ref": "doc-falcon-1", "evidence": {"kind": "passage"}}]},
    ).raise_for_status()
    d2 = s.post(
        f"/v1/tasks/{t2['task_id']}/deliver",
        json={"body": {"text": "Falcon bid is $42/sh (doc-falcon-1)."}},
    ).json()
    assert lbl in d2["label_ids"]

    # Turn 3: Follow-up WITHOUT calling any tools — MUST inherit acg-deals label & untrusted taint from Turn 2!
    t3 = s.post("/v1/tasks", json={"space_id": sid, "requested_by": "ps_ana", "agent_role": "ps_lead"}).json()
    s.post(
        f"/v1/spaces/{sid}/messages",
        json={"author": "ps_ana", "kind": "task", "body": {"prompt": "Turn that into 2 bullets"}, "task_id": t3["task_id"]},
    ).raise_for_status()
    h3 = s.get(f"/v1/tasks/{t3['task_id']}/history", headers=agents_hdrs)
    assert h3.status_code == 200
    turns3 = h3.json()["turns"]
    assert len(turns3) == 4
    assert turns3[-1]["text"] == "Falcon bid is $42/sh (doc-falcon-1)."

    ls3 = s.get(f"/v1/tasks/{t3['task_id']}/label-set").json()
    assert lbl in ls3["label_ids"], "Turn 3 MUST inherit acg-deals label from history to prevent label laundering!"
    assert ls3["untrusted_data_read"] is True, "Turn 3 MUST inherit untrusted taint from Turn 2's external read!"

    # Delivering Turn 3 carries acg-deals label, AND produces ZERO fake 'history' citation chips!
    d3 = s.post(
        f"/v1/tasks/{t3['task_id']}/deliver",
        json={"body": {"text": "- Falcon bid: $42/sh"}},
    ).json()
    assert lbl in d3["label_ids"]
    msgs = s.get(f"/v1/spaces/{sid}/messages?viewer=ps_ana").json()
    m3 = next(m for m in msgs if m["message_id"] == d3["message_id"])
    assert all(src["server"] != "history" for src in m3["body"].get("sources", []))

    # 2. Epoch isolation in a private room: after ps_ben joins (rotating epoch 1 -> 2), epoch 2 task sees ZERO epoch-1 history!
    rm = s.post(
        "/v1/spaces",
        json={"kind": "private", "name": "Hist Iso Room", "created_by": "ps_ana", "members": ["ps_ana"]},
    ).json()
    rid = rm["space_id"]
    s.post(
        f"/v1/spaces/{rid}/messages",
        json={"author": "ps_ana", "kind": "chat", "body": {"text": "Pre-join private note"}},
    ).raise_for_status()
    s.post(f"/v1/spaces/{rid}/members", json={"principal_id": "ps_ben", "added_by": "ps_ana"}).raise_for_status()
    s.post(
        f"/v1/spaces/{rid}/messages",
        json={"author": "ps_ben", "kind": "chat", "body": {"text": "Post-join team note"}},
    ).raise_for_status()
    t_ep2 = s.post("/v1/tasks", json={"space_id": rid, "requested_by": "ps_ana", "agent_role": "ps_lead"}).json()
    h_ep2 = s.get(f"/v1/tasks/{t_ep2['task_id']}/history", headers=agents_hdrs)
    assert h_ep2.status_code == 200
    assert [t["text"] for t in h_ep2.json()["turns"]] == ["Post-join team note"]


def test_task_history_security_remediations(ext_world):
    """Pass 1 Opus 5.6 audit regressions:
    - HIGH-1: Compliance-released / no_reshare messages are excluded from task history.
    - HIGH-2: Division room chat inherits the division admission label through history (blocks outsider sharing).
    - MEDIUM-1: Bridged, other-person, and taskless-agent messages taint history with untrusted_data_read=True.
    - MEDIUM-2: Scheduled (`svc:`) and playbook_run tasks receive empty history (never ingest room chat).
    - LOWs: `history.read` kill-switch, failed assistant exclusion, and thread-root preservation on long threads."""
    s, _p = ext_world
    agents_hdrs = {**dict(s.headers), "x-conclave-service": "agents"}

    # Dedicated isolated principals, group, and lead agent definition for history tests.
    s.post("/v1/groups", json={"group_id": "acg-hist-credit", "display_name": "Hist Credit"}).raise_for_status()
    for pid, name, gs in [
        ("hist_ana", "Hist Ana", ["acg-hist-credit"]),
        ("hist_ben", "Hist Ben", ["acg-hist-credit"]),
        ("hist_out", "Hist Outsider", ["acg-equities"]),
    ]:
        s.post(
            "/v1/principals",
            json={"principal_id": pid, "display_name": name, "barrier": "public", "groups": gs},
        ).raise_for_status()
    s.post(
        "/v1/agent-definitions",
        json={"role": "lead", "version": 6, "tools": ["store1.*", "actions.*"]},
    ).raise_for_status()
    out_room = s.post(
        "/v1/spaces",
        json={"kind": "private", "name": "Outsider Room", "created_by": "hist_ana", "members": ["hist_ana", "hist_out"]},
    ).json()["space_id"]

    # --- HIGH-1: Compliance-released & no_reshare messages excluded from history ---
    rel_rm = s.post(
        "/v1/spaces",
        json={"kind": "private", "name": "Release Hist Room", "created_by": "hist_ana", "members": ["hist_ana"]},
    ).json()["space_id"]
    s.post(
        f"/v1/spaces/{rel_rm}/messages",
        json={"author": "hist_ana", "kind": "chat", "body": {"text": "Normal room note"}},
    ).raise_for_status()
    s.post(
        f"/v1/spaces/{rel_rm}/messages",
        json={
            "author": "agent:lead",
            "kind": "agent",
            "body": {"text": "RELEASED-DO-NOT-RESHARE", "released": True, "no_reshare": True},
        },
    ).raise_for_status()
    t_rel = s.post("/v1/tasks", json={"space_id": rel_rm, "requested_by": "hist_ana", "agent_role": "lead"}).json()
    h_rel = s.get(f"/v1/tasks/{t_rel['task_id']}/history", headers=agents_hdrs).json()["turns"]
    assert [x["text"] for x in h_rel] == ["Normal room note"]

    # --- HIGH-2: Division chat inherits division admission label through history ---
    div_sp = s.post(
        "/v1/spaces",
        json={
            "kind": "division",
            "name": "Credit Hist Div",
            "created_by": "hist_ana",
            "admission": [["acg-hist-credit"]],
        },
    ).json()["space_id"]
    s.post(
        f"/v1/spaces/{div_sp}/messages",
        json={"author": "hist_ana", "kind": "chat", "body": {"text": "Credit desk confidential commentary"}},
    ).raise_for_status()
    t_div = s.post("/v1/tasks", json={"space_id": div_sp, "requested_by": "hist_ana", "agent_role": "lead"}).json()
    h_div = s.get(f"/v1/tasks/{t_div['task_id']}/history", headers=agents_hdrs)
    assert h_div.status_code == 200 and len(h_div.json()["turns"]) == 1
    ls_div = s.get(f"/v1/tasks/{t_div['task_id']}/label-set").json()
    assert ls_div["label_ids"], "HIGH-2: Division chat history MUST carry division admission label!"
    d_div = s.post(
        f"/v1/tasks/{t_div['task_id']}/deliver",
        json={"body": {"text": "Derived from credit desk commentary."}},
    ).json()
    assert d_div["label_ids"] == ls_div["label_ids"]
    # Sharing the derived answer to a room with outsider hist_out (lacks acg-hist-credit) MUST return 403!
    share_res = s.post(
        f"/v1/messages/{d_div['message_id']}/share",
        json={"target_space_id": out_room, "shared_by": "hist_ana"},
    )
    assert share_res.status_code == 403

    # --- HIGH-5: Strict-mode division room with multi-alternative admission must NOT fail delivery ---
    s.post("/v1/groups", json={"group_id": "acg-hist-alt-b", "display_name": "Hist Alt B"}).raise_for_status()
    strict_div = s.post(
        "/v1/spaces",
        json={
            "kind": "division",
            "name": "Strict Multi-Alt Div",
            "created_by": "hist_ana",
            "admission": [["acg-hist-credit"], ["acg-hist-alt-b"]],
            "label_mode": "strict",
        },
    ).json()["space_id"]
    s.post(
        f"/v1/spaces/{strict_div}/messages",
        json={"author": "hist_ana", "kind": "chat", "body": {"text": "First message in strict room"}},
    ).raise_for_status()
    t_strict = s.post(
        "/v1/tasks", json={"space_id": strict_div, "requested_by": "hist_ana", "agent_role": "lead"}
    ).json()
    h_strict = s.get(f"/v1/tasks/{t_strict['task_id']}/history", headers=agents_hdrs)
    assert h_strict.status_code == 200
    assert h_strict.json()["turns"] == []
    d_strict = s.post(
        f"/v1/tasks/{t_strict['task_id']}/deliver",
        json={"body": {"text": "Delivered cleanly in strict multi-alt division room."}},
    )
    assert d_strict.status_code == 200, d_strict.text

    # Compare per_person multi-alternative division room: history IS returned and carries the disjunctive label!
    pp_div = s.post(
        "/v1/spaces",
        json={
            "kind": "division",
            "name": "PerPerson Multi-Alt Div",
            "created_by": "hist_ana",
            "admission": [["acg-hist-credit"], ["acg-hist-alt-b"]],
            "label_mode": "per_person",
        },
    ).json()["space_id"]
    s.post(
        f"/v1/spaces/{pp_div}/messages",
        json={"author": "hist_ana", "kind": "chat", "body": {"text": "Per-person multi-alt note"}},
    ).raise_for_status()
    t_pp = s.post("/v1/tasks", json={"space_id": pp_div, "requested_by": "hist_ana", "agent_role": "lead"}).json()
    h_pp = s.get(f"/v1/tasks/{t_pp['task_id']}/history", headers=agents_hdrs)
    assert h_pp.status_code == 200 and len(h_pp.json()["turns"]) == 1
    d_pp = s.post(
        f"/v1/tasks/{t_pp['task_id']}/deliver",
        json={"body": {"text": "Per-person multi-alt reply"}},
    )
    assert d_pp.status_code == 200 and d_pp.json()["label_ids"]

    # --- MEDIUM-1: Bridged, other-person, and taskless-agent messages set untrusted_data_read=True ---
    for case_name, msg_payload in [
        (
            "bridged",
            {"author": "hist_ana", "kind": "chat", "body": {"text": "From Teams", "via_bridge": True}},
        ),
        (
            "other_person",
            {"author": "hist_ben", "kind": "chat", "body": {"text": "Ben says hi"}},
        ),
        (
            "taskless_agent",
            {"author": "agent:lead", "kind": "agent", "body": {"text": "Legacy agent message"}},
        ),
    ]:
        m_rm = s.post(
            "/v1/spaces",
            json={
                "kind": "private",
                "name": f"Untrusted {case_name}",
                "created_by": "hist_ana",
                "members": ["hist_ana", "hist_ben"],
            },
        ).json()["space_id"]
        s.post(f"/v1/spaces/{m_rm}/messages", json=msg_payload).raise_for_status()
        t_ut = s.post("/v1/tasks", json={"space_id": m_rm, "requested_by": "hist_ana", "agent_role": "lead"}).json()
        h_ut = s.get(f"/v1/tasks/{t_ut['task_id']}/history", headers=agents_hdrs)
        assert h_ut.status_code == 200 and len(h_ut.json()["turns"]) == 1
        ls_ut = s.get(f"/v1/tasks/{t_ut['task_id']}/label-set").json()
        assert ls_ut["untrusted_data_read"] is True, f"MEDIUM-1 failed for case {case_name}"

    # --- MEDIUM-2: Scheduled (`svc:`) & manual playbook runs receive empty history ---
    pb = s.post(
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
    )
    assert pb.status_code == 200, pb.text
    pb_id = pb.json()["playbook_id"]
    for trig_kind, trig_by in [("scheduled", None), ("manual", "hist_ana")]:
        tr = s.post(
            f"/v1/playbooks/{pb_id}/trigger",
            headers=agents_hdrs,
            json={"trigger_kind": trig_kind, "triggered_by": trig_by, "space_id": div_sp, "input": "risk"},
        )
        assert tr.status_code == 200, tr.text
        h_pb = s.get(f"/v1/tasks/{tr.json()['task_id']}/history", headers=agents_hdrs).json()
        assert h_pb["turns"] == [], f"MEDIUM-2: {trig_kind} playbook task must not ingest room chat history"

    # --- LOWs: kill-switch (`history.read`), failed assistant exclusion, thread-root preservation ---
    # 1. Failed assistant turn is excluded from history
    fail_rm = s.post(
        "/v1/spaces",
        json={"kind": "private", "name": "Failed Hist Room", "created_by": "hist_ana", "members": ["hist_ana"]},
    ).json()["space_id"]
    t_fail = s.post("/v1/tasks", json={"space_id": fail_rm, "requested_by": "hist_ana", "agent_role": "lead"}).json()
    s.post(
        f"/v1/tasks/{t_fail['task_id']}/deliver",
        json={"body": {"text": "I couldn't finish this run."}, "failed": True},
    ).raise_for_status()
    t_after_fail = s.post("/v1/tasks", json={"space_id": fail_rm, "requested_by": "hist_ana", "agent_role": "lead"}).json()
    h_after_fail = s.get(f"/v1/tasks/{t_after_fail['task_id']}/history", headers=agents_hdrs).json()["turns"]
    assert all("couldn't finish" not in x["text"] for x in h_after_fail)

    # 2. Long thread (> 16 replies) preserves thread root topic as turns[0]
    root_msg = s.post(
        f"/v1/spaces/{div_sp}/messages",
        json={"author": "hist_ana", "kind": "chat", "body": {"text": "THREAD-ROOT-TOPIC"}},
    ).json()["message_id"]
    for i in range(18):
        s.post(
            f"/v1/spaces/{div_sp}/messages",
            json={"author": "hist_ana", "kind": "chat", "body": {"text": f"reply-{i}"}, "thread_root_id": root_msg},
        ).raise_for_status()
    t_thr = s.post(
        "/v1/tasks",
        json={"space_id": div_sp, "requested_by": "hist_ana", "agent_role": "lead", "thread_root_id": root_msg},
    ).json()
    h_thr = s.get(f"/v1/tasks/{t_thr['task_id']}/history?limit=6", headers=agents_hdrs).json()["turns"]
    assert h_thr[0]["text"] == "THREAD-ROOT-TOPIC"
    assert h_thr[-1]["text"] == "reply-17"

    # 3. Platform kill-switch on `history.read` suppresses history immediately
    prev_cfg = s.get("/v1/config/platform", params={"actor": "ps_admin"}).json()
    try:
        s.post(
            "/v1/config/platform",
            json={
                "actor": "ps_admin",
                "disabled_tools": ["history.read"],
                "reason": "Test history.read kill-switch",
            },
        ).raise_for_status()
        h_killed = s.get(f"/v1/tasks/{t_thr['task_id']}/history?limit=6", headers=agents_hdrs).json()
        assert h_killed["turns"] == []
    finally:
        s.post(
            "/v1/config/platform",
            json={
                "actor": "ps_admin",
                "disabled_tools": prev_cfg.get("disabled_tools") or [],
                "reason": "Restore platform config after history kill-switch test",
            },
        ).raise_for_status()
