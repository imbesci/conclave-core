from __future__ import annotations

import os
import time
from concurrent.futures import ThreadPoolExecutor

from tests.conftest import ok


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
