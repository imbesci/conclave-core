from __future__ import annotations

import psycopg
import pytest

from tests.conftest import ok


def test_a_secret_goes_with_what_it_belongs_to_and_is_never_inherited(w):
    def kept(kind: str, **owner) -> int:
        where = " and ".join(f"{k} = %s" for k in owner)
        return w.one(
            f"select count(*)::int as n from encrypted_secret where scope_kind = %s and {where}",
            kind,
            *owner.values(),
        )["n"]

    api, mail = f"api_{w.tag}", f"mail_{w.tag}"
    base = {"actor": w.boss, "display_name": "Fees", "url": "https://fees.example.com/mcp"}
    ok(
        w.s.post(
            "/v1/connectors",
            json={**base, "server_id": api, "auth_type": "bearer_secret", "is_public_data": True},
        )
    )
    ok(
        w.s.post(
            "/v1/connectors",
            json={
                **base,
                "server_id": mail,
                "auth_type": "user_oauth",
                "url": "https://mail.example.com/mcp",
            },
        )
    )
    put = ok(
        w.s.put(
            f"/v1/connectors/{api}/secret", json={"actor": w.boss, "token": "bearer-token-0123456789abcd"}
        )
    )
    assert (put["server_id"], put["has_secret"], put["secret_hint"]) == (api, True, "…abcd")
    mine = ok(
        w.s.put(
            f"/v1/connectors/{mail}/user-secret", json={"actor": w.ann, "token": "ann-oauth-token-0123456789"}
        )
    )
    assert (mine["server_id"], mine["connected"]) == (mail, True)
    assert (
        kept("connector", connector_id=api) == 1
        and kept("connector_user", connector_id=mail, principal_id=w.ann) == 1
    )
    listed = {c["server_id"]: c for c in ok(w.s.get("/v1/connectors"))}
    assert (
        listed[api]["has_secret"] and listed[api]["secret_hint"] == "…abcd" and not listed[mail]["has_secret"]
    )
    for sid in (api, mail):
        ok(w.s.delete(f"/v1/connectors/{sid}", params={"actor": w.boss}))
    assert kept("connector", connector_id=api) == 0 and kept("connector_user", connector_id=mail) == 0
    again = ok(
        w.s.post(
            "/v1/connectors",
            json={**base, "server_id": api, "auth_type": "bearer_secret", "is_public_data": True},
        )
    )
    assert not again["has_secret"]
    ok(w.s.delete(f"/v1/connectors/{api}", params={"actor": w.boss}))

    ms = {
        "actor": w.boss,
        "kind": "microsoft",
        "name": f"M365 {w.tag}",
        "tenant_id": "firm.example",
        "client_id": "00000000-1111-2222-3333-444444444444",
        "client_secret": "app-secret",
    }
    fs = ok(w.s.post("/v1/admin/file-sources", json=ms))["source_id"]
    ok(
        w.s.put(
            f"/v1/file-sources/{fs}/sign-in",
            json={"viewer": w.ann, "token": '{"refresh_token":"ann"}', "account": "ann@firm"},
        )
    )
    ok(
        w.s.put(
            f"/v1/file-sources/{fs}/sign-in", json={"viewer": w.ann, "token": '{"refresh_token":"ann-2"}'}
        )
    )
    row = next(
        x for x in ok(w.s.get("/v1/admin/file-sources", params={"viewer": w.boss})) if x["source_id"] == fs
    )
    assert row["has_secret"] and row["people"] == 1 and "ciphertext" not in row
    seen = next(x for x in ok(w.s.get("/v1/file-sources", params={"viewer": w.ann})) if x["source_id"] == fs)
    assert (seen["connected"], seen["account"]) == (True, "ann@firm")
    access = ok(w.s.get(f"/v1/file-sources/{fs}/access", params={"viewer": w.ann}))
    assert (access["client_secret"], access["token"]) == ("app-secret", '{"refresh_token":"ann-2"}')
    assert ok(w.s.get(f"/v1/file-sources/{fs}/access", params={"viewer": w.bob}))["token"] is None
    ok(
        w.s.put(
            f"/v1/admin/file-sources/{fs}", json={**ms, "client_secret": None, "name": f"Renamed {w.tag}"}
        )
    )
    assert (
        ok(w.s.get(f"/v1/file-sources/{fs}/access", params={"viewer": w.ann}))["client_secret"]
        == "app-secret"
    )
    ok(w.s.delete(f"/v1/admin/file-sources/{fs}", params={"actor": w.boss}))
    assert kept("file_source", file_source_id=fs) == 0 and kept("file_source_user", file_source_id=fs) == 0

    with pytest.raises(psycopg.errors.CheckViolation):
        w.sql(
            "insert into encrypted_secret (secret_id, scope_kind, provider, principal_id, ciphertext, nonce) values ('x', 'provider', 'openrouter', %s, '', '')",
            w.ann,
        )
    assert not w.one(
        "select 1 from pg_trigger where tgrelid = 'encrypted_secret'::regclass and not tgisinternal"
    ), "no audit trigger"


def test_every_role_is_given_in_one_table_and_compliance_is_a_role(w):
    def is_compliance(who: str) -> bool:
        return ok(w.s.get(f"/v1/principals/{who}"))["is_compliance"]

    role = ok(
        w.s.post(
            "/v1/access/roles",
            json={"actor": w.boss, "name": f"Cap keeper {w.tag}", "permissions": ["spend.view"]},
        )
    )["role_id"]
    ok(w.s.post(f"/v1/access/roles/{role}/members", json={"actor": w.boss, "principal_id": w.ann}))
    assert (
        w.one("select granted_by from principal_role where principal_id = %s and role = %s", w.ann, role)[
            "granted_by"
        ]
        == w.boss
    )
    person = ok(w.s.get(f"/v1/principals/{w.ann}"))
    assert person["roles"] == [] and any(p["permission"] == "spend.view" for p in person["permissions"])
    assert ok(w.s.get(f"/v1/roles/{w.ann}")) == []
    members = next(
        r for r in ok(w.s.get("/v1/access/roles", params={"viewer": w.boss}))["roles"] if r["role_id"] == role
    )["members"]
    assert [m["principal_id"] for m in members] == [w.ann]

    assert not is_compliance(w.ann)
    w.f.role(w.ann, "compliance_admin")
    assert is_compliance(w.ann) and ok(w.s.get(f"/v1/roles/{w.ann}")) == [
        {"role": "compliance_admin", "scope_id": "*"}
    ]
    ok(
        w.s.post(
            "/v1/principals",
            json={"principal_id": w.ann, "display_name": "Ann", "groups": [w.group], "is_compliance": False},
        )
    )
    assert not is_compliance(w.ann) and ok(w.s.get(f"/v1/roles/{w.ann}")) == []
    ok(
        w.s.post(
            "/v1/principals",
            json={"principal_id": w.ann, "display_name": "Ann", "groups": [w.group], "is_compliance": True},
        )
    )
    assert is_compliance(w.ann)
    assert w.one(
        "select 1 from principal_permission where principal_id = %s and permission = 'audit.view'", w.ann
    )
    ok(
        w.s.request(
            "DELETE",
            "/v1/roles",
            json={"principal_id": w.ann, "role": "compliance_admin", "revoked_by": "system"},
        )
    )
    assert not is_compliance(w.ann)

    ok(w.s.delete(f"/v1/access/roles/{role}", params={"actor": w.boss}))
    assert not w.one("select 1 from principal_role where role = %s", role)
    svc = f"svc:space:{w.tag}"
    w.sql(
        "insert into principal (principal_id, display_name, can_act, is_service) values (%s, 'Scheduler', false, true)",
        svc,
    )
    with pytest.raises(psycopg.errors.RaiseException, match="cannot hold groups or roles"):
        w.sql(
            "insert into principal_role (principal_id, role, scope_id) values (%s, 'division_admin', '*')",
            svc,
        )
