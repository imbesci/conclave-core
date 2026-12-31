"""Roles made from permissions: who may make them, who may hand them out, and what holding one changes."""

import os

import psycopg
import pytest
from psycopg.rows import dict_row

P = "roles_"


def _sql(q, *args):
    with psycopg.connect(os.environ["CONCLAVE_APP_DB_URL"], autocommit=True, row_factory=dict_row) as conn:
        cur = conn.execute(q, args)
        return cur.fetchall() if cur.description else None


@pytest.fixture(scope="module")
def core(apps):
    s = apps["session"]
    s.post("/v1/groups", json={"group_id": P + "g", "display_name": "Desk"}).raise_for_status()
    for who in ("super", "super2", "plat", "comp", "deputy", "staff", "other", "gone"):
        s.post(
            "/v1/principals", json={"principal_id": P + who, "display_name": who.title(), "groups": [P + "g"]}
        ).raise_for_status()
    for d in ("credit", "rates"):
        s.post(
            "/v1/divisions",
            json={"actor": "system", "division_id": P + d, "display_name": d.title(), "group_ids": [P + "g"]},
        ).raise_for_status()
    for who, role in (("super", "super_admin"), ("plat", "platform_admin"), ("comp", "compliance_admin")):
        s.post("/v1/roles", json={"principal_id": P + who, "role": role}).raise_for_status()
    return s


def _make(s, actor, name, perms, code=200):
    r = s.post("/v1/access/roles", json={"actor": P + actor, "name": name, "permissions": perms})
    assert r.status_code == code, r.text
    return r.json()


def _give(s, actor, role_id, who, scope="*", method="POST"):
    return s.request(
        method,
        f"/v1/access/roles/{role_id}/members",
        json={"actor": P + actor, "principal_id": P + who, "scope_id": scope},
    )


def _perms(s, who):
    return {p["permission"]: p["scopes"] for p in s.get(f"/v1/principals/{P}{who}").json()["permissions"]}


def test_catalog_and_built_in_roles_agree(core):
    from session_svc.access.permissions import BY_ID

    roles = {r["role_id"]: r for r in _sql("select * from access_role where built_in")}
    assert set(roles) == {"super_admin", "platform_admin", "compliance_admin", "division_admin"}
    for r in roles.values():
        assert set(r["permissions"]) <= set(BY_ID), r["role_id"]
    assert set(roles["super_admin"]["permissions"]) == set(BY_ID), "a super admin holds every permission"
    assert all(BY_ID[p].per_division for p in roles["division_admin"]["permissions"])
    assert (
        "roles.manage"
        not in roles["platform_admin"]["permissions"] + roles["compliance_admin"]["permissions"]
    )


def test_only_role_managers_make_roles_and_never_beyond_their_own_permissions(core):
    _make(core, "plat", "Nope", ["models.manage"], 403)
    _make(core, "staff", "Nope", ["models.manage"], 403)
    _make(core, "super", "Nope", ["models.fly"], 400)
    deputy = _make(core, "super", "Deputy", ["roles.manage", "models.manage", "skills.manage"])
    assert _give(core, "super", deputy["role_id"], "deputy").status_code == 200
    small = _make(core, "deputy", "Model keeper", ["models.manage"])
    assert _give(core, "deputy", small["role_id"], "staff").status_code == 200
    _make(core, "deputy", "Too much", ["models.manage", "audit.view"], 403)
    keys = _make(core, "super", "Key keeper", ["keys.manage"])
    assert _give(core, "deputy", keys["role_id"], "staff").status_code == 403
    for method, path in (
        ("PUT", f"/v1/access/roles/{keys['role_id']}"),
        ("DELETE", f"/v1/access/roles/{keys['role_id']}"),
    ):
        r = core.request(
            method,
            path,
            params={"actor": P + "deputy"},
            json={"actor": P + "deputy", "name": "Mine", "permissions": ["models.manage"]},
        )
        assert r.status_code == 403, r.text
    r = core.put(
        f"/v1/access/roles/{small['role_id']}",
        json={"actor": P + "deputy", "name": "Model keeper", "permissions": ["models.manage", "keys.manage"]},
    )
    assert r.status_code == 403
    assert _give(core, "deputy", "super_admin", "super", method="DELETE").status_code == 403
    assert _give(core, "deputy", "super_admin", "deputy").status_code == 403
    assert _give(core, "deputy", "platform_admin", "staff").status_code == 403


def test_a_role_works_at_once_only_where_given_and_stops_when_taken_back(core):
    role = _make(core, "super", "Skill editor", ["skills.manage"])
    skill = {
        "actor": P + "other",
        "slug": "roles-skill",
        "name": "T",
        "description": "d",
        "instructions": "Do it",
        "scope": "global",
    }
    before = core.post("/v1/skills", json=skill)
    assert before.status_code == 403, before.text
    assert _give(core, "super", role["role_id"], "other", P + "credit").status_code == 200
    assert _perms(core, "other") == {"skills.manage": [P + "credit"]}
    assert core.post("/v1/skills", json=skill).status_code == 403, "one division is not the whole firm"
    assert _give(core, "super", role["role_id"], "other").status_code == 200
    assert core.post("/v1/skills", json=skill).status_code == 201
    core.put(
        f"/v1/access/roles/{role['role_id']}",
        json={"actor": P + "super", "name": "Skill editor", "permissions": ["spend.view"]},
    ).raise_for_status()
    assert _perms(core, "other") == {"spend.view": ["*", P + "credit"]}
    assert _give(core, "super", role["role_id"], "other", method="DELETE").status_code == 200
    assert _perms(core, "other") == {"spend.view": [P + "credit"]}
    assert (
        core.delete(f"/v1/access/roles/{role['role_id']}", params={"actor": P + "super"}).status_code == 200
    )
    assert _perms(core, "other") == {}


def test_firm_wide_permissions_cannot_be_given_for_one_division(core):
    role = _make(core, "super", "Auditor", ["audit.view"])
    r = _give(core, "super", role["role_id"], "other", P + "credit")
    assert r.status_code == 400 and "whole firm" in r.json()["detail"]
    narrow = _make(core, "super", "Room keeper", ["spaces.manage"])
    assert _give(core, "super", narrow["role_id"], "other", P + "credit").status_code == 200
    r = core.put(
        f"/v1/access/roles/{narrow['role_id']}",
        json={"actor": P + "super", "name": "Room keeper", "permissions": ["spaces.manage", "audit.view"]},
    )
    assert r.status_code == 409, "it would silently do nothing for the people who have it in one division"
    assert _give(core, "super", narrow["role_id"], "other", P + "nowhere").status_code == 404
    space = {"actor": P + "other", "name": "Desk", "admission": [[P + "g"]]}
    assert core.post(f"/v1/divisions/{P}credit/spaces", json=space).status_code == 200
    assert core.post(f"/v1/divisions/{P}rates/spaces", json=space).status_code == 403


def test_super_admins_give_built_in_roles_but_cannot_all_leave(core):
    assert _give(core, "super", "super_admin", "super").status_code == 403, "not to yourself"
    r = _give(core, "super", "super_admin", "super", method="DELETE")
    assert r.status_code == 409 and "only super admin" in r.json()["detail"]
    assert _give(core, "super", "super_admin", "super2").status_code == 200
    assert _give(core, "super2", "super_admin", "super", method="DELETE").status_code == 200
    assert _perms(core, "super") == {}
    assert _give(core, "super2", "super_admin", "super").status_code == 200
    assert _give(core, "super2", "compliance_admin", "staff").status_code == 200
    assert _give(core, "super2", "compliance_admin", "staff", method="DELETE").status_code == 200
    assert _give(core, "super2", "division_admin", "staff").status_code == 400, "needs a division"
    assert (
        core.put(
            "/v1/access/roles/division_admin",
            json={"actor": P + "super", "name": "X1", "permissions": ["audit.view"]},
        ).status_code
        == 403
    )
    assert core.delete("/v1/access/roles/super_admin", params={"actor": P + "super"}).status_code == 403


def test_platform_and_compliance_admins_keep_what_they_could_do(core):
    assert _give(core, "plat", "platform_admin", "other").status_code == 200
    assert _give(core, "plat", "platform_admin", "other", method="DELETE").status_code == 200
    assert _give(core, "plat", "compliance_admin", "other").status_code == 403
    assert _give(core, "comp", "platform_admin", "other").status_code == 403
    assert _give(core, "plat", "super_admin", "other").status_code == 403
    assert _give(core, "comp", "division_admin", "other", P + "credit").status_code == 200
    assert _give(core, "comp", "division_admin", "other", P + "credit", method="DELETE").status_code == 200


def test_a_removed_person_holds_nothing(core):
    role = _make(core, "super", "Leaver", ["audit.view"])
    assert _give(core, "super", role["role_id"], "gone").status_code == 200
    _sql("update principal set active = false where principal_id = %s", P + "gone")
    assert _sql("select 1 from principal_permission where principal_id = %s", P + "gone") == []
    listed = core.get("/v1/access/roles", params={"viewer": P + "super"}).json()
    assert next(r for r in listed["roles"] if r["role_id"] == role["role_id"])["members"] == []


def test_no_role_opens_a_private_room(core):
    room = core.post(
        "/v1/spaces",
        json={"kind": "private", "name": "Quiet", "created_by": P + "other", "members": [P + "staff"]},
    )
    if room.status_code == 404 or room.status_code == 422:
        pytest.skip(room.text)
    sid = room.json()["space_id"]
    r = core.get(f"/v1/spaces/{sid}/messages", params={"viewer": P + "super"})
    assert r.status_code in (403, 404)


def test_the_list_says_what_the_viewer_can_do(core):
    assert core.get("/v1/access/roles", params={"viewer": P + "other"}).status_code == 403
    mine = core.get("/v1/access/roles", params={"viewer": P + "plat"}).json()
    by = {r["role_id"]: r for r in mine["roles"]}
    assert not mine["can_create"] and by["platform_admin"]["can_give"] and not by["super_admin"]["can_give"]
    assert _make(core, "super", "Twice", ["audit.view"])
    assert "already" in _make(core, "super", " twice ", ["audit.view"], 409)["detail"]
    trail = _sql("select 1 from audit_event where stream = 'access_role' limit 1")
    assert trail, "changes to roles are in the audit log"


def test_the_first_super_admin_is_named_by_the_operator(core, monkeypatch):
    from session_svc.access.roles_router import give_first_super_admin

    def run():
        with psycopg.connect(
            os.environ["CONCLAVE_APP_DB_URL"], autocommit=False, row_factory=dict_row
        ) as conn:
            return give_first_super_admin(conn)

    held = _sql(
        "delete from principal_role where role = 'super_admin' returning principal_id, scope_id, granted_by"
    )
    try:
        assert run() is None, "nothing happens unless it is set"
        monkeypatch.setenv("CONCLAVE_FIRST_SUPER_ADMIN", P + "nobody_yet")
        assert run() is None
        monkeypatch.setenv("CONCLAVE_FIRST_SUPER_ADMIN", P + "staff")
        assert run() == P + "staff" and "roles.manage" in _perms(core, "staff")
        monkeypatch.setenv("CONCLAVE_FIRST_SUPER_ADMIN", P + "other")
        assert run() is None, "only while nobody is one"
        gone = core.delete(f"/scim/v2/Users/{P}staff")
        assert gone.status_code == 204, gone.text
        assert _perms(core, "staff") == {}
        assert run() == P + "other"
    finally:
        _sql("delete from principal_role where role = 'super_admin'")
        for r in held:
            _sql(
                "insert into principal_role (principal_id, role, scope_id, granted_by) values (%s, 'super_admin', %s, %s)",
                r["principal_id"],
                r["scope_id"],
                r["granted_by"],
            )


def test_division_rules_for_the_whole_firm_are_all_listed(core):
    role = _make(core, "super", "Rule keeper", ["policies.division"])
    assert _give(core, "super", role["role_id"], "other").status_code == 200
    rule = {
        "actor": P + "other",
        "name": "Desk rule",
        "owner_tier": "division",
        "division_id": P + "credit",
        "tool_pattern": "email.send",
        "stages": [{"role": "requester"}],
    }
    assert core.post("/v1/approval-policies", json=rule).status_code in (200, 201)
    assert "Desk rule" in [
        r["name"] for r in core.get("/v1/approval-policies", params={"viewer": P + "other"}).json()
    ]
