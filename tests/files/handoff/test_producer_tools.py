from __future__ import annotations

import uuid

from session_svc.features.evaluation import ensure_feature_catalog

from tests.conftest import CoreFactory, ok
from tests.files.handoff.helpers import _ensure_lead_role, _setup_role, _upload_file


def test_five_new_producer_tools_and_shared_room_isolation(apps):
    """Verify skills.list, pages.list, notifications.list, conclave.list_groups, and conclave.list_channels
    including shared-room intersection, private-only gating, and feature/promotion enforcement."""
    f = CoreFactory(apps, prefix="prod")
    s = apps["session"]
    role = f.uid("role")
    _setup_role(s, role)
    _ensure_lead_role(s)

    g_shared = f.group("shared")
    g_secret = f.group("secret")
    g_other = f.group("other")
    alice = f.principal("alice", groups=[g_shared, g_secret])
    bob = f.principal("bob", groups=[g_shared, g_other])
    admin = f.principal("admin", groups=[g_shared])
    f.role(admin, "platform_admin")

    div_id = f.uid("div")
    ok(
        s.post(
            "/v1/divisions",
            json={
                "actor": admin,
                "division_id": div_id,
                "display_name": "Credit Div",
                "group_ids": [g_shared],
            },
        )
    )
    sp_div = f.space(alice, name="Credit Desk", kind="division", admission=[[g_shared]], division_id=div_id)

    sp_alice = f.space(alice, name="Alice Home", kind="personal")
    sp_shared = f.space(alice, [bob], name="Alice+Bob Room", kind="private")

    t_priv = f.task(sp_alice, alice, role=role)["task_id"]
    t_shared = f.task(sp_shared, alice, role=role)["task_id"]
    t_div = f.task(sp_div, alice, role=role)["task_id"]

    grp_priv = ok(s.post(f"/v1/tasks/{t_priv}/conclave/list-groups", json={}))
    priv_gids = {g["group_id"] for g in grp_priv["groups"]}
    assert g_shared in priv_gids and g_secret in priv_gids
    assert any(d["division_id"] == div_id for d in grp_priv["divisions"])

    grp_shared = ok(s.post(f"/v1/tasks/{t_shared}/conclave/list-groups", json={}))
    shared_gids = {g["group_id"] for g in grp_shared["groups"]}
    assert g_shared in shared_gids
    assert g_secret not in shared_gids and g_other not in shared_gids

    grp_div = ok(s.post(f"/v1/tasks/{t_div}/conclave/list-groups", json={}))
    div_gids = {g["group_id"] for g in grp_div["groups"]}
    assert div_gids == {g_shared}
    assert g_secret not in div_gids

    bnd = ok(
        s.post(
            "/v1/channel-bindings",
            json={
                "actor": alice,
                "space_id": sp_shared,
                "provider": "teams",
                "external_channel_id": f"ext_{uuid.uuid4().hex[:8]}",
                "external_channel_name": "Deal Desk Teams",
                "webhook_url": "",
            },
        )
    )
    ch_shared = ok(s.get(f"/v1/tasks/{t_shared}/conclave/list-channels", params={"provider": "teams"}))
    assert ch_shared["count"] == 1
    assert ch_shared["channels"][0]["binding_id"] == bnd["binding_id"]
    assert ch_shared["channels"][0]["external_channel_name"] == "Deal Desk Teams"
    assert "signing_secret" not in ch_shared["channels"][0]
    assert "webhook_url" not in ch_shared["channels"][0]
    assert ok(s.get(f"/v1/tasks/{t_priv}/conclave/list-channels"))["count"] == 0

    sk_active = ok(
        s.post(
            "/v1/skills",
            json={
                "actor": alice,
                "slug": f"active-{uuid.uuid4().hex[:6]}",
                "scope": "personal",
                "name": "Active Memo Skill",
                "instructions": "Write a memo.",
                "enabled": True,
            },
        ),
        201,
    )
    sk_draft = ok(
        s.post(
            "/v1/skills",
            json={
                "actor": alice,
                "slug": f"draft-{uuid.uuid4().hex[:6]}",
                "scope": "personal",
                "name": "Hidden Draft Skill",
                "instructions": "Draft instructions.",
                "enabled": False,
            },
        ),
        201,
    )
    sk_no_draft = ok(s.get(f"/v1/tasks/{t_priv}/skills/list", params={"scope": "personal"}))
    assert {x["skill_id"] for x in sk_no_draft["skills"]} == {sk_active["skill_id"]}
    sk_with_draft = ok(
        s.get(f"/v1/tasks/{t_priv}/skills/list", params={"scope": "personal", "include_disabled": "true"})
    )
    assert {x["skill_id"] for x in sk_with_draft["skills"]} == {sk_active["skill_id"], sk_draft["skill_id"]}
    sk_shared = ok(
        s.get(f"/v1/tasks/{t_shared}/skills/list", params={"scope": "personal", "include_disabled": "true"})
    )
    assert sk_shared["count"] == 0

    pg_session = ok(
        s.post(
            f"/v1/tasks/{t_shared}/pages",
            json={"title": "Team Dashboard", "html": "<!doctype html><html><body>Team</body></html>"},
        ),
        201,
    )
    pg_owner = ok(
        s.post(
            f"/v1/tasks/{t_shared}/pages",
            json={
                "title": "Alice Only Page",
                "html": "<!doctype html><html><body>Mine</body></html>",
                "only_me": True,
            },
        ),
        201,
    )
    pages_alice = ok(s.get(f"/v1/tasks/{t_shared}/pages"))
    assert {p["page_id"] for p in pages_alice["pages"]} == {pg_session["page_id"]}
    assert s.get(f"/v1/tasks/{t_shared}/pages/{pg_owner['page_id']}").status_code == 404
    t_bob_shared = f.task(sp_shared, bob, role=role)["task_id"]
    pages_bob = ok(s.get(f"/v1/tasks/{t_bob_shared}/pages"))
    assert {p["page_id"] for p in pages_bob["pages"]} == {pg_session["page_id"]}
    pg_priv_owner = ok(
        s.post(
            f"/v1/tasks/{t_priv}/pages",
            json={
                "title": "Alice Solo Page",
                "html": "<!doctype html><html><body>Solo</body></html>",
                "only_me": True,
            },
        ),
        201,
    )
    pages_priv = ok(s.get(f"/v1/tasks/{t_priv}/pages"))
    assert {p["page_id"] for p in pages_priv["pages"]} == {pg_priv_owner["page_id"]}
    assert ok(s.get(f"/v1/tasks/{t_priv}/pages/{pg_priv_owner['page_id']}"))["title"] == "Alice Solo Page"

    ntf_id = f"ntf_{uuid.uuid4().hex[:10]}"
    f.sql(
        """insert into notification (notification_id, principal_id, kind, severity, title, body, link, space_id, label_ids)
           values (%s, %s, 'mention', 'info', 'You were mentioned', 'Please review Q4 numbers', %s, %s, '{}')""",
        ntf_id,
        alice,
        f"/spaces/{sp_shared}",
        sp_shared,
    )
    ntf_res = ok(s.get(f"/v1/tasks/{t_priv}/notifications", params={"unread": "true"}))
    assert any(n["notification_id"] == ntf_id for n in ntf_res["notifications"])
    assert ntf_res["unread_count"] >= 1
    assert s.get(f"/v1/tasks/{t_shared}/notifications").status_code == 403

    ok(s.put("/v1/tool-approvals/pages.list", json={"actor": admin, "mode": "required"}))
    try:
        assert s.get(f"/v1/tasks/{t_shared}/pages").status_code == 403
        with f.tx() as conn:
            ensure_feature_catalog(conn)
        ok(s.post("/v1/features/pages/kill", json={"actor": admin, "killed": True, "reason": "test"}))
        try:
            assert s.get(f"/v1/tasks/{t_shared}/pages").status_code == 403
        finally:
            ok(s.post("/v1/features/pages/kill", json={"actor": admin, "killed": False, "reason": "reset"}))
    finally:
        ok(s.delete("/v1/tool-approvals/pages.list", params={"actor": admin}))


def test_parameterized_find_work_read_item_and_grids(apps, tmp_path):
    """find_work, read_item, grids.list, grids.read, and save_draft return explicit typed parameter IDs."""
    f = CoreFactory(apps, prefix="prm")
    s = apps["session"]
    role = f.uid("role")
    _setup_role(s, role)
    _ensure_lead_role(s)

    alice = f.principal("alice")
    sp = f.space(alice, name="Alice Work", kind="personal")
    up = _upload_file(
        s, sp, alice, "lease.pdf", "Governing law: State of New York", kind="pdf", tmp_path=tmp_path
    )

    grid = ok(
        s.post(
            f"/v1/spaces/{sp}/grids",
            json={
                "created_by": alice,
                "title": "Lease Grid",
                "questions": [{"title": "Law", "question": "Governing law?"}],
                "artifact_ids": [up["artifact_id"]],
            },
        ),
        201,
    )
    gid = grid["grid_id"]

    t = f.task(sp, alice, role=role)["task_id"]

    gl = ok(s.post(f"/v1/tasks/{t}/grids/list", json={}))
    assert len(gl["items"]) == 1
    assert gl["items"][0]["grid_id"] == gid
    col_id = gl["items"][0]["columns"][0]["column_id"]
    assert col_id.startswith("gcl_")

    gr = ok(s.post(f"/v1/tasks/{t}/grids/read", json={"grid_id": gid}))
    assert gr["grid_id"] == gid
    assert gr["columns"][0]["column_id"] == col_id
    assert gr["items"][0]["row_id"].startswith("grw_")
    assert gr["items"][0]["artifact_id"] == up["artifact_id"]
    assert gr["items"][0]["answers"][0]["column_id"] == col_id

    fw = ok(s.post(f"/v1/tasks/{t}/conclave/find-work", json={"query": "Lease"}))
    by_kind = {i["read_kind"]: i for i in fw["items"]}
    assert by_kind["file"]["item_id"] == up["artifact_id"]
    assert by_kind["file"]["artifact_id"] == up["artifact_id"]
    assert by_kind["file"]["space_id"] == sp
    assert by_kind["grid"]["item_id"] == gid
    assert by_kind["grid"]["grid_id"] == gid

    ri_file = ok(
        s.post(f"/v1/tasks/{t}/conclave/read-item", json={"kind": "file", "item_id": up["artifact_id"]})
    )
    assert ri_file["item_id"] == up["artifact_id"] and ri_file["artifact_id"] == up["artifact_id"]
    ri_grid = ok(s.post(f"/v1/tasks/{t}/conclave/read-item", json={"kind": "grid", "item_id": gid}))
    assert ri_grid["grid_id"] == gid and ri_grid["columns"][0]["column_id"] == col_id
    assert ri_grid["items"][0]["row_id"].startswith("grw_")

    sk_out = ok(
        s.post(
            f"/v1/tasks/{t}/conclave/save-draft",
            json={
                "kind": "skill",
                "name": "Covenant Check",
                "instructions": "Check covenants.",
                "call_id": "dr_sk",
            },
        )
    )
    assert sk_out["skill_id"].startswith("skl_") and sk_out["slug"]
    wf_out = ok(
        s.post(
            f"/v1/tasks/{t}/conclave/save-draft",
            json={
                "kind": "workflow",
                "name": "Daily Watch",
                "instructions": "Watch covenants.",
                "call_id": "dr_wf",
            },
        )
    )
    assert wf_out["workflow_id"].startswith("wf_")
    assert "question" not in gr["columns"][0]
    f.sql("update agent_launch set status = 'cancelled' where space_id = %s", sp)
