from __future__ import annotations

from tests.conftest import ok
from tests.identity.personal.helpers import _prompt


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
