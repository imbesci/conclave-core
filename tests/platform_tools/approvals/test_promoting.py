from __future__ import annotations

from tests.conftest import CoreFactory, ok
from tests.platform_tools.approvals.helpers import _register_full_lead


def test_tool_approval_promote_unpromote_and_monotonic_compliance(apps):
    f = CoreFactory(apps, prefix="tap")
    s = apps["session"]
    role = _register_full_lead(s, f.uid("tap_lead"))

    admin = f.principal("admin", "Platform Admin")
    comp = f.principal("comp", "Compliance Officer", is_compliance=True)
    user = f.principal("user", "Regular User")
    colleague = f.principal("colleague", "Colleague")
    f.role(admin, "platform_admin")
    f.role(comp, "compliance_admin")

    ps = f.space(user, kind="personal", name="User Private")
    task = f.task(ps, user, role=role)
    tid = task["task_id"]

    assert s.get("/v1/tool-approvals", params={"viewer": user}).status_code == 403
    assert (
        s.put("/v1/tool-approvals/conclave.list_rooms", json={"actor": user, "mode": "required"}).status_code
        == 403
    )

    listing = ok(s.get("/v1/tool-approvals", params={"viewer": admin}))
    by_tool = {r["tool"]: r for r in listing}
    assert by_tool["conclave.list_rooms"]["default_mode"] == "none"
    assert by_tool["conclave.create_room"]["default_mode"] == "required"
    assert by_tool["monitors.read"]["default_mode"] == "none"
    assert by_tool["monitors.delete"]["default_mode"] == "required"
    assert by_tool["actions.teams_send"]["default_mode"] == "required"
    assert by_tool["crm.create_note"]["default_mode"] == "required"
    assert by_tool["docs.publish"]["default_mode"] == "required"

    gate1 = ok(
        s.post(
            "/v1/tasks/check-tool-approval",
            json={"task_id": tid, "tool": "conclave.list_rooms", "args": {}, "call_id": "c_r1"},
        )
    )
    assert gate1["status"] == "ok"

    promoted = ok(
        s.put(
            "/v1/tool-approvals/conclave.list_rooms",
            json={"actor": admin, "mode": "required", "reason": "Audit test"},
        )
    )
    assert promoted["effective_mode"] == "required" and promoted["overridden"] is True
    gate2 = ok(
        s.post(
            "/v1/tasks/check-tool-approval",
            json={"task_id": tid, "tool": "conclave.list_rooms", "args": {}, "call_id": "c_r2"},
        )
    )
    assert gate2["status"] == "approval_required" and gate2["approval_id"]

    reset = ok(s.delete("/v1/tool-approvals/conclave.list_rooms", params={"actor": admin}))
    assert reset["effective_mode"] == "none" and reset["overridden"] is False
    gate3 = ok(
        s.post(
            "/v1/tasks/check-tool-approval",
            json={"task_id": tid, "tool": "conclave.list_rooms", "args": {}, "call_id": "c_r3"},
        )
    )
    assert gate3["status"] == "ok"

    args = {"name": "Deal Desk", "members": [colleague]}
    gate_req = ok(
        s.post(
            "/v1/tasks/check-tool-approval",
            json={"task_id": tid, "tool": "conclave.create_room", "args": args, "call_id": "c_cr1"},
        )
    )
    assert gate_req["status"] == "approval_required"
    assert (
        s.post(f"/v1/tasks/{tid}/conclave/create-room", json={**args, "call_id": "c_cr1"}).status_code == 403
    )

    unprom = ok(
        s.put(
            "/v1/tool-approvals/conclave.create_room",
            json={"actor": admin, "mode": "none", "reason": "Low friction"},
        )
    )
    assert unprom["effective_mode"] == "none" and unprom["overridden"] is True

    gate_ok = ok(
        s.post(
            "/v1/tasks/check-tool-approval",
            json={"task_id": tid, "tool": "conclave.create_room", "args": args, "call_id": "c_cr2"},
        )
    )
    assert gate_ok["status"] == "ok"
    created = ok(s.post(f"/v1/tasks/{tid}/conclave/create-room", json={**args, "call_id": "c_cr2"}))
    assert created["space_id"].startswith("sp_")

    pol = ok(
        s.post(
            "/v1/approval-policies",
            json={
                "actor": comp,
                "name": "Compliance always reviews room creation",
                "owner_tier": "compliance",
                "tool_pattern": "conclave.create_room",
                "stages": [{"role": "compliance"}],
                "enabled": True,
            },
        )
    )
    try:
        gate_comp = ok(
            s.post(
                "/v1/tasks/check-tool-approval",
                json={
                    "task_id": tid,
                    "tool": "conclave.create_room",
                    "args": {"name": "Desk 2", "members": [colleague]},
                    "call_id": "c_cr3",
                },
            )
        )
        assert gate_comp["status"] == "approval_required"
    finally:
        ok(s.delete(f"/v1/approval-policies/{pol['policy_id']}", params={"actor": comp}))
        ok(s.delete("/v1/tool-approvals/conclave.create_room", params={"actor": admin}))

    ok(
        s.put(
            "/v1/tool-approvals/actions.email_send",
            json={"actor": admin, "mode": "none", "reason": "Auto internal email"},
        )
    )
    try:
        apr = ok(
            s.post(
                "/v1/approvals",
                json={
                    "task_id": tid,
                    "tool": "actions.email_send",
                    "args_digest": "sha256:test_auto_email",
                    "summary": {"action": "Send email", "to": [colleague], "subject": "Hi", "body": "Hello"},
                },
            )
        )
        assert apr["status"] == "approved"
    finally:
        ok(s.delete("/v1/tool-approvals/actions.email_send", params={"actor": admin}))

    batch = ok(
        s.post(
            "/v1/tool-approvals/batch",
            json={
                "actor": admin,
                "changes": [
                    {"tool": "monitors.read", "mode": "required", "reason": "Batch test"},
                    {"tool": "monitors.read", "mode": "default", "reason": "Batch reset"},
                ],
            },
        )
    )
    assert len(batch["updated"]) == 2
    assert batch["updated"][-1]["effective_mode"] == "none"
