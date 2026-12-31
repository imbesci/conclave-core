from __future__ import annotations

from tests.conftest import CoreFactory, ok
from tests.files.handoff.helpers import _ensure_lead_role, _setup_role, _upload_file


def test_copy_to_room_supports_uploaded_files_and_enforces_ifc(apps, tmp_path):
    """conclave.copy_to_room copies uploaded files & inline artifacts with chunks + labels, and blocks restricted files
    when destination room members lack clearance."""
    f = CoreFactory(apps, prefix="cr")
    s = apps["session"]
    role = f.uid("role")
    _setup_role(s, role)
    _ensure_lead_role(s)

    g_desk = f.group("desk")
    g_secret = f.group("secret")
    alice = f.principal("alice", groups=[g_desk, g_secret])
    bob = f.principal("bob", groups=[g_desk])

    sp_alice = f.space(alice, name="Alice Private", kind="personal")
    sp_shared = f.space(alice, [bob], name="Team Room", kind="private")
    sp_secret_room = f.space(alice, name="Alice Solo Room", kind="private")

    clean_file = _upload_file(
        s, sp_alice, alice, "model.xlsx", "Revenue $100m, EBITDA $25m", kind="xlsx", tmp_path=tmp_path
    )
    secret_file = _upload_file(
        s,
        sp_alice,
        alice,
        "restricted.pdf",
        "Top secret covenant waiver",
        kind="pdf",
        label_groups=[g_secret],
        tmp_path=tmp_path,
    )
    nr_file = _upload_file(
        s, sp_alice, alice, "norelease.pdf", "Compliance release", kind="pdf", tmp_path=tmp_path
    )
    f.sql(
        "update artifact set meta = meta || '{\"no_reshare\": true}'::jsonb where artifact_id = %s",
        nr_file["artifact_id"],
    )

    task = f.task(sp_alice, alice, role=role)
    tid = task["task_id"]

    gate_blocked = ok(
        s.post(
            "/v1/tasks/check-tool-approval",
            json={
                "task_id": tid,
                "tool": "conclave.copy_to_room",
                "args": {"item": secret_file["artifact_id"], "room": sp_shared},
                "call_id": "cp_blk",
            },
        )
    )
    assert gate_blocked["status"] == "declined" and "not everyone" in gate_blocked["reason"].lower()

    gate_nr = ok(
        s.post(
            "/v1/tasks/check-tool-approval",
            json={
                "task_id": tid,
                "tool": "conclave.copy_to_room",
                "args": {"item": nr_file["artifact_id"], "room": sp_secret_room},
                "call_id": "cp_nr",
            },
        )
    )
    assert gate_nr["status"] == "declined" and "no-reshare" in gate_nr["reason"].lower()

    args = {"item": clean_file["artifact_id"], "room": sp_shared}
    gate_ok = ok(
        s.post(
            "/v1/tasks/check-tool-approval",
            json={"task_id": tid, "tool": "conclave.copy_to_room", "args": args, "call_id": "cp_ok"},
        )
    )
    assert gate_ok["status"] == "approval_required"
    apr = ok(s.get(f"/v1/approvals/{gate_ok['approval_id']}", params={"viewer": alice}))
    assert "model.xlsx (xlsx)" in dict(apr["summary"]["confirm"]["fields"])["What"]

    ok(s.post(f"/v1/approvals/{gate_ok['approval_id']}/decide", json={"principal_id": alice, "allow": True}))
    out = ok(s.post(f"/v1/tasks/{tid}/conclave/copy-to-room", json={**args, "call_id": "cp_ok"}))
    assert ok(s.post(f"/v1/tasks/{tid}/conclave/copy-to-room", json={**args, "call_id": "cp_ok"})) == out
    assert out["kind"] == "artifact"
    assert out["artifact_id"].startswith("art_") and out["artifact_id"] != clean_file["artifact_id"]
    assert out["source_artifact_id"] == clean_file["artifact_id"]
    assert out["space_id"] == sp_shared
    assert out["name"] == "model.xlsx"

    bob_task = f.task(sp_shared, bob, role=role)
    read_bob = ok(
        s.post(f"/v1/tasks/{bob_task['task_id']}/room-files/read", json={"artifact_id": out["artifact_id"]})
    )
    assert any("EBITDA $25m" in c["text"] for c in read_bob["chunks"])
