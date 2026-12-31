from __future__ import annotations

import json

from tests.conftest import CoreFactory, ok
from tests.files.handoff.helpers import _ensure_lead_role, _setup_role, _upload_file


def test_start_session_with_files_clones_and_preserves_ifc(apps, tmp_path):
    """conclave.start_session(files=...) lists files on the Temporal card, clones artifacts + chunks + labels
    into the new personal session at epoch 1, injects new artifact_ids into the prompt, and blocks no-reshare/unscreened files."""
    f = CoreFactory(apps, prefix="hs")
    s = apps["session"]
    role = f.uid("role")
    _setup_role(s, role)
    _ensure_lead_role(s)

    g_desk = f.group("desk")
    g_secret = f.group("secret")
    alice = f.principal("alice", groups=[g_desk, g_secret])
    bob = f.principal("bob", groups=[g_desk])

    sp_alice = f.space(alice, name="Alice Session 1", kind="personal")
    sp_shared = f.space(alice, [bob], name="Shared Room", kind="private")

    up_xlsx = _upload_file(
        s,
        sp_alice,
        alice,
        "portfolio.xlsx",
        "Issuer: Acme Corp, Notional $50m",
        kind="xlsx",
        tmp_path=tmp_path,
    )
    up_secret = _upload_file(
        s,
        sp_alice,
        alice,
        "secret_deal.pdf",
        "Project Orion confidential memo",
        kind="pdf",
        label_groups=[g_secret],
        tmp_path=tmp_path,
    )
    up_no_reshare = _upload_file(
        s, sp_alice, alice, "released_only.pdf", "Compliance release only", kind="pdf", tmp_path=tmp_path
    )
    f.sql(
        "update artifact set meta = meta || '{\"no_reshare\": true}'::jsonb where artifact_id = %s",
        up_no_reshare["artifact_id"],
    )

    up_pending = _upload_file(
        s, sp_alice, alice, "pending.pdf", "Still scanning", kind="pdf", tmp_path=tmp_path
    )
    f.sql(
        "update artifact set classification_state = 'pending' where artifact_id = %s",
        up_pending["artifact_id"],
    )

    task = f.task(sp_alice, alice, role=role)
    tid = task["task_id"]

    gate_nr = ok(
        s.post(
            "/v1/tasks/check-tool-approval",
            json={
                "task_id": tid,
                "tool": "conclave.start_session",
                "args": {"title": "New Work", "brief": "Use files", "files": [up_no_reshare["artifact_id"]]},
                "call_id": "s_nr",
            },
        )
    )
    assert gate_nr["status"] == "declined" and "no-reshare" in gate_nr["reason"].lower()

    gate_pend = ok(
        s.post(
            "/v1/tasks/check-tool-approval",
            json={
                "task_id": tid,
                "tool": "conclave.start_session",
                "args": {"title": "New Work", "brief": "Use files", "files": [up_pending["artifact_id"]]},
                "call_id": "s_pend",
            },
        )
    )
    assert gate_pend["status"] == "declined" and "screening" in gate_pend["reason"].lower()

    args = {
        "title": "Follow-up Risk Model",
        "brief": "Re-underwrite Acme and Orion using the attached files.",
        "files": [up_xlsx["artifact_id"], "secret_deal.pdf"],
    }
    gate = ok(
        s.post(
            "/v1/tasks/check-tool-approval",
            json={"task_id": tid, "tool": "conclave.start_session", "args": args, "call_id": "s_ok"},
        )
    )
    assert gate["status"] == "approval_required", gate
    apr = ok(s.get(f"/v1/approvals/{gate['approval_id']}", params={"viewer": alice}))
    confirm = apr["summary"]["confirm"]
    fields = dict(confirm["fields"])
    assert "portfolio.xlsx" in fields["Files carried over"]
    assert "secret_deal.pdf" in fields["Files carried over"]
    assert "- portfolio.xlsx" in confirm["text"]
    assert "- secret_deal.pdf" in confirm["text"]
    assert len(apr["summary"]["content_labels"]) >= 1

    ok(s.post(f"/v1/approvals/{gate['approval_id']}/decide", json={"principal_id": alice, "allow": True}))
    out = ok(s.post(f"/v1/tasks/{tid}/conclave/start-session", json={**args, "call_id": "s_ok"}))
    assert ok(s.post(f"/v1/tasks/{tid}/conclave/start-session", json={**args, "call_id": "s_ok"})) == out
    assert out["kind"] == "space"
    assert out["space_id"].startswith("ps_")
    assert out["task_id"].startswith("t_")
    assert len(out["attached_files"]) == 2
    by_name = {x["name"]: x for x in out["attached_files"]}
    assert by_name["portfolio.xlsx"]["source_artifact_id"] == up_xlsx["artifact_id"]
    assert by_name["portfolio.xlsx"]["artifact_id"] != up_xlsx["artifact_id"]
    assert by_name["secret_deal.pdf"]["source_artifact_id"] == up_secret["artifact_id"]

    new_space_id = out["space_id"]
    new_task_id = out["task_id"]
    l_row = f.sql("select prompt from agent_launch where task_id = %s", new_task_id)[0]
    assert "[ATTACHED FILES IN THIS SESSION]" in l_row["prompt"]
    assert by_name["portfolio.xlsx"]["artifact_id"] in l_row["prompt"]
    assert by_name["secret_deal.pdf"]["artifact_id"] in l_row["prompt"]
    m_row = f.sql("select body, label_ids from message where task_id = %s and kind = 'task'", new_task_id)[0]
    assert "[ATTACHED FILES IN THIS SESSION]" in m_row["body"]["prompt"]
    assert len(m_row["body"]["attachments"]) == 2
    assert len(m_row["label_ids"]) >= 1

    f.sql("update task set scope = %s where task_id = %s", ["room_files.*", "artifacts.*"], new_task_id)
    read_res = ok(
        s.post(
            f"/v1/tasks/{new_task_id}/room-files/read",
            json={"artifact_id": by_name["portfolio.xlsx"]["artifact_id"]},
        )
    )
    assert any("Acme Corp" in c["text"] for c in read_res["chunks"])

    src_lids = f.sql("select label_ids from artifact where artifact_id = %s", up_secret["artifact_id"])[0][
        "label_ids"
    ]
    dst_lids = f.sql(
        "select label_ids from artifact where artifact_id = %s", by_name["secret_deal.pdf"]["artifact_id"]
    )[0]["label_ids"]
    assert set(src_lids) <= set(dst_lids) and len(dst_lids) >= 1

    shared_task = f.task(sp_shared, alice, role=role)
    sh_args = {
        "title": "Private Side Analysis",
        "brief": "Analyze Orion",
        "files": [up_secret["artifact_id"]],
    }
    sh_gate = ok(
        s.post(
            "/v1/tasks/check-tool-approval",
            json={
                "task_id": shared_task["task_id"],
                "tool": "conclave.start_session",
                "args": sh_args,
                "call_id": "sh_1",
            },
        )
    )
    assert sh_gate["status"] == "approval_required"
    ok(s.post(f"/v1/approvals/{sh_gate['approval_id']}/decide", json={"principal_id": alice, "allow": True}))
    sh_out = ok(
        s.post(
            f"/v1/tasks/{shared_task['task_id']}/conclave/start-session", json={**sh_args, "call_id": "sh_1"}
        )
    )
    assert "attached_files" not in sh_out
    assert "space_id" not in sh_out
    assert "title" not in sh_out
    assert "secret_deal" not in json.dumps(sh_out)

    f.sql("update agent_launch set status = 'cancelled' where space_id = %s", new_space_id)
    f.sql("update agent_launch set status = 'cancelled' where requested_by = %s", alice)
