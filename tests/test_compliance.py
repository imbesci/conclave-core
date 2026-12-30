"""Tests for all five compliance capabilities:
1. Time-bounded wall-crossing workflow (request, compliance approval, auto-join, revoke & expiry)
2. Compliance-approved release / redaction (declassification, with hard block on barrier/MNPI labels)
3. WORM hash-chained audit exporter & tamper detection
4. One-click Provenance & Lineage DAG (compliance vs member vs outsider)
5. Native SCIM 2.0 provisioning & IdP drift reconciliation
"""

from __future__ import annotations

from pathlib import Path

import pytest
from conftest import settle


@pytest.fixture(scope="module")
def comp_world(apps):
    s, p = apps["session"], apps["policy"]
    groups = [
        ("c-research", "Firmwide Research", True),
        ("c-credit", "Credit Desk", True),
        ("c-wealth", "Wealth Clients", True),
        ("c-falcon", "Project Falcon MNPI", False),  # non-declassifiable barrier/deal-wall group
    ]
    for gid, name, allow_rel in groups:
        assert (
            s.post(
                "/v1/groups", json={"group_id": gid, "display_name": name, "allow_release": allow_rel}
            ).status_code
            == 200
        )
    people = [
        ("c_alice", "Compliance Alice", "public", False, ["c-research", "c-credit", "c-falcon"]),
        ("c_bob", "Compliance Bob", "public", False, ["c-research", "c-credit", "c-wealth"]),
        ("c_dan", "Compliance Dan", "private", False, ["c-research", "c-credit", "c-falcon"]),
        ("c_elena", "Elena Novak", "public", True, ["c-research"]),
    ]
    for pid, name, barrier, is_comp, gs in people:
        r = s.post(
            "/v1/principals",
            json={
                "principal_id": pid,
                "display_name": name,
                "barrier": barrier,
                "is_compliance": is_comp,
                "groups": gs,
            },
        )
        assert r.status_code == 200, r.text
    s.post(
        "/v1/agent-definitions",
        json={"role": "comp_lead", "version": 1, "tools": ["store1.*", "actions.email_send"]},
    ).raise_for_status()
    ids = {
        "research": p.post("/v1/labels:intern", json={"any_of": ["c-research"]}).json()["label_id"],
        "credit": p.post("/v1/labels:intern", json={"all_of": ["c-credit"]}).json()["label_id"],
        "wealth": p.post("/v1/labels:intern", json={"all_of": ["c-wealth"]}).json()["label_id"],
        "falcon": p.post("/v1/labels:intern", json={"all_of": ["c-falcon"]}).json()["label_id"],
    }
    return ids


def test_wall_crossing_lifecycle_approve_join_and_revoke(apps, comp_world):
    s = apps["session"]
    room = s.post(
        "/v1/spaces",
        json={"kind": "private", "name": "Wall-cross room", "created_by": "c_alice", "members": ["c_bob"]},
    ).json()
    sid = room["space_id"]

    # Initially blocked by information barrier.
    assert (
        s.post(f"/v1/spaces/{sid}/members", json={"principal_id": "c_dan", "added_by": "c_alice"}).status_code
        == 403
    )

    # Request wall-crossing.
    wc = s.post(
        "/v1/wall-crossings",
        json={
            "principal_id": "c_dan",
            "space_id": sid,
            "requested_by": "c_alice",
            "purpose": "Q4 credit diligence",
            "duration_hours": 24,
        },
    ).json()
    cid = wc["crossing_id"]
    assert wc["status"] == "pending"

    # Non-compliance cannot approve.
    assert (
        s.post(f"/v1/wall-crossings/{cid}/decide", json={"approver": "c_alice", "allow": True}).status_code
        == 403
    )

    # Compliance approves -> Dan is automatically admitted and room epoch advances.
    approved = s.post(f"/v1/wall-crossings/{cid}/decide", json={"approver": "c_elena", "allow": True}).json()
    assert approved["status"] == "approved" and approved["approver"] == "c_elena" and approved["expires_at"]
    sp = s.get(f"/v1/spaces/{sid}").json()
    assert "c_dan" in sp["members"] and sp["current_epoch"] == 2

    # Dan starts a task in the room; Compliance revokes wall-crossing -> Dan removed, task cancelled, epoch revoked!
    t = s.post("/v1/tasks", json={"space_id": sid, "requested_by": "c_dan", "agent_role": "comp_lead"}).json()
    revoked = s.post(f"/v1/wall-crossings/{cid}/revoke", json={"revoked_by": "c_elena"}).json()
    assert revoked["status"] == "revoked"
    assert "c_dan" not in s.get(f"/v1/spaces/{sid}").json()["members"]
    assert s.get(f"/v1/tasks/{t['task_id']}").json()["status"] == "cancelled"
    # Trying to re-add Dan is blocked by the barrier again.
    assert (
        s.post(f"/v1/spaces/{sid}/members", json={"principal_id": "c_dan", "added_by": "c_alice"}).status_code
        == 403
    )


def test_controlled_release_redaction_and_barrier_label_block(apps, comp_world):
    s = apps["session"]
    room = s.post(
        "/v1/spaces",
        json={"kind": "private", "name": "Release target", "created_by": "c_alice", "members": ["c_bob"]},
    ).json()
    sid = room["space_id"]

    # 1. MNPI/barrier group (c-falcon, allow_release=False) can NEVER be released even via Compliance.
    t_mnpi = s.post(
        "/v1/tasks",
        json={"space_id": "personal_c_alice", "requested_by": "c_alice", "agent_role": "comp_lead"},
    ).json()
    s.post(
        f"/v1/tasks/{t_mnpi['task_id']}/reads",
        json={"server": "store1", "items": [{"label_id": comp_world["falcon"], "object_ref": "deal-falcon"}]},
    ).raise_for_status()
    m_mnpi = s.post(
        f"/v1/tasks/{t_mnpi['task_id']}/deliver", json={"body": {"text": "Falcon valuation"}}
    ).json()["message_id"]
    refused = s.post(
        "/v1/releases",
        json={
            "source_message_id": m_mnpi,
            "target_space_id": sid,
            "requested_by": "c_alice",
            "redacted_text": "Redacted",
            "justification": "Test",
        },
    )
    assert refused.status_code == 403 and refused.json()["detail"]["error"] == "non_declassifiable"

    # 2. Declassifiable group (c-wealth, allow_release=True): Bob requests redacted release -> Elena approves.
    t_wm = s.post(
        "/v1/tasks", json={"space_id": "personal_c_bob", "requested_by": "c_bob", "agent_role": "comp_lead"}
    ).json()
    s.post(
        f"/v1/tasks/{t_wm['task_id']}/reads",
        json={"server": "store1", "items": [{"label_id": comp_world["wealth"], "object_ref": "pos-wm-001"}]},
    ).raise_for_status()
    m_wm = s.post(
        f"/v1/tasks/{t_wm['task_id']}/deliver", json={"body": {"text": "Harrow holds $8m Northwind"}}
    ).json()["message_id"]
    # Direct share is blocked.
    assert (
        s.post(f"/v1/messages/{m_wm}/share", json={"target_space_id": sid, "shared_by": "c_bob"}).status_code
        == 403
    )
    # Controlled release with anonymized aggregate succeeds after Compliance sign-off.
    rel = s.post(
        "/v1/releases",
        json={
            "source_message_id": m_wm,
            "target_space_id": sid,
            "requested_by": "c_bob",
            "redacted_text": "Aggregate wealth desk exposure to Northwind is under $10m (client names removed).",
            "justification": "Committee risk aggregation with client identifiers stripped.",
        },
    ).json()
    assert rel["status"] == "pending"
    # Non-compliance cannot approve.
    assert (
        s.post(
            f"/v1/releases/{rel['release_id']}/decide", json={"approver": "c_bob", "allow": True}
        ).status_code
        == 403
    )
    # Compliance sees side-by-side original + redacted text & label details.
    queue = s.get("/v1/releases", params={"viewer": "c_elena", "status": "pending"}).json()
    item = next(r for r in queue if r["release_id"] == rel["release_id"])
    assert item["original_text"] == "Harrow holds $8m Northwind" and item["label_details"]
    # Compliance approves -> released message appears in room and carries provenance!
    decided = s.post(
        f"/v1/releases/{rel['release_id']}/decide", json={"approver": "c_elena", "allow": True}
    ).json()
    assert decided["status"] == "approved" and decided["released_message_id"]
    msgs = s.get(f"/v1/spaces/{sid}/messages", params={"viewer": "c_alice"}).json()
    rel_msg = next(m for m in msgs if m["message_id"] == decided["released_message_id"])
    assert rel_msg["body"]["released"] is True and rel_msg["body"]["release_id"] == rel["release_id"]

    # 3. Lineage DAG traces the released message back through release -> source message -> task -> read_log!
    lin_comp = s.get("/v1/lineage", params={"viewer": "c_elena", "message_id": rel_msg["message_id"]}).json()
    kinds = {n["kind"] for n in lin_comp["nodes"]}
    assert {"space", "message", "release", "task", "source"} <= kinds
    assert lin_comp["compliance_view"] is True and lin_comp["labels"] is not None
    # Regular room member sees ONLY the released copy in their room — NEVER the restricted personal task tree (M2)!
    lin_alice = s.get("/v1/lineage", params={"viewer": "c_alice", "message_id": rel_msg["message_id"]}).json()
    assert lin_alice["compliance_view"] is False and lin_alice["labels"] is None
    assert not any(n["kind"] == "task" for n in lin_alice["nodes"]), (
        "must not leak personal workspace task tree"
    )
    assert all("justification" not in n for n in lin_alice["nodes"]), (
        "must not expose compliance justification"
    )
    # Outsider cannot inspect lineage.
    assert (
        s.get("/v1/lineage", params={"viewer": "c_dan", "message_id": rel_msg["message_id"]}).status_code
        == 404
    )

    # 4. Released message CANNOT be re-shared outside the approved room (M7).
    room2 = s.post(
        "/v1/spaces",
        json={"kind": "private", "name": "Other room", "created_by": "c_alice", "members": ["c_elena"]},
    ).json()
    assert (
        s.post(
            f"/v1/messages/{rel_msg['message_id']}/share",
            json={"target_space_id": room2["space_id"], "shared_by": "c_alice"},
        ).status_code
        == 403
    )


def test_worm_audit_export_chain_and_tamper_detection(apps, comp_world, tmp_path, monkeypatch):
    s = apps["session"]
    monkeypatch.setenv("CONCLAVE_AUDIT_BASE", f"file://{tmp_path}")

    b1 = s.post("/v1/audit/export").json()
    assert b1["exported"] is True and b1["record_count"] > 0
    assert Path(b1["s3_uri"].removeprefix("file://")).is_file()

    # Generate another event and export a second chained batch.
    s.post(
        "/v1/entitlements/events", json={"principal_id": "c_elena", "group_id": "c-credit", "op": "add"}
    ).raise_for_status()
    settle()
    b2 = s.post("/v1/audit/export").json()
    assert b2["exported"] is True and b2["prev_hash"] == b1["bundle_hash"]

    # Chain verification passes cleanly.
    ver = s.get("/v1/audit/verify").json()
    assert ver["valid"] is True and ver["checked"] >= 2

    # Tamper with 1 byte of the first WORM file -> verification catches tampering immediately!
    blob_path = Path(b1["s3_uri"].removeprefix("file://"))
    orig = blob_path.read_bytes()
    blob_path.write_bytes(orig + b" ")
    try:
        tampered = s.get("/v1/audit/verify").json()
        assert tampered["valid"] is False and "tampered" in tampered["error"]
    finally:
        blob_path.write_bytes(orig)


def test_scim_provisioning_and_idp_drift_reconciliation(apps, comp_world):
    s = apps["session"]
    cfg = s.get("/scim/v2/ServiceProviderConfig").json()
    assert cfg["patch"]["supported"] is True

    # Provision user via SCIM 2.0 and add to c-credit via RFC 7644 Group PATCH.
    u = s.post("/scim/v2/Users", json={"userName": "c_scim", "displayName": "SCIM User", "active": True})
    assert u.status_code == 201
    patched = s.patch(
        "/scim/v2/Groups/c-credit",
        json={"Operations": [{"op": "add", "path": "members", "value": [{"value": "c_scim"}]}]},
    )
    assert patched.status_code == 200
    assert any(m["value"] == "c_scim" for m in patched.json()["members"])

    # Start a task in c_scim's personal space, then deactivate user via SCIM PATCH active=false -> cancels task!
    t = s.post(
        "/v1/tasks", json={"space_id": "personal_c_scim", "requested_by": "c_scim", "agent_role": "comp_lead"}
    ).json()
    s.patch(
        "/scim/v2/Users/c_scim", json={"Operations": [{"op": "replace", "path": "active", "value": False}]}
    ).raise_for_status()
    assert s.get(f"/v1/tasks/{t['task_id']}").json()["status"] == "cancelled"

    # Authoritative drift reconciliation restores groups and detects exact diff.
    rec = s.post(
        "/v1/entitlements/reconcile",
        json={
            "principals": [
                {
                    "principal_id": "c_scim",
                    "display_name": "SCIM User",
                    "barrier": "public",
                    "groups": ["c-research", "c-credit"],
                },
            ]
        },
    ).json()
    assert rec["checked"] == 1
    assert {a["group_id"] for a in rec["added"]} == {"c-research", "c-credit"}


def test_audit_regressions_c1_h1_h2_m5_m6_m9(apps, comp_world):
    """Explicit regression tests for every Critical/High/Medium finding from the adversarial audit."""
    s, b = apps["session"], apps["broker"]
    room = s.post(
        "/v1/spaces",
        json={"kind": "private", "name": "Regress", "created_by": "c_alice", "members": ["c_bob"]},
    ).json()
    sid = room["space_id"]

    # C1: Approval card carries task label_ids, omits full draft body from message.body, and CANNOT be shared!
    t = s.post(
        "/v1/tasks",
        json={"space_id": "personal_c_alice", "requested_by": "c_alice", "agent_role": "comp_lead"},
    ).json()
    s.post(
        f"/v1/tasks/{t['task_id']}/reads",
        json={"server": "store1", "items": [{"label_id": comp_world["falcon"], "object_ref": "falcon-1"}]},
    ).raise_for_status()
    apr = s.post(
        "/v1/approvals",
        json={
            "task_id": t["task_id"],
            "tool": "actions.email_send",
            "args_digest": "sha256:c1test",
            "summary": {
                "action": "Send email",
                "to": ["c_alice"],
                "subject": "Falcon",
                "preview": "short",
                "body": "SECRET FALCON BODY",
            },
        },
    ).json()
    msgs = s.get("/v1/spaces/personal_c_alice/messages", params={"viewer": "c_alice"}).json()
    apr_msg = next(
        m for m in msgs if m["kind"] == "approval" and m["body"]["approval_id"] == apr["approval_id"]
    )
    assert "body" not in apr_msg["body"], "full email body must NOT be stored on room approval message"
    assert comp_world["falcon"] in apr_msg["label_ids"], "approval message must carry task's label_ids"
    assert (
        s.post(
            f"/v1/messages/{apr_msg['message_id']}/share",
            json={"target_space_id": sid, "shared_by": "c_alice"},
        ).status_code
        == 404
    )
    assert s.get(f"/v1/approvals/{apr['approval_id']}", params={"viewer": "c_bob"}).status_code == 403
    assert (
        s.get(f"/v1/approvals/{apr['approval_id']}", params={"viewer": "c_alice"}).json()["summary"]["body"]
        == "SECRET FALCON BODY"
    )

    # H2: Separation of duties — compliance officer c_elena CANNOT approve her own wall-crossing or release!
    wc_self = s.post(
        "/v1/wall-crossings",
        json={
            "principal_id": "c_dan",
            "space_id": sid,
            "requested_by": "c_elena",
            "purpose": "Self req",
            "duration_hours": 12,
        },
    ).json()
    assert (
        s.post(
            f"/v1/wall-crossings/{wc_self['crossing_id']}/decide", json={"approver": "c_elena", "allow": True}
        ).status_code
        == 403
    )
    # M9: Revoking a pending wall-crossing is refused (409) and never touches legitimate members.
    assert (
        s.post(
            f"/v1/wall-crossings/{wc_self['crossing_id']}/revoke", json={"revoked_by": "c_elena"}
        ).status_code
        == 409
    )

    # M6: New groups default fail-closed to allow_release=False.
    s.post(
        "/v1/groups", json={"group_id": "c-new-secret", "display_name": "Default Closed"}
    ).raise_for_status()
    s.post(
        "/v1/entitlements/events", json={"principal_id": "c_bob", "group_id": "c-new-secret", "op": "add"}
    ).raise_for_status()
    l_new = apps["policy"].post("/v1/labels:intern", json={"all_of": ["c-new-secret"]}).json()["label_id"]
    t_new = s.post(
        "/v1/tasks", json={"space_id": "personal_c_bob", "requested_by": "c_bob", "agent_role": "comp_lead"}
    ).json()
    s.post(
        f"/v1/tasks/{t_new['task_id']}/reads",
        json={"server": "store1", "items": [{"label_id": l_new, "object_ref": "x"}]},
    ).raise_for_status()
    m_new = s.post(f"/v1/tasks/{t_new['task_id']}/deliver", json={"body": {"text": "New secret"}}).json()[
        "message_id"
    ]
    assert (
        s.post(
            "/v1/releases",
            json={
                "source_message_id": m_new,
                "target_space_id": sid,
                "requested_by": "c_bob",
                "redacted_text": "Redacted",
                "justification": "Test",
            },
        ).status_code
        == 403
    )

    # H1 + M5: Changing barrier on a user in a private room via SCIM PATCH removes them from conflicting private rooms;
    # SCIM deactivation removes them from ALL private rooms and reports active=false.
    s.post(
        "/scim/v2/Users",
        json={
            "userName": "c_move",
            "displayName": "Mover",
            "active": True,
            "urn:conclave:params:scim:schemas:extension:1.0:User": {"barrier": "public"},
        },
    ).raise_for_status()
    priv = s.post(
        "/v1/spaces",
        json={"kind": "private", "name": "Barrier test", "created_by": "c_alice", "members": ["c_move"]},
    ).json()
    assert "c_move" in s.get(f"/v1/spaces/{priv['space_id']}").json()["members"]
    s.patch(
        "/scim/v2/Users/c_move",
        json={
            "Operations": [
                {
                    "op": "replace",
                    "path": "urn:conclave:params:scim:schemas:extension:1.0:User:barrier",
                    "value": "private",
                }
            ]
        },
    ).raise_for_status()
    assert "c_move" not in s.get(f"/v1/spaces/{priv['space_id']}").json()["members"], (
        "barrier change must remove from conflicting private room"
    )

    # M5 deactivation: removes from private room & marks active=false in SCIM GET.
    priv2 = s.post(
        "/v1/spaces",
        json={"kind": "private", "name": "Deact test", "created_by": "c_dan", "members": ["c_move"]},
    ).json()
    s.patch(
        "/scim/v2/Users/c_move", json={"Operations": [{"op": "replace", "path": "active", "value": False}]}
    ).raise_for_status()
    assert "c_move" not in s.get(f"/v1/spaces/{priv2['space_id']}").json()["members"]
    scim_users = {u["id"]: u for u in s.get("/scim/v2/Users").json()["Resources"]}
    assert scim_users["c_move"]["active"] is False

    # M1: Earlier-epoch event posted to room must NOT contain prompt or task_id.
    t_old = s.post(
        "/v1/tasks", json={"space_id": sid, "requested_by": "c_alice", "agent_role": "comp_lead"}
    ).json()
    s.post(
        f"/v1/spaces/{sid}/messages",
        json={
            "author": "c_alice",
            "kind": "task",
            "body": {"prompt": "TOP SECRET PROMPT"},
            "task_id": t_old["task_id"],
        },
    ).raise_for_status()
    s.post(
        f"/v1/spaces/{sid}/members", json={"principal_id": "c_elena", "added_by": "c_alice"}
    ).raise_for_status()
    s.post(f"/v1/tasks/{t_old['task_id']}/deliver", json={"body": {"text": "Answer"}}).raise_for_status()
    elena_msgs = s.get(f"/v1/spaces/{sid}/messages", params={"viewer": "c_elena"}).json()
    assert not any("TOP SECRET PROMPT" in str(m) for m in elena_msgs)
    assert all(m.get("task_id") != t_old["task_id"] for m in elena_msgs)
    assert s.get(f"/v1/tasks/{t_old['task_id']}", params={"viewer": "c_elena"}).status_code == 404

    # M9: Real-time wall-crossing expiry in broker & get_task!
    wc2 = s.post(
        "/v1/wall-crossings",
        json={
            "principal_id": "c_dan",
            "space_id": sid,
            "requested_by": "c_alice",
            "purpose": "Expiry test",
            "duration_hours": 1,
        },
    ).json()
    s.post(
        f"/v1/wall-crossings/{wc2['crossing_id']}/decide", json={"approver": "c_elena", "allow": True}
    ).raise_for_status()
    t_dan = s.post(
        "/v1/tasks", json={"space_id": sid, "requested_by": "c_dan", "agent_role": "comp_lead"}
    ).json()
    assert (
        b.post("/v1/task-tokens", json={"task_id": t_dan["task_id"], "tool": "store1.search"}).status_code
        == 200
    )
    # Force expires_at into the past directly in DB and verify broker immediately refuses & cancels task!
    from session_svc.app import db as session_db

    session_db.execute(
        "update wall_crossing set expires_at = now() - interval '1 second' where crossing_id = %s",
        wc2["crossing_id"],
    )
    assert (
        b.post("/v1/task-tokens", json={"task_id": t_dan["task_id"], "tool": "store1.search"}).status_code
        == 403
    )
    assert s.get(f"/v1/tasks/{t_dan['task_id']}").json()["status"] == "cancelled"

    # C1 task-details regression: non-approver room member must NOT see full email draft `body` in /details!
    t_det = s.post(
        "/v1/tasks", json={"space_id": sid, "requested_by": "c_alice", "agent_role": "comp_lead"}
    ).json()
    s.post(
        "/v1/approvals",
        json={
            "task_id": t_det["task_id"],
            "tool": "actions.email_send",
            "args_digest": "sha256:detc1",
            "summary": {
                "action": "Send email",
                "to": ["c_bob"],
                "subject": "S",
                "preview": "short",
                "body": "APPROVER ONLY BODY",
            },
        },
    ).raise_for_status()
    det_bob = s.get(f"/v1/tasks/{t_det['task_id']}/details", params={"viewer": "c_bob"}).json()
    assert "body" not in det_bob["approvals"][0]["summary"], (
        "non-approver must never receive full draft body in task details"
    )
    det_alice = s.get(f"/v1/tasks/{t_det['task_id']}/details", params={"viewer": "c_alice"}).json()
    assert det_alice["approvals"][0]["summary"]["body"] == "APPROVER ONLY BODY"

    # M9/N7: wall-crossing expiry applies to ANY member of the space (even when another member runs a task or reads messages)!
    wc3 = s.post(
        "/v1/wall-crossings",
        json={
            "principal_id": "c_dan",
            "space_id": sid,
            "requested_by": "c_alice",
            "purpose": "Other-member expiry",
            "duration_hours": 1,
        },
    ).json()
    s.post(
        f"/v1/wall-crossings/{wc3['crossing_id']}/decide", json={"approver": "c_elena", "allow": True}
    ).raise_for_status()
    ep_before = s.get(f"/v1/spaces/{sid}").json()["current_epoch"]
    t_alice = s.post(
        "/v1/tasks", json={"space_id": sid, "requested_by": "c_alice", "agent_role": "comp_lead"}
    ).json()
    session_db.execute(
        "update wall_crossing set expires_at = now() - interval '1 second' where crossing_id = %s",
        wc3["crossing_id"],
    )
    # Alice minting a token expires Dan's crossing AND rotates the room epoch with revocation!
    assert (
        b.post("/v1/task-tokens", json={"task_id": t_alice["task_id"], "tool": "store1.search"}).status_code
        == 403
    )
    assert s.get(f"/v1/spaces/{sid}").json()["current_epoch"] == ep_before + 1
    assert "c_dan" not in s.get(f"/v1/spaces/{sid}").json()["members"]
    assert s.get(f"/v1/spaces/{sid}/messages", params={"viewer": "c_dan"}).status_code == 403

    # N6: cross-space thread_root_id on create_task is rejected with 404.
    other_msg = s.post(
        "/v1/spaces/personal_c_alice/messages",
        json={"author": "c_alice", "kind": "chat", "body": {"text": "private"}},
    ).json()["message_id"]
    assert (
        s.post(
            "/v1/tasks",
            json={
                "space_id": sid,
                "requested_by": "c_alice",
                "agent_role": "comp_lead",
                "thread_root_id": other_msg,
            },
        ).status_code
        == 404
    )

    # H1 caveat: SCIM PUT /scim/v2/Users/{id} updates barrier and rescopes.
    s.put(
        "/scim/v2/Users/c_move",
        json={
            "userName": "c_move",
            "displayName": "Mover",
            "active": True,
            "urn:conclave:params:scim:schemas:extension:1.0:User": {"barrier": "public"},
        },
    ).raise_for_status()
    assert any(
        u["id"] == "c_move" and u["active"] is True for u in s.get("/scim/v2/Users").json()["Resources"]
    )
