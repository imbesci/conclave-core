"""End-to-end behaviour of core: rooms, epochs, scope, the broker and delivery, with A {1,2,3} and B {1,2,4}."""

import jwt
import pytest


@pytest.fixture(scope="module")
def world(apps):
    s, p = apps["session"], apps["policy"]
    for g in ["1", "2", "3", "4", "EQ"]:
        assert s.post("/v1/groups", json={"group_id": g, "display_name": f"Group {g}"}).status_code == 200
    people = [
        ("ana", "Ana Reyes", "public", ["1", "2", "3", "EQ"]),
        ("ben", "Ben Okafor", "public", ["1", "2", "4", "EQ"]),
        ("chloe", "Chloe Park", "public", ["1", "EQ"]),
        ("dana", "Dana Wu", "private", ["1", "2"]),
    ]
    for pid, name, barrier, groups in people:
        r = s.post(
            "/v1/principals",
            json={"principal_id": pid, "display_name": name, "barrier": barrier, "groups": groups},
        )
        assert r.status_code == 200, r.text
    labels = {
        "L1": {"any_of": ["1"]},
        "L2": {"any_of": ["2"]},
        "L3": {"any_of": ["3"]},
        "L4": {"any_of": ["4"]},
        "L34": {"any_of": ["3", "4"]},
        "L12": {"all_of": ["1", "2"]},
        "LEQ": {"all_of": ["EQ"]},
    }
    ids = {name: p.post("/v1/labels:intern", json=body).json()["label_id"] for name, body in labels.items()}
    assert p.post("/v1/labels:intern", json={"any_of": ["1"]}).json()["label_id"] == ids["L1"], (
        "interning is idempotent"
    )
    for role, tools in {
        "lead": ["store1.search", "store1.get", "docs.search", "sandbox.*", "actions.email_send"],
        "analyst": ["sandbox.*", "store1.search"],
        "researcher": ["store1.*"],
    }.items():
        s.post("/v1/agent-definitions", json={"role": role, "version": 1, "tools": tools})
    return ids


def epoch(s, space_id, n):
    return s.get(f"/v1/spaces/{space_id}/epochs/{n}").json()


def test_room_scope_is_per_person_rule(apps, world):
    s = apps["session"]
    room = s.post(
        "/v1/spaces",
        json={
            "kind": "private",
            "name": "Q4 credit review",
            "created_by": "ana",
            "members": ["ben"],
            "space_id": "q4",
        },
    ).json()
    info = epoch(s, room["space_id"], room["epoch"])
    permitted = set(info["permitted_label_ids"])
    ids = world
    assert {ids["L1"], ids["L2"], ids["L34"], ids["L12"], ids["LEQ"]} <= permitted
    assert ids["L3"] not in permitted and ids["L4"] not in permitted
    assert info["participants"] == ["ana", "ben"]


def test_new_labels_reach_open_epochs(apps, world):
    """Data ingested mid-epoch with a new label combination is visible at once, but only if the room can read it."""
    s, p = apps["session"], apps["policy"]
    current = s.get("/v1/spaces/q4").json()["current_epoch"]
    before = epoch(s, "q4", current)
    shared = p.post("/v1/labels:intern", json={"all_of": ["1", "2"], "any_of": ["3", "4"]}).json()["label_id"]
    only_ana = p.post("/v1/labels:intern", json={"all_of": ["2", "3"]}).json()["label_id"]
    after = epoch(s, "q4", current)
    assert shared in after["permitted_label_ids"]
    assert only_ana not in after["permitted_label_ids"]
    assert after["plabels_hash"] != before["plabels_hash"]
    assert set(before["permitted_label_ids"]) < set(after["permitted_label_ids"])


def test_barrier_blocks_join(apps, world):
    r = apps["session"].post("/v1/spaces/q4/members", json={"principal_id": "dana", "added_by": "ana"})
    assert r.status_code == 403
    assert r.json()["detail"]["reason"] == "an information barrier prevents this"


def test_broker_mints_scoped_tokens_and_children_only_narrow(apps, world):
    s, b = apps["session"], apps["broker"]
    lead = s.post("/v1/tasks", json={"space_id": "q4", "requested_by": "ben", "agent_role": "lead"}).json()
    r = b.post("/v1/task-tokens", json={"task_id": lead["task_id"], "tool": "store1.search"})
    assert r.status_code == 200, r.text
    jwks = b.get("/.well-known/jwks.json").json()
    key = jwt.PyJWK(jwks["keys"][0])
    claims = jwt.decode(
        r.json()["token"], key.key, algorithms=["ES256"], audience="https://mcp.conclave.internal/store1"
    )
    assert claims["scope"] == "store1.search" and claims["epoch"] == 1 and claims["agent"] == "lead"
    assert claims["exp"] - claims["iat"] == 300

    child = s.post("/v1/tasks", json={"agent_role": "analyst", "parent_task_id": lead["task_id"]}).json()
    assert child["scope"] == ["sandbox.*", "store1.search"]
    researcher = s.post(
        "/v1/tasks", json={"agent_role": "researcher", "parent_task_id": lead["task_id"]}
    ).json()
    assert researcher["scope"] == ["store1.get", "store1.search"], (
        "a child wildcard narrows to what the parent allows"
    )
    assert (
        b.post("/v1/task-tokens", json={"task_id": child["task_id"], "tool": "sandbox.exec"}).status_code
        == 200
    )
    denied = b.post("/v1/task-tokens", json={"task_id": child["task_id"], "tool": "actions.email_send"})
    assert denied.status_code == 403 and (
        "outside" in denied.json()["detail"]["reason"] or "not available" in denied.json()["detail"]["reason"]
    )
    out_of_scope = b.post("/v1/task-tokens", json={"task_id": child["task_id"], "tool": "docs.search"})
    assert out_of_scope.status_code == 403 and "outside" in out_of_scope.json()["detail"]["reason"]
    pytest.lead_task = lead["task_id"]


def test_join_starts_new_epoch_and_pinned_task_goes_back_to_requester(apps, world):
    s, b = apps["session"], apps["broker"]
    r = s.post("/v1/spaces/q4/members", json={"principal_id": "chloe", "added_by": "ana"}).json()
    assert r["changed"] and r["epoch"] == 2
    narrowed = set(epoch(s, "q4", 2)["permitted_label_ids"])
    assert world["L2"] not in narrowed and world["L1"] in narrowed
    # A join doesn't revoke: the pinned task can still get tokens for its own epoch.
    assert (
        b.post("/v1/task-tokens", json={"task_id": pytest.lead_task, "tool": "store1.search"}).status_code
        == 200
    )
    s.post(
        f"/v1/tasks/{pytest.lead_task}/reads",
        json={"server": "store1", "items": [{"label_id": world["L1"], "object_ref": "p1"}]},
    )
    out = s.post(f"/v1/tasks/{pytest.lead_task}/deliver", json={"body": {"text": "Exposure summary"}}).json()
    assert out["delivered_to"] == "requester" and out["space_id"] == "personal_ben"
    again = s.post(
        f"/v1/tasks/{pytest.lead_task}/deliver", json={"body": {"text": "Exposure summary"}}
    ).json()
    assert again["repeat"] and again["message_id"] == out["message_id"], (
        "a retried delivery posts nothing new"
    )


def test_newcomer_sees_history_only_from_join(apps, world):
    s = apps["session"]
    msgs = s.get("/v1/spaces/q4/messages", params={"viewer": "chloe"}).json()
    texts = [m["body"].get("text", "") for m in msgs]
    assert not any("Space created" in t for t in texts)
    assert any("joined" in t for t in texts)


def test_revocation_cancels_work_and_refuses_tokens(apps, world):
    s, b = apps["session"], apps["broker"]
    task = s.post("/v1/tasks", json={"space_id": "q4", "requested_by": "ana", "agent_role": "lead"}).json()
    assert (
        b.post("/v1/task-tokens", json={"task_id": task["task_id"], "tool": "store1.search"}).status_code
        == 200
    )
    changed = s.post(
        "/v1/entitlements/events", json={"principal_id": "ana", "group_id": "3", "op": "remove"}
    ).json()
    assert any(c["space_id"] == "q4" for c in changed["changed"])
    r = b.post("/v1/task-tokens", json={"task_id": task["task_id"], "tool": "store1.search"})
    assert r.status_code == 403
    assert s.get(f"/v1/tasks/{task['task_id']}").json()["status"] == "cancelled"


def test_division_space_declared_scope_and_admission(apps, world):
    s = apps["session"]
    sp = s.post(
        "/v1/spaces",
        json={
            "kind": "division",
            "name": "Equities",
            "created_by": "ana",
            "admission": [["EQ"]],
            "space_id": "eq",
        },
    ).json()
    info = epoch(s, "eq", sp["epoch"])
    assert world["LEQ"] in info["permitted_label_ids"]
    assert world["L1"] not in info["permitted_label_ids"], "placeholders only hold the guaranteed groups"
    assert (
        s.post("/v1/spaces/eq/members", json={"principal_id": "chloe", "added_by": "chloe"}).json()["changed"]
        is False
    )
    assert (
        s.post("/v1/spaces/eq/members", json={"principal_id": "dana", "added_by": "dana"}).status_code == 403
    )
    directory = s.get("/v1/spaces", params={"principal_id": "ben"}).json()
    assert any(d["space_id"] == "eq" and d["member"] is False for d in directory)
    assert not any(d["space_id"] == "eq" for d in s.get("/v1/spaces", params={"principal_id": "dana"}).json())


def test_only_the_requester_can_approve(apps, world):
    s = apps["session"]
    task = s.post("/v1/tasks", json={"space_id": "q4", "requested_by": "ben", "agent_role": "lead"}).json()
    apr = s.post(
        "/v1/approvals",
        json={
            "task_id": task["task_id"],
            "tool": "actions.email_send",
            "args_digest": "abc",
            "summary": {"to": ["desk"]},
        },
    ).json()
    assert apr["approver"] == "ben"
    assert (
        s.post(
            f"/v1/approvals/{apr['approval_id']}/decide", json={"principal_id": "ana", "allow": True}
        ).status_code
        == 403
    )
    assert (
        s.post(
            f"/v1/approvals/{apr['approval_id']}/decide", json={"principal_id": "ben", "allow": True}
        ).json()["status"]
        == "approved"
    )


def test_flow_check(apps, world):
    p = apps["policy"]
    assert p.post("/v1/flow-check", json={"label_ids": [world["L1"]], "readers": ["ben", "chloe"]}).json()[
        "allowed"
    ]
    assert not p.post(
        "/v1/flow-check", json={"label_ids": [world["L4"]], "readers": ["ben", "chloe"]}
    ).json()["allowed"]


def test_directory_lists_names_not_groups(apps, world):
    people = apps["session"].get("/v1/principals", params={"q": "ben"}).json()
    assert people == [{"principal_id": "ben", "display_name": "Ben Okafor"}]


def test_cancelled_or_revoked_task_cannot_deliver(apps, world):
    s = apps["session"]
    # Restore ana's group 3 and test both division revocation and manual cancel blocking deliver().
    s.post(
        "/v1/entitlements/events", json={"principal_id": "ana", "group_id": "3", "op": "add"}
    ).raise_for_status()
    room = s.post(
        "/v1/spaces", json={"kind": "private", "name": "Cancel test", "created_by": "ana", "members": ["ben"]}
    ).json()
    t = s.post(
        "/v1/tasks", json={"space_id": room["space_id"], "requested_by": "ana", "agent_role": "lead"}
    ).json()
    s.post(f"/v1/tasks/{t['task_id']}/status", json={"status": "cancelled"}).raise_for_status()
    assert (
        s.post(f"/v1/tasks/{t['task_id']}/deliver", json={"body": {"text": "should not post"}}).status_code
        == 409
    )

    # Division space revocation cancels task and blocks delivery even though epoch didn't advance.
    s.post("/v1/spaces/eq/members", json={"principal_id": "ben", "added_by": "ben"}).raise_for_status()
    div_t = s.post("/v1/tasks", json={"space_id": "eq", "requested_by": "ben", "agent_role": "lead"}).json()
    s.post(
        "/v1/entitlements/events", json={"principal_id": "ben", "group_id": "EQ", "op": "remove"}
    ).raise_for_status()
    assert (
        s.post(f"/v1/tasks/{div_t['task_id']}/deliver", json={"body": {"text": "revoked"}}).status_code == 409
    )
    s.post(
        "/v1/entitlements/events", json={"principal_id": "ben", "group_id": "EQ", "op": "add"}
    ).raise_for_status()


def test_same_epoch_label_mismatch_blocks_delivery(apps, world):
    s = apps["session"]
    room = s.post(
        "/v1/spaces",
        json={"kind": "private", "name": "Mismatch test", "created_by": "ana", "members": ["ben"]},
    ).json()
    t = s.post(
        "/v1/tasks", json={"space_id": room["space_id"], "requested_by": "ana", "agent_role": "lead"}
    ).json()
    # Simulate an invariant breach where read_log somehow recorded L3 (Ana-only) in the A+B room.
    s.post(
        f"/v1/tasks/{t['task_id']}/reads",
        json={"server": "store1", "items": [{"label_id": world["L3"], "object_ref": "secret"}]},
    ).raise_for_status()
    res = s.post(f"/v1/tasks/{t['task_id']}/deliver", json={"body": {"text": "leaked"}})
    assert res.status_code == 403
    assert s.get(f"/v1/tasks/{t['task_id']}").json()["status"] == "failed"


def test_barrier_hides_division_space_in_directory_and_check_invite(apps, world):
    s = apps["session"]
    # Give Dana EQ so she meets admission, but her private barrier conflicts with public division space eq.
    s.post(
        "/v1/entitlements/events", json={"principal_id": "dana", "group_id": "EQ", "op": "add"}
    ).raise_for_status()
    dana_spaces = {d["space_id"] for d in s.get("/v1/spaces", params={"principal_id": "dana"}).json()}
    assert "eq" not in dana_spaces, "barrier-blocked division space must not appear in directory"
    s.post(
        "/v1/entitlements/events", json={"principal_id": "dana", "group_id": "EQ", "op": "remove"}
    ).raise_for_status()

    ok = s.post("/v1/spaces/check-invite", json={"inviter": "ana", "candidate": "ben"}).json()
    blocked = s.post("/v1/spaces/check-invite", json={"inviter": "ana", "candidate": "dana"}).json()
    assert ok["allowed"] is True and blocked["allowed"] is False


def test_share_to_room_flow_check_and_prejoin_artifacts(apps, world):
    s = apps["session"]
    room = s.post(
        "/v1/spaces",
        json={"kind": "private", "name": "Share target", "created_by": "ana", "members": ["ben"]},
    ).json()
    # Create an artifact in epoch 1 before Chloe joins.
    s.post(
        "/v1/artifacts",
        json={
            "space_id": room["space_id"],
            "epoch": room["epoch"],
            "label_ids": [world["L1"]],
            "uri": "file:///tmp/x",
            "kind": "csv",
            "name": "prejoin.csv",
        },
    ).raise_for_status()
    s.post(
        f"/v1/spaces/{room['space_id']}/members", json={"principal_id": "chloe", "added_by": "ana"}
    ).raise_for_status()
    assert s.get(f"/v1/spaces/{room['space_id']}/artifacts", params={"viewer": "chloe"}).json() == [], (
        "newcomer must not see pre-join artifacts"
    )

    # Ana produces a group-3 answer in her personal workspace -> blocked from sharing to room.
    pt = s.post(
        "/v1/tasks", json={"space_id": "personal_ana", "requested_by": "ana", "agent_role": "lead"}
    ).json()
    s.post(
        "/v1/spaces/personal_ana/messages",
        json={"author": "ana", "kind": "task", "body": {"prompt": "Falcon?"}, "task_id": pt["task_id"]},
    ).raise_for_status()
    s.post(
        f"/v1/tasks/{pt['task_id']}/reads",
        json={"server": "store1", "items": [{"label_id": world["L3"], "object_ref": "falcon"}]},
    ).raise_for_status()
    delivered = s.post(
        f"/v1/tasks/{pt['task_id']}/deliver", json={"body": {"text": "Secret Falcon answer"}}
    ).json()
    blocked = s.post(
        f"/v1/messages/{delivered['message_id']}/share",
        json={"target_space_id": room["space_id"], "shared_by": "ana"},
    )
    assert blocked.status_code == 403
    assert blocked.json()["detail"]["error"] == "share_blocked"
    assert blocked.json()["detail"]["prompt"] == "Falcon?"

    # Ana produces a group-1 answer -> allowed to share to room.
    pt2 = s.post(
        "/v1/tasks", json={"space_id": "personal_ana", "requested_by": "ana", "agent_role": "lead"}
    ).json()
    s.post(
        f"/v1/tasks/{pt2['task_id']}/reads",
        json={"server": "store1", "items": [{"label_id": world["L1"], "object_ref": "pub"}]},
    ).raise_for_status()
    delivered2 = s.post(
        f"/v1/tasks/{pt2['task_id']}/deliver", json={"body": {"text": "Shared answer"}}
    ).json()
    shared = s.post(
        f"/v1/messages/{delivered2['message_id']}/share",
        json={"target_space_id": room["space_id"], "shared_by": "ana"},
    )
    assert shared.status_code == 200
    msgs = s.get(f"/v1/spaces/{room['space_id']}/messages", params={"viewer": "chloe"}).json()
    assert any(m["body"].get("text") == "Shared answer" and m["body"].get("shared_by") == "ana" for m in msgs)


def test_threads_memories_and_500_division_members(apps, world):
    s = apps["session"]
    # Threads on division space.
    root_msg = s.post(
        "/v1/spaces/eq/messages", json={"author": "ana", "kind": "chat", "body": {"text": "Morning brief"}}
    ).json()
    s.post(
        "/v1/spaces/eq/messages",
        json={
            "author": "chloe",
            "kind": "chat",
            "body": {"text": "Go deeper"},
            "thread_root_id": root_msg["message_id"],
        },
    ).raise_for_status()
    top = s.get("/v1/spaces/eq/messages", params={"viewer": "ana"}).json()
    brief = next(m for m in top if m["message_id"] == root_msg["message_id"])
    assert brief["reply_count"] == 1
    replies = s.get(
        "/v1/spaces/eq/messages", params={"viewer": "ana", "thread_root_id": root_msg["message_id"]}
    ).json()
    assert len(replies) == 1 and replies[0]["body"]["text"] == "Go deeper"

    # Labeled memory filtered by epoch.
    room = s.post(
        "/v1/spaces", json={"kind": "private", "name": "Mem room", "created_by": "ana", "members": ["ben"]}
    ).json()
    s.post(
        f"/v1/spaces/{room['space_id']}/memories",
        json={"label_ids": [world["L2"]], "body": "Group 2 note", "created_by": "ana"},
    ).raise_for_status()
    assert len(s.get(f"/v1/spaces/{room['space_id']}/memories").json()) == 1
    s.post(
        f"/v1/spaces/{room['space_id']}/members", json={"principal_id": "chloe", "added_by": "ana"}
    ).raise_for_status()
    assert s.get(f"/v1/spaces/{room['space_id']}/memories").json() == [], (
        "group 2 memory must not surface after Chloe joins"
    )

    # 500 simulated members joining & leaving division space cause zero epoch changes.
    before_epoch = s.get("/v1/spaces/eq").json()["current_epoch"]
    for i in range(500):
        pid = f"sim_{i}"
        s.post(
            "/v1/principals",
            json={"principal_id": pid, "display_name": f"Sim {i}", "barrier": "public", "groups": ["EQ"]},
        ).raise_for_status()
        assert (
            s.post("/v1/spaces/eq/members", json={"principal_id": pid, "added_by": pid}).json()["changed"]
            is False
        )
        assert s.delete(f"/v1/spaces/eq/members/{pid}").json()["changed"] is False
    assert s.get("/v1/spaces/eq").json()["current_epoch"] == before_epoch
