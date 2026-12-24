"""Tests for division token_budget on tasks, strict inbox @mentions, and single-message visibility reads."""

from __future__ import annotations

import pytest


@pytest.fixture(scope="module")
def bmt_world(apps):
    s, p = apps["session"], apps["policy"]
    for gid in ["bmt-base", "bmt-secret", "bmt-div"]:
        s.post("/v1/groups", json={"group_id": gid, "display_name": gid}).raise_for_status()

    people = [
        ("bmt_ava", "Ava Reyes", ["bmt-base", "bmt-secret", "bmt-div"]),
        ("bmt_mark", "Mark Okafor", ["bmt-base", "bmt-div"]),
        ("bmt_outsider", "Chris Outsider", ["bmt-base"]),
        ("bmt_inactive", "Inactive User", ["bmt-base"]),
        ("bmt.u+1_a-b@ex.io", "Regex (Test) [1]", ["bmt-base", "bmt-div"]),
    ]
    for pid, name, groups in people:
        s.post(
            "/v1/principals",
            json={"principal_id": pid, "display_name": name, "barrier": "public", "groups": groups},
        ).raise_for_status()

    s.post(
        "/v1/roles", json={"principal_id": "bmt_ava", "role": "platform_admin", "scope_id": "*"}
    ).raise_for_status()
    s.post(
        "/v1/divisions",
        json={
            "division_id": "bmt_desk",
            "display_name": "BMT Desk",
            "group_ids": ["bmt-base", "bmt-div"],
            "token_budget_per_task": 150_000,
        },
    ).raise_for_status()
    s.post(
        "/v1/agent-definitions",
        json={"role": "bmt_lead", "version": 1, "tools": ["store1.search", "sandbox.*"]},
    ).raise_for_status()

    secret_label = p.post("/v1/labels:intern", json={"all_of": ["bmt-secret"]}).json()["label_id"]
    base_label = p.post("/v1/labels:intern", json={"any_of": ["bmt-base"]}).json()["label_id"]

    # Mark bmt_inactive as inactive via direct DB update? Check if SCIM/admin endpoint exists, otherwise use SQL.
    from conclave_db import Database

    db = Database()
    with db.tx() as conn:
        conn.execute("update principal set active = false where principal_id = 'bmt_inactive'")

    return {"secret_label": secret_label, "base_label": base_label}


def test_task_token_budget_live_lookup_and_null_for_non_division(apps, bmt_world):
    s = apps["session"]

    # Division space with division_id -> inherits division.token_budget_per_task live.
    div_space = s.post(
        "/v1/spaces",
        json={
            "kind": "division",
            "name": "BMT Division Room",
            "created_by": "bmt_ava",
            "space_id": "div-bmt-budget",
            "admission": [["bmt-div"]],
            "division_id": "bmt_desk",
        },
    )
    assert div_space.status_code == 200, div_space.text
    div_task = s.post(
        "/v1/tasks",
        json={"space_id": "div-bmt-budget", "requested_by": "bmt_ava", "agent_role": "bmt_lead"},
    ).json()
    fetched = s.get(f"/v1/tasks/{div_task['task_id']}").json()
    assert fetched["token_budget"] == 150_000

    # Personal space -> null token_budget.
    personal_id = "personal_bmt_ava"
    assert s.get(f"/v1/spaces/{personal_id}").json()["kind"] == "personal"
    personal_task = s.post(
        "/v1/tasks",
        json={"space_id": personal_id, "requested_by": "bmt_ava", "agent_role": "bmt_lead"},
    ).json()
    assert s.get(f"/v1/tasks/{personal_task['task_id']}").json()["token_budget"] is None

    # Private space -> null token_budget.
    priv_space = s.post(
        "/v1/spaces",
        json={"kind": "private", "name": "BMT Private", "created_by": "bmt_ava", "members": ["bmt_mark"]},
    ).json()
    priv_task = s.post(
        "/v1/tasks",
        json={"space_id": priv_space["space_id"], "requested_by": "bmt_ava", "agent_role": "bmt_lead"},
    ).json()
    assert s.get(f"/v1/tasks/{priv_task['task_id']}").json()["token_budget"] is None

    # Updating the division setting is reflected live on existing tasks.
    patched = s.patch(
        "/v1/divisions/bmt_desk",
        json={"actor": "bmt_ava", "token_budget_per_task": 85_000},
    )
    assert patched.status_code == 200, patched.text
    assert s.get(f"/v1/tasks/{div_task['task_id']}").json()["token_budget"] == 85_000


def test_inbox_mentions_require_exact_at_token_and_escape_regex(apps, bmt_world):
    s = apps["session"]
    room = s.post(
        "/v1/spaces",
        json={
            "kind": "private",
            "name": "BMT Mentions Room",
            "created_by": "bmt_ava",
            "members": ["bmt_mark", "bmt.u+1_a-b@ex.io"],
        },
    ).json()["space_id"]

    def post(author: str, text: str) -> str:
        r = s.post(
            f"/v1/spaces/{room}/messages",
            json={"author": author, "kind": "chat", "body": {"text": text}},
        )
        assert r.status_code == 200, r.text
        return r.json()["message_id"]

    # Real mention posted early, then >15 non-matching messages posted after to prove SQL filters before LIMIT.
    early_mark_id = post("bmt_ava", "Hey @bmt_mark please check this early item")
    for i in range(18):
        post("bmt_ava", f"Running benchmark iteration {i} with @bmt_markus and marketing")

    mark_mentions = s.get("/v1/inbox", params={"principal_id": "bmt_mark"}).json()["mentions"]
    mark_ids = {m["message_id"] for m in mark_mentions}
    assert early_mark_id in mark_ids
    assert all("benchmark" not in m["text"] and "@bmt_markus" not in m["text"] for m in mark_mentions)

    # Whole-token boundary cases for @bmt_ava and @Ava Reyes.
    should_match = {
        post("bmt_mark", "@bmt_ava"),
        post("bmt_mark", "@bmt_ava start of line"),
        post("bmt_mark", "end of line @bmt_ava"),
        post("bmt_mark", "Ask @bmt_ava."),
        post("bmt_mark", "Ask @bmt_ava, please"),
        post("bmt_mark", "Check (@bmt_ava) now"),
        post("bmt_mark", "Looping in @ava reyes for review."),
    }
    should_not_match = {
        post("bmt_mark", "Check @bmt_ava.reyes please"),
        post("bmt_mark", "Check @bmt_ava-maria please"),
        post("bmt_mark", "Check @bmt_ava_2 please"),
        post("bmt_mark", "Check @bmt_ava@corp.com please"),
        post("bmt_mark", "Email x@bmt_ava.com for details"),
        post("bmt_mark", "Plain ava without at-sign"),
    }

    ava_mentions = s.get("/v1/inbox", params={"principal_id": "bmt_ava"}).json()["mentions"]
    ava_ids = {m["message_id"] for m in ava_mentions}
    assert should_match <= ava_ids
    assert should_not_match.isdisjoint(ava_ids)

    # Principal ID and display name with regex metacharacters (., +, _, -, @, (, ), [, ]).
    meta_match_id = post("bmt_ava", "Ping @bmt.u+1_a-b@ex.io. please confirm")
    meta_match_name = post("bmt_ava", "Also (@Regex (Test) [1])")
    meta_false_dot = post("bmt_ava", "Not @bmtXu+1_a-b@ex.io")
    meta_false_suffix = post("bmt_ava", "Not @bmt.u+1_a-b@ex.io.uk")
    meta_false_plus = post("bmt_ava", "Not @bmt.uuu1_a-b@ex.io")

    meta_mentions = s.get("/v1/inbox", params={"principal_id": "bmt.u+1_a-b@ex.io"}).json()["mentions"]
    meta_ids = {m["message_id"] for m in meta_mentions}
    assert {meta_match_id, meta_match_name} <= meta_ids
    assert {meta_false_dot, meta_false_suffix, meta_false_plus}.isdisjoint(meta_ids)


def test_single_message_read_enforces_visibility_rules(apps, bmt_world):
    s = apps["session"]
    # Room 1: private room initially only bmt_ava.
    room = s.post(
        "/v1/spaces",
        json={"kind": "private", "name": "BMT Msg Visibility", "created_by": "bmt_ava", "members": []},
    ).json()["space_id"]
    other_room = s.post(
        "/v1/spaces",
        json={"kind": "private", "name": "BMT Other Room", "created_by": "bmt_ava", "members": ["bmt_mark"]},
    ).json()["space_id"]

    # Pre-join message (epoch 1) before bmt_mark joins.
    pre_join_msg = s.post(
        f"/v1/spaces/{room}/messages",
        json={"author": "bmt_ava", "kind": "chat", "body": {"text": "Before Mark joined"}},
    ).json()["message_id"]

    # Add bmt_mark -> advances room to epoch 2 (bmt_mark.joined_epoch = 2).
    assert (
        s.post(f"/v1/spaces/{room}/members", json={"principal_id": "bmt_mark", "added_by": "bmt_ava"}).status_code
        == 200
    )

    # Post-join top-level message and reply (epoch 2).
    post_join_root = s.post(
        f"/v1/spaces/{room}/messages",
        json={"author": "bmt_ava", "kind": "chat", "body": {"text": "Visible thread root"}},
    ).json()["message_id"]
    reply_msg = s.post(
        f"/v1/spaces/{room}/messages",
        json={
            "author": "bmt_ava",
            "kind": "chat",
            "body": {"text": "Thread reply"},
            "thread_root_id": post_join_root,
        },
    ).json()["message_id"]
    other_room_msg = s.post(
        f"/v1/spaces/{other_room}/messages",
        json={"author": "bmt_ava", "kind": "chat", "body": {"text": "In another room"}},
    ).json()["message_id"]

    # Insert a message in epoch 2 carrying bmt-secret label (readable by bmt_ava, NOT by bmt_mark).
    from conclave_db import Database
    from conclave_service import new_id

    secret_msg_id = new_id("msg")
    db = Database()
    with db.tx() as conn:
        cur_ep = conn.execute("select current_epoch from space where space_id = %s", (room,)).fetchone()[
            "current_epoch"
        ]
        conn.execute(
            """insert into message (message_id, space_id, epoch, author, kind, body, label_ids)
               values (%s, %s, %s, 'agent:lead', 'agent', '{"text": "Secret report"}', %s)""",
            (secret_msg_id, room, cur_ep, [bmt_world["secret_label"]]),
        )

    # Visible root and reply for bmt_mark.
    r_root = s.get(f"/v1/spaces/{room}/messages/{post_join_root}", params={"viewer": "bmt_mark"})
    assert r_root.status_code == 200, r_root.text
    assert r_root.json()["message_id"] == post_join_root
    assert r_root.json()["thread_root_id"] is None

    r_reply = s.get(f"/v1/spaces/{room}/messages/{reply_msg}", params={"viewer": "bmt_mark"})
    assert r_reply.status_code == 200, r_reply.text
    assert r_reply.json()["thread_root_id"] == post_join_root

    # Secret message is readable by bmt_ava (who holds bmt-secret).
    r_secret_ava = s.get(f"/v1/spaces/{room}/messages/{secret_msg_id}", params={"viewer": "bmt_ava"})
    assert r_secret_ava.status_code == 200

    # Non-member and inactive viewer are refused with 403 (matching list_messages).
    assert s.get(f"/v1/spaces/{room}/messages/{post_join_root}", params={"viewer": "bmt_outsider"}).status_code == 403
    assert s.get(f"/v1/spaces/{room}/messages/{post_join_root}", params={"viewer": "bmt_inactive"}).status_code == 403

    # Unknown, wrong-space, pre-join, and unreadable must ALL return the exact same 404 + detail.
    r_unknown = s.get(f"/v1/spaces/{room}/messages/msg_doesnotexist", params={"viewer": "bmt_mark"})
    r_wrong_space = s.get(f"/v1/spaces/{room}/messages/{other_room_msg}", params={"viewer": "bmt_mark"})
    r_pre_join = s.get(f"/v1/spaces/{room}/messages/{pre_join_msg}", params={"viewer": "bmt_mark"})
    r_unreadable = s.get(f"/v1/spaces/{room}/messages/{secret_msg_id}", params={"viewer": "bmt_mark"})

    for resp in (r_unknown, r_wrong_space, r_pre_join, r_unreadable):
        assert resp.status_code == 404
        assert resp.json() == {"detail": "unknown message"}
