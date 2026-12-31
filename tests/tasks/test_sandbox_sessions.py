"""Which Python session a task belongs to, who may use it, and when it ends."""

from __future__ import annotations

import os
import uuid

import psycopg
import pytest


@pytest.fixture(scope="module")
def world(apps):
    s, p = apps["session"], apps["policy"]
    tag = uuid.uuid4().hex[:6]
    people = {n: f"{n}_{tag}" for n in ("ada", "bo", "cy", "di")}
    for g in ("credit", "deal"):
        s.post("/v1/groups", json={"group_id": f"{g}_{tag}", "display_name": g}).raise_for_status()
    for n, pid in people.items():
        groups = [f"credit_{tag}"] + ([f"deal_{tag}"] if n == "ada" else [])
        s.post(
            "/v1/principals", json={"principal_id": pid, "display_name": n.title(), "groups": groups}
        ).raise_for_status()
    labels = {
        g: p.post("/v1/labels:intern", json={"all_of": [f"{g}_{tag}"]}).json()["label_id"]
        for g in ("credit", "deal")
    }
    s.post(
        "/v1/agent-definitions",
        json={"role": "analyst_s", "version": 1, "tools": ["sandbox.*"], "description": "t"},
    ).raise_for_status()
    return {**people, "tag": tag, "labels": labels}


@pytest.fixture()
def room(apps, world):
    return _room(apps, world)


def _room(apps, world, members=("ada", "bo")):
    r = apps["session"].post(
        "/v1/spaces",
        json={
            "kind": "private",
            "name": "R",
            "created_by": world["ada"],
            "members": [world[m] for m in members],
        },
    )
    r.raise_for_status()
    return r.json()["space_id"]


def _post(apps, space, who, thread=None):
    r = apps["session"].post(
        f"/v1/spaces/{space}/messages", json={"author": who, "body": {"text": "hi"}, "thread_root_id": thread}
    )
    r.raise_for_status()
    return r.json()["message_id"]


def _task(apps, space, who, **kw):
    r = apps["session"].post(
        "/v1/tasks", json={"space_id": space, "requested_by": who, "agent_role": "analyst_s", **kw}
    )
    r.raise_for_status()
    return r.json()["task_id"]


def _scope(apps, task, labels=()):
    r = apps["session"].post(f"/v1/tasks/{task}/sandbox-scope", json={"label_ids": list(labels)})
    r.raise_for_status()
    return r.json()


def _check(apps, *scopes):
    keys = ("space_id", "epoch", "thread_root_id", "root_task_id", "background")
    r = apps["session"].post(
        "/v1/sandbox-scopes/check", json={"scopes": [{k: s[k] for k in keys} for s in scopes]}
    )
    r.raise_for_status()
    return r.json()["scopes"]


def _reset(apps, space, who, thread=None):
    return apps["session"].post(
        f"/v1/spaces/{space}/python-session/reset", json={"actor": who, "thread_root_id": thread}
    )


def test_follow_ups_share_a_session_and_threads_do_not(apps, world, room):
    first, second = _task(apps, room, world["ada"]), _task(apps, room, world["bo"])
    child = (
        apps["session"]
        .post("/v1/tasks", json={"agent_role": "analyst_s", "parent_task_id": first})
        .json()["task_id"]
    )
    main = _scope(apps, first)
    assert main["key"] == _scope(apps, second)["key"] != _scope(apps, child)["key"]
    assert not main["background"] and main["allowed"]

    t1, t2 = _post(apps, room, world["ada"]), _post(apps, room, world["bo"])
    in_t1 = _scope(apps, _task(apps, room, world["ada"], thread_root_id=t1))
    again = _scope(apps, _task(apps, room, world["bo"], thread_root_id=t1))
    in_t2 = _scope(apps, _task(apps, room, world["ada"], thread_root_id=t2))
    assert in_t1["key"] == again["key"]
    assert len({main["key"], in_t1["key"], in_t2["key"]}) == 3

    other = _scope(apps, _task(apps, _room(apps, world), world["ada"]))
    assert other["key"] != main["key"]


def test_a_personal_chat_is_one_session_even_in_a_thread(apps, world):
    space = f"personal_{world['ada']}"
    apps["session"].post(f"/v1/principals/{world['ada']}/personal-space")
    plain = _scope(apps, _task(apps, space, world["ada"]))
    root = _post(apps, space, world["ada"])
    assert _scope(apps, _task(apps, space, world["ada"], thread_root_id=root))["key"] == plain["key"]


def test_background_runs_get_their_own_session(apps, world, room):
    from session_svc.app import db
    from session_svc.tasks.creation.creating import create_task_in_tx
    from session_svc.tasks.creation.new_task import NewTask

    with db.tx() as conn:
        runs = [
            create_task_in_tx(
                conn,
                NewTask(
                    agent_role="analyst_s",
                    space_id=room,
                    requested_by=world["ada"],
                    purpose="test",
                    purpose_ref=str(n),
                ),
            )["task_id"]
            for n in range(2)
        ]
    one, two = (_scope(apps, r) for r in runs)
    assert (
        one["background"]
        and one["key"] != two["key"]
        and one["key"] != _scope(apps, _task(apps, room, world["ada"]))["key"]
    )
    assert [c["alive"] for c in _check(apps, one, two)] == [True, True]
    apps["session"].post(f"/v1/tasks/{runs[0]}/status", json={"status": "failed"}).raise_for_status()
    assert [c["alive"] for c in _check(apps, one, two)] == [False, True]


def test_the_requester_must_still_be_able_to_read_everything_in_the_session(apps, world):
    solo = _room(apps, world, members=("ada",))
    task = _task(apps, solo, world["ada"])
    credit, deal = world["labels"]["credit"], world["labels"]["deal"]
    assert _scope(apps, task, [credit, deal])["allowed"]
    assert not _scope(apps, task, [credit, 2_000_000])["allowed"]
    shared = _task(apps, _room(apps, world), world["bo"])
    assert _scope(apps, shared, [credit])["allowed"]
    assert not _scope(apps, shared, [credit, deal])["allowed"]


def test_losing_an_entitlement_ends_the_session(apps, world):
    room = _room(apps, world)
    before = _scope(apps, _task(apps, room, world["bo"]), [world["labels"]["credit"]])
    assert before["allowed"]
    task = _task(apps, room, world["bo"])
    apps["session"].post(
        "/v1/principals", json={"principal_id": world["bo"], "display_name": "Bo", "groups": []}
    ).raise_for_status()
    after = _scope(apps, task, [world["labels"]["credit"]])
    assert not after["allowed"] and not after["running"] and after["revoked"]
    assert [c["alive"] for c in _check(apps, before)] == [False]
    apps["session"].post(
        "/v1/principals",
        json={"principal_id": world["bo"], "display_name": "Bo", "groups": [f"credit_{world['tag']}"]},
    ).raise_for_status()


def test_a_new_member_means_a_new_session(apps, world):
    room = _room(apps, world)
    task = _task(apps, room, world["ada"])
    old = _scope(apps, task)
    apps["session"].post(
        f"/v1/spaces/{room}/members", json={"principal_id": world["cy"], "added_by": world["ada"]}
    ).raise_for_status()
    new = _scope(apps, _task(apps, room, world["ada"]))
    assert new["key"] != old["key"] and new["epoch"] > old["epoch"]
    assert [c["alive"] for c in _check(apps, old, new)] == [True, True]
    apps["session"].post(f"/v1/tasks/{task}/status", json={"status": "done"}).raise_for_status()
    assert [c["alive"] for c in _check(apps, old, new)] == [False, True]


def test_unknown_spaces_and_tasks_are_never_alive(apps):
    base = {"epoch": 1, "thread_root_id": None, "root_task_id": None, "background": False}
    gone = [
        {**base, "space_id": "nope"},
        {**base, "space_id": "nope", "root_task_id": "t_nope", "background": True},
    ]
    assert [c["alive"] for c in _check(apps, *gone)] == [False, False]
    assert apps["session"].post("/v1/tasks/t_nope/sandbox-scope", json={"label_ids": []}).status_code == 404


def test_start_fresh_marks_only_that_conversation(apps, world, room):
    root = _post(apps, room, world["ada"])
    main, thread = _task(apps, room, world["ada"]), _task(apps, room, world["ada"], thread_root_id=root)
    m0, t0 = _scope(apps, main)["reset_marker"], _scope(apps, thread)["reset_marker"]
    assert _reset(apps, room, world["bo"], root).status_code == 200
    assert _scope(apps, main)["reset_marker"] == m0
    t1 = _scope(apps, thread)["reset_marker"]
    assert t1 > t0
    assert _reset(apps, room, world["bo"]).status_code == 200
    assert _scope(apps, main)["reset_marker"] > m0 and _scope(apps, thread)["reset_marker"] == t1
    said = (
        apps["session"]
        .get(f"/v1/spaces/{room}/messages", params={"viewer": world["ada"], "thread_root_id": root})
        .json()
    )
    assert any("started fresh" in str(m["body"]) for m in said)


def test_outsiders_and_late_joiners_cannot_start_fresh(apps, world):
    room = _room(apps, world)
    root = _post(apps, room, world["ada"])
    outsider = _reset(apps, room, world["di"], root)
    nowhere = _reset(apps, "no_such_room", world["di"], root)
    assert outsider.status_code == nowhere.status_code == 404 and outsider.json() == nowhere.json()
    apps["session"].post(
        f"/v1/spaces/{room}/members", json={"principal_id": world["di"], "added_by": world["ada"]}
    ).raise_for_status()
    assert _reset(apps, room, world["di"], root).json() == _reset(apps, room, world["di"], "msg_none").json()
    assert _reset(apps, room, world["di"]).status_code == 200


def test_only_the_sandbox_service_may_ask(apps, world, room, monkeypatch):
    """In a cluster these routes answer the sandbox server only, and starting fresh goes through the edge."""
    import conclave_service
    from conclave_db.service_auth import ServiceIdentity

    task = _task(apps, room, world["ada"])

    def as_caller(namespace, name):
        monkeypatch.setattr(conclave_service._auth, "mode", "k8s")
        monkeypatch.setattr(
            conclave_service._auth, "verify", lambda *_: ServiceIdentity(name=name, namespace=namespace)
        )

    as_caller("data", "conclave-data")
    assert apps["session"].post(f"/v1/tasks/{task}/sandbox-scope", json={"label_ids": []}).status_code == 403
    assert _reset(apps, room, world["ada"]).status_code == 403
    as_caller("sandbox", "conclave-sandbox-mcp")
    assert apps["session"].post(f"/v1/tasks/{task}/sandbox-scope", json={"label_ids": []}).status_code == 200
    assert _reset(apps, room, world["ada"]).status_code == 403


def test_the_marker_survives_other_events(apps, world, room):
    task = _task(apps, room, world["ada"])
    _reset(apps, room, world["ada"]).raise_for_status()
    first = _scope(apps, task)["reset_marker"]
    _post(apps, room, world["ada"])
    assert _scope(apps, task)["reset_marker"] == first
    with psycopg.connect(os.environ["CONCLAVE_APP_DB_URL"]) as conn:
        row = conn.execute(
            "select actor, label_ids, payload from domain_event where event_id = %s", (first,)
        ).fetchone()
    assert row == (world["ada"], [], {})


def test_reset_rejects_unreadable_labeled_thread_and_non_root_reply(apps):
    """A member lacking a label on a thread root (or passing a reply id) gets the exact same 404 as a missing id."""
    s, p = apps["session"], apps["policy"]
    tag = uuid.uuid4().hex[:6]
    ada, bo = f"ada_{tag}", f"bo_{tag}"
    for g in (f"credit_{tag}", f"deal_{tag}"):
        s.post("/v1/groups", json={"group_id": g, "display_name": g}).raise_for_status()
    s.post(
        "/v1/principals",
        json={"principal_id": ada, "display_name": "Ada", "groups": [f"credit_{tag}", f"deal_{tag}"]},
    ).raise_for_status()
    s.post(
        "/v1/principals",
        json={"principal_id": bo, "display_name": "Bo", "groups": [f"credit_{tag}", f"deal_{tag}"]},
    ).raise_for_status()
    s.post(
        "/v1/agent-definitions",
        json={"role": f"lead_{tag}", "version": 1, "tools": ["sandbox.*"], "description": "t"},
    ).raise_for_status()

    deal_label = p.post("/v1/labels:intern", json={"all_of": [f"deal_{tag}"]}).json()["label_id"]
    room = s.post(
        "/v1/spaces",
        json={"kind": "private", "name": "Labeled Thread Room", "created_by": ada, "members": [bo]},
    ).json()["space_id"]

    tid = s.post(
        "/v1/tasks", json={"space_id": room, "requested_by": ada, "agent_role": f"lead_{tag}"}
    ).json()["task_id"]
    s.post(
        f"/v1/tasks/{tid}/reads",
        json={"server": "store1", "items": [{"label_id": deal_label, "object_ref": "deal-1"}]},
    ).raise_for_status()
    deliv = s.post(f"/v1/tasks/{tid}/deliver", json={"body": {"text": "Confidential deal finding"}})
    deliv.raise_for_status()
    msg_id = deliv.json()["message_id"]
    assert deal_label in deliv.json()["label_ids"]

    pub_root = _post(apps, room, ada)
    reply = s.post(
        f"/v1/spaces/{room}/messages",
        json={"author": ada, "body": {"text": "reply"}, "thread_root_id": pub_root},
    ).json()["message_id"]

    s.post(
        "/v1/entitlements/events", json={"principal_id": bo, "group_id": f"deal_{tag}", "op": "remove"}
    ).raise_for_status()

    visible_msgs = s.get(f"/v1/spaces/{room}/messages", params={"viewer": bo}).json()
    assert not any(m["message_id"] == msg_id for m in visible_msgs)
    assert s.get(f"/v1/spaces/{room}/threads/{msg_id}", params={"viewer": bo}).status_code == 404

    reset_hidden = s.post(
        f"/v1/spaces/{room}/python-session/reset", json={"actor": bo, "thread_root_id": msg_id}
    )
    reset_reply = s.post(
        f"/v1/spaces/{room}/python-session/reset", json={"actor": ada, "thread_root_id": reply}
    )
    reset_missing = s.post(
        f"/v1/spaces/{room}/python-session/reset", json={"actor": bo, "thread_root_id": "msg_does_not_exist"}
    )
    assert reset_hidden.status_code == 404 and reset_hidden.json() == reset_missing.json()
    assert reset_reply.status_code == 404 and reset_reply.json() == reset_missing.json()
