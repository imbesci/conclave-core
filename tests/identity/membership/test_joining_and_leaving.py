from __future__ import annotations

import json
import threading
import time


def test_reactivated_people_do_not_get_their_old_scope_back(apps, w):
    from session_svc.app import db

    s, deal = apps["session"], w.group("deal")
    ann, label = w.person("ann", deal), w.label(deal)
    for active in (False, True):
        w.ok(
            s.patch(
                f"/scim/v2/Users/{ann}",
                json={"Operations": [{"op": "replace", "path": "active", "value": active}]},
            )
        )
    t = w.task(f"personal_{ann}", ann)
    scope = db.one(
        "select permitted_label_ids from epoch where space_id = %s and epoch = %s", t["space_id"], t["epoch"]
    )
    assert label not in scope["permitted_label_ids"]


def test_a_draft_is_hidden_from_those_who_cannot_read_its_sources(apps, w):
    from session_svc.live.hub.live_hub import hub

    s, deal = apps["session"], w.group("deal")
    ann, label = w.person("ann", deal), w.label(deal)
    t = w.task(f"personal_{ann}", ann)
    w.read(t, label)
    w.ok(s.post(f"/v1/tasks/{t['task_id']}/stream", json={"kind": "token", "seq": 1, "text": "figure 42"}))
    assert hub.active_snapshots(t["space_id"], min_epoch=0, permitted=set(), private=False) == []
    assert hub.active_snapshots(t["space_id"], min_epoch=0, permitted={label}, private=False)


def test_a_revocation_stops_work_pinned_to_an_earlier_epoch(apps, w):
    s, deal = apps["session"], w.group("deal")
    bob, cat, dan = (w.person(n, deal) for n in ("bob", "cat", "dan"))
    room = w.room(bob, cat)
    t = w.task(room, bob)
    w.ok(s.post(f"/v1/spaces/{room}/members", json={"principal_id": dan, "added_by": bob}))
    assert w.ok(s.get(f"/v1/tasks/{t['task_id']}"))["status"] == "running"
    w.ok(s.post("/v1/entitlements/events", json={"principal_id": bob, "group_id": deal, "op": "remove"}))
    assert w.ok(s.get(f"/v1/tasks/{t['task_id']}"))["status"] == "cancelled"
    assert w.ok(s.get(f"/v1/spaces/{room}/epochs/{t['epoch']}"))["end_reason"] == "revocation"
    assert (
        apps["broker"]
        .post("/v1/task-tokens", json={"task_id": t["task_id"], "tool": "store1.search"})
        .status_code
        == 403
    )


def test_deleting_a_group_in_the_identity_provider_takes_it_from_everyone(apps, w):
    s, deal = apps["session"], w.group("deal")
    ivy, label = w.person("ivy", deal), w.label(deal)
    got = w.ok(s.get(f"/scim/v2/Groups/{deal}"))
    assert [m["value"] for m in got["members"]] == [ivy]
    assert s.delete(f"/scim/v2/Groups/{deal}").status_code == 204
    from session_svc.app import db

    assert not db.one(
        "select 1 as x from principal_group where principal_id = %s and group_id = %s", ivy, deal
    )
    open_epoch = db.one(
        "select permitted_label_ids from epoch where space_id = %s and ended_at is null", f"personal_{ivy}"
    )
    assert label not in open_epoch["permitted_label_ids"]
    assert s.delete("/scim/v2/Groups/no-such-group").status_code == 404


def test_a_join_that_overlaps_a_removal_ends_with_the_smaller_scope(apps, w, monkeypatch):
    from session_svc.app import db
    from session_svc.spaces import epochs

    s, deal = apps["session"], w.group("deal")
    bob, cat, dan = (w.person(n, deal) for n in ("bob", "cat", "dan"))
    label, room = w.label(deal), w.room(bob, cat)
    real, computed = epochs.compute_scope, threading.Event()

    def slow(conn, space, participants):
        out = real(conn, space, participants)
        if space["space_id"] == room and not computed.is_set():
            computed.set()
            time.sleep(0.5)
        return out

    monkeypatch.setattr(epochs, "compute_scope", slow)
    join = threading.Thread(
        target=lambda: s.post(f"/v1/spaces/{room}/members", json={"principal_id": dan, "added_by": bob})
    )
    join.start()
    assert computed.wait(5)
    w.ok(s.post("/v1/entitlements/events", json={"principal_id": dan, "group_id": deal, "op": "remove"}))
    join.join()
    now = db.one(
        "select participants, permitted_label_ids from epoch where space_id = %s and ended_at is null", room
    )
    assert dan in now["participants"] and label not in now["permitted_label_ids"]


def test_an_answer_and_a_revocation_in_one_room_do_not_deadlock(apps, w, monkeypatch):
    from session_svc.tasks.creation import creating as creation
    from session_svc.tasks.routes import creating, delivery, lifecycle, reading, reads

    s, deal = apps["session"], w.group("deal")
    bob, cat = w.person("bob", deal), w.person("cat", deal)
    t = w.task(w.room(bob, cat), bob)
    real, started = creation._task, threading.Event()

    def slow(conn, task_id, *a, **k):
        started.set()
        time.sleep(0.5)
        return real(conn, task_id, *a, **k)

    monkeypatch.setattr(creation, "_task", slow)
    monkeypatch.setattr(creating, "_task", slow)
    monkeypatch.setattr(delivery, "_task", slow)
    monkeypatch.setattr(lifecycle, "_task", slow)
    monkeypatch.setattr(reading, "_task", slow)
    monkeypatch.setattr(reads, "_task", slow)
    codes = []
    d = threading.Thread(
        target=lambda: codes.append(
            s.post(f"/v1/tasks/{t['task_id']}/deliver", json={"body": {"text": "answer"}}).status_code
        )
    )
    d.start()
    assert started.wait(5)
    w.ok(s.post("/v1/entitlements/events", json={"principal_id": bob, "group_id": deal, "op": "remove"}))
    d.join()
    assert codes and codes[0] < 500


def test_a_new_wall_is_applied_to_rooms_both_sides_share(apps, w):
    s, comp = apps["session"], w.person("comp", compliance=True)
    a, b = w.id("sidea"), w.id("sideb")
    amy, ben, cal, dee = (
        w.person("amy", barrier=a),
        w.person("ben", barrier=b),
        w.person("cal"),
        w.person("dee", barrier=b),
    )
    room, apart = w.room(amy, ben, cal, dee), w.room(ben, cal)
    t = w.task(room, amy)
    wc = w.ok(
        s.post(
            "/v1/wall-crossings",
            json={
                "principal_id": dee,
                "space_id": room,
                "requested_by": amy,
                "purpose": "named adviser",
                "duration_hours": 1,
            },
        )
    )
    w.ok(s.post(f"/v1/wall-crossings/{wc['crossing_id']}/decide", json={"approver": comp, "allow": True}))
    done = w.ok(s.post("/v1/barriers/conflicts", json={"actor": comp, "barrier_a": a, "barrier_b": b}))
    assert w.members(room) == {amy, cal, dee}
    assert w.members(apart) == {ben, cal}
    assert room not in json.dumps(done)
    assert w.ok(s.get(f"/v1/tasks/{t['task_id']}"))["status"] == "cancelled"
    assert s.get(f"/v1/spaces/{room}/messages", params={"viewer": ben}).status_code == 403


def test_an_expired_crossing_keeps_people_who_never_needed_it(apps, w):
    from session_svc.app import db

    s, comp = apps["session"], w.person("comp", compliance=True)
    gus, hal = w.person("gus"), w.person("hal")
    room = w.room(gus, hal)
    wc = w.ok(
        s.post(
            "/v1/wall-crossings",
            json={
                "principal_id": hal,
                "space_id": room,
                "requested_by": gus,
                "purpose": "just in case",
                "duration_hours": 1,
            },
        )
    )
    w.ok(s.post(f"/v1/wall-crossings/{wc['crossing_id']}/decide", json={"approver": comp, "allow": True}))
    with db.tx() as conn:
        conn.execute(
            "update wall_crossing set expires_at = now() - interval '1 minute' where crossing_id = %s",
            (wc["crossing_id"],),
        )
    w.ok(s.post("/v1/wall-crossings/expire"))
    assert w.members(room) == {gus, hal}
