"""An open page costs next to nothing, and still loses access as soon as its viewer does."""

from __future__ import annotations

import asyncio
import json
import os
import time

import psycopg
import pytest
from psycopg.rows import dict_row

from tests.conftest import ok


def connect(**kw):
    return psycopg.connect(os.environ["CONCLAVE_APP_DB_URL"], row_factory=dict_row, **kw)


@pytest.fixture()
def world(cf):
    from session_svc.access.live_access_watch import AccessWatch

    group = cf.group("team")
    ann, bob = (
        cf.principal("ann", groups=[group], barrier="public"),
        cf.principal("bob", groups=[group], barrier="public"),
    )
    room = cf.space(ann, [bob])
    cf.sql(
        "insert into agent_definition (role, version, tools) values ('lead', 1, '{}') on conflict do nothing"
    )
    watch = AccessWatch()
    with connect(autocommit=True) as conn:
        watch.read(conn)
        yield {"cf": cf, "ann": ann, "bob": bob, "room": room, "group": group, "watch": watch, "conn": conn}


def due_after(w, change) -> bool:
    began = time.monotonic()
    w["watch"].read(w["conn"])
    assert not w["watch"].due(w["bob"], time.monotonic(), alone_every=2)
    change()
    w["watch"].read(w["conn"])
    return w["watch"].due(w["bob"], began, alone_every=2)


def crossing(w, lasts: str) -> None:
    w["cf"].sql(
        """insert into wall_crossing (crossing_id, principal_id, space_id, requested_by, purpose, duration_hours, status, expires_at)
           values (%s, %s, %s, %s, 'r', 1, 'approved', now() + %s::interval)""",
        w["cf"].uid("wc"),
        w["bob"],
        w["room"],
        w["ann"],
        lasts,
    )


CHANGES = {
    "removed from the room": lambda w: ok(w["cf"].s.delete(f"/v1/spaces/{w['room']}/members/{w['bob']}")),
    "added to a room": lambda w: w["cf"].space(w["ann"], [w["bob"]]),
    "left a group": lambda w: w["cf"].sql("delete from principal_group where principal_id = %s", w["bob"]),
    "joined a group": lambda w: w["cf"].sql(
        "insert into principal_group values (%s, %s)", w["bob"], w["cf"].group("other")
    ),
    "switched off": lambda w: w["cf"].sql(
        "update principal set active = false where principal_id = %s", w["bob"]
    ),
    "kept out by the entry group": lambda w: w["cf"].sql(
        "update principal set entry_denied = true where principal_id = %s", w["bob"]
    ),
    "moved behind a barrier": lambda w: w["cf"].sql(
        "update principal set barrier = 'private' where principal_id = %s", w["bob"]
    ),
    "sees the room from later on": lambda w: w["cf"].sql(
        "update space_member set joined_epoch = joined_epoch + 1 where principal_id = %s", w["bob"]
    ),
    "the room became another kind": lambda w: w["cf"].sql(
        "update space set kind = 'division' where space_id = %s", w["room"]
    ),
    "a wall-crossing was approved": lambda w: crossing(w, "1 hour"),
}


@pytest.mark.parametrize("change", CHANGES)
def test_every_change_to_what_somebody_may_see_is_noticed(world, change):
    assert due_after(world, lambda: CHANGES[change](world))


def test_a_wall_crossing_that_runs_out_is_noticed_though_nothing_is_written(world):
    crossing(world, "1 second")
    world["watch"].read(world["conn"])
    checked = time.monotonic()
    assert not world["watch"].due(world["bob"], checked, alone_every=2)
    time.sleep(1.1)
    world["watch"].read(world["conn"])
    assert world["watch"].due(world["bob"], checked, alone_every=2)


def test_other_peoples_changes_and_a_sync_that_changes_nothing_are_not(world):
    cf = world["cf"]
    quiet = lambda: (
        cf.principal("cid"),
        cf.sql("update principal set entitlements_updated_at = now() where principal_id = %s", world["bob"]),
        cf.message(world["room"], world["ann"], "hello"),
    )
    world["watch"].read(world["conn"])
    checked = time.monotonic()
    quiet()
    world["watch"].read(world["conn"])
    assert not world["watch"].due(world["bob"], checked, alone_every=2)


def test_a_change_that_is_saved_after_a_later_one_was_read_is_not_missed(world):
    w, group = world, world["group"]
    with connect() as slow:
        slow.execute(
            "delete from principal_group where principal_id = %s and group_id = %s", (w["bob"], group)
        )
        w["cf"].sql("update principal set barrier = 'private' where principal_id = %s", w["ann"])
        w["watch"].read(w["conn"])
        checked = time.monotonic()
        assert not w["watch"].due(w["bob"], checked, alone_every=2)
        slow.commit()
    w["watch"].read(w["conn"])
    assert w["watch"].due(w["bob"], checked, alone_every=2)


def test_streams_ask_for_themselves_when_nobody_tells_them(world, monkeypatch):
    from session_svc.access import live_access_watch as access_watch

    watch, now = world["watch"], time.monotonic()
    monkeypatch.setattr(access_watch, "FRESH_SECONDS", -1)
    assert watch.due(world["bob"], now - 2.5, alone_every=2) and not watch.due(
        world["bob"], now, alone_every=2
    )
    never_read = access_watch.AccessWatch()
    assert never_read.due(world["bob"], now - 2.5, alone_every=2)


@pytest.fixture()
def running(cf):
    """The watcher and the listener of a running service."""
    from session_svc.access.live_access_watch import watch
    from session_svc.live.hub.live_hub import hub

    was = hub._pg_stop
    watch.start(lambda: connect(autocommit=True))
    hub.start_pg_listener(lambda: connect(autocommit=True))
    deadline = time.monotonic() + 5
    while not watch.fresh() and time.monotonic() < deadline:
        time.sleep(0.02)
    time.sleep(0.2)
    yield watch
    watch.stop()
    was.set()
    if hub._pg_thread:
        hub._pg_thread.join(timeout=5)


def listen(build, path, act, until, seconds=8.0, **kw):
    """What an open stream says while ``act`` runs, up to a frame that has ``until`` in it, and how long that took."""
    from session_svc.app import db

    route = next(r.endpoint for r in build(db).routes if getattr(r, "path", "") == path)

    async def run():
        pages, got = (await route(**kw)).body_iterator, []

        async def drain():
            async for chunk in pages:
                got.append(chunk)
                if until in chunk:
                    return time.monotonic()

        task = asyncio.create_task(drain())
        await asyncio.sleep(0.5)
        began = await asyncio.to_thread(lambda: (act(), time.monotonic())[1])
        try:
            return got, await asyncio.wait_for(task, seconds) - began
        finally:
            await pages.aclose()

    return asyncio.run(run())


def test_an_open_room_closes_within_two_seconds_of_losing_access_and_asks_nothing_before(
    world, running, monkeypatch
):
    from session_svc.live import realtime_router

    looks, real = [], realtime_router.room_scope
    monkeypatch.setattr(
        realtime_router, "room_scope", lambda *a, **k: (looks.append(time.monotonic()), real(*a, **k))[1]
    )
    cf, before = world["cf"], []

    def act():
        time.sleep(3)
        before.extend(looks)
        cf.sql("update principal set active = false where principal_id = %s", world["bob"])

    _, took = listen(
        realtime_router.build_realtime_router,
        "/v1/spaces/{space_id}/live-stream",
        act,
        "revoked",
        space_id=world["room"],
        viewer=world["bob"],
    )
    assert took < 2 and len(before) <= 2, (took, len(before))


def test_an_open_room_is_loaded_again_when_its_viewer_may_see_more_of_it(world, running):
    from session_svc.live import realtime_router

    cf = world["cf"]
    more = cf.group("more")
    cf.label(all_of=[more])
    _, took = listen(
        realtime_router.build_realtime_router,
        "/v1/spaces/{space_id}/live-stream",
        lambda: cf.sql("insert into principal_group values (%s, %s)", world["bob"], more),
        '"kind": "message"',
        space_id=world["room"],
        viewer=world["bob"],
    )
    assert took < 2


def test_something_with_a_label_newer_than_the_last_check_is_held_back_only_for_a_moment(world, running):
    from session_svc.live import realtime_router

    cf = world["cf"]

    def act():
        label = cf.label(any_of=[world["group"], cf.group("brand-new")])
        ev = {
            "type": "space_event",
            "kind": "message",
            "space_id": world["room"],
            "epoch": 1,
            "_vis_epoch": 1,
            "_vis_labels": [label],
        }
        cf.sql("select pg_notify('conclave_live', %s)", json.dumps(ev))

    listen(
        realtime_router.build_realtime_router,
        "/v1/spaces/{space_id}/live-stream",
        act,
        '"kind": "message"',
        seconds=4,
        space_id=world["room"],
        viewer=world["bob"],
    )


def test_the_list_of_rooms_is_told_when_a_run_starts_and_ends(world, running):
    from session_svc.notifications.router import build_notifications_router

    cf, path = world["cf"], "/v1/me/live-stream"
    task = {}
    for act in (
        lambda: task.update(cf.task(world["room"], world["ann"])),
        lambda: cf.sql("update task set status = 'done' where task_id = %s", task["task_id"]),
        lambda: cf.sql("update space set name = 'Renamed' where space_id = %s", world["room"]),
        lambda: cf.space(world["ann"], [world["bob"]]),
        lambda: cf.space(
            world["ann"], kind="division", name="One bob may join", admission=[[world["group"]]]
        ),
        lambda: cf.sql("update principal set barrier = 'private' where principal_id = %s", world["bob"]),
        lambda: task.update(cf.task(world["room"], world["ann"])),
        lambda: cf.sql(
            "update task set purpose = 'unstarted', status = 'failed' where task_id = %s", task["task_id"]
        ),
    ):
        listen(build_notifications_router, path, act, '"rooms"', seconds=4, viewer=world["bob"])


def test_an_approval_that_ran_out_is_told_as_something_pending(world, running):
    from session_svc.notifications.router import build_notifications_router

    cf = world["cf"]
    task = cf.task(world["room"], world["ann"])["task_id"]
    cf.sql(
        "insert into approval (approval_id, task_id, approver, tool, args_digest, summary) values (%s, %s, %s, 'x', 'd', '{}')",
        cf.uid("ap"),
        task,
        world["bob"],
    )
    got, _ = listen(
        build_notifications_router,
        "/v1/me/live-stream",
        viewer=world["bob"],
        until='"pending"',
        act=lambda: cf.sql("update approval set status = 'expired' where task_id = %s", task),
    )
    assert '"rooms"' in got[-1]


def test_a_run_in_a_thread_somebody_may_not_see_is_not_told(world, running):
    cf = world["cf"]
    secret = cf.group("secret")
    cf.sql("insert into principal_group values (%s, %s)", world["ann"], secret)
    root = cf.message(world["room"], world["ann"], "root")["message_id"]
    cf.sql("update message set label_ids = %s where message_id = %s", [cf.label(all_of=[secret])], root)
    from session_svc.notifications.router import build_notifications_router

    with pytest.raises(TimeoutError):
        listen(
            build_notifications_router,
            "/v1/me/live-stream",
            seconds=2,
            until='"rooms"',
            viewer=world["bob"],
            act=lambda: notify_run(cf, world, root),
        )


def notify_run(cf, world, root) -> None:
    role = cf.sql("select role, version from agent_definition limit 1")[0]
    tid = cf.uid("hidden")
    cf.sql(
        """insert into task (task_id, space_id, epoch, requested_by, agent_role, agent_version, root_task_id, scope, thread_root_id)
           select %s, space_id, current_epoch, %s, %s, %s, %s, '{}', %s from space where space_id = %s""",
        tid,
        world["ann"],
        role["role"],
        role["version"],
        tid,
        root,
        world["room"],
    )


def test_a_page_that_reports_less_often_is_shown_as_present_for_longer(world):
    from session_svc.live.hub.live_hub import hub

    s, room, t = world["cf"].s, world["room"], time.monotonic()
    path = f"/v1/spaces/{room}/presence"
    ok(s.post(path, json={"principal_id": world["ann"], "client_id": "old"}))
    ok(s.post(path, json={"principal_id": world["bob"], "client_id": "new", "every_seconds": 60}))
    at = lambda later: [v["principal_id"] for v in hub._presence_list_locked(room, t + later)[0]]
    assert sorted(at(30)) == sorted([world["ann"], world["bob"]])
    assert at(100) == [world["bob"]] and at(200) == []


def test_old_rows_are_cleared(world):
    from session_svc.access.live_access_watch import _prune

    world["cf"].sql(
        "insert into access_change (principal_id, created_at) values ('old', now() - interval '2 hours')"
    )
    with world["cf"].tx() as conn:
        assert _prune(conn) >= 1
        assert conn.execute("select 1 from access_change where principal_id = 'old'").fetchone() is None
        assert conn.execute("select 1 from access_change").fetchone()
