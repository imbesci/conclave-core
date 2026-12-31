from __future__ import annotations

import pytest

from tests.agents.subagents.helpers import ask, child, lead
from tests.conftest import ok


def save(cf, w, task, name="summary.xlsx"):
    return ok(
        cf.s.post(
            "/v1/artifacts",
            json={
                "space_id": w["room"],
                "epoch": 1,
                "task_id": task,
                "label_ids": [w["credit"]],
                "uri": "file:///tmp/x",
                "kind": "xlsx",
                "name": name,
                "revise_same_name": True,
            },
        )
    )


def test_siblings_that_save_the_same_name_make_two_files(cf, world):
    root = lead(cf, world)
    one, two = child(cf, world, root), child(cf, world, root)
    a, b, top = save(cf, world, one), save(cf, world, two), save(cf, world, root)
    assert len({x["series_id"] for x in (a, b, top)}) == 3 and {x["version"] for x in (a, b, top)} == {1}
    again = save(cf, world, one)
    assert (again["series_id"], again["version"]) == (a["series_id"], 2)
    got = cf.sql("select version from artifact where series_id = %s", b["series_id"])
    assert [r["version"] for r in got] == [1], "a sibling's file is untouched"


@pytest.mark.parametrize("ended", ["failed", "cancelled"])
def test_files_of_a_subagent_that_did_not_finish_are_only_in_the_lineage(cf, world, ended):
    root = lead(cf, world)
    bad, good, busy = (child(cf, world, root) for _ in range(3))
    names = {"bad.xlsx": bad, "good.xlsx": good, "busy.xlsx": busy, "lead.xlsx": root}
    made = {name: save(cf, world, task, name)["artifact_id"] for name, task in names.items()}
    uploaded = cf.upload(world["room"], world["ann"], "by-hand.pdf", label_ids=[world["credit"]])

    def listed():
        rows = ok(cf.s.get(f"/v1/spaces/{world['room']}/artifacts", params={"viewer": world["ann"]}))
        details = ok(cf.s.get(f"/v1/tasks/{root}/details", params={"viewer": world["ann"]}))
        return {a["artifact_id"] for a in rows}, {a["artifact_id"] for a in details["artifacts"]}

    assert listed() == ({*made.values(), uploaded}, set(made.values()))
    ok(cf.s.post(f"/v1/tasks/{bad}/status", json={"status": ended}))
    ok(cf.s.post(f"/v1/tasks/{good}/status", json={"status": "done"}))
    kept = {i for name, i in made.items() if name != "bad.xlsx"}
    assert listed() == ({*kept, uploaded}, kept)

    comp = cf.principal("comp", is_compliance=True)
    cf.sql(
        """update approval set stages = '[{"role": "compliance"}]' where approval_id = %s""", ask(cf, root)
    )

    ok(cf.s.post(f"/v1/tasks/{root}/status", json={"status": "failed"}))
    assert listed() == (
        {made["good.xlsx"], made["lead.xlsx"], uploaded},
        {made["good.xlsx"], made["lead.xlsx"]},
    )

    for viewer in (world["ann"], comp):
        got = ok(cf.s.get("/v1/lineage", params={"viewer": viewer, "task_id": root}))
        assert {f"artifact:{i}" for i in made.values()} <= {n["id"] for n in got["nodes"]}
        assert {"from": f"task:{bad}", "to": f"artifact:{made['bad.xlsx']}", "relation": "exported"} in got[
            "edges"
        ]


def test_a_file_a_subagent_made_counts_when_judging_a_short_answer(cf, world):
    from session_svc.verification.checks.recipients import _is_trivial_confirmation

    root = lead(cf, world)
    kid = child(cf, world, root)
    check = {"subject_kind": "message", "required": False, "space_id": world["room"], "root_task_id": root}
    with cf.tx() as conn:
        assert not _is_trivial_confirmation(conn, check, "Made the deck.", [])
    save(cf, world, kid)
    save(cf, world, lead(cf, world))
    with cf.tx() as conn:
        assert _is_trivial_confirmation(conn, check, "Made the deck.", [])
        other = {**check, "root_task_id": lead(cf, world)}
        assert not _is_trivial_confirmation(conn, other, "Made the deck.", [])


@pytest.mark.parametrize("ended", ["failed", "cancelled"])
def test_a_file_of_a_subagent_that_did_not_finish_does_not_count(cf, world, ended):
    from session_svc.verification.checks.recipients import _is_trivial_confirmation

    root = lead(cf, world)
    bad, good = child(cf, world, root), child(cf, world, root)
    check = {"subject_kind": "message", "required": False, "space_id": world["room"], "root_task_id": root}

    def trivial():
        with cf.tx() as conn:
            return _is_trivial_confirmation(conn, check, "Made the deck.", [])

    save(cf, world, bad)
    assert trivial()
    ok(cf.s.post(f"/v1/tasks/{bad}/status", json={"status": ended}))
    assert not trivial()
    save(cf, world, good)
    ok(cf.s.post(f"/v1/tasks/{good}/status", json={"status": "done"}))
    assert trivial()


@pytest.mark.parametrize("ended", ["failed", "cancelled"])
def test_search_offers_no_file_of_a_subagent_that_did_not_finish(cf, world, ended):
    from session_svc.search.sources.results import SOURCES

    room, word = world["room"], cf.uid("zebra")
    root = lead(cf, world)
    bad, good = child(cf, world, root), child(cf, world, root)
    assert {"file", "scenario", "diagram"} <= set(SOURCES)

    def put(task, name, kind="xlsx", text="", **extra):
        made = ok(
            cf.s.post(
                "/v1/artifacts",
                json={
                    "space_id": room,
                    "epoch": 1,
                    "task_id": task,
                    "label_ids": [world["credit"]],
                    "uri": "file:///tmp/x",
                    "kind": "xlsx",
                    "name": name,
                    "title": name,
                    **extra,
                },
            )
        )["artifact_id"]
        cf.sql("update artifact set kind = %s where artifact_id = %s", kind, made)
        if text:
            cf.sql(
                """insert into space_file_chunk (chunk_id, artifact_id, space_id, epoch, page, ord, heading, text)
                   values (%s, %s, %s, 1, null, 0, 'Notes', %s)""",
                f"chunk_{made}",
                made,
                room,
                text,
            )
        return made

    def found(kind, q=word):
        got = ok(
            cf.s.post(
                "/v1/search", params={"viewer": world["ann"]}, json={"q": q, "kinds": [kind], "limit": 30}
            )
        )
        return {h["id"]: h for g in got["groups"] for h in g["items"]}

    made = {
        (who, kind): put(task, f"{word} {who}.xlsx", kind)
        for who, task in (("bad", bad), ("good", good), ("lead", root))
        for kind in ("xlsx", "scenario", "diagram")
    }
    secret = cf.uid("quagga")
    in_text = {
        who: put(task, f"plain {who}.xlsx", text=f"about the {secret}")
        for who, task in (("bad", bad), ("good", good))
    }
    uploaded = cf.upload(room, world["ann"], f"{word} by hand.pdf", label_ids=[world["credit"]])
    first = put(good, f"{word} deck.xlsx")
    second = put(bad, f"{word} deck.xlsx")
    cf.sql(
        "update artifact set version = 2, series_id = (select series_id from artifact where artifact_id = %s) where artifact_id = %s",
        first,
        second,
    )

    assert {made["bad", "xlsx"], made["good", "xlsx"], made["lead", "xlsx"], uploaded, second} <= set(
        found("file")
    )
    assert set(found("file", secret)) == set(in_text.values())
    for kind in ("scenario", "diagram"):
        assert set(found(kind)) == {made[who, kind] for who in ("bad", "good", "lead")}

    ok(cf.s.post(f"/v1/tasks/{bad}/status", json={"status": ended}))
    files = found("file")
    assert set(files) == {made["good", "xlsx"], made["lead", "xlsx"], uploaded, first}
    assert not files[first].get("older_version"), "a version nobody is offered doesn't make this one old"
    assert set(found("file", secret)) == {in_text["good"]}
    for kind in ("scenario", "diagram"):
        assert set(found(kind)) == {made[who, kind] for who in ("good", "lead")}
