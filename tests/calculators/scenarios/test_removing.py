from __future__ import annotations

import threading

import pytest

from tests.calculators.scenarios.helpers import _add_member, _get, _save, _simple_doc
from tests.conftest import ok


def test_remove_room_calculator_blocks_all_agent_and_human_surfaces_and_enforces_permissions(cf, world):
    """Removing a linked room calculator hides it from humans and revokes every agent discovery/run/read/search path."""
    s = cf.s
    ok(
        s.post(
            "/v1/agent-definitions",
            json={
                "role": "calc_tester",
                "version": 1,
                "tools": ["room_files.*", "artifacts.*", "scenarios.*"],
                "description": "calculator removal test role",
            },
        )
    )

    room = cf.space(world["ana"], [world["ben"]], name="Removal Deal Room")
    v1 = ok(
        s.post(
            f"/v1/spaces/{room}/scenarios",
            json={"created_by": world["ana"], "template_id": "rate-shock", "title": "Removable Rate Model"},
        ),
        201,
    )
    v2 = ok(
        _save(
            s,
            v1["scenario_id"],
            world["ben"],
            defaults={"rate_shock": 125},
            note="Ben adjusted shock",
        ),
        201,
    )
    sid = v1["series_id"]

    assert _get(s, v2["scenario_id"], world["ana"])["can_remove"] is True
    assert _get(s, v2["scenario_id"], world["ben"])["can_remove"] is False
    ana_arts = ok(s.get(f"/v1/spaces/{room}/artifacts", params={"viewer": world["ana"]}), 200)
    ben_arts = ok(s.get(f"/v1/spaces/{room}/artifacts", params={"viewer": world["ben"]}), 200)
    assert any(a["artifact_id"] == v2["scenario_id"] and a["can_remove"] is True for a in ana_arts)
    assert any(a["artifact_id"] == v2["scenario_id"] and a["can_remove"] is False for a in ben_arts)
    assert any(
        x["scenario_id"] == v2["scenario_id"] and x["can_remove"] is True
        for x in ok(s.get(f"/v1/spaces/{room}/scenarios", params={"viewer": world["ana"]}), 200)
    )
    assert any(
        x["scenario_id"] == v2["scenario_id"] and x["can_remove"] is False
        for x in ok(s.get(f"/v1/spaces/{room}/scenarios", params={"viewer": world["ben"]}), 200)
    )

    tid = cf.task(room, world["ana"], role="calc_tester")["task_id"]
    prompt_calcs = ok(s.get(f"/v1/tasks/{tid}/calculators"), 200)
    assert any(c.get("scenario_id") == v2["scenario_id"] for c in prompt_calcs)
    listed = ok(s.post(f"/v1/tasks/{tid}/scenarios/list", json={"scope": "room"}), 200)
    assert any(c.get("scenario_id") == v2["scenario_id"] for c in listed["calculators"])
    assert (
        s.post(
            f"/v1/tasks/{tid}/scenarios/run", json={"scenario_id": v2["scenario_id"], "inputs": {}}
        ).status_code
        == 200
    )
    assert s.get(f"/v1/tasks/{tid}/scenarios/{v2['scenario_id']}").status_code == 200
    assert s.get(f"/v1/tasks/{tid}/artifacts/{v2['scenario_id']}").status_code == 200
    assert (
        s.post(f"/v1/tasks/{tid}/room-files/read", json={"artifact_id": v2["scenario_id"]}).status_code == 200
    )
    rf_hits = ok(s.post(f"/v1/tasks/{tid}/room-files/search", json={"query": "Removable Rate Model"}), 200)[
        "items"
    ]
    assert any(h["artifact_id"] in (v1["scenario_id"], v2["scenario_id"]) for h in rf_hits)

    assert s.delete(f"/v1/scenarios/{v2['scenario_id']}", params={"actor": world["cy"]}).status_code == 404
    assert s.delete(f"/v1/scenarios/{v2['scenario_id']}", params={"actor": world["ben"]}).status_code == 403

    removed = ok(s.delete(f"/v1/scenarios/{v2['scenario_id']}", params={"actor": world["ana"]}), 200)
    assert removed == {
        "removed": True,
        "scenario_id": v2["scenario_id"],
        "series_id": sid,
        "versions_removed": 2,
    }
    assert s.delete(f"/v1/scenarios/{v2['scenario_id']}", params={"actor": world["ana"]}).status_code == 404

    prompt_after = ok(s.get(f"/v1/tasks/{tid}/calculators"), 200)
    assert not any(
        c.get("series_id") == sid or c.get("scenario_id") in (v1["scenario_id"], v2["scenario_id"])
        for c in prompt_after
    )
    listed_after = ok(s.post(f"/v1/tasks/{tid}/scenarios/list", json={"scope": "room"}), 200)
    assert not any(c.get("series_id") == sid for c in listed_after["calculators"])
    for ref in (v1["scenario_id"], v2["scenario_id"], sid):
        assert (
            s.post(f"/v1/tasks/{tid}/scenarios/run", json={"scenario_id": ref, "inputs": {}}).status_code
            == 404
        )
        assert s.get(f"/v1/tasks/{tid}/scenarios/{ref}").status_code == 404
        assert (
            s.post(f"/v1/tasks/{tid}/scenarios/{ref}/update", json={"title": "Resurrected"}).status_code
            == 404
        )
    for aid in (v1["scenario_id"], v2["scenario_id"]):
        assert s.get(f"/v1/tasks/{tid}/artifacts/{aid}").status_code == 404
        assert s.post(f"/v1/tasks/{tid}/room-files/read", json={"artifact_id": aid}).status_code == 404
        assert s.get(f"/v1/artifacts/{aid}", params={"task_id": tid}).status_code == 404
    rf_after = ok(s.post(f"/v1/tasks/{tid}/room-files/search", json={"query": "Removable Rate Model"}), 200)[
        "items"
    ]
    assert not any(h["artifact_id"] in (v1["scenario_id"], v2["scenario_id"]) for h in rf_after)

    cite_removed = _simple_doc(
        "Citing Removed Calc",
        source={
            "server": "room_files",
            "object_ref": v2["scenario_id"],
            "artifact_id": v2["scenario_id"],
            "quote": "80",
        },
    )
    r_cite = s.post(f"/v1/tasks/{tid}/scenarios", json={"document": cite_removed})
    assert r_cite.status_code == 422 and "not an accessible file" in str(r_cite.json())

    ag_calc = ok(s.post(f"/v1/tasks/{tid}/scenarios", json={"document": _simple_doc("Agent Made Calc")}), 201)
    assert any(
        a["artifact_id"] == ag_calc["scenario_id"]
        for a in ok(s.get(f"/v1/tasks/{tid}/details", params={"viewer": world["ana"]}), 200)["artifacts"]
    )
    ok(
        s.post(
            f"/v1/tasks/{tid}/deliver",
            json={
                "body": {
                    "text": "Built Agent Made Calc.",
                    "artifacts": [ag_calc["scenario_id"]],
                    "sources": [],
                }
            },
        ),
        200,
    )
    ok(s.delete(f"/v1/scenarios/{ag_calc['scenario_id']}", params={"actor": world["ana"]}), 200)
    assert not any(
        a["artifact_id"] == ag_calc["scenario_id"]
        for a in ok(s.get(f"/v1/tasks/{tid}/details", params={"viewer": world["ana"]}), 200)["artifacts"]
    )
    ag_msgs = ok(s.get(f"/v1/spaces/{room}/messages", params={"viewer": world["ana"]}), 200)
    ag_art_entries = [
        item
        for m in ag_msgs
        if m.get("kind") == "agent" and m.get("task_id") == tid
        for item in ((m.get("body") or {}).get("artifacts") or [])
    ]
    assert ag_art_entries and isinstance(ag_art_entries[0], dict)
    assert ag_art_entries[0]["artifact_id"] == ag_calc["scenario_id"]
    assert ag_art_entries[0]["kind"] == "scenario" and ag_art_entries[0]["removed"] is True
    assert ag_art_entries[0]["title"] == "Agent Made Calc"

    msgs_after = ok(s.get(f"/v1/spaces/{room}/messages", params={"viewer": world["ana"]}), 200)
    card_atts = [
        att
        for m in msgs_after
        for att in ((m.get("body") or {}).get("attachments") or [])
        if isinstance(att, dict) and att.get("artifact_id") == v1["scenario_id"]
    ]
    assert card_atts and all(att.get("removed") is True for att in card_atts)
    hist_tid = cf.task(room, world["ana"], role="calc_tester")["task_id"]
    hist_turns = ok(s.get(f"/v1/tasks/{hist_tid}/history"), 200)["turns"]
    assert not any("Removable Rate Model" in t.get("text", "") for t in hist_turns)

    assert s.get(f"/v1/scenarios/{v1['scenario_id']}", params={"viewer": world["ana"]}).status_code == 404
    assert s.get(f"/v1/scenarios/{v2['scenario_id']}", params={"viewer": world["ana"]}).status_code == 404
    assert not any(
        x["series_id"] == sid
        for x in ok(s.get(f"/v1/spaces/{room}/scenarios", params={"viewer": world["ana"]}), 200)
    )
    assert not any(
        x["series_id"] == sid for x in ok(s.get("/v1/scenarios", params={"viewer": world["ana"]}), 200)
    )
    assert not any(
        a["series_id"] == sid
        for a in ok(s.get(f"/v1/spaces/{room}/artifacts", params={"viewer": world["ana"]}), 200)
    )
    search_res = ok(
        s.post(
            "/v1/search",
            params={"viewer": world["ana"]},
            json={"q": "Removable Rate Model", "kinds": ["scenario"]},
        ),
        200,
    )
    assert not any(
        h["id"] in (v1["scenario_id"], v2["scenario_id"])
        for grp in (search_res.get("groups") or {}).values()
        for h in (grp.get("items") or [])
    )

    db_rows = cf.sql("select artifact_id, deleted_at, deleted_by from artifact where series_id = %s", sid)
    assert len(db_rows) == 2 and all(
        r["deleted_at"] is not None and r["deleted_by"] == world["ana"] for r in db_rows
    )
    se_rows = cf.sql(
        "select 1 from search_entry where parent_id = any(%s)", [v1["scenario_id"], v2["scenario_id"]]
    )
    assert se_rows == []

    ben_calc = ok(
        s.post(
            f"/v1/spaces/{room}/scenarios",
            json={"created_by": world["ben"], "template_id": "rate-shock", "title": "Ben's Model"},
        ),
        201,
    )
    assert _get(s, ben_calc["scenario_id"], world["ben"])["can_remove"] is True
    assert _get(s, ben_calc["scenario_id"], world["ana"])["can_remove"] is True
    assert (
        ok(s.delete(f"/v1/scenarios/{ben_calc['scenario_id']}", params={"actor": world["ana"]}), 200)[
            "removed"
        ]
        is True
    )

    ifc_v1 = ok(
        s.post(
            f"/v1/spaces/{room}/scenarios",
            json={"created_by": world["ben"], "template_id": "rate-shock", "title": "IFC Series"},
        ),
        201,
    )
    ifc_v2 = ok(_save(s, ifc_v1["scenario_id"], world["ana"], defaults={"rate_shock": 75}), 201)
    cf.sql(
        "update artifact set label_ids = %s where artifact_id = %s",
        [world["lbl_secret"]],
        ifc_v2["scenario_id"],
    )
    ifc_rm = ok(s.delete(f"/v1/scenarios/{ifc_v1['scenario_id']}", params={"actor": world["ben"]}), 200)
    assert ifc_rm["versions_removed"] == 1
    assert s.get(f"/v1/scenarios/{ifc_v1['scenario_id']}", params={"viewer": world["ben"]}).status_code == 404
    assert s.get(f"/v1/scenarios/{ifc_v2['scenario_id']}", params={"viewer": world["ana"]}).status_code == 404

    m3_room = cf.space(world["ana"], [world["cy"], world["ben"]], name="M3 Creator Room")
    m3_v1 = ok(
        s.post(
            f"/v1/spaces/{m3_room}/scenarios",
            json={"created_by": world["cy"], "template_id": "rate-shock", "title": "Cy Original"},
        ),
        201,
    )
    m3_v2 = ok(_save(s, m3_v1["scenario_id"], world["ben"], defaults={"rate_shock": 50}), 201)
    ok(s.delete(f"/v1/spaces/{m3_room}/members/{world['ben']}", params={"removed_by": world["ana"]}), 200)
    _add_member(s, m3_room, world["ben"], world["ana"])
    ok(
        s.post(
            f"/v1/spaces/{m3_room}/promote",
            json={"actor": world["ana"], "kind": "artifact", "item_id": m3_v2["scenario_id"]},
        ),
        200,
    )
    assert _get(s, m3_v2["scenario_id"], world["ben"])["can_remove"] is False
    assert (
        s.delete(f"/v1/scenarios/{m3_v2['scenario_id']}", params={"actor": world["ben"]}).status_code == 403
    )
    assert _get(s, m3_v2["scenario_id"], world["cy"])["can_remove"] is True

    arch_room = cf.space(world["ana"], name="Archived Calc Room")
    arch_sc = ok(
        s.post(
            f"/v1/spaces/{arch_room}/scenarios",
            json={"created_by": world["ana"], "template_id": "rate-shock", "title": "Frozen Model"},
        ),
        201,
    )
    ok(s.post(f"/v1/spaces/{arch_room}/close", json={"actor": world["ana"]}), 200)
    assert _get(s, arch_sc["scenario_id"], world["ana"])["can_remove"] is False
    assert (
        s.delete(f"/v1/scenarios/{arch_sc['scenario_id']}", params={"actor": world["ana"]}).status_code == 409
    )
    import psycopg

    with pytest.raises(psycopg.DatabaseError, match="closed"):
        cf.sql("update artifact set deleted_at = now() where artifact_id = %s", arch_sc["scenario_id"])

    div_id = f"div_calc_rm_{cf.tag}"
    ok(
        s.post(
            "/v1/divisions",
            json={
                "actor": "system",
                "division_id": div_id,
                "display_name": "Calc Removal Div",
                "group_ids": [world["g_credit"]],
            },
        )
    )
    div_admin = cf.principal("divmod", "Div Mod", groups=[world["g_credit"]])
    cf.role(div_admin, "division_admin", div_id)
    div_space = cf.space(
        world["ana"],
        [world["ben"], div_admin],
        name="Calc Removal Div",
        kind="division",
        division_id=div_id,
        admission=[[world["g_credit"]]],
    )
    div_sc = ok(
        s.post(
            f"/v1/spaces/{div_space}/scenarios",
            json={"created_by": world["ana"], "template_id": "rate-shock", "title": "Div Model"},
        ),
        201,
    )
    assert _get(s, div_sc["scenario_id"], world["ben"])["can_remove"] is False
    assert _get(s, div_sc["scenario_id"], div_admin)["can_remove"] is True
    assert (
        s.delete(f"/v1/scenarios/{div_sc['scenario_id']}", params={"actor": world["ben"]}).status_code == 403
    )
    assert (
        ok(s.delete(f"/v1/scenarios/{div_sc['scenario_id']}", params={"actor": div_admin}), 200)["removed"]
        is True
    )


def test_promote_message_and_thread_with_removed_calculator_attachment(cf, world):
    """H3: Promoting a pre-join message or thread that had a removed calculator card succeeds,
    strips the stale card, leaves the calculator removed, and preserves its IFC labels."""
    s = cf.s
    room = cf.space(world["ana"], name="Promote Removed Calc Room")
    sc = ok(
        s.post(
            f"/v1/spaces/{room}/scenarios",
            json={
                "created_by": world["ana"],
                "template_id": "rate-shock",
                "title": "Pre-join Calc",
                "post_message": True,
            },
        ),
        201,
    )
    msgs = ok(s.get(f"/v1/spaces/{room}/messages", params={"viewer": world["ana"]}), 200)
    card_msg = next(
        m
        for m in msgs
        if any(
            a.get("artifact_id") == sc["scenario_id"]
            for a in ((m.get("body") or {}).get("attachments") or [])
        )
    )
    ok(s.delete(f"/v1/scenarios/{sc['scenario_id']}", params={"actor": world["ana"]}), 200)
    _add_member(s, room, world["ben"], world["ana"])

    res = ok(
        s.post(
            f"/v1/spaces/{room}/promote",
            json={"actor": world["ana"], "kind": "message", "item_id": card_msg["message_id"]},
        ),
        200,
    )
    assert res["promoted"] is True and sc["scenario_id"] not in res.get("promoted_ids", [])
    ben_msg = ok(
        s.get(f"/v1/spaces/{room}/messages/{card_msg['message_id']}", params={"viewer": world["ben"]}), 200
    )
    assert not (ben_msg.get("body") or {}).get("attachments")
    assert s.get(f"/v1/scenarios/{sc['scenario_id']}", params={"viewer": world["ben"]}).status_code == 404
    prom_tid = cf.task(room, world["ben"])["task_id"]
    prom_hist = ok(s.get(f"/v1/tasks/{prom_tid}/history"), 200)["turns"]
    assert not any("Pre-join Calc" in t.get("text", "") for t in prom_hist)

    room2 = cf.space(world["ana"], name="Promote Secret Removed Calc Room")
    sc2 = ok(
        s.post(
            f"/v1/spaces/{room2}/scenarios",
            json={
                "created_by": world["ana"],
                "template_id": "rate-shock",
                "title": "Secret Pre-join Calc",
                "post_message": True,
            },
        ),
        201,
    )
    msgs2 = ok(s.get(f"/v1/spaces/{room2}/messages", params={"viewer": world["ana"]}), 200)
    card_msg2 = next(
        m
        for m in msgs2
        if any(
            a.get("artifact_id") == sc2["scenario_id"]
            for a in ((m.get("body") or {}).get("attachments") or [])
        )
    )
    cf.sql(
        "update artifact set label_ids = %s where artifact_id = %s", [world["lbl_secret"]], sc2["scenario_id"]
    )
    ok(s.delete(f"/v1/scenarios/{sc2['scenario_id']}", params={"actor": world["ana"]}), 200)
    _add_member(s, room2, world["ben"], world["ana"])
    r_blocked = s.post(
        f"/v1/spaces/{room2}/promote",
        json={"actor": world["ana"], "kind": "message", "item_id": card_msg2["message_id"]},
    )
    assert r_blocked.status_code == 403


def test_concurrent_save_and_remove_never_resurrects_calculator(cf, world):
    """H1: Concurrent human saves or agent updates racing remove_scenario never leave a live version behind."""
    s = cf.s
    room = cf.space(world["ana"], [world["ben"]], name="Race Calc Room")
    ok(
        s.post(
            "/v1/agent-definitions",
            json={"role": "calc_race", "version": 1, "tools": ["scenarios.*"], "description": "race test"},
        )
    )

    race_series_ids: set[str] = set()
    for iteration in range(6):
        sc = ok(
            s.post(
                f"/v1/spaces/{room}/scenarios",
                json={
                    "created_by": world["ana"],
                    "template_id": "rate-shock",
                    "title": f"Race Calc {iteration}",
                },
            ),
            201,
        )
        sid = sc["series_id"]
        race_series_ids.add(sid)
        barrier = threading.Barrier(2)
        results: dict[str, int] = {}

        def do_save(
            sc_id: str = sc["scenario_id"],
            it: int = iteration,
            b: threading.Barrier = barrier,
            res: dict[str, int] = results,
        ):
            b.wait()
            r = _save(s, sc_id, world["ben"], defaults={"rate_shock": 100 + it})
            res["save"] = r.status_code

        def do_remove(
            sc_id: str = sc["scenario_id"], b: threading.Barrier = barrier, res: dict[str, int] = results
        ):
            b.wait()
            r = s.delete(f"/v1/scenarios/{sc_id}", params={"actor": world["ana"]})
            res["remove"] = r.status_code

        t1 = threading.Thread(target=do_save)
        t2 = threading.Thread(target=do_remove)
        t1.start()
        t2.start()
        t1.join(timeout=15)
        t2.join(timeout=15)

        assert results["remove"] == 200
        assert results["save"] in (201, 404)
        live = cf.sql("select artifact_id from artifact where series_id = %s and deleted_at is null", sid)
        assert live == [], f"iteration {iteration}: results={results}, live={live}"

    tid = cf.task(room, world["ana"], role="calc_race")["task_id"]
    for iteration in range(4):
        sc = ok(
            s.post(
                f"/v1/spaces/{room}/scenarios",
                json={
                    "created_by": world["ana"],
                    "template_id": "rate-shock",
                    "title": f"Agent Race Calc {iteration}",
                },
            ),
            201,
        )
        sid = sc["series_id"]
        race_series_ids.add(sid)
        barrier = threading.Barrier(2)
        results = {}

        def do_agent_update(
            sc_id: str = sc["scenario_id"],
            it: int = iteration,
            b: threading.Barrier = barrier,
            res: dict[str, int] = results,
        ):
            b.wait()
            r = s.post(
                f"/v1/tasks/{tid}/scenarios/{sc_id}/update",
                json={"title": f"Agent Race Updated {it}"},
            )
            res["update"] = r.status_code

        def do_remove_agent(
            sc_id: str = sc["scenario_id"], b: threading.Barrier = barrier, res: dict[str, int] = results
        ):
            b.wait()
            r = s.delete(f"/v1/scenarios/{sc_id}", params={"actor": world["ana"]})
            res["remove"] = r.status_code

        t1 = threading.Thread(target=do_agent_update)
        t2 = threading.Thread(target=do_remove_agent)
        t1.start()
        t2.start()
        t1.join(timeout=15)
        t2.join(timeout=15)

        assert results["remove"] == 200
        assert results["update"] in (201, 404)
        live = cf.sql("select artifact_id from artifact where series_id = %s and deleted_at is null", sid)
        assert live == [], f"agent iteration {iteration}: results={results}, live={live}"
    task_calcs = ok(s.get(f"/v1/tasks/{tid}/calculators"), 200)
    assert not any(c.get("series_id") in race_series_ids for c in task_calcs)
