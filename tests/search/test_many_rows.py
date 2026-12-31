from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta

from tests.conftest import ok


def test_older_scenarios_grids_and_monitors_are_found_behind_many_newer_rows(w):
    room = w.make_room("Deep History", "ivy", "joe")
    old_at, newer_base = datetime(2025, 1, 1, 9, 0, tzinfo=UTC), datetime(2026, 6, 1, 9, 0, tzinfo=UTC)

    old_sc, old_grd, old_mon = f"art_sc_old_{w.tag}", f"grd_old_{w.tag}", f"mon_old_{w.tag}"
    old_sc_lbl, many_v_series = f"art_sc_sec_{w.tag}", f"art_sc_many_{w.tag}"
    ivy = w.id("ivy")

    sc_sql = """insert into artifact
                  (artifact_id, space_id, epoch, label_ids, uri, kind, name, title, series_id, version,
                   uploaded_by, render_mode, inline_content, meta, created_at)
                values (%s, %s, 1, %s, %s, 'scenario', %s, %s, %s, %s, %s, 'scenario', '{}', %s, %s)"""
    sc_rows = [
        (
            old_sc,
            room,
            [],
            "inline://old",
            "antimony.scenario.json",
            "Antimony Rate Shock",
            old_sc,
            1,
            ivy,
            '{"description": "Senior facility test"}',
            old_at,
        ),
        (
            old_sc_lbl,
            room,
            [w.label],
            "inline://sec",
            "antimony-sec.scenario.json",
            "Antimony Secret Model",
            old_sc_lbl,
            1,
            ivy,
            "{}",
            old_at + timedelta(seconds=1),
        ),
        *[
            (
                many_v_series if v == 1 else f"{many_v_series}_v{v}",
                room,
                [],
                "inline://mv",
                "antimony-v.scenario.json",
                "Antimony Many Versions",
                many_v_series,
                v,
                ivy,
                "{}",
                newer_base + timedelta(minutes=v),
            )
            for v in range(1, 31)
        ],
        *[
            (
                f"art_sc_noise_{w.tag}_{i:03d}",
                room,
                [],
                "inline://n",
                "other.scenario.json",
                f"Noise Calculator {i}",
                f"art_sc_noise_{w.tag}_{i:03d}",
                1,
                ivy,
                "{}",
                newer_base + timedelta(hours=2, minutes=i),
            )
            for i in range(130)
        ],
    ]
    grid_rows = [
        (old_grd, room, "Legacy Data Room", ivy, old_at),
        *[
            (f"grd_n_{w.tag}_{i:03d}", room, f"Noise Grid {i}", ivy, newer_base + timedelta(minutes=i))
            for i in range(130)
        ],
    ]
    mon_rows = [
        (
            old_mon,
            room,
            "Old Watchlist",
            ivy,
            ivy,
            json.dumps([{"id": "s1", "name": "Antimony Corp"}]),
            json.dumps([{"id": "f1", "name": "Leverage"}]),
            old_at,
        ),
        *[
            (
                f"mon_n_{w.tag}_{i:03d}",
                room,
                f"Noise Monitor {i}",
                ivy,
                ivy,
                '[{"id":"s1","name":"Other"}]',
                "[]",
                newer_base + timedelta(minutes=i),
            )
            for i in range(130)
        ],
    ]
    with w.tx() as conn, conn.cursor() as cur:
        cur.executemany(sc_sql, sc_rows)
        conn.execute(
            "insert into space_file_chunk (chunk_id, artifact_id, space_id, epoch, page, ord, heading, text) values (%s, %s, %s, 1, null, 0, 'Inputs', 'covenant headroom stress')",
            (f"{old_sc}#0", old_sc, room),
        )
        cur.executemany(
            "insert into grid (grid_id, space_id, epoch, label_ids, title, created_by, created_at) values (%s, %s, 1, '{}', %s, %s, %s)",
            grid_rows,
        )
        conn.execute(
            """insert into grid_column
                 (column_id, grid_id, space_id, epoch, label_ids, position, title, question, answer_type, created_by)
               values (%s, %s, %s, 1, '{}', 0, 'Antimony cap', 'What is the antimony cap?', 'text', %s),
                      (%s, %s, %s, 1, %s, 1, 'Secret col', 'Bismuth restricted term', 'text', %s)""",
            (f"col_a_{w.tag}", old_grd, room, ivy, f"col_s_{w.tag}", old_grd, room, [w.label], ivy),
        )
        cur.executemany(
            """insert into monitor
                 (monitor_id, space_id, epoch, label_ids, name, created_by, run_as, subjects, figures, conditions, created_at)
               values (%s, %s, 1, '{}', %s, %s, %s, %s, %s, '[]', %s)""",
            mon_rows,
        )

    for sort in ("best", "newest"):
        sc_ids = w.ids("antimony", "ivy", kind="scenario", sort=sort, limit=6)
        assert old_sc in sc_ids and f"{many_v_series}_v30" in sc_ids and old_sc_lbl in sc_ids, (sort, sc_ids)
        assert w.ids("antimony headroom", "ivy", kind="scenario", sort=sort, limit=6) == [old_sc]
        joe_sc = w.ids("antimony", "joe", kind="scenario", sort=sort, limit=6)
        assert old_sc in joe_sc and old_sc_lbl not in joe_sc

        assert w.ids("antimony", "ivy", kind="grid", sort=sort, limit=6) == [old_grd]
        assert w.ids("bismuth", "ivy", kind="grid", sort=sort, limit=6) == [old_grd]
        assert w.ids("bismuth", "joe", kind="grid", sort=sort, limit=6) == []

        assert w.ids("antimony", "ivy", kind="monitor", sort=sort, limit=6) == [old_mon]
        assert w.ids("antimony leverage", "ivy", kind="monitor", sort=sort, limit=6) == [old_mon]


def test_an_answer_deep_in_a_grid_and_a_colleague_far_down_the_alphabet_are_found(w):
    room = w.make_room("Wide Room", "ivy", "joe")
    gid, tag, ivy = f"grd_deep_{w.tag}", w.tag, w.id("ivy")
    file = w.upload("lease.pdf", ["Nothing"], room=room)
    with w.tx() as conn, conn.cursor() as cur:
        conn.execute(
            "insert into grid (grid_id, space_id, epoch, label_ids, title, created_by) values (%s, %s, 1, '{}', 'Leases', %s)",
            (gid, room, ivy),
        )
        conn.execute(
            "insert into grid_column (column_id, grid_id, space_id, epoch, label_ids, position, title, question, answer_type, created_by) values (%s, %s, %s, 1, '{}', 0, 'Landlord', 'Who is the landlord?', 'text', %s)",
            (f"col_{tag}", gid, room, ivy),
        )
        n = 200
        cur.executemany(
            "insert into artifact (artifact_id, space_id, epoch, label_ids, uri, kind, name, title, series_id, version, uploaded_by, created_at) select %s, space_id, epoch, label_ids, uri, kind, name, title, %s, 1, uploaded_by, created_at from artifact where artifact_id = %s",
            [(f"art_deep_{tag}_{i}", f"art_deep_{tag}_{i}", file) for i in range(n)],
        )
        cur.executemany(
            "insert into grid_row (row_id, grid_id, space_id, epoch, label_ids, artifact_id, position, added_by) values (%s, %s, %s, 1, '{}', %s, %s, %s)",
            [(f"row_{tag}_{i}", gid, room, f"art_deep_{tag}_{i}", i, ivy) for i in range(n)],
        )
        cur.executemany(
            "insert into grid_answer (answer_id, grid_id, row_id, column_id, space_id, epoch, label_ids, attempt, kind, display, created_by) values (%s, %s, %s, %s, %s, 1, %s, 1, 'agent', %s, 'agent:lead')",
            [
                (
                    f"ans_{tag}_{i}",
                    gid,
                    f"row_{tag}_{i}",
                    f"col_{tag}",
                    room,
                    [w.label] if i == 180 else [],
                    "Tellurium Estates" if i == 150 else "Rhodium Holdings" if i == 180 else f"Landlord {i}",
                )
                for i in range(n)
            ],
        )
        cur.executemany(
            "insert into grid_cell (row_id, column_id, grid_id, space_id, epoch, state, answer_id) values (%s, %s, %s, %s, 1, 'answered', %s)",
            [(f"row_{tag}_{i}", f"col_{tag}", gid, room, f"ans_{tag}_{i}") for i in range(n)],
        )
        crowd = [(f"crowd_{tag}_{i:04d}", f"Aaron Crowd {i:04d}") for i in range(2100)] + [
            (f"zz_{tag}", "Zenobia Zwicky")
        ]
        cur.executemany(
            "insert into principal (principal_id, display_name, barrier) values (%s, %s, 'public')", crowd
        )
        cur.executemany(
            "insert into space_member (space_id, principal_id, joined_epoch) values (%s, %s, 1)",
            [(room, p) for p, _ in crowd],
        )
    (hit,) = w.hits("tellurium", kind="grid")
    assert hit["id"] == gid and "Tellurium Estates" in hit["snippet"]
    assert w.ids("landlord -tellurium", kind="grid") == []
    assert w.ids("rhodium", kind="grid") == [gid] and w.ids("rhodium", "joe", kind="grid") == []

    assert w.ids("zenobia", kind="person") == [f"zz_{tag}"]
    for typed in ("zwi", "Zenobia", f"zz_{tag}", "zenobia  zw"):
        found = w.search(f'from:"{typed}"')
        assert not found["problems"], (typed, found["problems"])
    assert w.ids("100% zwicky", kind="person") == []


def test_hidden_prompts_and_answers_sent_to_a_channel_stay_hidden(w):
    """The task list and the channel log say that something happened, not what it said, to people who can't read it."""
    task, binding, ivy = f"tsk_h_{w.tag}", f"chb_{w.tag}", w.id("ivy")
    answer = w.say("Zirconium price is 41", kind="agent", labels=[w.label])
    open_answer = w.say("Lunch is at noon", kind="agent")
    ok(w.s.post("/v1/agent-definitions", json={"role": "sr_lead", "version": 1, "tools": []}))
    with w.tx() as conn:
        conn.execute(
            "insert into task (task_id, root_task_id, space_id, epoch, requested_by, agent_role, agent_version, status, purpose, scope) values (%s, %s, %s, 1, %s, 'sr_lead', 1, 'done', 'chat', '{}')",
            (task, task, w.room, ivy),
        )
        conn.execute(
            "insert into message (message_id, space_id, epoch, author, kind, body, label_ids, task_id) values (%s, %s, 1, %s, 'task', '{\"prompt\": \"zirconium?\"}', %s, %s)",
            (f"msg_h_{w.tag}", w.room, ivy, [w.label], task),
        )
        conn.execute(
            "insert into channel_binding (binding_id, space_id, provider, external_channel_id, external_channel_name, signing_secret, created_by) values (%s, %s, 'teams', %s, 'deal', 'x', %s)",
            (binding, w.room, f"C{w.tag}", ivy),
        )
        for mid, text in ((answer, "Zirconium price is 41"), (open_answer, "Lunch is at noon")):
            conn.execute(
                "insert into channel_delivery (delivery_id, binding_id, space_id, epoch, provider, kind, reference_id, card_payload) values (%s, %s, %s, 1, 'teams', 'agent_answer', %s, %s)",
                (f"cbd_{mid}", binding, w.room, mid, json.dumps({"text": text})),
            )

    def prompt(who: str):
        rows = ok(w.s.get(f"/v1/spaces/{w.room}/tasks", params={"viewer": w.id(who)}))
        detail = ok(w.s.get(f"/v1/tasks/{task}/details", params={"viewer": w.id(who)}))
        return next(r["prompt"] for r in rows if r["task_id"] == task), detail["prompt"]

    def sent(who: str) -> dict:
        rows = ok(w.s.get(f"/v1/channel-bindings/{binding}/deliveries", params={"viewer": w.id(who)}))
        return {r["reference_id"]: r["card_payload"].get("text") for r in rows}

    assert prompt("ivy") == ("zirconium?", "zirconium?") and prompt("joe") == (None, None)
    assert sent("ivy") == {answer: "Zirconium price is 41", open_answer: "Lunch is at noon"}
    assert sent("joe") == {answer: None, open_answer: "Lunch is at noon"}
