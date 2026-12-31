from __future__ import annotations

import os

import psycopg
from psycopg.rows import dict_row

from tests.conftest import ok
from tests.database.folded_tables.helpers import refused


def test_a_closed_room_keeps_the_verification_setting_it_was_closed_with(w):
    room = w.f.space(w.ann, [w.bob], name=f"Deal {w.tag}")
    setting = f"/v1/spaces/{room}/verification-setting"
    assert ok(w.s.get(setting, params={"viewer": w.ann}))["mode"] == "off"
    assert w.s.put(setting, json={"principal_id": w.bob, "mode": "on"}).status_code == 403
    assert ok(w.s.put(setting, json={"principal_id": w.ann, "mode": "required"}))["mode"] == "required"
    row = w.one(
        "select verification_mode, verification_changed_by, verification_changed_at from space where space_id = %s",
        room,
    )
    assert (row["verification_mode"], row["verification_changed_by"]) == ("required", w.ann) and row[
        "verification_changed_at"
    ]
    said = w.f.message(room, w.ann, "Where we are")["message_id"]
    fork = ok(
        w.s.post(
            f"/v1/spaces/{room}/fork",
            json={"actor": w.ann, "up_to_message_id": said, "name": f"Copy {w.tag}"},
        )
    )["space_id"]
    assert (
        ok(w.s.get(f"/v1/spaces/{fork}/verification-setting", params={"viewer": w.ann}))["mode"] == "required"
    )
    ok(w.s.post(f"/v1/spaces/{room}/close", json={"actor": w.ann}))
    refused = w.s.put(setting, json={"principal_id": w.ann, "mode": "off"})
    assert refused.status_code == 409 and "closed" in refused.json()["detail"]
    assert ok(w.s.put(setting, json={"principal_id": w.ann, "mode": "required"}))["mode"] == "required"
    ok(w.s.post(f"/v1/spaces/{room}/reopen", json={"actor": w.ann}))
    assert ok(w.s.put(setting, json={"principal_id": w.ann, "mode": "on"}))["mode"] == "on"
    last = w.one(
        "select record from audit_event where stream = 'space' and record_id = %s order by seq desc limit 1",
        room,
    )["record"]
    assert (last["verification_mode"], last["verification_changed_by"]) == ("on", w.ann)


def test_events_waiting_on_a_trigger_are_its_own_and_not_shown(w):
    from session_svc.automation.event_bus import launching

    wf = ok(
        w.s.post(
            "/v1/workflows",
            json={
                "actor": w.ann,
                "name": f"Watch {w.tag}",
                "instructions": "Summarise what came in.",
                "scope": "user",
                "triggers": [{"kind": "event", "event_pattern": "deal.*", "debounce_seconds": 60}],
            },
        )
    )
    trigger = wf["triggers"][0]["trigger_id"]
    assert not [k for k in wf["triggers"][0] if k.startswith("batch_")]

    def batch() -> dict:
        return w.one("select * from workflow_trigger where trigger_id = %s", trigger)

    with w.f.tx() as conn:
        launching._enqueue_batch(conn, trigger, ["bev_b", "bev_a"], 1, False, 60)
    first = batch()
    assert (
        first["batch_event_ids"],
        first["batch_max_chain_depth"],
        first["batch_untrusted"],
        first["batch_attempts"],
    ) == (["bev_b", "bev_a"], 1, False, 0)
    with w.f.tx() as conn:
        launching._enqueue_batch(conn, trigger, ["bev_c", "bev_a"], 3, True, 600, attempts=2)
    more = batch()
    assert (
        more["batch_event_ids"],
        more["batch_max_chain_depth"],
        more["batch_untrusted"],
        more["batch_attempts"],
    ) == (["bev_a", "bev_b", "bev_c"], 3, True, 2)
    assert more["batch_due_at"] == first["batch_due_at"], "a batch that waits keeps its time"
    shown = next(
        x
        for x in ok(w.s.get("/v1/workflows", params={"viewer": w.ann}))
        if x["workflow_id"] == wf["workflow_id"]
    )
    assert not [k for k in shown["triggers"][0] if k.startswith("batch_")]
    ok(w.s.patch(f"/v1/workflows/{wf['workflow_id']}", json={"actor": w.ann, "enabled": False}))
    gone = batch()
    assert (
        gone["batch_event_ids"],
        gone["batch_due_at"],
        gone["batch_attempts"],
        gone["batch_untrusted"],
    ) == ([], None, 0, False)
    ok(w.s.delete(f"/v1/workflows/{wf['workflow_id']}", params={"actor": w.ann}))


def test_keeping_period_caps_and_policy_are_platform_settings_with_their_own_doors(w):
    comp = w.f.principal("comp", "Comp", groups=[w.group])
    w.f.role(comp, "compliance_admin")
    div = f"d{w.tag}"
    ok(
        w.s.post(
            "/v1/divisions",
            json={"actor": "system", "division_id": div, "display_name": "Desk", "group_ids": [w.group]},
        )
    )
    hidden = ("room_keep_days", "feature_private_room_policy", "firm_monthly_spend_cap_usd")
    start = w.version()
    try:
        assert w.s.put("/v1/closed-rooms/keeping", json={"actor": w.ann, "keep_days": 30}).status_code == 403
        ok(w.s.put("/v1/closed-rooms/keeping", json={"actor": comp, "keep_days": 400}))
        ok(w.s.put("/v1/closed-rooms/keeping", json={"actor": comp, "keep_days": 400}))
        assert (
            w.version() == start + 1
            and ok(w.s.get("/v1/closed-rooms", params={"viewer": comp}))["keep_days"] == 400
        )
        last = w.one(
            "select changed_by, reason, room_keep_days from platform_config order by version desc limit 1"
        )
        assert (last["changed_by"], last["room_keep_days"]) == (comp, 400) and "closed rooms" in last[
            "reason"
        ]

        assert (
            w.s.put(
                "/v1/features/settings", json={"actor": w.ann, "private_room_policy": "intersection"}
            ).status_code
            == 403
        )
        saved = ok(
            w.s.put("/v1/features/settings", json={"actor": w.boss, "private_room_policy": "intersection"})
        )
        assert (saved["only_row"], saved["private_room_policy"], saved["updated_by"]) == (
            True,
            "intersection",
            w.boss,
        ) and saved["updated_at"]
        ok(w.s.put("/v1/closed-rooms/keeping", json={"actor": comp, "keep_days": 500}))
        catalog = ok(w.s.get("/v1/features/catalog", params={"viewer": w.boss}))["settings"]
        assert (catalog["private_room_policy"], catalog["updated_by"]) == ("intersection", w.boss)
        assert (
            ok(w.s.get("/v1/features/effective", params={"principal_id": w.ann}))["private_room_policy"]
            == "intersection"
        )

        ok(w.s.put("/v1/spend/caps", json={"actor": w.boss, "scope_id": "*", "monthly_usd": 1000}))
        ok(w.s.put("/v1/spend/caps", json={"actor": w.boss, "scope_id": div, "monthly_usd": 250.5}))
        assert (
            w.s.put(
                "/v1/spend/caps", json={"actor": w.boss, "scope_id": "nowhere", "monthly_usd": 1}
            ).status_code
            == 404
        )
        caps = ok(w.s.get("/v1/spend", params={"viewer": w.boss}))["caps"]
        assert (caps["*"], caps[div]) == (1000, 250.5)
        assert (
            w.one(
                "select record from audit_event where stream = 'division' and record_id = %s order by seq desc limit 1",
                div,
            )["record"]["_actor"]
            == w.boss
        )
        listed = next(d for d in ok(w.s.get("/v1/divisions")) if d["division_id"] == div)
        assert "monthly_spend_cap_usd" not in listed
        for seen in (ok(w.s.get("/v1/config/platform")), *ok(w.s.get("/v1/config/platform/history"))):
            assert not set(hidden) & set(seen)
        ok(
            w.s.post(
                "/v1/divisions",
                json={
                    "actor": "system",
                    "division_id": div,
                    "display_name": "Desk 2",
                    "group_ids": [w.group],
                },
            )
        )
        ok(w.s.patch(f"/v1/divisions/{div}", json={"actor": w.boss, "display_name": "Desk 3"}))
        turns = ok(w.s.get("/v1/config/platform"))["max_subagent_turns"]
        ok(
            w.s.post(
                "/v1/config/platform", json={"actor": w.boss, "reason": "test", "max_subagent_turns": turns}
            )
        )
        kept = w.one(
            "select room_keep_days, feature_private_room_policy, firm_monthly_spend_cap_usd::float8 as cap from platform_config order by version desc limit 1"
        )
        assert (kept["room_keep_days"], kept["feature_private_room_policy"], kept["cap"]) == (
            500,
            "intersection",
            1000,
        )
        assert ok(w.s.get("/v1/spend", params={"viewer": w.boss}))["caps"] == {"*": 1000, div: 250.5} | {
            k: v for k, v in caps.items() if k not in ("*", div)
        }
    finally:
        for scope in ("*", div):
            ok(w.s.put("/v1/spend/caps", json={"actor": w.boss, "scope_id": scope, "monthly_usd": None}))
        ok(w.s.put("/v1/features/settings", json={"actor": w.boss, "private_room_policy": "acting_user"}))
        ok(w.s.put("/v1/closed-rooms/keeping", json={"actor": comp, "keep_days": None}))
    assert "*" not in ok(w.s.get("/v1/spend", params={"viewer": w.boss}))["caps"]
    assert ok(w.s.get("/v1/closed-rooms", params={"viewer": comp}))["keep_days"] is None


def test_what_was_seen_counts_as_new_again_once_it_has_run_out(w):
    from session_svc.spaces.membership.task_context import first_time

    scope, key = f"chat:{w.tag}", "Ev1"
    with w.f.tx() as conn:
        assert first_time(conn, scope, key, keep_seconds=600) and not first_time(
            conn, scope, key, keep_seconds=600
        )
        assert first_time(conn, f"bridge:{w.tag}", key, keep_seconds=600), "another scope is another memory"
        conn.execute(
            "update replay_guard set expires_at = now() - interval '1 second' where scope = %s", (scope,)
        )
        assert first_time(conn, scope, key, keep_seconds=600) and not first_time(
            conn, scope, key, keep_seconds=600
        )
        conn.execute(
            "update replay_guard set expires_at = now() - interval '1 second' where scope = %s", (scope,)
        )
    w.job("notification-prune")
    assert not w.sql("select 1 from replay_guard where scope = %s", scope)
    assert w.sql("select 1 from replay_guard where scope = %s", f"bridge:{w.tag}")
    w.sql("delete from replay_guard where scope = %s", f"bridge:{w.tag}")


def test_a_sign_in_that_comes_back_finds_its_source_still_usable_or_fails(w):
    ms = {
        "actor": w.boss,
        "kind": "microsoft",
        "name": f"Files {w.tag}",
        "tenant_id": "firm.example",
        "client_id": "00000000-1111-2222-3333-444444444444",
        "client_secret": "app-secret",
    }
    fs = ok(w.s.post("/v1/admin/file-sources", json=ms))["source_id"]
    claim = "/v1/file-sources/claim-pending"

    def start(state: str) -> None:
        ok(
            w.s.post(
                f"/v1/file-sources/{fs}/pending", json={"viewer": w.ann, "state": state, "verifier": "v" * 43}
            )
        )

    one, two, three = (f"{n}{w.tag}".ljust(40, "s") for n in ("a", "b", "c"))
    start(one)
    assert w.s.post(claim, json={"viewer": w.bob, "state": one}).status_code == 400
    assert ok(w.s.post(claim, json={"viewer": w.ann, "state": one})) == {
        "source_id": fs,
        "verifier": "v" * 43,
    }
    assert w.s.post(claim, json={"viewer": w.ann, "state": one}).status_code == 400
    start(two)
    w.sql(
        "update ephemeral_token set expires_at = now() - interval '1 second' where kind = 'file_source_pkce' and token_key = %s",
        two,
    )
    assert w.s.post(claim, json={"viewer": w.ann, "state": two}).status_code == 400
    start(three)
    ok(w.s.put(f"/v1/admin/file-sources/{fs}", json={**ms, "client_secret": None, "enabled": False}))
    assert w.s.post(claim, json={"viewer": w.ann, "state": three}).status_code == 404
    ok(w.s.put(f"/v1/admin/file-sources/{fs}", json={**ms, "client_secret": None, "enabled": True}))
    assert ok(w.s.post(claim, json={"viewer": w.ann, "state": three}))["source_id"] == fs
    start(three)
    ok(w.s.delete(f"/v1/admin/file-sources/{fs}", params={"actor": w.boss}))
    assert w.s.post(claim, json={"viewer": w.ann, "state": three}).status_code == 404
    assert not w.one(
        "select 1 from pg_trigger where tgrelid = 'ephemeral_token'::regclass and not tgisinternal"
    )
    with psycopg.connect(os.environ["CONCLAVE_APP_DB_URL"], row_factory=dict_row) as conn:
        assert not conn.execute(
            "select 1 from audit_event where record::text like %s limit 1", (f"%{three}%",)
        ).fetchone()
