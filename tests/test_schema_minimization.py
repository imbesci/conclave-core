"""What the folded tables still guarantee (migrations 0051 to 0060), through the API wherever there is one.

``test_schema_upgrade`` checks that existing rows arrive. This checks that the rules they lived under still hold.
"""

from __future__ import annotations

import os
from datetime import UTC, datetime, timedelta

import psycopg
import pytest
from conftest import CoreFactory, ok
from psycopg.rows import dict_row


class World:
    def __init__(self, apps) -> None:
        self.f = CoreFactory(apps)
        self.s, self.sql, self.tag = self.f.s, self.f.sql, self.f.tag
        self.group = self.f.group("open")
        self.boss, self.ann, self.bob = (self.f.principal(n, n.title(), groups=[self.group]) for n in ("boss", "ann", "bob"))
        self.f.role(self.boss, "super_admin")

    def one(self, query: str, *args):
        rows = self.sql(query, *args)
        return rows[0] if rows else None

    def job(self, name: str):
        from session_svc.app import db
        from session_svc.jobs import run_job

        return run_job(db, name)

    def version(self) -> int:
        return self.one("select max(version) as v from platform_config")["v"]


@pytest.fixture
def w(apps) -> World:
    return World(apps)


# ------------------------------------------------------------------ secrets (0052)
def test_a_secret_goes_with_what_it_belongs_to_and_is_never_inherited(w):
    def kept(kind: str, **owner) -> int:
        where = " and ".join(f"{k} = %s" for k in owner)
        return w.one(f"select count(*)::int as n from encrypted_secret where scope_kind = %s and {where}", kind, *owner.values())["n"]

    # A connector's bearer token, and a person's own sign-in to another.
    api, mail = f"api_{w.tag}", f"mail_{w.tag}"
    base = {"actor": w.boss, "display_name": "Fees", "url": "https://fees.example.com/mcp"}
    ok(w.s.post("/v1/connectors", json={**base, "server_id": api, "auth_type": "bearer_secret"}))
    ok(w.s.post("/v1/connectors", json={**base, "server_id": mail, "auth_type": "user_oauth", "url": "https://mail.example.com/mcp"}))
    put = ok(w.s.put(f"/v1/connectors/{api}/secret", json={"actor": w.boss, "token": "bearer-token-0123456789abcd"}))
    assert (put["server_id"], put["has_secret"], put["secret_hint"]) == (api, True, "…abcd")
    mine = ok(w.s.put(f"/v1/connectors/{mail}/user-secret", json={"actor": w.ann, "token": "ann-oauth-token-0123456789"}))
    assert (mine["server_id"], mine["connected"]) == (mail, True)
    assert kept("connector", connector_id=api) == 1 and kept("connector_user", connector_id=mail, principal_id=w.ann) == 1
    listed = {c["server_id"]: c for c in ok(w.s.get("/v1/connectors"))}
    assert listed[api]["has_secret"] and listed[api]["secret_hint"] == "…abcd" and not listed[mail]["has_secret"]
    for sid in (api, mail):
        ok(w.s.delete(f"/v1/connectors/{sid}", params={"actor": w.boss}))
    assert kept("connector", connector_id=api) == 0 and kept("connector_user", connector_id=mail) == 0
    # Made again under the same name, it starts with no secret.
    again = ok(w.s.post("/v1/connectors", json={**base, "server_id": api, "auth_type": "bearer_secret"}))
    assert not again["has_secret"]
    ok(w.s.delete(f"/v1/connectors/{api}", params={"actor": w.boss}))

    # A file source: the app's secret, and each person's sign-in.
    ms = {
        "actor": w.boss, "kind": "microsoft", "name": f"M365 {w.tag}", "tenant_id": "firm.example",
        "client_id": "00000000-1111-2222-3333-444444444444", "client_secret": "app-secret",
    }  # fmt: skip
    fs = ok(w.s.post("/v1/admin/file-sources", json=ms))["source_id"]
    ok(w.s.put(f"/v1/file-sources/{fs}/sign-in", json={"viewer": w.ann, "token": '{"refresh_token":"ann"}', "account": "ann@firm"}))
    ok(w.s.put(f"/v1/file-sources/{fs}/sign-in", json={"viewer": w.ann, "token": '{"refresh_token":"ann-2"}'}))  # keeps the account
    row = next(x for x in ok(w.s.get("/v1/admin/file-sources", params={"viewer": w.boss})) if x["source_id"] == fs)
    assert row["has_secret"] and row["people"] == 1 and "ciphertext" not in row
    seen = next(x for x in ok(w.s.get("/v1/file-sources", params={"viewer": w.ann})) if x["source_id"] == fs)
    assert (seen["connected"], seen["account"]) == (True, "ann@firm")
    access = ok(w.s.get(f"/v1/file-sources/{fs}/access", params={"viewer": w.ann}))
    assert (access["client_secret"], access["token"]) == ("app-secret", '{"refresh_token":"ann-2"}')
    assert ok(w.s.get(f"/v1/file-sources/{fs}/access", params={"viewer": w.bob}))["token"] is None
    ok(w.s.put(f"/v1/admin/file-sources/{fs}", json={**ms, "client_secret": None, "name": f"Renamed {w.tag}"}))  # keeps the secret
    assert ok(w.s.get(f"/v1/file-sources/{fs}/access", params={"viewer": w.ann}))["client_secret"] == "app-secret"
    ok(w.s.delete(f"/v1/admin/file-sources/{fs}", params={"actor": w.boss}))
    assert kept("file_source", file_source_id=fs) == 0 and kept("file_source_user", file_source_id=fs) == 0

    # Nothing but the six kinds, each named by its own columns.
    with pytest.raises(psycopg.errors.CheckViolation):
        w.sql("insert into encrypted_secret (secret_id, scope_kind, provider, principal_id, ciphertext, nonce) values ('x', 'provider', 'openrouter', %s, '', '')", w.ann)
    assert not w.one("select 1 from pg_trigger where tgrelid = 'encrypted_secret'::regclass and not tgisinternal"), "no audit trigger"


# ------------------------------------------------------------------ roles (0053)
def test_every_role_is_given_in_one_table_and_compliance_is_a_role(w):
    def is_compliance(who: str) -> bool:
        return ok(w.s.get(f"/v1/principals/{who}"))["is_compliance"]

    role = ok(w.s.post("/v1/access/roles", json={"actor": w.boss, "name": f"Cap keeper {w.tag}", "permissions": ["spend.view"]}))["role_id"]
    ok(w.s.post(f"/v1/access/roles/{role}/members", json={"actor": w.boss, "principal_id": w.ann}))
    assert w.one("select granted_by from principal_role where principal_id = %s and role = %s", w.ann, role)["granted_by"] == w.boss
    # The firm's own role gives its permissions, and is no built-in role where those are listed.
    person = ok(w.s.get(f"/v1/principals/{w.ann}"))
    assert person["roles"] == [] and any(p["permission"] == "spend.view" for p in person["permissions"])
    assert ok(w.s.get(f"/v1/roles/{w.ann}")) == []
    members = next(r for r in ok(w.s.get("/v1/access/roles", params={"viewer": w.boss}))["roles"] if r["role_id"] == role)["members"]
    assert [m["principal_id"] for m in members] == [w.ann]

    # `is_compliance` is the compliance_admin role, whichever way it is given or taken.
    assert not is_compliance(w.ann)
    w.f.role(w.ann, "compliance_admin")
    assert is_compliance(w.ann) and ok(w.s.get(f"/v1/roles/{w.ann}")) == [{"role": "compliance_admin", "scope_id": "*"}]
    ok(w.s.post("/v1/principals", json={"principal_id": w.ann, "display_name": "Ann", "groups": [w.group], "is_compliance": False}))
    assert not is_compliance(w.ann) and ok(w.s.get(f"/v1/roles/{w.ann}")) == []
    ok(w.s.post("/v1/principals", json={"principal_id": w.ann, "display_name": "Ann", "groups": [w.group], "is_compliance": True}))
    assert is_compliance(w.ann)
    assert w.one("select 1 from principal_permission where principal_id = %s and permission = 'audit.view'", w.ann)
    ok(w.s.request("DELETE", "/v1/roles", json={"principal_id": w.ann, "role": "compliance_admin", "revoked_by": "system"}))
    assert not is_compliance(w.ann)

    # Deleting a role takes it from everyone, and a service account can hold none.
    ok(w.s.delete(f"/v1/access/roles/{role}", params={"actor": w.boss}))
    assert not w.one("select 1 from principal_role where role = %s", role)
    svc = f"svc:space:{w.tag}"
    w.sql("insert into principal (principal_id, display_name, can_act, is_service) values (%s, 'Scheduler', false, true)", svc)
    with pytest.raises(psycopg.errors.RaiseException, match="cannot hold groups or roles"):
        w.sql("insert into principal_role (principal_id, role, scope_id) values (%s, 'division_admin', '*')", svc)


# ------------------------------------------------------------------ preferences and the morning brief (0054)
def test_briefs_start_one_person_at_a_time_and_cover_everything_since_the_one_before(w, monkeypatch):
    from session_svc import brief

    woken: list[str] = []
    monkeypatch.setattr(brief, "wake_job", woken.append)
    people = [w.ann, w.bob]
    for who in people:
        ok(w.s.put("/v1/notification-settings", json={
            "principal_id": who, "brief_enabled": True, "brief_days": [1, 2, 3, 4, 5, 6, 7], "time_zone": "UTC", "brief_when_empty": "short",
        }))  # fmt: skip
    # How the app looks is the same row, and saving one half never touches the other.
    ok(w.s.patch(f"/v1/principals/{w.ann}/preferences", json={"theme": "dark"}))
    ok(w.s.put("/v1/notification-settings", json={"principal_id": w.ann, "quiet_enabled": True}))
    assert ok(w.s.get(f"/v1/principals/{w.ann}/preferences"))["theme"] == "dark"
    ok(w.s.patch(f"/v1/principals/{w.ann}/preferences", json={"density": "compact"}))
    settings = ok(w.s.get("/v1/notification-settings", params={"principal_id": w.ann}))
    assert settings["quiet_enabled"] and settings["brief_enabled"] and settings["time_zone"] == "UTC"

    def due() -> int:
        return w.one("select count(*)::int as n from user_preference where brief_enabled and next_brief_at <= now()")["n"]

    while due():  # whatever other tests left waiting
        w.job("morning-brief")
    w.sql("update user_preference set next_brief_at = now() - interval '1 minute' where principal_id = any(%s)", people)
    woken.clear()
    assert w.job("morning-brief") == 1 and due() == 1 and woken == ["morning-brief"], "one, and straight on to the next"
    assert w.job("morning-brief") == 1 and due() == 0 and woken == ["morning-brief"]
    assert w.job("morning-brief") == 0
    for who in people:
        sent = w.sql("select kind from notification where principal_id = %s and kind = 'brief'", who)
        assert len(sent) == 1
    # The same date again (a clock change, a moved time, a second replica): nothing.
    w.sql("update user_preference set next_brief_at = now() - interval '1 minute' where principal_id = %s", w.ann)
    assert w.job("morning-brief") == 0 and len(w.sql("select 1 from notification where principal_id = %s and kind = 'brief'", w.ann)) == 1

    # A brief covers what happened since the one before it. Today's own was started moments ago and doesn't count,
    # neither when it is first written nor minutes later when it is written again to be sent.
    now = datetime.now(UTC)
    with w.f.tx() as conn:
        def since(last: timedelta, prev: timedelta | None) -> datetime:
            conn.execute(
                "update user_preference set brief_last_sent_at = %s, brief_prev_sent_at = %s where principal_id = %s",
                (now - last, now - prev if prev else None, w.ann),
            )
            return brief.build_brief(conn, w.ann, now=now)["since"]

        assert since(timedelta(minutes=5), timedelta(days=3)) == now - timedelta(days=3), "Monday's covers the weekend"
        assert since(timedelta(hours=20), timedelta(days=3)) == now - timedelta(hours=20)
        assert since(timedelta(minutes=5), timedelta(days=9)) == now - timedelta(days=1), "none lately: a day"
        assert since(timedelta(minutes=5), None) == now - timedelta(days=1)
        conn.rollback()
    for who in people:
        ok(w.s.put("/v1/notification-settings", json={"principal_id": who, "brief_enabled": False}))


def test_a_briefs_deliveries_hang_on_its_notification(w, monkeypatch):
    from session_svc import notify_delivery
    from session_svc.notify import notify_one

    usable = {ch: {"usable": ch == "email", "enabled": True, "allow_body": False} for ch in ("push", "email", "slack", "teams")}
    monkeypatch.setattr(notify_delivery, "firm_channels", lambda conn: usable)
    monkeypatch.setattr(notify_delivery, "reachable", lambda conn, pid: {"push": False, "email": True, "slack": False, "teams": False})
    with w.f.tx() as conn:
        first = notify_one(conn, w.ann, kind="brief", title="Your morning brief", dedupe_key=f"brief:{w.tag}")
        assert first and notify_one(conn, w.ann, kind="brief", title="Again", dedupe_key=f"brief:{w.tag}") == first
        assert notify_one(conn, f"nobody_{w.tag}", kind="brief", title="x") is None
        notify_delivery.queue_brief(conn, first, w.ann, ["email", "slack"])
        notify_delivery.queue_brief(conn, first, w.ann, ["email"])  # once for each channel and address
    rows = w.sql("select kind, channel, principal_id from notification_delivery where notification_id = %s", first)
    assert rows == [{"kind": "brief", "channel": "email", "principal_id": w.ann}]
    w.sql("update notification_delivery set status = 'skipped' where notification_id = %s", first)


# ------------------------------------------------------------------ wakes (0055)
def test_an_answers_wake_is_never_dropped_for_its_age(w):
    old = datetime.now(UTC) - timedelta(days=30)
    for kind in ("approval", "question"):
        w.sql("insert into run_wake (kind, ref_id, created_at) values (%s, %s, %s)", kind, f"old_{w.tag}", old)
    w.job("notification-prune")
    assert [r["kind"] for r in w.sql("select kind from run_wake where ref_id = %s", f"old_{w.tag}")] == ["question"]
    w.sql("delete from run_wake where ref_id = %s", f"old_{w.tag}")
    with pytest.raises(psycopg.errors.CheckViolation):
        w.sql("insert into run_wake (kind, ref_id) values ('monitor', 'x')")


# ------------------------------------------------------------------ satellites (0056)
def test_a_closed_room_keeps_the_verification_setting_it_was_closed_with(w):
    room = w.f.space(w.ann, [w.bob], name=f"Deal {w.tag}")
    setting = f"/v1/spaces/{room}/verification-setting"
    assert ok(w.s.get(setting, params={"viewer": w.ann}))["mode"] == "off"
    assert w.s.put(setting, json={"principal_id": w.bob, "mode": "on"}).status_code == 403
    assert ok(w.s.put(setting, json={"principal_id": w.ann, "mode": "required"}))["mode"] == "required"
    row = w.one("select verification_mode, verification_changed_by, verification_changed_at from space where space_id = %s", room)
    assert (row["verification_mode"], row["verification_changed_by"]) == ("required", w.ann) and row["verification_changed_at"]
    # A copy of the room starts with the same setting.
    said = w.f.message(room, w.ann, "Where we are")["message_id"]
    fork = ok(w.s.post(f"/v1/spaces/{room}/fork", json={"actor": w.ann, "up_to_message_id": said, "name": f"Copy {w.tag}"}))["space_id"]
    assert ok(w.s.get(f"/v1/spaces/{fork}/verification-setting", params={"viewer": w.ann}))["mode"] == "required"
    ok(w.s.post(f"/v1/spaces/{room}/close", json={"actor": w.ann}))
    refused = w.s.put(setting, json={"principal_id": w.ann, "mode": "off"})
    assert refused.status_code == 409 and "closed" in refused.json()["detail"]
    assert ok(w.s.put(setting, json={"principal_id": w.ann, "mode": "required"}))["mode"] == "required"  # changes nothing
    ok(w.s.post(f"/v1/spaces/{room}/reopen", json={"actor": w.ann}))
    assert ok(w.s.put(setting, json={"principal_id": w.ann, "mode": "on"}))["mode"] == "on"
    # The change is in the room's own audit record, with who made it.
    last = w.one("select record from audit_event where stream = 'space' and record_id = %s order by seq desc limit 1", room)["record"]
    assert (last["verification_mode"], last["verification_changed_by"]) == ("on", w.ann)


def test_events_waiting_on_a_trigger_are_its_own_and_not_shown(w):
    from session_svc import event_bus

    wf = ok(w.s.post("/v1/workflows", json={
        "actor": w.ann, "name": f"Watch {w.tag}", "instructions": "Summarise what came in.", "scope": "user",
        "triggers": [{"kind": "event", "event_pattern": "deal.*", "debounce_seconds": 60}],
    }))  # fmt: skip
    trigger = wf["triggers"][0]["trigger_id"]
    assert not [k for k in wf["triggers"][0] if k.startswith("batch_")]

    def batch() -> dict:
        return w.one("select * from workflow_trigger where trigger_id = %s", trigger)

    with w.f.tx() as conn:
        event_bus._enqueue_batch(conn, trigger, ["bev_b", "bev_a"], 1, False, 60)
    first = batch()
    assert (first["batch_event_ids"], first["batch_max_chain_depth"], first["batch_untrusted"], first["batch_attempts"]) == (["bev_b", "bev_a"], 1, False, 0)
    with w.f.tx() as conn:
        event_bus._enqueue_batch(conn, trigger, ["bev_c", "bev_a"], 3, True, 600, attempts=2)
    more = batch()
    assert (more["batch_event_ids"], more["batch_max_chain_depth"], more["batch_untrusted"], more["batch_attempts"]) == (["bev_a", "bev_b", "bev_c"], 3, True, 2)
    assert more["batch_due_at"] == first["batch_due_at"], "a batch that waits keeps its time"
    shown = next(x for x in ok(w.s.get("/v1/workflows", params={"viewer": w.ann})) if x["workflow_id"] == wf["workflow_id"])
    assert not [k for k in shown["triggers"][0] if k.startswith("batch_")]
    # Pausing the workflow drops what was waiting.
    ok(w.s.patch(f"/v1/workflows/{wf['workflow_id']}", json={"actor": w.ann, "enabled": False}))
    gone = batch()
    assert (gone["batch_event_ids"], gone["batch_due_at"], gone["batch_attempts"], gone["batch_untrusted"]) == ([], None, 0, False)
    ok(w.s.delete(f"/v1/workflows/{wf['workflow_id']}", params={"actor": w.ann}))


# ------------------------------------------------------------------ the firm's own settings (0057)
def test_keeping_period_caps_and_policy_are_platform_settings_with_their_own_doors(w):
    comp = w.f.principal("comp", "Comp", groups=[w.group])
    w.f.role(comp, "compliance_admin")
    div = f"d{w.tag}"
    ok(w.s.post("/v1/divisions", json={"actor": "system", "division_id": div, "display_name": "Desk", "group_ids": [w.group]}))
    hidden = ("room_keep_days", "feature_private_room_policy", "firm_monthly_spend_cap_usd")
    start = w.version()
    try:
        # How long closed rooms are kept: for whoever may hold rooms, and a new version each time it changes.
        assert w.s.put("/v1/closed-rooms/keeping", json={"actor": w.ann, "keep_days": 30}).status_code == 403
        ok(w.s.put("/v1/closed-rooms/keeping", json={"actor": comp, "keep_days": 400}))
        ok(w.s.put("/v1/closed-rooms/keeping", json={"actor": comp, "keep_days": 400}))  # no change, no version
        assert w.version() == start + 1 and ok(w.s.get("/v1/closed-rooms", params={"viewer": comp}))["keep_days"] == 400
        last = w.one("select changed_by, reason, room_keep_days from platform_config order by version desc limit 1")
        assert (last["changed_by"], last["room_keep_days"]) == (comp, 400) and "closed rooms" in last["reason"]

        # The private-room policy says who set it.
        assert w.s.put("/v1/features/settings", json={"actor": w.ann, "private_room_policy": "intersection"}).status_code == 403
        saved = ok(w.s.put("/v1/features/settings", json={"actor": w.boss, "private_room_policy": "intersection"}))
        assert (saved["only_row"], saved["private_room_policy"], saved["updated_by"]) == (True, "intersection", w.boss) and saved["updated_at"]
        ok(w.s.put("/v1/closed-rooms/keeping", json={"actor": comp, "keep_days": 500}))  # somebody else's later version
        catalog = ok(w.s.get("/v1/features/catalog", params={"viewer": w.boss}))["settings"]
        assert (catalog["private_room_policy"], catalog["updated_by"]) == ("intersection", w.boss)
        assert ok(w.s.get("/v1/features/effective", params={"principal_id": w.ann}))["private_room_policy"] == "intersection"

        # Spending caps: the firm's is a platform setting, a division's is the division's own.
        ok(w.s.put("/v1/spend/caps", json={"actor": w.boss, "scope_id": "*", "monthly_usd": 1000}))
        ok(w.s.put("/v1/spend/caps", json={"actor": w.boss, "scope_id": div, "monthly_usd": 250.5}))
        assert w.s.put("/v1/spend/caps", json={"actor": w.boss, "scope_id": "nowhere", "monthly_usd": 1}).status_code == 404
        caps = ok(w.s.get("/v1/spend", params={"viewer": w.boss}))["caps"]
        assert (caps["*"], caps[div]) == (1000, 250.5)
        assert w.one("select record from audit_event where stream = 'division' and record_id = %s order by seq desc limit 1", div)["record"]["_actor"] == w.boss
        # Whoever can list divisions or read the platform settings is not shown any of it.
        listed = next(d for d in ok(w.s.get("/v1/divisions")) if d["division_id"] == div)
        assert "monthly_spend_cap_usd" not in listed
        for seen in (ok(w.s.get("/v1/config/platform")), *ok(w.s.get("/v1/config/platform/history"))):
            assert not set(hidden) & set(seen)
        # Saving the division or the platform settings leaves all of it as it is.
        ok(w.s.post("/v1/divisions", json={"actor": "system", "division_id": div, "display_name": "Desk 2", "group_ids": [w.group]}))
        ok(w.s.patch(f"/v1/divisions/{div}", json={"actor": w.boss, "display_name": "Desk 3"}))
        turns = ok(w.s.get("/v1/config/platform"))["max_subagent_turns"]
        ok(w.s.post("/v1/config/platform", json={"actor": w.boss, "reason": "test", "max_subagent_turns": turns}))
        kept = w.one("select room_keep_days, feature_private_room_policy, firm_monthly_spend_cap_usd::float8 as cap from platform_config order by version desc limit 1")
        assert (kept["room_keep_days"], kept["feature_private_room_policy"], kept["cap"]) == (500, "intersection", 1000)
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


# ------------------------------------------------------------------ seen before, and short-lived tokens (0059, 0060)
def test_what_was_seen_counts_as_new_again_once_it_has_run_out(w):
    from session_svc.helpers import first_time

    scope, key = f"chat:{w.tag}", "Ev1"
    with w.f.tx() as conn:
        assert first_time(conn, scope, key, keep_seconds=600) and not first_time(conn, scope, key, keep_seconds=600)
        assert first_time(conn, f"bridge:{w.tag}", key, keep_seconds=600), "another scope is another memory"
        conn.execute("update replay_guard set expires_at = now() - interval '1 second' where scope = %s", (scope,))
        assert first_time(conn, scope, key, keep_seconds=600) and not first_time(conn, scope, key, keep_seconds=600)
        conn.execute("update replay_guard set expires_at = now() - interval '1 second' where scope = %s", (scope,))
    w.job("notification-prune")
    assert not w.sql("select 1 from replay_guard where scope = %s", scope)
    assert w.sql("select 1 from replay_guard where scope = %s", f"bridge:{w.tag}")
    w.sql("delete from replay_guard where scope = %s", f"bridge:{w.tag}")


def test_a_sign_in_that_comes_back_finds_its_source_still_usable_or_fails(w):
    ms = {
        "actor": w.boss, "kind": "microsoft", "name": f"Files {w.tag}", "tenant_id": "firm.example",
        "client_id": "00000000-1111-2222-3333-444444444444", "client_secret": "app-secret",
    }  # fmt: skip
    fs = ok(w.s.post("/v1/admin/file-sources", json=ms))["source_id"]
    claim = "/v1/file-sources/claim-pending"

    def start(state: str) -> None:
        ok(w.s.post(f"/v1/file-sources/{fs}/pending", json={"viewer": w.ann, "state": state, "verifier": "v" * 43}))

    one, two, three = (f"{n}{w.tag}".ljust(40, "s") for n in ("a", "b", "c"))
    start(one)
    assert w.s.post(claim, json={"viewer": w.bob, "state": one}).status_code == 400  # somebody else's
    assert ok(w.s.post(claim, json={"viewer": w.ann, "state": one})) == {"source_id": fs, "verifier": "v" * 43}
    assert w.s.post(claim, json={"viewer": w.ann, "state": one}).status_code == 400  # once
    start(two)
    w.sql("update ephemeral_token set expires_at = now() - interval '1 second' where kind = 'file_source_pkce' and token_key = %s", two)
    assert w.s.post(claim, json={"viewer": w.ann, "state": two}).status_code == 400  # run out
    # Switched off, or deleted, while the person was away signing in.
    start(three)
    ok(w.s.put(f"/v1/admin/file-sources/{fs}", json={**ms, "client_secret": None, "enabled": False}))
    assert w.s.post(claim, json={"viewer": w.ann, "state": three}).status_code == 404
    ok(w.s.put(f"/v1/admin/file-sources/{fs}", json={**ms, "client_secret": None, "enabled": True}))
    assert ok(w.s.post(claim, json={"viewer": w.ann, "state": three}))["source_id"] == fs
    start(three)
    ok(w.s.delete(f"/v1/admin/file-sources/{fs}", params={"actor": w.boss}))
    assert w.s.post(claim, json={"viewer": w.ann, "state": three}).status_code == 404
    # A token is a secret while it lives: no trigger copies it to the audit ledger.
    assert not w.one("select 1 from pg_trigger where tgrelid = 'ephemeral_token'::regclass and not tgisinternal")
    with psycopg.connect(os.environ["CONCLAVE_APP_DB_URL"], row_factory=dict_row) as conn:
        assert not conn.execute("select 1 from audit_event where record::text like %s limit 1", (f"%{three}%",)).fetchone()
