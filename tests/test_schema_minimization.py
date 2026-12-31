"""What the folded tables still guarantee (migrations 0051 to 0062), through the API wherever there is one.

``test_schema_upgrade`` checks that existing rows arrive. This checks that the rules they lived under still hold.
"""

from __future__ import annotations

import json
import os
import threading
import time
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from decimal import Decimal

import psycopg
import pytest
from conftest import CoreFactory, ok
from psycopg.rows import dict_row


class World:
    def __init__(self, apps) -> None:
        self.f = CoreFactory(apps)
        self.s, self.sql, self.tag = self.f.s, self.f.sql, self.f.tag
        self.group = self.f.group("open")
        self.boss, self.ann, self.bob = (
            self.f.principal(n, n.title(), groups=[self.group]) for n in ("boss", "ann", "bob")
        )
        self.f.role(self.boss, "super_admin")

    def one(self, query: str, *args):
        rows = self.sql(query, *args)
        return rows[0] if rows else None

    def job(self, name: str):
        from session_svc.app import db
        from session_svc.automation.jobs import run_job

        return run_job(db, name)

    def version(self) -> int:
        return self.one("select max(version) as v from platform_config")["v"]

    def run(self, room: str, by: str) -> str:
        """A run in ``room``. Its agent is defined here only for when no other test has: theirs go first."""
        ok(
            self.s.post(
                "/v1/agent-definitions",
                json={"role": "lead", "version": -1, "tools": ["actions.email_send"], "model": "m"},
            )
        )
        return self.f.task(room, by)["task_id"]


@pytest.fixture
def w(apps) -> World:
    return World(apps)


@contextmanager
def undone():
    """A connection of the tests' own whose work is taken back, so that nothing of it is left for another test."""
    with psycopg.connect(os.environ["CONCLAVE_APP_DB_URL"], row_factory=dict_row) as conn:
        try:
            yield conn
        finally:
            conn.rollback()


def refused(conn, statement: str, *args) -> None:
    """``statement`` is not the service's to make. Only that statement is taken back."""
    with pytest.raises(psycopg.errors.InsufficientPrivilege), conn.transaction():
        conn.execute(statement, args)


class Counted:
    """A connection that counts what is asked of it."""

    def __init__(self, conn) -> None:
        self.conn, self.queries = conn, 0

    def execute(self, *args, **kwargs):
        self.queries += 1
        return self.conn.execute(*args, **kwargs)


def test_a_secret_goes_with_what_it_belongs_to_and_is_never_inherited(w):
    def kept(kind: str, **owner) -> int:
        where = " and ".join(f"{k} = %s" for k in owner)
        return w.one(
            f"select count(*)::int as n from encrypted_secret where scope_kind = %s and {where}",
            kind,
            *owner.values(),
        )["n"]

    api, mail = f"api_{w.tag}", f"mail_{w.tag}"
    base = {"actor": w.boss, "display_name": "Fees", "url": "https://fees.example.com/mcp"}
    ok(
        w.s.post(
            "/v1/connectors",
            json={**base, "server_id": api, "auth_type": "bearer_secret", "is_public_data": True},
        )
    )
    ok(
        w.s.post(
            "/v1/connectors",
            json={
                **base,
                "server_id": mail,
                "auth_type": "user_oauth",
                "url": "https://mail.example.com/mcp",
            },
        )
    )
    put = ok(
        w.s.put(
            f"/v1/connectors/{api}/secret", json={"actor": w.boss, "token": "bearer-token-0123456789abcd"}
        )
    )
    assert (put["server_id"], put["has_secret"], put["secret_hint"]) == (api, True, "…abcd")
    mine = ok(
        w.s.put(
            f"/v1/connectors/{mail}/user-secret", json={"actor": w.ann, "token": "ann-oauth-token-0123456789"}
        )
    )
    assert (mine["server_id"], mine["connected"]) == (mail, True)
    assert (
        kept("connector", connector_id=api) == 1
        and kept("connector_user", connector_id=mail, principal_id=w.ann) == 1
    )
    listed = {c["server_id"]: c for c in ok(w.s.get("/v1/connectors"))}
    assert (
        listed[api]["has_secret"] and listed[api]["secret_hint"] == "…abcd" and not listed[mail]["has_secret"]
    )
    for sid in (api, mail):
        ok(w.s.delete(f"/v1/connectors/{sid}", params={"actor": w.boss}))
    assert kept("connector", connector_id=api) == 0 and kept("connector_user", connector_id=mail) == 0
    again = ok(
        w.s.post(
            "/v1/connectors",
            json={**base, "server_id": api, "auth_type": "bearer_secret", "is_public_data": True},
        )
    )
    assert not again["has_secret"]
    ok(w.s.delete(f"/v1/connectors/{api}", params={"actor": w.boss}))

    ms = {
        "actor": w.boss,
        "kind": "microsoft",
        "name": f"M365 {w.tag}",
        "tenant_id": "firm.example",
        "client_id": "00000000-1111-2222-3333-444444444444",
        "client_secret": "app-secret",
    }
    fs = ok(w.s.post("/v1/admin/file-sources", json=ms))["source_id"]
    ok(
        w.s.put(
            f"/v1/file-sources/{fs}/sign-in",
            json={"viewer": w.ann, "token": '{"refresh_token":"ann"}', "account": "ann@firm"},
        )
    )
    ok(
        w.s.put(
            f"/v1/file-sources/{fs}/sign-in", json={"viewer": w.ann, "token": '{"refresh_token":"ann-2"}'}
        )
    )
    row = next(
        x for x in ok(w.s.get("/v1/admin/file-sources", params={"viewer": w.boss})) if x["source_id"] == fs
    )
    assert row["has_secret"] and row["people"] == 1 and "ciphertext" not in row
    seen = next(x for x in ok(w.s.get("/v1/file-sources", params={"viewer": w.ann})) if x["source_id"] == fs)
    assert (seen["connected"], seen["account"]) == (True, "ann@firm")
    access = ok(w.s.get(f"/v1/file-sources/{fs}/access", params={"viewer": w.ann}))
    assert (access["client_secret"], access["token"]) == ("app-secret", '{"refresh_token":"ann-2"}')
    assert ok(w.s.get(f"/v1/file-sources/{fs}/access", params={"viewer": w.bob}))["token"] is None
    ok(
        w.s.put(
            f"/v1/admin/file-sources/{fs}", json={**ms, "client_secret": None, "name": f"Renamed {w.tag}"}
        )
    )
    assert (
        ok(w.s.get(f"/v1/file-sources/{fs}/access", params={"viewer": w.ann}))["client_secret"]
        == "app-secret"
    )
    ok(w.s.delete(f"/v1/admin/file-sources/{fs}", params={"actor": w.boss}))
    assert kept("file_source", file_source_id=fs) == 0 and kept("file_source_user", file_source_id=fs) == 0

    with pytest.raises(psycopg.errors.CheckViolation):
        w.sql(
            "insert into encrypted_secret (secret_id, scope_kind, provider, principal_id, ciphertext, nonce) values ('x', 'provider', 'openrouter', %s, '', '')",
            w.ann,
        )
    assert not w.one(
        "select 1 from pg_trigger where tgrelid = 'encrypted_secret'::regclass and not tgisinternal"
    ), "no audit trigger"


def test_every_role_is_given_in_one_table_and_compliance_is_a_role(w):
    def is_compliance(who: str) -> bool:
        return ok(w.s.get(f"/v1/principals/{who}"))["is_compliance"]

    role = ok(
        w.s.post(
            "/v1/access/roles",
            json={"actor": w.boss, "name": f"Cap keeper {w.tag}", "permissions": ["spend.view"]},
        )
    )["role_id"]
    ok(w.s.post(f"/v1/access/roles/{role}/members", json={"actor": w.boss, "principal_id": w.ann}))
    assert (
        w.one("select granted_by from principal_role where principal_id = %s and role = %s", w.ann, role)[
            "granted_by"
        ]
        == w.boss
    )
    person = ok(w.s.get(f"/v1/principals/{w.ann}"))
    assert person["roles"] == [] and any(p["permission"] == "spend.view" for p in person["permissions"])
    assert ok(w.s.get(f"/v1/roles/{w.ann}")) == []
    members = next(
        r for r in ok(w.s.get("/v1/access/roles", params={"viewer": w.boss}))["roles"] if r["role_id"] == role
    )["members"]
    assert [m["principal_id"] for m in members] == [w.ann]

    assert not is_compliance(w.ann)
    w.f.role(w.ann, "compliance_admin")
    assert is_compliance(w.ann) and ok(w.s.get(f"/v1/roles/{w.ann}")) == [
        {"role": "compliance_admin", "scope_id": "*"}
    ]
    ok(
        w.s.post(
            "/v1/principals",
            json={"principal_id": w.ann, "display_name": "Ann", "groups": [w.group], "is_compliance": False},
        )
    )
    assert not is_compliance(w.ann) and ok(w.s.get(f"/v1/roles/{w.ann}")) == []
    ok(
        w.s.post(
            "/v1/principals",
            json={"principal_id": w.ann, "display_name": "Ann", "groups": [w.group], "is_compliance": True},
        )
    )
    assert is_compliance(w.ann)
    assert w.one(
        "select 1 from principal_permission where principal_id = %s and permission = 'audit.view'", w.ann
    )
    ok(
        w.s.request(
            "DELETE",
            "/v1/roles",
            json={"principal_id": w.ann, "role": "compliance_admin", "revoked_by": "system"},
        )
    )
    assert not is_compliance(w.ann)

    ok(w.s.delete(f"/v1/access/roles/{role}", params={"actor": w.boss}))
    assert not w.one("select 1 from principal_role where role = %s", role)
    svc = f"svc:space:{w.tag}"
    w.sql(
        "insert into principal (principal_id, display_name, can_act, is_service) values (%s, 'Scheduler', false, true)",
        svc,
    )
    with pytest.raises(psycopg.errors.RaiseException, match="cannot hold groups or roles"):
        w.sql(
            "insert into principal_role (principal_id, role, scope_id) values (%s, 'division_admin', '*')",
            svc,
        )


def test_briefs_start_one_person_at_a_time_and_cover_everything_since_the_one_before(w, monkeypatch):
    from session_svc.notifications.morning_brief import building, sending

    woken: list[str] = []
    monkeypatch.setattr(sending, "wake_job", woken.append)
    people = [w.ann, w.bob]
    for who in people:
        ok(
            w.s.put(
                "/v1/notification-settings",
                json={
                    "principal_id": who,
                    "brief_enabled": True,
                    "brief_days": [1, 2, 3, 4, 5, 6, 7],
                    "time_zone": "UTC",
                    "brief_when_empty": "short",
                },
            )
        )
    ok(w.s.patch(f"/v1/principals/{w.ann}/preferences", json={"theme": "dark"}))
    ok(w.s.put("/v1/notification-settings", json={"principal_id": w.ann, "quiet_enabled": True}))
    assert ok(w.s.get(f"/v1/principals/{w.ann}/preferences"))["theme"] == "dark"
    ok(w.s.patch(f"/v1/principals/{w.ann}/preferences", json={"density": "compact"}))
    settings = ok(w.s.get("/v1/notification-settings", params={"principal_id": w.ann}))
    assert settings["quiet_enabled"] and settings["brief_enabled"] and settings["time_zone"] == "UTC"

    def due() -> int:
        return w.one(
            "select count(*)::int as n from user_preference where brief_enabled and next_brief_at <= now()"
        )["n"]

    while due():
        w.job("morning-brief")
    w.sql(
        "update user_preference set next_brief_at = now() - interval '1 minute' where principal_id = any(%s)",
        people,
    )
    woken.clear()
    assert w.job("morning-brief") == 1 and due() == 1 and woken == ["morning-brief"], (
        "one, and straight on to the next"
    )
    assert w.job("morning-brief") == 1 and due() == 0 and woken == ["morning-brief"]
    assert w.job("morning-brief") == 0
    for who in people:
        sent = w.sql("select kind from notification where principal_id = %s and kind = 'brief'", who)
        assert len(sent) == 1
    w.sql(
        "update user_preference set next_brief_at = now() - interval '1 minute' where principal_id = %s",
        w.ann,
    )
    assert (
        w.job("morning-brief") == 0
        and len(w.sql("select 1 from notification where principal_id = %s and kind = 'brief'", w.ann)) == 1
    )

    now = datetime.now(UTC)
    with w.f.tx() as conn:

        def since(last: timedelta, prev: timedelta | None) -> datetime:
            conn.execute(
                "update user_preference set brief_last_sent_at = %s, brief_prev_sent_at = %s where principal_id = %s",
                (now - last, now - prev if prev else None, w.ann),
            )
            return building.build_brief(conn, w.ann, now=now)["since"]

        assert since(timedelta(minutes=5), timedelta(days=3)) == now - timedelta(days=3), (
            "Monday's covers the weekend"
        )
        assert since(timedelta(hours=20), timedelta(days=3)) == now - timedelta(hours=20)
        assert since(timedelta(minutes=5), timedelta(days=9)) == now - timedelta(days=1), "none lately: a day"
        assert since(timedelta(minutes=5), None) == now - timedelta(days=1)
        conn.rollback()
    for who in people:
        ok(w.s.put("/v1/notification-settings", json={"principal_id": who, "brief_enabled": False}))


def test_a_briefs_deliveries_hang_on_its_notification(w, monkeypatch):
    from session_svc.notifications.delivery import claiming, queueing
    from session_svc.notifications.notify import notify_one

    usable = {
        ch: {"usable": ch == "email", "enabled": True, "allow_body": False}
        for ch in ("push", "email", "teams")
    }
    monkeypatch.setattr(claiming, "firm_channels", lambda conn: usable)
    monkeypatch.setattr(queueing, "firm_channels", lambda conn: usable)
    monkeypatch.setattr(
        claiming, "reachable", lambda conn, pid: {"push": False, "email": True, "teams": False}
    )
    monkeypatch.setattr(
        queueing, "reachable", lambda conn, pid: {"push": False, "email": True, "teams": False}
    )
    with w.f.tx() as conn:
        first = notify_one(conn, w.ann, kind="brief", title="Your morning brief", dedupe_key=f"brief:{w.tag}")
        assert (
            first
            and notify_one(conn, w.ann, kind="brief", title="Again", dedupe_key=f"brief:{w.tag}") == first
        )
        assert notify_one(conn, f"nobody_{w.tag}", kind="brief", title="x") is None
        queueing.queue_brief(conn, first, w.ann, ["email", "teams", "slack"])
        queueing.queue_brief(conn, first, w.ann, ["email"])
    rows = w.sql(
        "select kind, channel, principal_id from notification_delivery where notification_id = %s", first
    )
    assert rows == [{"kind": "brief", "channel": "email", "principal_id": w.ann}]
    w.sql("update notification_delivery set status = 'skipped' where notification_id = %s", first)


def test_an_answers_wake_is_never_dropped_for_its_age(w):
    old = datetime.now(UTC) - timedelta(days=30)
    for kind in ("approval", "question"):
        w.sql(
            "insert into run_wake (kind, ref_id, created_at) values (%s, %s, %s)", kind, f"old_{w.tag}", old
        )
    w.job("notification-prune")
    assert [r["kind"] for r in w.sql("select kind from run_wake where ref_id = %s", f"old_{w.tag}")] == [
        "question"
    ]
    w.sql("delete from run_wake where ref_id = %s", f"old_{w.tag}")
    with pytest.raises(psycopg.errors.CheckViolation):
        w.sql("insert into run_wake (kind, ref_id) values ('monitor', 'x')")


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


def test_the_service_puts_a_misread_fraction_right_and_can_change_nothing_else_of_a_reading(w):
    from session_svc.monitors.checks.taking_readings import _correct_fractions
    from session_svc.monitors.readings.subjects import Found
    from session_svc.monitors.rules.conditions import clean_condition

    room = w.f.space(w.ann, name=f"Desk {w.tag}")
    mon, check, reading, ref = (f"{n}_{w.tag}" for n in ("mon", "mck", "mrd", "query:exposure"))
    with undone() as conn:
        x = conn.execute
        x(
            """insert into monitor (monitor_id, space_id, epoch, name, created_by, run_as, state, subjects, figures, conditions)
               values (%s, %s, 1, 'Utilization', %s, %s, 'paused', '[{"id": "s1", "name": "Northwind Logistics"}]',
                       '[{"id": "f1", "name": "Utilization"}]', %s)""",
            (mon, room, w.ann, w.ann, json.dumps([clean_condition({"type": "above", "limit": "90%"})])),
        )
        x(
            "insert into monitor_check (check_id, monitor_id, space_id, trigger, status) values (%s, %s, %s, 'manual', 'ok')",
            (check, mon, room),
        )
        x(
            """insert into monitor_reading (reading_id, monitor_id, check_id, space_id, epoch, subject_id, figure_id, status,
                                            kind, value, step, shown, evidence, how)
               values (%s, %s, %s, %s, 1, 's1', 'f1', 'value', 'percent', 0.94, 0.01, '0.94%%', %s, %s)""",
            (
                reading,
                mon,
                check,
                room,
                json.dumps({"server": "store1", "object_ref": ref, "task_id": f"tsk_{w.tag}"}),
                json.dumps({"server": "store1", "field": "util", "unit": "%"}),
            ),
        )
        m = x("select * from monitor where monitor_id = %s", (mon,)).fetchone()
        found = Found(
            "value",
            evidence={"object_ref": ref},
            how={"server": "store1", "field": "util", "unit": "%", "fraction": True},
        )

        x("set local role conclave_core")
        assert _correct_fractions(conn, m, "s1", "f1", found) is True
        assert _correct_fractions(conn, m, "s1", "f1", found) is False, (
            "what has been put right is left alone"
        )
        for column in (
            "monitor_id",
            "check_id",
            "space_id",
            "epoch",
            "label_ids",
            "subject_id",
            "figure_id",
            "status",
            "as_of",
            "evidence",
            "created_at",
        ):
            refused(conn, f"update monitor_reading set {column} = {column} where reading_id = %s", reading)
        refused(conn, "delete from monitor_reading where reading_id = %s", reading)
        refused(conn, "truncate monitor_reading")
        x("reset role")

        now = x(
            "select kind, value, shown, how, evidence from monitor_reading where reading_id = %s", (reading,)
        ).fetchone()
        assert (now["kind"], now["value"], now["shown"], now["how"]["fraction"]) == (
            "percent",
            Decimal(94),
            "94%",
            True,
        )
        assert now["evidence"]["object_ref"] == ref
        ledger = x(
            "select op, record from audit_event where stream = 'monitor_reading' and record_id = %s order by seq",
            (reading,),
        ).fetchall()
        assert [(a["op"], a["record"]["shown"]) for a in ledger] == [("insert", "0.94%"), ("update", "94%")]
        assert not x(
            "select has_table_privilege('conclave_core', 'monitor_reading', 'UPDATE') as u"
        ).fetchone()["u"]


def test_the_service_names_a_stored_event_and_can_rewrite_nothing_of_it(w):
    from session_svc.automation.event_bus import launching
    from session_svc.automation.events import emitting

    with undone() as conn:
        conn.execute("set local role conclave_core")
        event_id = emitting.emit(
            conn, "data.changed", ref_id=f"kept_{w.tag}", label_ids=[1], payload={"table": "exposures"}
        )
        row = conn.execute("select * from domain_event where event_id = %s", (event_id,)).fetchone()
        assert row["bus_event_id"] is None
        named = launching._name_event(conn, row, {})
        assert named and launching._name_event(conn, {**row, "bus_event_id": None}, {}) == named, (
            "and it is given once"
        )
        for change in (
            "trust_level = 'internal_verified'",
            "kind = 'approval.decided'",
            "source_id = 'agent'",
            "payload = '{}'",
            "label_ids = '{}'",
            "actor = 'system'",
            "principal_id = null",
            "ref_id = ''",
            "chain_depth = 0",
            "created_at = now()",
        ):
            refused(conn, f"update domain_event set {change} where event_id = %s", event_id)
        conn.execute("reset role")
        kept = conn.execute("select * from domain_event where event_id = %s", (event_id,)).fetchone()
        assert kept == {**row, "bus_event_id": named}
        assert not conn.execute(
            "select has_table_privilege('conclave_core', 'domain_event', 'UPDATE') as u"
        ).fetchone()["u"]
        conn.execute("set local role conclave_core")
        assert conn.execute("delete from domain_event where event_id = %s", (event_id,)).rowcount == 1


def test_an_email_already_reported_for_one_approval_changes_nothing_for_another(w):
    room = w.f.space(w.ann, name=f"Mail {w.tag}")
    task = w.run(room, w.ann)

    def approved(n: int) -> str:
        a = ok(
            w.s.post(
                "/v1/approvals",
                json={
                    "task_id": task,
                    "tool": "actions.email_send",
                    "args_digest": f"sha256:{w.tag}{n}",
                    "summary": {"to": ["x@corp.example"], "subject": f"s{n}", "body": "b"},
                },
            )
        )["approval_id"]
        w.sql("update approval set status = 'approved' where approval_id = %s", a)
        return a

    def report(approval_id: str, outbox_id: str):
        return w.s.post(
            f"/v1/approvals/{approval_id}/delivery",
            json={"status": "failed", "outbox_id": outbox_id, "reason": "Down."},
        )

    def kept(approval_id: str) -> str | None:
        return w.one("select delivery_outbox_id from approval where approval_id = %s", approval_id)[
            "delivery_outbox_id"
        ]

    def said() -> int:
        return w.one(
            "select count(*)::int as n from message where space_id = %s and kind = 'event' and body->>'text' like %s",
            room,
            "%not sent%",
        )["n"]

    first, second, third = (approved(n) for n in (1, 2, 3))
    sent, racing = f"ob_{w.tag}", f"ob_race_{w.tag}"
    assert ok(report(first, sent), 200) == {"ok": True} and (kept(first), said()) == (sent, 1)
    assert ok(report(second, sent), 200) == {"ok": True}
    assert (kept(first), kept(second), said()) == (sent, None, 1)

    answers: list = []
    with psycopg.connect(os.environ["CONCLAVE_APP_DB_URL"], row_factory=dict_row) as conn:
        conn.execute("update approval set delivery_outbox_id = %s where approval_id = %s", (racing, second))
        late = threading.Thread(target=lambda: answers.append(report(third, racing)))
        late.start()
        waits = False
        for _ in range(200):
            waits = bool(
                w.one(
                    "select 1 from pg_stat_activity where datname = current_database() and wait_event_type = 'Lock'"
                )
            )
            if waits or not late.is_alive():
                break
            time.sleep(0.05)
        conn.commit()
    late.join(timeout=30)
    assert waits, "the second report never came to wait for the first"
    assert ok(answers[0], 200) == {"ok": True}
    assert (kept(second), kept(third), said()) == (racing, None, 1)
    w.sql("update task set status = 'cancelled' where task_id = %s", task)


def test_an_event_the_dispatcher_gave_up_on_is_not_shown_as_dispatched(w):
    from session_svc.automation.event_bus import bus_events, dispatching
    from session_svc.automation.events import draining
    from session_svc.automation.events import settings as events_settings

    room = w.f.space(w.ann, name=f"Feed {w.tag}")
    epoch = w.one(
        "select joined_epoch from space_member where space_id = %s and principal_id = %s", room, w.ann
    )["joined_epoch"]

    def arrived(name: str) -> tuple[int, str]:
        bus_id = f"bev_{name}_{w.tag}"
        return w.one(
            """insert into domain_event (kind, bus_event_id, source_id, bus_event_type, subject_ref, space_id, epoch, idempotency_key)
               values ('bus.external', %s, 'agent', 'feed.item', %s, %s, %s, %s) returning event_id""",
            bus_id,
            name,
            room,
            epoch,
            bus_id,
        )["event_id"], bus_id

    (done, done_id), (again, again_id), (dead, dead_id) = (arrived(n) for n in ("done", "again", "dead"))
    try:
        with w.f.tx() as conn:
            dispatching._pass_over_events(conn)
            assert draining.record_failure(conn, dispatching.DISPATCHER, again, RuntimeError("busy")) == (
                1,
                "retry",
            )
            for _ in range(events_settings.MAX_EVENT_ATTEMPTS):
                given_up = draining.record_failure(
                    conn, dispatching.DISPATCHER, dead, RuntimeError("cannot be read")
                )
            assert given_up == (events_settings.MAX_EVENT_ATTEMPTS, "failed")
        listed = {
            e["bus_event_id"]: e["dispatched"]
            for e in ok(
                w.s.get("/v1/bus-events", params={"viewer": w.ann, "source_id": "agent", "limit": 100})
            )
        }
        assert (listed[done_id], listed[again_id], listed[dead_id]) == (True, False, False)
        with undone() as conn:
            by_id = {
                e["bus_event_id"]: e["dispatched"]
                for e in bus_events.bus_events_by_id(conn, [dead_id, again_id, done_id])
            }
        assert by_id == {done_id: True, again_id: False, dead_id: False}
    finally:
        w.sql("delete from domain_event where event_id = any(%s)", [done, again, dead])


def test_a_page_of_events_is_read_as_each_alone_would_be_and_in_six_queries(w):
    from session_svc.automation.event_bus import bus_events

    room = w.f.space(w.ann, [w.bob], name=f"Flow {w.tag}")
    label = w.f.label()
    wf = ok(
        w.s.post(
            "/v1/workflows",
            json={
                "actor": w.ann,
                "name": f"Chain {w.tag}",
                "instructions": "Go on.",
                "scope": "user",
                "triggers": [{"kind": "event", "event_pattern": "deal.*"}],
            },
        )
    )["workflow_id"]
    read, outside, clean, lone = (w.run(room, w.ann) for _ in range(4))
    by_hand, by_run, by_lone = (
        w.f.message(room, w.ann, text)["message_id"]
        for text in ("By hand", "By a run", "By a run of nobody's")
    )
    upload, made = (
        w.f.upload(room, w.bob, name=f"deck-{w.tag}.pdf"),
        w.f.upload(room, w.ann, name=f"memo-{w.tag}.pdf"),
    )
    approval = ok(
        w.s.post(
            "/v1/approvals",
            json={
                "task_id": clean,
                "tool": "actions.email_send",
                "args_digest": f"sha256:{w.tag}",
                "summary": {"to": ["x@corp.example"], "subject": "s", "body": "b"},
            },
        )
    )["approval_id"]
    try:
        with undone() as conn:
            x = conn.execute
            x("update message set task_id = %s where message_id = %s", (read, by_run))
            x("update message set task_id = %s where message_id = %s", (lone, by_lone))
            x("update artifact set task_id = %s where artifact_id = %s", (outside, made))
            for n, (task_id, depth, untrusted) in enumerate(
                ((read, 1, False), (outside, 3, True), (clean, 0, False))
            ):
                x(
                    """insert into workflow_run (run_id, workflow_id, trigger_kind, space_id, requested_by, task_id, chain_depth, untrusted_trigger)
                       values (%s, %s, 'manual', %s, %s, %s, %s, %s)""",
                    (f"wfr_{n}_{w.tag}", wf, room, w.ann, task_id, depth, untrusted),
                )
            x(
                "insert into read_log (task_id, root_task_id, label_id, server) values (%s, %s, %s, 'store1')",
                (read, read, label),
            )
            x(
                "insert into read_log (task_id, root_task_id, label_id, server) values (%s, %s, %s, 'memory')",
                (clean, clean, label),
            )

            def happened(kind: str, actor: str | None, ref: str) -> int:
                return x(
                    """insert into domain_event (kind, space_id, epoch, actor, ref_id, label_ids, payload, trust_level)
                       values (%s, %s, 1, %s, %s, %s, '{"kind": "chat"}', 'internal_verified') returning event_id""",
                    (kind, room, actor, ref, [label]),
                ).fetchone()["event_id"]

            expected = {
                happened("message.posted", w.ann, by_hand): (w.ann, 0, "", "internal_verified"),
                happened("message.posted", "agent:lead", by_run): (
                    None,
                    2,
                    f"wf:{wf}:{read}",
                    "external_untrusted",
                ),
                happened("message.posted", "agent:lead", by_lone): (None, 0, lone, "internal_verified"),
                happened("message.posted", f"gone_{w.tag}", f"msg_gone_{w.tag}"): (
                    None,
                    0,
                    "",
                    "internal_verified",
                ),
                happened("file.uploaded", w.bob, upload): (w.bob, 0, "", "internal_verified"),
                happened("artifact.created", "agent:lead", made): (
                    None,
                    4,
                    f"wf:{wf}:{outside}",
                    "external_untrusted",
                ),
                happened("approval.decided", w.ann, approval): (
                    w.ann,
                    1,
                    f"wf:{wf}:{clean}",
                    "internal_verified",
                ),
                happened("data.changed", None, "exposures"): (None, 0, "", "internal_verified"),
                happened("document.added", "system", "doc-1"): (None, 0, "", "internal_verified"),
            }
            written = {
                x(
                    """insert into domain_event (kind, bus_event_id, source_id, bus_event_type, subject_ref, space_id, epoch, principal_id,
                                                 payload, trust_level, idempotency_key, causation_id, chain_depth)
                       values ('bus.external', %s, 'agent', 'deal.signed', 'deal-7', %s, 1, %s, '{"deal": "Titan"}',
                               'external_untrusted', 'evt-7', 'wf:other:task', 2) returning event_id""",
                    (f"bev_out_{w.tag}", room, w.bob),
                ).fetchone()["event_id"]: (w.bob, 2, "wf:other:task", "external_untrusted"),
                x(
                    """insert into domain_event (kind, bus_event_id, subject_ref, space_id, epoch, payload, trust_level, causation_id,
                                                 chain_depth)
                       values ('workflow.completed', %s, 'chain', %s, 1, '{"summary": "Done."}', 'internal_verified',
                               'wf:other:task', 1) returning event_id""",
                    (f"bev_done_{w.tag}", room),
                ).fetchone()["event_id"]: (None, 1, "wf:other:task", "internal_verified"),
            }
            expected |= written
            rows = x(
                f"{bus_events._BUS_ROWS} where e.event_id = any(%s) order by e.event_id", (list(expected),)
            ).fetchall()
            assert len(rows) == len(expected) == 11

            together = bus_events.as_bus_events(conn, rows)
            alone = [bus_events.as_bus_event(conn, row) for row in rows]
            assert together == alone
            assert json.dumps(together, default=str) == json.dumps(alone, default=str), (
                "to the letter, keys in the same order"
            )
            for row, ev in zip(rows, together, strict=True):
                assert (
                    ev["principal_id"],
                    ev["chain_depth"],
                    ev["causation_id"],
                    ev["trust_level"],
                ) == expected[row["event_id"]], row["kind"]
                own = row["event_id"] not in written
                assert ev["bus_event_id"] == (f"dom:{row['event_id']}" if own else row["bus_event_id"])
                assert ev["idempotency_key"] == (f"dom:{row['event_id']}" if own else row["idempotency_key"])
                assert (ev["space_id"], ev["label_ids"]) == (room, row["label_ids"])
            shown = {ev["event_type"] for ev in together}
            assert shown == {
                "room.message_posted",
                "room.file_uploaded",
                "room.artifact_created",
                "approval.decided",
                "data.changed",
                "document.added",
                "deal.signed",
                "workflow.completed",
            }
            assert together[0]["payload"] == {"ref_id": by_hand, "actor": w.ann, "epoch": 1, "kind": "chat"}

            def queries(some: list[dict]) -> int:
                counted = Counted(conn)
                assert len(bus_events.as_bus_events(counted, some)) == len(some)
                return counted.queries

            assert queries(rows) == 6 and queries(rows * 10) == 6
            assert queries([r for r in rows if r["event_id"] in written]) == 0, (
                "what was written whole needs nothing looked up"
            )
            assert queries([]) == 0 and bus_events.as_bus_events(conn, []) == []
            one = Counted(conn)
            bus_events.as_bus_event(one, next(r for r in rows if r["ref_id"] == by_run))
            assert one.queries == 3, "its message, the run, and what the run read"
    finally:
        w.sql("update task set status = 'cancelled' where task_id = any(%s)", [read, outside, clean, lone])
        ok(w.s.delete(f"/v1/workflows/{wf}", params={"actor": w.ann}))


def test_a_brief_whose_notification_is_gone_is_still_named_when_it_is_sent(w, monkeypatch):
    from session_svc.notifications.delivery import claiming, queueing
    from session_svc.notifications.notify import notify_one

    firm = {
        ch: {"usable": ch == "email", "enabled": True, "allow_body": False}
        for ch in ("push", "email", "teams")
    }
    monkeypatch.setattr(
        claiming, "reachable", lambda conn, pid: {"push": False, "email": True, "teams": False}
    )
    monkeypatch.setattr(
        queueing, "reachable", lambda conn, pid: {"push": False, "email": True, "teams": False}
    )
    with undone() as conn:

        def queued(delivery_id: str, notification_id: str | None) -> dict:
            return conn.execute(
                """insert into notification_delivery (delivery_id, kind, channel, principal_id, notification_id)
                   values (%s, 'brief', 'email', %s, %s) returning *""",
                (delivery_id, w.ann, notification_id),
            ).fetchone()

        orphan = queued(f"ndl_orphan_{w.tag}", None)
        message, why = claiming._prepare(conn, orphan, firm, set())
        assert why == "" and message["id"] == orphan["delivery_id"] and "unsubscribe" in message["to"]
        brief = notify_one(
            conn, w.ann, kind="brief", title="Your morning brief", dedupe_key=f"brief:kept:{w.tag}"
        )
        message, why = claiming._prepare(conn, queued(f"ndl_kept_{w.tag}", brief), firm, set())
        assert why == "" and message["id"] == brief
