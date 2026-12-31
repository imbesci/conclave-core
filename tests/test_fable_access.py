"""What the December 2026 audit found in identity, membership and what may be seen or sent, each as a test."""

from __future__ import annotations

import json
import threading
import time
import uuid

import pytest
from fastapi.routing import APIRoute


@pytest.fixture()
def w(apps):
    """Small helpers around a set of ids nobody else uses."""
    from session_svc.app import db

    s, tag = apps["session"], uuid.uuid4().hex[:6]

    class World:
        def id(self, name: str) -> str:
            return f"{name}_{tag}"

        def ok(self, r, code: int | None = None):
            assert r.status_code == code if code else r.status_code < 300, (r.status_code, r.text[:400])
            return r.json() if r.content else None

        def group(self, name: str) -> str:
            self.ok(s.post("/v1/groups", json={"group_id": self.id(name), "display_name": name}))
            return self.id(name)

        def person(
            self, name: str, *groups: str, barrier: str | None = None, compliance: bool = False
        ) -> str:
            self.ok(
                s.post(
                    "/v1/principals",
                    json={
                        "principal_id": self.id(name),
                        "display_name": name,
                        "groups": list(groups),
                        "barrier": barrier,
                        "is_compliance": compliance,
                    },
                )
            )
            return self.id(name)

        def label(self, *all_of: str) -> int:
            return self.ok(
                apps["policy"].post("/v1/labels:intern", json={"all_of": list(all_of), "any_of": []})
            )["label_id"]

        def room(self, creator: str, *others: str) -> str:
            return self.ok(
                s.post(
                    "/v1/spaces",
                    json={
                        "kind": "private",
                        "name": "Deal",
                        "created_by": creator,
                        "members": list(others),
                    },
                )
            )["space_id"]

        def division_room(self, base: str) -> tuple[str, str, str]:
            """A division, its administrator, and one room anybody in ``base`` may join."""
            div, adm = self.id("div"), self.person("divadm", base)
            self.ok(
                s.post(
                    "/v1/divisions",
                    json={"division_id": div, "display_name": div, "group_ids": [base], "actor": "system"},
                )
            )
            self.role(adm, "division_admin", div)
            sp = self.ok(
                s.post(
                    f"/v1/divisions/{div}/spaces", json={"actor": adm, "name": "Desk", "admission": [[base]]}
                )
            )
            return div, adm, sp["space_id"]

        def role(self, pid: str, role: str, scope: str = "*") -> None:
            self.ok(
                s.post(
                    "/v1/roles",
                    json={"principal_id": pid, "role": role, "scope_id": scope, "granted_by": "system"},
                )
            )

        def task(self, space: str, by: str) -> dict:
            return self.ok(
                s.post("/v1/tasks", json={"space_id": space, "requested_by": by, "agent_role": "lead"})
            )

        def read(self, task: dict, label: int) -> None:
            self.ok(
                s.post(
                    f"/v1/tasks/{task['task_id']}/reads",
                    json={"server": "store1", "items": [{"label_id": label, "object_ref": "rec-1"}]},
                )
            )

        def members(self, space: str) -> set[str]:
            return {
                r["principal_id"]
                for r in db.all("select principal_id from space_member where space_id = %s", space)
            }

        def bind(self, actor: str, space: str, code: int = 201, **more):
            return self.ok(
                s.post(
                    "/v1/channel-bindings",
                    json={
                        "actor": actor,
                        "space_id": space,
                        "provider": "teams",
                        "external_channel_id": f"C-{uuid.uuid4().hex[:8]}",
                        **more,
                    },
                ),
                code,
            )

        def callback(self, binding: dict, secret: str, **payload):
            from session_svc.teams.bridge.schemas import sign_bridge_payload

            raw, ts = json.dumps({"binding_id": binding["binding_id"], **payload}), str(int(time.time()))
            return s.post(
                "/v1/bridges/teams/callback",
                json={
                    "binding_id": binding["binding_id"],
                    "timestamp": ts,
                    "raw_body": raw,
                    "signature": sign_bridge_payload(secret, ts, raw.encode()),
                },
            )

    s.post(
        "/v1/agent-definitions",
        json={"role": "lead", "version": 1, "tools": ["store1.search", "actions.email_send"]},
    )
    return World()


WEBHOOK = "https://firm.webhook.office.com/webhookb2/T000/"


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
    from session_svc.tasks import creation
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


def test_rooms_post_only_to_addresses_the_installation_allows(apps, w, monkeypatch):
    from session_svc.teams.bridge.webhook_hosts import webhook_allowed

    fay = w.person("fay")
    room = w.room(fay)
    for bad in (
        "https://collector.example.com/hook",
        "https://hooks.slack.com.example.com/x",
        "https://xhooks.slack.com/x",
    ):
        w.bind(fay, room, 400, webhook_url=bad)
    assert webhook_allowed(WEBHOOK + "x") and webhook_allowed("https://acme.webhook.office.com/webhookb2/1")
    monkeypatch.setenv(
        "CONCLAVE_BRIDGE_WEBHOOK_HOSTS", "firm.webhook.office.com/webhookb2/T111/, *.acme.example"
    )
    assert webhook_allowed("https://firm.webhook.office.com/webhookb2/T111/B/x") and webhook_allowed(
        "https://chat.acme.example/x"
    )
    assert not webhook_allowed(WEBHOOK + "x") and not webhook_allowed("https://acme.example/x")
    assert not webhook_allowed("https://firm.webhook.office.com/webhookb2/T111/../T000/B/x")
    monkeypatch.setenv("CONCLAVE_BRIDGE_WEBHOOK_HOSTS", "")
    assert not webhook_allowed(WEBHOOK + "x")


def _posts(monkeypatch, *outcomes):
    """Stand in for Teams: each post is recorded and answered with the next outcome, then with success."""
    from session_svc.teams.bridge import outbound

    sent, answers = [], list(outcomes)

    def post(url, card):
        sent.append((url, json.dumps(card)))
        if answers:
            raise answers.pop(0)

    monkeypatch.setattr(outbound, "post_webhook", post)
    return sent


def _send_now(delivery_id: str) -> dict:
    """Run the sender for one room post, whenever it was due."""
    from session_svc.app import db
    from session_svc.notifications.delivery import sending

    sending.use_database(db)
    with db.tx() as conn:
        conn.execute(
            "update notification_delivery set next_attempt_at = now() + interval '1 day' where status = 'queued'"
        )
        conn.execute(
            "update notification_delivery set next_attempt_at = now() where room_delivery_id = %s",
            (delivery_id,),
        )
    with db.tx() as conn:
        sending.send_due(conn)
    sending.wait_for_sends()
    return db.one("select * from channel_delivery where delivery_id = %s", delivery_id)


def test_a_private_rooms_channel_learns_only_that_there_is_an_answer(apps, w, monkeypatch):
    from session_svc.app import db

    s, sent = apps["session"], _posts(monkeypatch)
    fay, eve = w.person("fay"), w.person("eve")
    room = w.room(fay, eve)
    b = w.bind(eve, room, webhook_url=WEBHOOK + "x", allowed_external_users={"U1": eve})
    t = w.task(room, fay)
    ap = w.ok(
        s.post(
            "/v1/approvals",
            json={
                "task_id": t["task_id"],
                "tool": "actions.email_send",
                "args_digest": "sha256:x",
                "summary": {"to": ["target@corp.example"], "subject": "Project Falcon", "body": "b"},
            },
        )
    )
    w.ok(s.post(f"/v1/tasks/{t['task_id']}/deliver", json={"body": {"text": "Covenant headroom is 0.3x"}}))
    rows = db.all("select * from channel_delivery where binding_id = %s", b["binding_id"])
    assert {r["kind"] for r in rows} >= {"approval_card", "agent_answer"} and ap
    cards = json.dumps([r["card_payload"] for r in rows])
    assert not any(x in cards for x in ("headroom", "Falcon", "target@corp"))
    answer = next(r for r in rows if r["kind"] == "agent_answer")
    assert _send_now(answer["delivery_id"])["status"] == "delivered"
    assert len(sent) == 1 and "headroom" not in sent[0][1]


def test_a_channel_post_is_tried_again_and_checked_again(apps, w, monkeypatch):
    from session_svc.app import db
    from session_svc.teams.bridge.outbound import WebhookGone

    monkeypatch.setenv("CONCLAVE_BRIDGE_WEBHOOK_HOSTS", "firm.webhook.office.com/webhookb2/T000/")
    s, base = apps["session"], w.group("base")
    _, adm, room = w.division_room(base)
    ann = w.person("ann", base)
    w.ok(s.post(f"/v1/spaces/{room}/members", json={"principal_id": ann, "added_by": ann}))
    b = w.bind(adm, room, webhook_url=WEBHOOK + "secret-part")

    def answer(text: str) -> dict:
        t = w.task(room, ann)
        w.ok(s.post(f"/v1/tasks/{t['task_id']}/deliver", json={"body": {"text": text}}))
        return db.one(
            "select * from channel_delivery where binding_id = %s order by created_at desc limit 1",
            b["binding_id"],
        )

    sent = _posts(monkeypatch, RuntimeError("the channel's webhook answered 503"))
    d = answer("The desk is flat")
    assert _send_now(d["delivery_id"])["status"] == "recorded"
    assert _send_now(d["delivery_id"])["status"] == "delivered"
    assert len(sent) == 2 and "The desk is flat" in sent[1][1]

    _posts(monkeypatch, WebhookGone("the channel's webhook answered 404"))
    assert _send_now(answer("Second")["delivery_id"])["status"] == "failed"

    sent = _posts(monkeypatch)
    d = answer("Third")
    w.ok(s.patch(f"/v1/channel-bindings/{b['binding_id']}", json={"actor": adm, "enabled": False}))
    assert _send_now(d["delivery_id"])["status"] == "blocked" and sent == []
    w.ok(s.patch(f"/v1/channel-bindings/{b['binding_id']}", json={"actor": adm, "enabled": True}))

    from session_svc.documents.artifacts import content_scan

    monkeypatch.setattr(
        content_scan, "latest_platform_config", lambda conn: {"export_deny_regex": "project\\s+falcon"}
    )
    d = answer("Update on Project Falcon")
    assert d["status"] == "blocked" and d["card_payload"] == {}


def test_a_signed_callback_speaks_for_the_holder_of_the_secret_only(apps, w):
    s, base = apps["session"], w.group("base")
    vic, mal = w.person("vic", base), w.person("mal", base)
    room = w.room(vic, mal)
    b = w.bind(mal, room, allowed_external_users={"U-MAL": mal, "U-VIC": vic})
    w.ok(
        s.post(
            f"/v1/channel-bindings/{b['binding_id']}/confirm-link",
            json={"actor": vic, "external_user_id": "U-VIC"},
        )
    )
    for action in ("message", "ask"):
        assert (
            w.callback(
                b, b["signing_secret"], external_user_id="U-VIC", action=action, text="I approve"
            ).status_code
            == 403
        )
        assert (
            w.callback(
                b, b["signing_secret"], external_user_id="U-MAL", action=action, text="Hello"
            ).status_code
            == 200
        )
    assert (
        s.post(f"/v1/channel-bindings/{b['binding_id']}/rotate-secret", json={"actor": vic}).status_code
        == 403
    )
    w.ok(s.post(f"/v1/channel-bindings/{b['binding_id']}/rotate-secret", json={"actor": mal}))

    _, adm, desk = w.division_room(base)
    boss = w.person("boss", base)
    w.role(boss, "platform_admin")
    w.ok(s.post(f"/v1/spaces/{desk}/members", json={"principal_id": vic, "added_by": vic}))
    b = w.bind(boss, desk, allowed_external_users={"U-VIC": vic})
    w.ok(
        s.post(
            f"/v1/channel-bindings/{b['binding_id']}/confirm-link",
            json={"actor": vic, "external_user_id": "U-VIC"},
        )
    )
    assert (
        w.callback(b, b["signing_secret"], external_user_id="U-VIC", action="message", text="Hi").status_code
        == 200
    )
    new = w.ok(s.post(f"/v1/channel-bindings/{b['binding_id']}/rotate-secret", json={"actor": adm}))[
        "signing_secret"
    ]
    assert w.callback(b, new, external_user_id="U-VIC", action="message", text="Hi").status_code == 403


def test_the_audit_log_filters_by_operation_and_holds_no_webhook_address(apps, w):
    from session_svc.app import db

    s, base, comp = apps["session"], w.group("base"), w.person("comp", compliance=True)
    _, adm, room = w.division_room(base)
    b = w.bind(adm, room, webhook_url=WEBHOOK + "SECRETTOKEN")
    for op in ("insert", "INSERT"):
        got = w.ok(
            s.get(
                "/v1/audit/events",
                params={"actor": comp, "stream": "channel_binding", "op": op, "record_id": b["binding_id"]},
            )
        )["events"]
        assert len(got) == 1 and got[0]["record"]["has_webhook"] is True
    stored = db.all(
        "select record::text as r from audit_event where stream = 'channel_binding' and record_id = %s",
        b["binding_id"],
    )
    assert stored and not any("SECRETTOKEN" in x["r"] for x in stored)


def test_the_label_rule_in_sql_is_the_label_rule(apps, w):
    from conclave_labels import Audience, permitted_label_ids
    from conclave_policy import flow_allowed, groups_of, load_catalog, viewer_permitted, who_cannot_read
    from session_svc.app import db

    g = [w.group(f"g{i}") for i in range(4)]
    combos = [
        ([], []),
        ([g[0]], []),
        ([g[0], g[1]], []),
        ([], [g[0], g[2]]),
        ([g[1]], [g[2], g[3]]),
        ([g[3]], [g[0]]),
    ]
    ids = [
        apps["policy"].post("/v1/labels:intern", json={"all_of": a, "any_of": o}).json()["label_id"]
        for a, o in combos
    ]
    for i, held in enumerate(([], [g[0]], [g[0], g[1]], [g[1], g[2]], [g[0], g[3]], g)):
        pid = w.person(f"p{i}", *held)
        ids.append(
            apps["policy"]
            .post("/v1/labels:intern", json={"all_of": [], "any_of": [f"user:{pid}"]})
            .json()["label_id"]
        )
        with db.tx() as conn:
            want = permitted_label_ids(load_catalog(conn), Audience.participants([groups_of(conn, pid)]))
            assert viewer_permitted(conn, pid) == want
            for lid in ids:
                assert (
                    flow_allowed(conn, [lid], [pid])
                    == (lid in want)
                    == (not who_cannot_read(conn, [pid], [lid]))
                )
            assert not flow_allowed(conn, [2_000_000_000], [pid]) and who_cannot_read(
                conn, [pid], [2_000_000_000]
            ) == {pid}


def test_data_servers_cannot_read_as_a_person():
    """Routes that name a person or show a room are for the app. A new one on ``ServiceCaller`` fails here."""
    from broker_svc.app import app as broker
    from conclave_service import ServiceCaller
    from session_svc.app import app as session

    people = {"viewer", "principal_id", "actor"}
    task_scoped = {
        "/v1/principals/{principal_id}",
        "/v1/artifacts/{artifact_id}",
        "/v1/tasks/{task_id}",
    }
    open_routes = [
        r.path
        for app in (session, broker)
        for r in app.routes
        if isinstance(r, APIRoute)
        and any(d.call is ServiceCaller.dependency for d in r.dependant.dependencies)
        and people & {p.name for p in (*r.dependant.query_params, *r.dependant.path_params)}
    ]
    assert set(open_routes) <= task_scoped


def test_only_the_app_may_name_the_person_it_reads_for(monkeypatch):
    import conclave_service
    from conclave_db.service_auth import ServiceIdentity
    from fastapi import HTTPException

    monkeypatch.setattr(conclave_service._auth, "mode", "k8s")
    conclave_service.require_app_caller(ServiceIdentity("conclave-edge-api", "edge"))
    for name, ns in (
        ("conclave-data", "data"),
        ("conclave-sandbox-mcp", "sandbox"),
        ("conclave-edge-api", "data"),
    ):
        with pytest.raises(HTTPException):
            conclave_service.require_app_caller(ServiceIdentity(name, ns))


def test_people_cannot_make_a_division_space_around_its_administrators(apps, w):
    s, base = apps["session"], w.group("base")
    div, _, _ = w.division_room(base)
    body = {
        "kind": "division",
        "name": "Forged",
        "created_by": w.person("ben", base),
        "division_id": div,
        "admission": [[base]],
    }
    assert s.post("/v1/spaces", json=body, headers={"X-Conclave-Service": "edge"}).status_code == 403


def test_settings_saved_from_an_old_form_are_refused_only_where_both_changed(apps, w):
    s = apps["session"]
    boss = w.person("boss")
    w.role(boss, "platform_admin")

    def save(base: int, **what):
        return s.post(
            "/v1/config/platform", json={"actor": boss, "reason": "test", "base_version": base, **what}
        )

    old = w.ok(s.get("/v1/config/platform"))
    seen, turns, seconds = old["version"], old["max_subagent_turns"], old["max_task_runtime_seconds"]
    more_turns, more_seconds = (41 if turns != 41 else 42), (1900 if seconds != 1900 else 2000)
    try:
        w.ok(save(seen, max_subagent_turns=more_turns))
        assert save(seen, max_subagent_turns=more_turns + 1).status_code == 409
        done = w.ok(save(seen, max_subagent_turns=turns, max_task_runtime_seconds=more_seconds))
        assert (done["max_subagent_turns"], done["max_task_runtime_seconds"]) == (more_turns, more_seconds)
        w.ok(s.put("/v1/spend/caps", json={"actor": boss, "scope_id": "*", "monthly_usd": 4321.5}))
        after = w.ok(save(done["version"], max_subagent_turns=more_turns + 2))
        assert after["version"] > done["version"] + 1 and "firm_monthly_spend_cap_usd" not in after
        assert w.ok(s.get("/v1/spend", params={"viewer": boss}))["caps"]["*"] == 4321.5
        assert "firm_monthly_spend_cap_usd" not in w.ok(s.get("/v1/config/platform"))
        assert save(10**9, max_subagent_turns=turns).status_code == 409
    finally:
        w.ok(s.put("/v1/spend/caps", json={"actor": boss, "scope_id": "*", "monthly_usd": None}))
        latest = w.ok(s.get("/v1/config/platform"))["version"]
        w.ok(save(latest, max_subagent_turns=turns, max_task_runtime_seconds=seconds))


def test_a_service_is_ready_once_it_has_reached_its_database():
    from conclave_service import create_app
    from fastapi.testclient import TestClient

    problems = [RuntimeError("no database")]

    def ready():
        if problems:
            raise problems[0]

    c = TestClient(create_app("probe", ready=ready))
    assert c.get("/readyz").status_code == 503 and c.get("/healthz").status_code == 200
    problems.clear()
    assert c.get("/readyz").status_code == 200
    problems.append(RuntimeError("restarting"))
    assert c.get("/readyz").status_code == 200


def test_a_second_different_decision_is_not_reported_as_recorded(apps, w):
    s = apps["session"]
    ann = w.person("ann")
    t = w.task(f"personal_{ann}", ann)
    a = w.ok(
        s.post(
            "/v1/approvals",
            json={
                "task_id": t["task_id"],
                "tool": "actions.email_send",
                "args_digest": "sha256:q",
                "summary": {"to": ["x@corp.example"], "subject": "s", "body": "b"},
            },
        )
    )
    path = f"/v1/approvals/{a['approval_id']}/decide"
    assert w.ok(s.post(path, json={"principal_id": ann, "allow": True}))["status"] == "approved"
    assert w.ok(s.post(path, json={"principal_id": ann, "allow": True}))["status"] == "approved"
    late = s.post(path, json={"principal_id": ann, "allow": False})
    assert late.status_code == 409 and "not recorded" in late.json()["detail"]


def test_open_rooms_hear_of_approvals_and_notices_at_once(apps, w, monkeypatch):
    """The web app reloads a room when told to, so whatever appears in one has to be announced."""
    from session_svc.live.hub.live_hub import hub

    heard, real = [], hub.publish_space_event
    monkeypatch.setattr(
        hub, "publish_space_event", lambda sid, kind, **k: (heard.append((sid, kind)), real(sid, kind, **k))
    )
    s = apps["session"]
    ann, ben = w.person("ann"), w.person("ben")
    room = w.room(ann)
    assert (room, "message") in heard
    t = w.task(room, ann)
    heard.clear()
    a = w.ok(
        s.post(
            "/v1/approvals",
            json={
                "task_id": t["task_id"],
                "tool": "actions.email_send",
                "args_digest": "sha256:q",
                "summary": {"to": ["x@corp.example"], "subject": "s", "body": "b"},
            },
        )
    )
    assert (room, "message") in heard
    heard.clear()
    w.ok(s.post(f"/v1/approvals/{a['approval_id']}/decide", json={"principal_id": ann, "allow": True}))
    assert (room, "approval") in heard
    heard.clear()
    w.ok(s.post(f"/v1/spaces/{room}/members", json={"principal_id": ben, "added_by": ann}))
    assert (room, "message") in heard


def test_an_approved_email_that_did_not_go_out_is_reported_once(apps, w):
    from session_svc.app import db

    s, deal = apps["session"], w.group("deal")
    ann, ben = w.person("ann", deal), w.person("ben", deal)
    room, label = w.room(ann, ben), w.label(deal)
    t = w.task(room, ann)
    w.read(t, label)
    a = w.ok(
        s.post(
            "/v1/approvals",
            json={
                "task_id": t["task_id"],
                "tool": "actions.email_send",
                "args_digest": "sha256:q",
                "summary": {"to": ["x@corp.example"], "subject": "s", "body": "b"},
            },
        )
    )
    path, report = (
        f"/v1/approvals/{a['approval_id']}/delivery",
        {"status": "failed", "outbox_id": w.id("ob"), "reason": "The mail server was down."},
    )
    assert s.post(path, json=report).status_code == 409
    with db.tx() as conn:
        conn.execute("update approval set status = 'approved' where approval_id = %s", (a["approval_id"],))
    for _ in range(2):
        w.ok(s.post(path, json=report))
    said = [
        m
        for m in db.all("select * from message where space_id = %s and kind = 'event'", room)
        if "not sent" in m["body"]["text"]
    ]
    assert len(said) == 1 and said[0]["label_ids"] == [label] and "mail server" in said[0]["body"]["text"]
    told = db.all(
        "select principal_id, severity from notification where kind = 'approval.not_delivered' and space_id = %s",
        room,
    )
    assert told == [{"principal_id": ann, "severity": "alert"}]
    assert s.post("/v1/approvals/apr_none/delivery", json=report).status_code == 404


def test_reactivation_after_pre_upgrade_deactivation_rotates_personal_epoch(apps, w):
    """C2: Someone deactivated before the upgrade left their personal epoch open; reactivation rotates it."""
    from session_svc.app import db

    s, b, deal = apps["session"], apps["broker"], w.group("deal")
    ann = w.person("ann", deal)
    label = w.label(deal)
    with db.tx() as conn:
        conn.execute("delete from principal_group where principal_id = %s", (ann,))
        conn.execute("update principal set active = false, can_act = false where principal_id = %s", (ann,))
    w.ok(
        s.patch(
            f"/scim/v2/Users/{ann}", json={"Operations": [{"op": "replace", "path": "active", "value": True}]}
        )
    )
    ep = db.one(
        "select epoch, permitted_label_ids from epoch where space_id = %s and ended_at is null",
        f"personal_{ann}",
    )
    assert ep["epoch"] >= 2 and label not in ep["permitted_label_ids"]
    t = w.task(f"personal_{ann}", ann)
    assert (
        b.post("/v1/task-tokens", json={"task_id": t["task_id"], "tool": "store1.search"}).status_code == 200
    )
    assert label not in w.ok(s.get(f"/v1/spaces/personal_{ann}/epochs/{t['epoch']}"))["permitted_label_ids"]

    ben = w.person("ben", deal)
    with db.tx() as conn:
        conn.execute("delete from principal_group where principal_id = %s", (ben,))
        conn.execute("update principal set active = false, can_act = false where principal_id = %s", (ben,))
    w.ok(s.put(f"/scim/v2/Users/{ben}", json={"userName": ben, "displayName": "Ben", "active": True}))
    ep_b = db.one(
        "select epoch, permitted_label_ids from epoch where space_id = %s and ended_at is null",
        f"personal_{ben}",
    )
    assert ep_b["epoch"] >= 2 and label not in ep_b["permitted_label_ids"]


def test_division_webhooks_omit_answer_text_until_hosts_are_pinned(apps, w, monkeypatch):
    """C4: Until CONCLAVE_BRIDGE_WEBHOOK_HOSTS is explicitly set, division room webhooks get text-free cards."""
    from session_svc.app import db

    monkeypatch.delenv("CONCLAVE_BRIDGE_WEBHOOK_HOSTS", raising=False)
    s, base = apps["session"], w.group("base")
    _, adm, room = w.division_room(base)
    ann = w.person("ann", base)
    w.ok(s.post(f"/v1/spaces/{room}/members", json={"principal_id": ann, "added_by": ann}))
    b = w.bind(
        adm,
        room,
        webhook_url="https://prod-12.westus.logic.azure.com/workflows/abc/triggers/manual/paths/invoke",
    )
    sent = _posts(monkeypatch)
    t = w.task(room, ann)
    w.ok(
        s.post(f"/v1/tasks/{t['task_id']}/deliver", json={"body": {"text": "Confidential leverage is 4.9x"}})
    )
    d = db.one(
        "select * from channel_delivery where binding_id = %s order by created_at desc limit 1",
        b["binding_id"],
    )
    assert "4.9x" not in json.dumps(d["card_payload"])
    assert _send_now(d["delivery_id"])["status"] == "delivered"
    assert len(sent) == 1 and "4.9x" not in sent[0][1]

    monkeypatch.setenv("CONCLAVE_BRIDGE_WEBHOOK_HOSTS", "prod-12.westus.logic.azure.com/workflows/abc/")
    t2 = w.task(room, ann)
    w.ok(s.post(f"/v1/tasks/{t2['task_id']}/deliver", json={"body": {"text": "Pinned answer 5.1x"}}))
    d2 = db.one(
        "select * from channel_delivery where binding_id = %s order by created_at desc limit 1",
        b["binding_id"],
    )
    assert "5.1x" in json.dumps(d2["card_payload"])


def test_pre_upgrade_null_secret_holder_tells_caller_to_rotate(apps, w):
    """C3: A binding whose secret_issued_to is null tells the caller to replace its secret once."""
    from session_svc.app import db

    base = w.group("base")
    ann = w.person("ann", base)
    room = w.room(ann)
    b = w.bind(ann, room, allowed_external_users={"U-ANN": ann})
    with db.tx() as conn:
        conn.execute(
            "update channel_binding set secret_issued_to = null where binding_id = %s", (b["binding_id"],)
        )
    r = w.callback(b, b["signing_secret"], external_user_id="U-ANN", action="message", text="Hi")
    assert r.status_code == 403 and "replace this channel's secret once" in r.json()["detail"]


def test_scim_put_group_rename_keeps_members(apps, w):
    """C6: A SCIM PUT that omits members only renames the group instead of removing everyone."""
    from session_svc.app import db

    s, g = apps["session"], w.group("rename_grp")
    ivy, jon = w.person("ivy", g), w.person("jon", g)
    w.ok(s.put(f"/scim/v2/Groups/{g}", json={"displayName": "Renamed Group"}))
    left = [
        r["principal_id"]
        for r in db.all(
            "select principal_id from principal_group where group_id = %s order by principal_id", g
        )
    ]
    assert left == sorted([ivy, jon])
    w.ok(s.put(f"/scim/v2/Groups/{g}", json={"displayName": "Cleared Group", "members": []}))
    assert db.all("select principal_id from principal_group where group_id = %s", g) == []


def test_periodic_job_enforces_pre_upgrade_ethical_walls(apps, w):
    """C7: Ethical walls declared before an upgrade are enforced by the periodic sweep."""
    from session_svc.app import db
    from session_svc.automation.jobs import run_job

    base = w.group("base")
    a_side, b_side = w.id("wa"), w.id("wb")
    ann = w.person("ann", base, barrier=a_side)
    ben = w.person("ben", base, barrier=b_side)
    room = w.room(ann, ben)
    with db.tx() as conn:
        lo, hi = sorted((a_side, b_side))
        conn.execute(
            "insert into barrier_conflict (barrier_a, barrier_b, description, created_by) values (%s, %s, 'pre-upgrade', %s)",
            (lo, hi, ann),
        )
    run_job(db, "enforce_ethical_walls")
    remaining = {
        r["principal_id"] for r in db.all("select principal_id from space_member where space_id = %s", room)
    }
    assert remaining == {ann}
