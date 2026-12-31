from __future__ import annotations

import json
import os
import threading
import time
from contextlib import contextmanager
from decimal import Decimal

import psycopg
from psycopg.rows import dict_row

from tests.conftest import ok
from tests.database.folded_tables.helpers import refused


@contextmanager
def undone():
    """A connection of the tests' own whose work is taken back, so that nothing of it is left for another test."""
    with psycopg.connect(os.environ["CONCLAVE_APP_DB_URL"], row_factory=dict_row) as conn:
        try:
            yield conn
        finally:
            conn.rollback()


class Counted:
    """A connection that counts what is asked of it."""

    def __init__(self, conn) -> None:
        self.conn, self.queries = conn, 0

    def execute(self, *args, **kwargs):
        self.queries += 1
        return self.conn.execute(*args, **kwargs)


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
