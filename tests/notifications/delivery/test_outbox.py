from __future__ import annotations

from tests.notifications.delivery.helpers import _approval


def test_grouped_alerts_never_swallow_second_breach_or_overwrite_first(w, mailbox):
    """Correctness 4: distinct alerts stay readable and reach external channels; non-alert grouping never swallows updates after fan-out."""
    from session_svc.notifications import notify as notify_mod
    from session_svc.notifications.delivery import queueing

    w.prefs(w.ada, channels={"alerts": {"email": True}, "replies": {"email": True}})
    group_key = f"monitor-alert:mon_{w.tag}"
    with w.tx() as conn:
        for key, title, body in [
            ("A", "Company A breached leverage", "Company A rose to 5.1x (limit 4.5x)"),
            ("B", "Company B breached headroom", "Company B fell to 6.0% (limit 10%)"),
        ]:
            notify_mod.notify(
                conn,
                [w.ada],
                kind="monitor.alert",
                title=title,
                safe_title="Monitor alert",
                body=body,
                link=f"/monitors/mon_{w.tag}",
                space_id=w.room,
                epoch=1,
                severity="alert",
                dedupe_key=f"alert:{w.tag}:{key}",
                group_key=group_key,
                group_title="{n} alerts on Credit Watchlist",
            )
            assert queueing.fan_out(conn) >= 1
        deliveries = conn.execute(
            "select d.delivery_id from notification_delivery d join notification n using (notification_id) where n.principal_id = %s and n.kind = 'monitor.alert'",
            (w.ada,),
        ).fetchall()
    assert len(deliveries) >= 2
    bodies = {n["body"] for n in w.news(w.ada) if n["kind"] == "monitor.alert"}
    assert "Company A rose to 5.1x (limit 4.5x)" in bodies and "Company B fell to 6.0% (limit 10%)" in bodies

    reply_group = f"reply:thr_{w.tag}"
    with w.tx() as conn:

        def post_reply(k: str, title: str, body: str) -> None:
            notify_mod.notify(
                conn,
                [w.ada],
                kind="reply",
                title=title,
                safe_title=title,
                body=body,
                space_id=w.room,
                epoch=1,
                dedupe_key=f"{k}:{w.tag}",
                group_key=reply_group,
                group_title="{n} replies",
            )

        post_reply("r1", "First reply", "One")
        post_reply("r2", "Second reply", "Two")
        assert queueing.fan_out(conn) == 1
        post_reply("r3", "Third reply", "Three")
        assert queueing.fan_out(conn) == 1


def test_outbox_gather_recovers_after_failure_or_crash_checks_siblings_and_keeps_approval_buttons(w, mailbox):
    """Correctness 5: gathered siblings survive transient failures and worker crashes without duplicates, pass all per-notification checks, and never fold approvals."""
    from session_svc.notifications import notify as notify_mod
    from session_svc.notifications.delivery import claiming, queueing, results

    w.prefs(w.ada, channels={"mentions": {"email": True}, "approvals": {"email": True}})
    due_for = lambda conn, who: conn.execute(
        "update notification_delivery set next_attempt_at = now() - interval '1 second' where principal_id = %s and status = 'queued'",
        (who,),
    )
    claim_for = lambda conn, who, lim=10: [
        c for c in claiming.claim(conn, ["email"], lim) if c["principal_id"] == who
    ]

    with w.tx() as conn:
        for i in range(4):
            notify_mod.notify(
                conn,
                [w.ada],
                kind="mention",
                title=f"Mention #{i}",
                safe_title=f"Mention #{i}",
                body=f"Message {i}",
                link=f"/spaces/{w.room}",
                space_id=w.room,
                epoch=1,
                dedupe_key=f"gather:{w.tag}:{i}",
            )
        assert queueing.fan_out(conn) == 4
        due_for(conn, w.ada)
        first = claim_for(conn, w.ada)
        assert len(first) == 1 and "4 new notifications" in first[0]["message"]["title"]

        results.record_result(
            conn, first[0]["delivery_id"], first[0]["attempt"], ok=False, error="503 Temporary Unavailable"
        )
        due_for(conn, w.ada)
        retried = claim_for(conn, w.ada)
        assert len(retried) == 1 and "4 new notifications" in retried[0]["message"]["title"]
        assert all(
            r["status"] == "sending"
            for r in conn.execute(
                "select status from notification_delivery where principal_id = %s and channel = 'email'",
                (w.ada,),
            ).fetchall()
        )

        conn.execute(
            "update notification_delivery set lease_until = now() - interval '1 second' where delivery_id = %s",
            (retried[0]["delivery_id"],),
        )
        recovered = claim_for(conn, w.ada)
        assert len(recovered) == 1 and "4 new notifications" in recovered[0]["message"]["title"]
        assert (
            results.record_result(
                conn, retried[0]["delivery_id"], retried[0]["attempt"], ok=False, error="late"
            )
            is None
        )
        assert (
            results.record_result(conn, recovered[0]["delivery_id"], recovered[0]["attempt"], ok=True)
            == "sent"
        )
        assert claim_for(conn, w.ada) == []

    w.prefs(
        w.ben,
        channels={"mentions": {"email": True}, "approvals": {"email": True}, "replies": {"email": True}},
    )
    muted_room = w.make_room(f"Muted {w.tag}", [w.ada, w.ben])
    w.read(w.ben, room=muted_room, muted=True)
    with w.tx() as conn:
        for i in range(4):
            notify_mod.notify(
                conn,
                [w.ben],
                kind="mention",
                title=f"Fresh #{i}",
                safe_title=f"Fresh #{i}",
                space_id=w.room,
                epoch=1,
                dedupe_key=f"fresh:{w.tag}:{i}",
            )
        notify_mod.notify(
            conn,
            [w.ben],
            kind="mention",
            title="Ancient",
            safe_title="Ancient",
            space_id=w.room,
            epoch=1,
            dedupe_key=f"old:{w.tag}",
        )
        notify_mod.notify(
            conn,
            [w.ben],
            kind="reply",
            title="Muted reply",
            safe_title="Muted reply",
            space_id=muted_room,
            epoch=1,
            dedupe_key=f"muted:{w.tag}",
        )
        assert queueing.fan_out(conn) >= 5
        conn.execute(
            "update notification set created_at = now() - interval '100 hours' where principal_id = %s and dedupe_key = %s",
            (w.ben, f"old:{w.tag}"),
        )
        muted_nid = conn.execute(
            "select notification_id from notification where principal_id = %s and dedupe_key = %s",
            (w.ben, f"muted:{w.tag}"),
        ).fetchone()["notification_id"]
        conn.execute(
            "insert into notification_delivery (delivery_id, kind, channel, principal_id, notification_id, target) values (%s, 'notification', 'email', %s, %s, '') on conflict do nothing",
            (f"ndl_m_{w.tag}", w.ben, muted_nid),
        )
    apr_id = _approval(w, w.task(w.ben), key=f"keepbtn-{w.tag}")
    w.settle()
    with w.tx() as conn:
        queueing.fan_out(conn)
        due_for(conn, w.ben)
        ben_claimed = claim_for(conn, w.ben, 20)
    kinds = {c["message"]["kind"]: c["message"] for c in ben_claimed}
    assert "approval.waiting" in kinds and kinds["approval.waiting"]["source"]["approval_id"] == apr_id
    assert "summary" in kinds and kinds["summary"]["title"] == "4 new notifications"
    assert all(
        "Ancient" not in item["title"] and "Muted reply" not in item["title"]
        for item in kinds["summary"]["items"]
    )
