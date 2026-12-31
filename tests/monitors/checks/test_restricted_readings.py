from __future__ import annotations

import json
import uuid
from datetime import UTC, datetime, timedelta

from session_svc.monitors.rules.values import parse_value

from tests.conftest import ok
from tests.monitors.checks.helpers import (
    _act,
    _add_member,
    _claim,
    _create,
    _finish,
    _get,
    _reading,
    _reads,
    _room,
)


def test_restricted_prior_reading_never_leaks_into_suspicious_problems_alerts_or_brief(cf, tx):
    from session_svc.monitors.checks import alerts as checks_alerts
    from session_svc.monitors.checks import taking_readings
    from session_svc.notifications.morning_brief.building import build_brief

    s, t = cf.s, cf.tag
    g_sec = cf.group("sec")
    lbl_sec = cf.label(all_of=[g_sec])
    alice = cf.principal("alice", "Alice", groups=[g_sec])
    bob = cf.principal("bob", "Bob")
    room = cf.space(alice, [bob], name=f"MonRoom {t}")

    mon_data = s.post(
        f"/v1/spaces/{room}/monitors",
        json={
            "created_by": alice,
            "name": f"Watch {t}",
            "subjects": ["Acme"],
            "figures": [{"name": "Exposure"}],
            "conditions": [
                {"type": "change", "since": "baseline", "by": "10%", "relative": True},
                {"type": "change", "since": "last", "by": "10%", "relative": True},
            ],
            "schedule": {"every": "weekday", "time": "08:00"},
            "tell": "everyone",
            "post_in_room": False,
        },
    ).json()
    mon_id, sid, fid = mon_data["monitor_id"], mon_data["subjects"][0]["id"], mon_data["figures"][0]["id"]

    with tx() as conn:
        conn.execute(
            "update monitor set baseline_at = now() - interval '4 hours' where monitor_id = %s", (mon_id,)
        )
        conn.execute(
            "update monitor_check set status = 'ok', ended_at = now() - interval '4 hours' where monitor_id = %s and status = 'running'",
            (mon_id,),
        )
        m = conn.execute("select * from monitor where monitor_id = %s", (mon_id,)).fetchone()

        def add_chk(cid: str, labels: list[int], status: str, ago: str) -> None:
            conn.execute(
                f"insert into monitor_check (check_id, monitor_id, space_id, epoch, label_ids, status, trigger, created_at, ended_at) "
                f"values (%s, %s, %s, 1, %s, %s, 'manual', now() - interval '{ago}', now() - interval '{ago}')",
                (cid, mon_id, room, labels, status),
            )

        c0, c1, c2, c2b, c2c, c3 = (f"mck{k}_{t}" for k in ("0", "1", "2", "2b", "2c", "3"))
        add_chk(c0, [], "ok", "3 hours")
        r0 = checks_alerts.save_reading(
            conn, m, c0, 1, [], sid, fid, checks_alerts.Found("value", typed=parse_value("$10M"))
        )
        conn.execute(
            "update monitor_reading set created_at = now() - interval '3 hours' where reading_id = %s",
            (r0["reading_id"],),
        )

        add_chk(c1, [lbl_sec], "ok", "2 hours")
        r1 = checks_alerts.save_reading(
            conn,
            m,
            c1,
            1,
            [lbl_sec],
            sid,
            fid,
            checks_alerts.Found(
                "value",
                typed=parse_value("$12M"),
                as_of=datetime(2026, 2, 1, tzinfo=UTC).date(),
                as_of_text="2026-02-01",
            ),
        )
        conn.execute(
            "update monitor_reading set created_at = now() - interval '2 hours' where reading_id = %s",
            (r1["reading_id"],),
        )
        conn.execute(
            "update epoch set permitted_label_ids = array_append(permitted_label_ids, %s) where space_id = %s and epoch = 1",
            (lbl_sec, room),
        )

        def take_att(cid: str, ago: str, found, reading_ago: str | None = None):
            add_chk(cid, [], "attention", ago)
            _, probs = taking_readings.take_readings(
                conn, m, {(sid, fid): found}, check_id=cid, epoch=1, labels=[]
            )
            conn.execute("update monitor_check set problem = %s where check_id = %s", ("; ".join(probs), cid))
            conn.execute(
                f"update monitor_reading set created_at = now() - interval '{reading_ago or ago}' where check_id = %s",
                (cid,),
            )
            return probs

        probs_a = take_att(c2, "1 hour", checks_alerts.Found("value", typed=parse_value("$12B")))
        probs_d = take_att(
            c2b,
            "50 minutes",
            checks_alerts.Found(
                "value",
                typed=parse_value("$15M"),
                as_of=datetime(2026, 1, 1, tzinfo=UTC).date(),
                as_of_text="2026-01-01",
            ),
        )
        probs_c = take_att(
            c2c,
            "40 minutes",
            checks_alerts.Found("value", typed=parse_value("€15M")),
            reading_ago="3 hours 30 minutes",
        )

        add_chk(c3, [], "ok", "0 seconds")
        alerts_b, _ = taking_readings.take_readings(
            conn,
            m,
            {(sid, fid): checks_alerts.Found("value", typed=parse_value("$25M"))},
            check_id=c3,
            epoch=1,
            labels=[],
        )
        checks_alerts.raise_alerts(
            conn,
            m,
            conn.execute("select * from space where space_id = %s", (room,)).fetchone(),
            alerts_b,
            epoch=1,
        )

        c2_labels = conn.execute("select label_ids from monitor_check where check_id = %s", (c2,)).fetchone()[
            "label_ids"
        ]
        c2c_labels = conn.execute(
            "select label_ids from monitor_check where check_id = %s", (c2c,)
        ).fetchone()["label_ids"]
        r2_labels = conn.execute(
            "select label_ids from monitor_reading where check_id = %s", (c2,)
        ).fetchone()["label_ids"]

    assert (
        "$12m" not in " ".join(probs_a).lower()
        and "2026-02-01" not in " ".join(probs_d)
        and "$12m" not in " ".join(probs_c).lower()
    )
    assert lbl_sec in c2_labels and lbl_sec in c2c_labels and lbl_sec in r2_labels

    last_cond = mon_data["conditions"][1]["id"]
    assert lbl_sec in next(a for a in alerts_b if a["condition"] == last_cond)["label_ids"]
    assert all(
        "$12m" not in str(a.get("before", "")).lower() and "$12m" not in str(a.get("summary", "")).lower()
        for a in alerts_b
    )

    detail = s.get(f"/v1/monitors/{mon_id}", params={"viewer": bob}).json()
    assert "$12m" not in json.dumps(detail).lower() and all(
        a["condition"] != last_cond for a in detail["alerts"]
    )
    assert not any(
        mon_id in (n.get("link") or "")
        for n in s.get("/v1/notifications", params={"principal_id": bob}).json()["items"]
    )
    assert any(
        mon_id in (n.get("link") or "")
        for n in s.get("/v1/notifications", params={"principal_id": alice}).json()["items"]
    )

    def brief_has(who: str) -> bool:
        with tx() as conn:
            sec = next((x for x in build_brief(conn, who)["sections"] if x["id"] == "alerts"), None)
            return any(mon_id in (ln.get("link") or "") for ln in (sec["lines"] if sec else []))

    assert not brief_has(bob) and brief_has(alice)
    ok(s.post("/v1/entitlements/events", json={"principal_id": alice, "group_id": g_sec, "op": "remove"}))
    assert not brief_has(alice)


def test_multi_condition_limit_alert_does_not_leak_restricted_prior_reading(cf, tx):
    from session_svc.monitors.checks import alerts as checks_alerts
    from session_svc.monitors.checks import taking_readings

    tag = cf.tag
    g_open, g_deal = cf.group("open"), cf.group("deal")
    ada = cf.principal("ada", "Ada", groups=[g_open, g_deal])
    bo = cf.principal("bo", "Bo", groups=[g_open])
    pub_lid, deal_lid = cf.label(all_of=[g_open]), cf.label(all_of=[g_deal])
    ada_room = cf.space(ada, name=f"MonRoom {tag}")

    mon_id, now = f"mon_{tag}", datetime.now(UTC)
    conditions = [
        {
            "id": "c_base",
            "type": "change",
            "by": "1%",
            "since": "baseline",
            "direction": "down",
            "relative": False,
        },
        {"id": "c_lim", "type": "below", "limit": "10%"},
    ]
    with tx() as conn:
        conn.execute(
            "insert into monitor (monitor_id, space_id, epoch, label_ids, created_by, run_as, name, subjects, figures, conditions, state, tell, tell_people, tripped, baseline_at) "
            "values (%s, %s, 1, %s, %s, %s, 'Covenant watch', %s, %s, %s, 'watching', 'people', %s, '{}', %s)",
            (
                mon_id,
                ada_room,
                [pub_lid],
                ada,
                ada,
                json.dumps([{"id": "s1", "name": "Northwind"}]),
                json.dumps([{"id": "f1", "name": "Headroom"}]),
                json.dumps(conditions),
                [ada, bo],
                now - timedelta(hours=3),
            ),
        )
        chk1, chk2, chk3 = f"mch1_{tag}", f"mch2_{tag}", f"mch3_{tag}"
        for cid, lid, val, hrs in ((chk1, pub_lid, "15.0%", 2), (chk2, deal_lid, "12.4%", 1)):
            conn.execute(
                "insert into monitor_check (check_id, monitor_id, space_id, epoch, label_ids, trigger, status) values (%s,%s,%s,1,%s,'manual','ok')",
                (cid, mon_id, ada_room, [lid]),
            )
            checks_alerts.save_reading(
                conn,
                {"monitor_id": mon_id, "space_id": ada_room},
                cid,
                1,
                [lid],
                "s1",
                "f1",
                checks_alerts.Found("value", typed=parse_value(val)),
            )
            conn.execute(
                "update monitor_reading set created_at = %s where check_id = %s",
                (now - timedelta(hours=hrs), cid),
            )
        conn.execute(
            "insert into monitor_check (check_id, monitor_id, space_id, epoch, label_ids, trigger, status) values (%s,%s,%s,1,%s,'manual','running')",
            (chk3, mon_id, ada_room, [pub_lid]),
        )
        mon = conn.execute("select * from monitor where monitor_id = %s", (mon_id,)).fetchone()
        alerts, _ = taking_readings.take_readings(
            conn,
            mon,
            {("s1", "f1"): checks_alerts.Found("value", typed=parse_value("8.0%"))},
            check_id=chk3,
            epoch=1,
            labels=[pub_lid],
        )

    lim_alert = next(a for a in alerts if a["condition"] == "c_lim")
    assert "12.4%" not in lim_alert["summary"] and lim_alert["before"] == ""


def test_inherited_unit_from_restricted_prior_reading_taints_new_reading(w):
    room = _room(w)
    m = _create(w, room, figures=[{"name": "Exposure"}], conditions=[{"type": "above", "limit": "$500m"}])
    mid, sid, fid = m["monitor_id"], m["subjects"][0]["id"], m["figures"][0]["id"]
    g_sec = w["f"].group(f"unit_sec_{uuid.uuid4().hex[:6]}", raw=True)
    ok(
        w["s"].post(
            "/v1/entitlements/events", json={"principal_id": w["ada"], "group_id": g_sec, "op": "add"}
        )
    )
    lbl_sec = w["f"].label(all_of=[g_sec])
    w["f"].sql(
        "update epoch set permitted_label_ids = array_append(permitted_label_ids, %s) where space_id = %s and epoch = 1",
        lbl_sec,
        room,
    )

    (first_claim,) = _claim(w)
    _reads(
        w,
        first_claim["task_id"],
        "store1",
        {
            "label_id": lbl_sec,
            "object_ref": "exp-1",
            "evidence": {"kind": "sql_row", "title": "Northwind Logistics", "fields": {"exposure": 120}},
        },
    )
    _finish(
        w, first_claim["task_id"], [_reading(m, source_id="exp-1", field="exposure", value="120", unit="$M")]
    )

    _act(w, mid, "check")
    (second_claim,) = _claim(w)
    _reads(
        w,
        second_claim["task_id"],
        "store1",
        {
            "object_ref": "exp-2",
            "evidence": {"kind": "sql_row", "title": "Northwind Logistics", "fields": {"exposure": 150}},
        },
    )
    _finish(
        w, second_claim["task_id"], [_reading(m, source_id="exp-2", field="exposure", value="150", unit="")]
    )

    rows = w["f"].sql(
        "select shown, label_ids from monitor_reading where monitor_id = %s and subject_id = %s and figure_id = %s order by created_at",
        mid,
        sid,
        fid,
    )
    assert len(rows) == 2 and rows[-1]["shown"] == "$150m" and lbl_sec in rows[-1]["label_ids"]


def test_personal_session_auto_title_stays_out_of_monitor_safe_titles(w, tx):
    from session_svc.monitors.checks import alerts as checks_alerts
    from session_svc.monitors.checks import lifecycle
    from session_svc.notifications.delivery.composing import outside_message
    from session_svc.notifications.morning_brief.building import build_brief, outside_brief

    secret_prompt = f"Acquisition bid for Project Zeus {uuid.uuid4().hex[:6]}"
    ps = w["f"].space(w["ada"], name="New chat", kind="personal")
    w["f"].sql("update space set title_customized = false where space_id = %s", ps)
    w["f"].message(ps, w["ada"], secret_prompt)
    m = _create(w, ps)
    mid, sid, fid = m["monitor_id"], m["subjects"][0]["id"], m["figures"][0]["id"]
    with tx() as conn:
        mon = conn.execute("select * from monitor where monitor_id = %s", (mid,)).fetchone()
        sp = conn.execute("select * from space where space_id = %s", (ps,)).fetchone()
        assert "Project Zeus" in sp["name"]
        checks_alerts.raise_alerts(
            conn,
            mon,
            sp,
            [
                {
                    "subject": sid,
                    "figure": fid,
                    "condition": mon["conditions"][0]["id"],
                    "label_ids": [],
                    "summary": "Breach",
                    "key": f"k_{mid}",
                }
            ],
            epoch=1,
        )
        lifecycle.pause(conn, mon, "paused for test")
        notifs = conn.execute(
            "select * from notification where principal_id = %s and space_id = %s", (w["ada"], ps)
        ).fetchall()
        assert len(notifs) >= 2
        for n in notifs:
            assert "Project Zeus" not in n["safe_title"] and "Project Zeus" not in json.dumps(
                outside_message(conn, n, allow_body=False)
            )
        assert "Project Zeus" not in json.dumps(
            outside_brief(conn, build_brief(conn, w["ada"]), allow_body=False)
        )


def test_prejoin_null_epoch_check_stays_hidden_after_share(w):
    room = _room(w)
    m = _create(w, room)
    mid, sql = m["monitor_id"], w["f"].sql
    secret_err = f"EPOCH1_SECRET_FAILURE_{uuid.uuid4().hex[:6]}"
    assert sql("select epoch from monitor_check where monitor_id = %s", mid)[0]["epoch"] == 1
    sql(
        "update monitor_check set status = 'ok', ended_at = now() - interval '2 hours' where monitor_id = %s and status = 'running'",
        mid,
    )
    sql(
        "insert into monitor_check (check_id, monitor_id, space_id, epoch, label_ids, status, trigger, problem, created_at, ended_at) "
        "values (%s, %s, %s, null, '{}', 'failed', 'manual', %s, now() - interval '1 hour', now() - interval '1 hour')",
        f"mck_null_{uuid.uuid4().hex[:6]}",
        mid,
        room,
        secret_err,
    )
    _add_member(w, room, w["dee"])
    ok(_act(w, mid, "share"))
    assert secret_err not in json.dumps(_get(w, mid, w["dee"]))
    assert secret_err not in json.dumps(
        w["s"].get("/v1/monitors", params={"viewer": w["dee"], "space_id": room}).json()["monitors"]
    )
