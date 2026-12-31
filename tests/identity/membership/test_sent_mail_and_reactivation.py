from __future__ import annotations

import json

from tests.identity.membership.helpers import _posts, _send_now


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
