from __future__ import annotations

import json

from tests.notifications.delivery.helpers import _approval, _ok


def test_teams_channel_service_url_rejects_untrusted_and_unlinked_overwrites(c):
    """Only verified Microsoft Teams connector hosts may be stored, and unlinked or repeat install events cannot overwrite an existing channel's address."""
    conv_id = f"19:room_{c.tag}@thread.tacv2"
    legit_url = "https://smba.trafficmanager.net/amer/"
    alt_legit_url = "https://smba.trafficmanager.net/emea/"
    attacker_url = "https://attacker-controlled.trafficmanager.net/"

    _ok(
        c.post(
            "/v1/chat/teams/events",
            {
                "event_id": f"t-init-{c.tag}",
                "type": "installed",
                "workspace_id": "W1",
                "user_id": "U_LEGIT",
                "scope": "channel",
                "conversation_id": conv_id,
                "service_url": legit_url,
            },
        )
    )
    for suffix, url in (("poison", attacker_url), ("alt", alt_legit_url)):
        _ok(
            c.post(
                "/v1/chat/teams/events",
                {
                    "event_id": f"t-{suffix}-{c.tag}",
                    "type": "message",
                    "workspace_id": "W1",
                    "user_id": "U_UNLINKED_OUTSIDER",
                    "scope": "channel",
                    "conversation_id": conv_id,
                    "service_url": url,
                    "text": "hi",
                },
            )
        )
    ben_u = c.link(c.ben, "teams")
    _ok(
        c.post(
            "/v1/chat/teams/events",
            {
                "event_id": f"t-unver-{c.tag}",
                "type": "message",
                "workspace_id": "W1",
                "user_id": ben_u,
                "scope": "channel",
                "conversation_id": conv_id,
                "service_url": alt_legit_url,
                "service_url_verified": False,
                "text": "hi",
            },
        )
    )
    with c.tx() as conn:
        row = conn.execute(
            "select service_url from chat_conversation where provider = 'teams' and conversation_id = %s",
            (conv_id,),
        ).fetchone()
    assert row["service_url"] == legit_url

    c.bind(c.desk, conv_id, provider="teams")
    with c.tx() as conn:
        conn.execute(
            "update chat_conversation set service_url = %s where provider = 'teams' and conversation_id = %s",
            (attacker_url, conv_id),
        )
    task = c.task(c.ben, c.desk)
    _ok(c.s.post(f"/v1/tasks/{task}/deliver", json={"body": {"text": "Desk update"}}))
    assert [i for i in c.outbox("teams") if i.get("to", {}).get("conversation_id") == conv_id] == []
    with c.tx() as conn:
        deliv = conn.execute(
            "select status, error from channel_delivery where space_id = %s and provider = 'teams' order by created_at desc limit 1",
            (c.desk,),
        ).fetchone()
    assert deliv["status"] == "blocked" and "Teams service address" in (deliv["error"] or "")


def test_outside_decisions_fail_closed_without_opted_in_policy_and_on_legacy_bridge_callback(c):
    """Outside-app approval decisions require channel enabled, allow_decisions=true, and every governing policy opted in, on both chat and legacy bridge routes."""
    import time

    from session_svc.notifications.event_notices.settling import load_approval
    from session_svc.teams.bridge.schemas import sign_bridge_payload
    from session_svc.teams.chat.visibility import outside_block

    admin = c.admin()
    with c.tx() as conn:
        old_policies = conn.execute("select policy_id, enabled from approval_policy").fetchall()
        conn.execute("update approval_policy set enabled = false")
        conn.execute(
            "update notification_channel set enabled = true, allow_decisions = true where channel = 'teams'"
        )
    try:
        apr = _approval(c, c.task(c.ada), key=f"nopol-{c.tag}")
        assert _ok(c.s.get(f"/v1/approvals/{apr}"))["policy_id"] is None
        with c.tx() as conn:
            loaded = load_approval(conn, apr)
            assert outside_block(conn, "teams", loaded, in_channel=False) is True
            assert outside_block(conn, "teams", loaded, in_channel=True) is True
    finally:
        with c.tx() as conn:
            conn.execute("update notification_channel set allow_decisions = false where channel = 'teams'")
            for row in old_policies:
                conn.execute(
                    "update approval_policy set enabled = %s where policy_id = %s",
                    (row["enabled"], row["policy_id"]),
                )

    binding = _ok(
        c.s.post(
            "/v1/channel-bindings",
            json={
                "actor": c.ada,
                "space_id": c.room,
                "provider": "teams",
                "external_channel_id": c.ch("C-leg"),
                "external_channel_name": "desk",
                "allowed_external_users": {"U_ADA": c.ada},
            },
        )
    )
    _ok(
        c.s.post(
            f"/v1/channel-bindings/{binding['binding_id']}/confirm-link",
            json={"actor": c.ada, "external_user_id": "U_ADA"},
        )
    )
    pol = _ok(
        c.s.post(
            "/v1/approval-policies",
            json={
                "actor": admin,
                "owner_tier": "platform",
                "name": f"strict_{c.tag}",
                "tool_pattern": "actions.email_send",
                "stages": [{"role": "requester"}],
            },
        )
    )
    apr2 = _approval(c, c.task(c.ada), key=f"legacy-{c.tag}")

    def post_cb(nonce_offset: int):
        raw = json.dumps(
            {
                "binding_id": binding["binding_id"],
                "external_user_id": "U_ADA",
                "action": "approval_decide",
                "approval_id": apr2,
                "allow": True,
            }
        )
        ts = str(int(time.time()) + nonce_offset)
        sig = sign_bridge_payload(binding["signing_secret"], ts, raw.encode("utf-8"))
        return c.s.post(
            "/v1/bridges/teams/callback",
            json={"binding_id": binding["binding_id"], "timestamp": ts, "signature": sig, "raw_body": raw},
        )

    try:
        with c.tx() as conn:
            conn.execute(
                "update notification_channel set enabled = false, allow_decisions = false where channel = 'teams'"
            )
        assert post_cb(0).status_code in (403, 409)
        with c.tx() as conn:
            conn.execute(
                "update notification_channel set enabled = true, allow_decisions = true where channel = 'teams'"
            )
        assert post_cb(1).status_code == 403
        _ok(
            c.s.put(
                f"/v1/approval-policies/{pol['policy_id']}/outside", json={"actor": admin, "allowed": True}
            )
        )
        with c.tx() as conn:
            conn.execute(
                "update notification_channel set enabled = false, allow_decisions = true where channel = 'teams'"
            )
        assert post_cb(2).status_code == 403
        with c.tx() as conn:
            conn.execute(
                "update notification_channel set enabled = true, allow_decisions = true where channel = 'teams'"
            )
        assert post_cb(3).status_code == 200
    finally:
        with c.tx() as conn:
            conn.execute(
                "update notification_channel set enabled = true, allow_decisions = false where channel = 'teams'"
            )
            conn.execute("delete from approval_policy where policy_id = %s", (pol["policy_id"],))


def test_chat_events_reject_foreign_workspace_before_recording_anything(c):
    """Events from a workspace/tenant other than the connected one are rejected before replay_guard or chat_conversation is touched."""
    ev_id = f"foreign-{c.tag}"
    conv_id = f"C_FOREIGN_{c.tag}"
    r = c.post(
        "/v1/chat/teams/events",
        {
            "event_id": ev_id,
            "type": "message",
            "workspace_id": "W_FOREIGN",
            "user_id": "U_OUTSIDER",
            "scope": "channel",
            "conversation_id": conv_id,
            "text": "hello",
        },
    )
    assert r.status_code == 403
    with c.tx() as conn:
        assert (
            conn.execute(
                "select 1 from replay_guard where scope = 'chat:teams' and key = %s", (ev_id,)
            ).fetchone()
            is None
        )
        assert (
            conn.execute("select 1 from chat_conversation where conversation_id = %s", (conv_id,)).fetchone()
            is None
        )


def test_chat_decide_hides_approval_status_and_existence_from_unauthorized_users(c):
    """An unauthorized linked user gets the exact same reply for pending, approved, and nonexistent approvals."""
    secret_room = c.make_room(f"SecretRoom {c.tag}", [c.ada])
    apr_done = _approval(c, c.task(c.ada, secret_room), key=f"done-{c.tag}")
    _ok(c.s.post(f"/v1/approvals/{apr_done}/decide", json={"principal_id": c.ada, "allow": True}))
    apr_pending = _approval(c, c.task(c.ada, secret_room), key=f"pend-{c.tag}")

    cy_u = c.link(c.cy)
    r_missing = c.event(cy_u, type="decide", approval_id="apr_does_not_exist", allow=True)
    r_done = c.event(cy_u, type="decide", approval_id=apr_done, allow=True)
    r_pending = c.event(cy_u, type="decide", approval_id=apr_pending, allow=True)

    assert r_done == r_missing, f"Leaked decided approval to unauthorized user: {r_done!r} != {r_missing!r}"
    assert r_pending == r_missing, (
        f"Leaked pending approval existence to unauthorized user: {r_pending!r} != {r_missing!r}"
    )
    assert "Approved by" not in r_done[0]["text"] and c.tag not in r_done[0]["text"]
