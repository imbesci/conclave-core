"""Tests for Finding 7 (member leave/removal/expiry cancels work and blocks pre-send) and Finding 11 (chat approval visibility)."""

from __future__ import annotations

import json
import uuid


def _tx():
    from session_svc.app import db

    return db.tx()


def _tag() -> str:
    return uuid.uuid4().hex[:6]


def _seed_group(s, gid: str) -> None:
    s.post(
        "/v1/groups", json={"group_id": gid, "display_name": gid, "allow_release": True}
    ).raise_for_status()


def _seed_user(
    s,
    pid: str,
    name: str,
    *,
    groups: list[str] | None = None,
    barrier: str = "public",
    is_compliance: bool = False,
) -> None:
    s.post(
        "/v1/principals",
        json={
            "principal_id": pid,
            "display_name": name,
            "groups": groups or [],
            "barrier": barrier,
            "is_compliance": is_compliance,
        },
    ).raise_for_status()


def _ensure_role(s, role: str) -> str:
    s.post(
        "/v1/agent-definitions",
        json={
            "role": role,
            "version": 1,
            "tools": ["room_files.*", "docs.*", "actions.email_send"],
            "description": f"test role {role}",
        },
    ).raise_for_status()
    return role


def test_removed_room_member_cannot_approve_and_running_work_is_cancelled(apps):
    """Finding 7: Leaving or being removed from EITHER a division or private room stops running tasks,
    cancels pending approvals, refuses subsequent decisions, and fails send-check."""
    s = apps["session"]
    t = _tag()
    role = _ensure_role(s, f"lead_rem_{t}")
    alice, bob = f"alice_{t}", f"bob_{t}"
    g_div = f"div_rem_{t}"
    _seed_group(s, g_div)
    _seed_user(s, alice, "Alice", groups=[g_div])
    _seed_user(s, bob, "Bob", groups=[g_div])

    for label, space_payload in (
        (
            "division",
            {
                "kind": "division",
                "name": f"Div Outbound {t}",
                "created_by": alice,
                "members": [alice, bob],
                "admission": [[g_div]],
            },
        ),
        (
            "private",
            {
                "kind": "private",
                "name": f"Priv Outbound {t}",
                "created_by": alice,
                "members": [bob],
            },
        ),
    ):
        room = s.post("/v1/spaces", json=space_payload).json()["space_id"]
        task_id = s.post(
            "/v1/tasks", json={"space_id": room, "requested_by": bob, "agent_role": role}
        ).json()["task_id"]
        args_digest = f"sha256:rem_{label}_{t}"
        apr = s.post(
            "/v1/approvals",
            json={
                "task_id": task_id,
                "tool": "actions.email_send",
                "args_digest": args_digest,
                "summary": {
                    "action": "Send email",
                    "to": [alice],
                    "subject": f"{label} Mail {t}",
                    "body": "Body",
                },
            },
        ).json()

        s.delete(f"/v1/spaces/{room}/members/{bob}").raise_for_status()

        with _tx() as conn:
            t_row = conn.execute("select status from task where task_id = %s", (task_id,)).fetchone()
            a_row = conn.execute(
                "select status from approval where approval_id = %s", (apr["approval_id"],)
            ).fetchone()
        assert t_row["status"] == "cancelled", f"{label}: expected task cancelled, got {t_row}"
        assert a_row["status"] == "cancelled", f"{label}: expected approval cancelled, got {a_row}"

        r_dec = s.post(
            f"/v1/approvals/{apr['approval_id']}/decide",
            json={"principal_id": bob, "allow": True},
        )
        assert r_dec.status_code == 403, f"{label}: removed member got {r_dec.status_code} {r_dec.text}"
        r_chk = s.get(
            f"/v1/approvals/{apr['approval_id']}/send-check",
            params={"args_digest": args_digest},
        )
        assert r_chk.status_code == 200 and not r_chk.json()["allowed"], (
            f"{label}: send-check allowed {r_chk.json()}"
        )


def test_stranger_or_removed_member_cannot_read_settled_approval_via_decide(apps):
    """POST /v1/approvals/{id}/decide must authorize non-pending approvals before returning, so neither
    strangers nor removed members can read settled draft bodies via /decide."""
    s = apps["session"]
    t = _tag()
    role = _ensure_role(s, f"lead_set_{t}")
    alice, bob, mallory = f"alice_{t}", f"bob_{t}", f"mallory_{t}"
    _seed_user(s, alice, "Alice")
    _seed_user(s, bob, "Bob")
    _seed_user(s, mallory, "Mallory")

    room = s.post(
        "/v1/spaces",
        json={"kind": "private", "name": f"Settled Apr {t}", "created_by": alice, "members": [bob]},
    ).json()["space_id"]
    t1 = s.post("/v1/tasks", json={"space_id": room, "requested_by": bob, "agent_role": role}).json()[
        "task_id"
    ]
    apr = s.post(
        "/v1/approvals",
        json={
            "task_id": t1,
            "tool": "actions.email_send",
            "args_digest": f"sha256:set_{t}",
            "summary": {"to": [alice], "subject": "Secret", "body": f"SECRET_SETTLED_BODY_{t}"},
        },
    ).json()
    assert (
        s.post(
            f"/v1/approvals/{apr['approval_id']}/decide", json={"principal_id": bob, "allow": True}
        ).status_code
        == 200
    )
    r_mal = s.post(
        f"/v1/approvals/{apr['approval_id']}/decide", json={"principal_id": mallory, "allow": True}
    )
    assert r_mal.status_code == 403 and f"SECRET_SETTLED_BODY_{t}" not in r_mal.text
    s.delete(f"/v1/spaces/{room}/members/{bob}").raise_for_status()
    r_bob = s.post(f"/v1/approvals/{apr['approval_id']}/decide", json={"principal_id": bob, "allow": True})
    assert r_bob.status_code == 403 and f"SECRET_SETTLED_BODY_{t}" not in r_bob.text


def test_email_approved_before_leaving_or_crossing_expiry_is_blocked_at_send_check(apps):
    """Finding 7: An email approved BEFORE the requester left, lost admission, or had a wall-crossing expire
    is re-checked before sending and blocked by send-check; an active member's approved email still passes."""
    s = apps["session"]
    t = _tag()
    role = _ensure_role(s, f"lead_presend_{t}")
    alice, bob, dave, elena = f"alice_{t}", f"bob_{t}", f"dave_{t}", f"elena_{t}"
    g_div = f"div_ps_{t}"
    _seed_group(s, g_div)
    _seed_user(s, alice, "Alice", groups=[g_div], barrier="private")
    _seed_user(s, bob, "Bob", groups=[g_div], barrier="private")
    _seed_user(s, dave, "Dave Public", groups=[g_div], barrier="public")
    _seed_user(s, elena, "Elena Compliance", is_compliance=True)

    div = s.post(
        "/v1/spaces",
        json={
            "kind": "division",
            "name": f"Div PreSend {t}",
            "created_by": alice,
            "members": [alice, bob],
            "admission": [[g_div]],
        },
    ).json()["space_id"]
    t_bob = s.post("/v1/tasks", json={"space_id": div, "requested_by": bob, "agent_role": role}).json()[
        "task_id"
    ]
    dig_bob = f"sha256:pre_bob_{t}"
    apr_bob = s.post(
        "/v1/approvals",
        json={
            "task_id": t_bob,
            "tool": "actions.email_send",
            "args_digest": dig_bob,
            "summary": {"to": [alice], "subject": "Hi", "body": "B"},
        },
    ).json()
    assert (
        s.post(
            f"/v1/approvals/{apr_bob['approval_id']}/decide", json={"principal_id": bob, "allow": True}
        ).json()["status"]
        == "approved"
    )
    assert (
        s.get(f"/v1/approvals/{apr_bob['approval_id']}/send-check", params={"args_digest": dig_bob}).json()[
            "allowed"
        ]
        is True
    )

    t_alice = s.post("/v1/tasks", json={"space_id": div, "requested_by": alice, "agent_role": role}).json()[
        "task_id"
    ]
    dig_alice = f"sha256:pre_alice_{t}"
    apr_alice = s.post(
        "/v1/approvals",
        json={
            "task_id": t_alice,
            "tool": "actions.email_send",
            "args_digest": dig_alice,
            "summary": {"to": [alice], "subject": "Hi", "body": "A"},
        },
    ).json()
    assert (
        s.post(
            f"/v1/approvals/{apr_alice['approval_id']}/decide", json={"principal_id": alice, "allow": True}
        ).json()["status"]
        == "approved"
    )

    s.delete(f"/v1/spaces/{div}/members/{bob}").raise_for_status()
    assert (
        s.get(f"/v1/approvals/{apr_bob['approval_id']}/send-check", params={"args_digest": dig_bob}).json()[
            "allowed"
        ]
        is False
    )
    assert (
        s.get(
            f"/v1/approvals/{apr_alice['approval_id']}/send-check", params={"args_digest": dig_alice}
        ).json()["allowed"]
        is True
    )

    priv = s.post(
        "/v1/spaces",
        json={"kind": "private", "name": f"Priv WC PreSend {t}", "created_by": alice, "members": [alice]},
    ).json()["space_id"]
    wc = s.post(
        "/v1/wall-crossings",
        json={
            "principal_id": dave,
            "space_id": priv,
            "requested_by": alice,
            "purpose": "Review model",
            "duration_hours": 2,
        },
    ).json()
    s.post(
        f"/v1/wall-crossings/{wc['crossing_id']}/decide",
        json={"approver": elena, "allow": True, "auto_join": True},
    ).raise_for_status()
    t_dave = s.post("/v1/tasks", json={"space_id": priv, "requested_by": dave, "agent_role": role}).json()[
        "task_id"
    ]
    dig_dave = f"sha256:pre_dave_{t}"
    apr_dave = s.post(
        "/v1/approvals",
        json={
            "task_id": t_dave,
            "tool": "actions.email_send",
            "args_digest": dig_dave,
            "summary": {"to": [alice], "subject": "WC", "body": "D"},
        },
    ).json()
    assert (
        s.post(
            f"/v1/approvals/{apr_dave['approval_id']}/decide", json={"principal_id": dave, "allow": True}
        ).json()["status"]
        == "approved"
    )
    assert (
        s.get(f"/v1/approvals/{apr_dave['approval_id']}/send-check", params={"args_digest": dig_dave}).json()[
            "allowed"
        ]
        is True
    )

    with _tx() as conn:
        conn.execute(
            "update wall_crossing set expires_at = now() - interval '1 minute' where crossing_id = %s",
            (wc["crossing_id"],),
        )
    chk_dave = s.get(
        f"/v1/approvals/{apr_dave['approval_id']}/send-check", params={"args_digest": dig_dave}
    ).json()
    assert chk_dave["allowed"] is False, (
        f"Expired wall-crossing pre-approved email passed send-check: {chk_dave}"
    )


def test_rescope_cancels_pending_approvals_when_member_loses_division_group(apps):
    """Finding 7: Losing admission entitlements cancels pending approvals in the affected division room."""
    s = apps["session"]
    t = _tag()
    role = _ensure_role(s, f"lead_resc_{t}")
    alice, bob = f"alice_{t}", f"bob_{t}"
    g_div = f"div_resc_{t}"
    _seed_group(s, g_div)
    _seed_user(s, alice, "Alice", groups=[g_div])
    _seed_user(s, bob, "Bob", groups=[g_div])

    div = s.post(
        "/v1/spaces",
        json={
            "kind": "division",
            "name": f"Div Rescope {t}",
            "created_by": alice,
            "members": [alice, bob],
            "admission": [[g_div]],
        },
    ).json()["space_id"]
    t_bob = s.post("/v1/tasks", json={"space_id": div, "requested_by": bob, "agent_role": role}).json()[
        "task_id"
    ]
    apr_bob = s.post(
        "/v1/approvals",
        json={
            "task_id": t_bob,
            "tool": "actions.email_send",
            "args_digest": f"sha256:resc_{t}",
            "summary": {"to": [alice], "subject": "R", "body": "B"},
        },
    ).json()

    s.post(
        "/v1/entitlements/events",
        json={"principal_id": bob, "group_id": g_div, "op": "remove"},
    ).raise_for_status()

    with _tx() as conn:
        t_row = conn.execute("select status from task where task_id = %s", (t_bob,)).fetchone()
        a_row = conn.execute(
            "select status from approval where approval_id = %s", (apr_bob["approval_id"],)
        ).fetchone()
    assert t_row["status"] == "cancelled"
    assert a_row["status"] == "cancelled"


def test_late_joiner_cannot_probe_prejoin_peer_approval_outcome_via_chat_bridge(apps):
    """Finding 11: chat_api._can_view_approval enforces private-room joined_epoch via viewer_access so a late
    joiner probing a pre-join peer approval gets a generic refusal, while an epoch-1 member still sees the outcome."""
    s = apps["session"]
    t = _tag()
    role = _ensure_role(s, f"lead_chat_{t}")
    alice, bob, carol = f"alice_{t}", f"bob_{t}", f"carol_{t}"
    _seed_user(s, alice, "Alice")
    _seed_user(s, bob, "Bob")
    _seed_user(s, carol, "Carol")

    room = s.post(
        "/v1/spaces",
        json={"kind": "private", "name": f"Chat Prejoin {t}", "created_by": alice, "members": [bob]},
    ).json()["space_id"]

    t1 = s.post("/v1/tasks", json={"space_id": room, "requested_by": alice, "agent_role": role}).json()[
        "task_id"
    ]
    apr_id = f"apr_chatpj_{t}"
    ws_id = f"ws_{t}"
    with _tx() as conn:
        prev_slack = conn.execute(
            "select enabled from notification_channel where channel = 'teams'"
        ).fetchone()
        prev_conn = conn.execute(
            """select workspace_id, workspace_name, bot_name, conn_state, conn_detail, conn_seen_at
               from notification_channel where channel = 'teams'"""
        ).fetchone()
        conn.execute("update notification_channel set enabled = true where channel = 'teams'")
        conn.execute(
            """update notification_channel set workspace_id = %s, workspace_name = 'TestWS', bot_name = 'Conclave',
                      conn_state = 'ok', conn_seen_at = now() where channel = 'teams'""",
            (ws_id,),
        )
        conn.execute(
            """insert into approval
                 (approval_id, task_id, approver, tool, args_digest, summary, status, stages, current_stage, decided_at)
               values (%s, %s, %s, 'actions.email_send', %s, '{}', 'approved', %s, 2, now())""",
            (
                apr_id,
                t1,
                alice,
                f"sha256:cpj_{t}",
                json.dumps(
                    [
                        {"stage": 1, "role": "requester", "status": "approved", "decided_by": alice},
                        {"stage": 2, "role": "peer", "status": "approved", "decided_by": bob},
                    ]
                ),
            ),
        )
        conn.execute(
            """insert into chat_account (account_id, provider, workspace_id, external_user_id, principal_id, external_name)
               values (%s, 'teams', %s, %s, %s, 'Carol'), (%s, 'teams', %s, %s, %s, 'Bob')""",
            (f"cha_c_{t}", ws_id, f"U_CAROL_{t}", carol, f"cha_b_{t}", ws_id, f"U_BOB_{t}", bob),
        )

    try:
        s.post(
            f"/v1/spaces/{room}/members", json={"principal_id": carol, "added_by": alice}
        ).raise_for_status()

        r_carol = s.post(
            "/v1/chat/teams/events",
            json={
                "event_id": f"ev_c_{t}",
                "type": "decide",
                "workspace_id": ws_id,
                "user_id": f"U_CAROL_{t}",
                "user_name": "Carol",
                "scope": "personal",
                "conversation_id": f"D_CAROL_{t}",
                "approval_id": apr_id,
                "allow": True,
            },
        )
        assert r_carol.status_code == 200, r_carol.text
        carol_text = " | ".join(rep.get("text", "") for rep in r_carol.json().get("replies", []))
        assert "Approved" not in carol_text and "Bob" not in carol_text, (
            f"Late joiner Carol learned pre-join peer approval outcome via chat bridge: {carol_text!r}"
        )

        r_bob = s.post(
            "/v1/chat/teams/events",
            json={
                "event_id": f"ev_b_{t}",
                "type": "decide",
                "workspace_id": ws_id,
                "user_id": f"U_BOB_{t}",
                "user_name": "Bob",
                "scope": "personal",
                "conversation_id": f"D_BOB_{t}",
                "approval_id": apr_id,
                "allow": True,
            },
        )
        assert r_bob.status_code == 200, r_bob.text
        bob_text = " | ".join(rep.get("text", "") for rep in r_bob.json().get("replies", []))
        assert "Approved" in bob_text, f"Epoch-1 member Bob should still see approval outcome: {bob_text!r}"
    finally:
        with _tx() as conn:
            if prev_slack is not None:
                conn.execute(
                    "update notification_channel set enabled = %s where channel = 'teams'",
                    (prev_slack["enabled"],),
                )
            conn.execute(
                """update notification_channel set workspace_id = %s, workspace_name = %s, bot_name = %s,
                          conn_state = %s, conn_detail = %s, conn_seen_at = %s
                   where channel = 'teams'""",
                (
                    prev_conn["workspace_id"],
                    prev_conn["workspace_name"],
                    prev_conn["bot_name"],
                    prev_conn["conn_state"],
                    prev_conn["conn_detail"],
                    prev_conn["conn_seen_at"],
                ),
            )
