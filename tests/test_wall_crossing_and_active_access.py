"""Immediate refusal of expired wall-crossings and deactivated accounts across every room and read surface.

The periodic ``expire-wall-crossings`` job acts as a backstop, while every reader endpoint checks
membership, active status, and wall-crossing expiry immediately through ``viewer_access``.
"""

from __future__ import annotations

import uuid


def _tag() -> str:
    return uuid.uuid4().hex[:6]


def _tx():
    from session_svc.app import db

    return db.tx()


def _seed_user(s, pid: str, name: str, *, barrier: str = "public", is_compliance: bool = False) -> None:
    s.post(
        "/v1/principals",
        json={"principal_id": pid, "display_name": name, "barrier": barrier, "is_compliance": is_compliance},
    ).raise_for_status()


def _seed_wall_crossed_room(s, t: str) -> dict:
    alice, dana, comp = f"alice_h1_{t}", f"dana_h1_{t}", f"comp_h1_{t}"
    _seed_user(s, alice, "Alice", barrier="public")
    _seed_user(s, dana, "Dana", barrier="private")
    _seed_user(s, comp, "Comp", barrier="public", is_compliance=True)

    room = s.post(
        "/v1/spaces",
        json={"kind": "private", "name": f"WallRoom {t}", "created_by": alice, "members": [alice]},
    ).json()["space_id"]
    dana_ps = s.post(
        "/v1/spaces",
        json={"kind": "personal", "name": "Dana", "created_by": dana},
    ).json()["space_id"]

    wc_id = s.post(
        "/v1/wall-crossings",
        json={
            "principal_id": dana,
            "space_id": room,
            "requested_by": alice,
            "purpose": "deal review",
            "duration_hours": 1,
        },
    ).json()["crossing_id"]
    s.post(
        f"/v1/wall-crossings/{wc_id}/decide",
        json={"approver": comp, "allow": True, "auto_join": True},
    ).raise_for_status()

    art = s.post(
        f"/v1/spaces/{room}/uploads",
        json={
            "uploaded_by": alice,
            "uri": f"file:///tmp/wc_{t}.txt",
            "name": f"wc_{t}.txt",
            "kind": "text",
            "size_bytes": 50,
            "chunks": [{"ord": 0, "page": 1, "text": f"WALL_SECRET_{t}"}],
        },
    ).json()["artifact_id"]
    grid_id = s.post(
        f"/v1/spaces/{room}/grids",
        json={
            "created_by": alice,
            "title": f"WC Grid {t}",
            "questions": [{"title": "Q1", "question": "What?", "answer_type": "text"}],
            "artifact_ids": [art],
        },
    ).json()["grid_id"]
    # Stop the queued background grid_run so it doesn't pollute shared agent_launch queues in later tests.
    s.post(f"/v1/grids/{grid_id}/stop", json={"actor": alice}).raise_for_status()
    msg_id = s.post(
        f"/v1/spaces/{room}/messages",
        json={"author": "lead", "kind": "agent", "body": {"text": f"WC_MSG_{t}"}},
    ).json()["message_id"]
    from session_svc.notify import notify

    with _tx() as conn:
        notify(
            conn,
            [dana],
            kind="test",
            title=f"WC_NOTIF_{t}",
            body=f"WC_NOTIF_BODY_{t}",
            space_id=room,
            epoch=2,
            label_ids=[],
            dedupe_key=f"wc_n_{t}",
        )
    return {
        "alice": alice,
        "dana": dana,
        "comp": comp,
        "room": room,
        "dana_ps": dana_ps,
        "wc_id": wc_id,
        "art": art,
        "grid_id": grid_id,
        "msg_id": msg_id,
    }


def _expire(wc_id: str) -> None:
    with _tx() as conn:
        conn.execute(
            "update wall_crossing set expires_at = now() - interval '1 hour' where crossing_id = %s",
            (wc_id,),
        )


def test_expired_wall_crossing_refused_immediately_on_every_endpoint(apps):
    """Test each endpoint as the VERY FIRST call after expiry so none relies on an earlier endpoint expiring it."""
    s = apps["session"]

    def probe_first(name: str, check) -> None:
        t = _tag()
        env = _seed_wall_crossed_room(s, t)
        _expire(env["wc_id"])
        check(env, t)

    # 1. GET /v1/spaces/{room} (and with viewer)
    probe_first(
        "get_space",
        lambda e, _t: (
            assert_not_in(e["dana"], s.get(f"/v1/spaces/{e['room']}").json()["members"]),
            assert_status(s.get(f"/v1/spaces/{e['room']}", params={"viewer": e["dana"]}), 404),
        ),
    )
    # 2. GET /v1/spaces (room list)
    probe_first(
        "list_spaces",
        lambda e, _t: assert_true(
            all(x["space_id"] != e["room"] for x in s.get("/v1/spaces", params={"principal_id": e["dana"]}).json())
        ),
    )
    # 3. GET /v1/grids, /v1/grids/{id}, /v1/grids/{id}/rows
    probe_first(
        "list_grids",
        lambda e, _t: assert_true(
            all(x["grid_id"] != e["grid_id"] for x in s.get("/v1/grids", params={"viewer": e["dana"]}).json())
        ),
    )
    probe_first(
        "get_grid",
        lambda e, _t: assert_status(s.get(f"/v1/grids/{e['grid_id']}", params={"viewer": e["dana"]}), 404),
    )
    probe_first(
        "get_grid_rows",
        lambda e, _t: assert_status(s.get(f"/v1/grids/{e['grid_id']}/rows", params={"viewer": e["dana"]}), 404),
    )
    # 4. Files & uploads text/preview & artifacts
    probe_first(
        "list_files",
        lambda e, _t: assert_status(s.get(f"/v1/spaces/{e['room']}/files", params={"viewer": e["dana"]}), 404),
    )
    probe_first(
        "read_text",
        lambda e, _t: assert_status(
            s.get(f"/v1/spaces/{e['room']}/uploads/{e['art']}/text", params={"viewer": e["dana"]}), 404
        ),
    )
    probe_first(
        "list_artifacts",
        lambda e, _t: assert_status(s.get(f"/v1/spaces/{e['room']}/artifacts", params={"viewer": e["dana"]}), 403),
    )
    probe_first(
        "get_artifact",
        lambda e, _t: assert_status(s.get(f"/v1/artifacts/{e['art']}", params={"viewer": e["dana"]}), 404),
    )
    # 5. Notifications & notify_delivery.visible
    probe_first(
        "list_notifications",
        lambda e, _t: assert_true(
            all(
                n["space_id"] != e["room"]
                for n in s.get("/v1/notifications", params={"principal_id": e["dana"]}).json()["items"]
            )
        ),
    )
    from session_svc import notify_delivery as nd

    def _check_delivery_visible(e, t):
        with _tx() as conn:
            row = conn.execute(
                "select * from notification where principal_id = %s and dedupe_key = %s",
                (e["dana"], f"wc_n_{t}"),
            ).fetchone()
            assert row is not None
            assert not nd.visible(conn, row)

    probe_first("notify_delivery_visible", _check_delivery_visible)
    # 6. Python reset, address, share_message (source space), skills
    probe_first(
        "reset_python",
        lambda e, _t: assert_status(
            s.post(f"/v1/spaces/{e['room']}/python-session/reset", json={"actor": e["dana"]}), 404
        ),
    )
    probe_first(
        "address",
        lambda e, _t: assert_status(
            s.post(f"/v1/spaces/{e['room']}/address", json={"author": e["dana"], "text": "hi"}), 404
        ),
    )
    probe_first(
        "share_message",
        lambda e, _t: assert_status(
            s.post(
                f"/v1/messages/{e['msg_id']}/share",
                json={"target_space_id": e["dana_ps"], "shared_by": e["dana"]},
            ),
            404,
        ),
    )
    probe_first(
        "list_skills_in_space",
        lambda e, _t: assert_status(
            s.get("/v1/skills", params={"viewer": e["dana"], "space_id": e["room"]}), 404
        ),
    )


def test_periodic_backstop_job_expires_wall_crossings(apps):
    """The registered ``expire-wall-crossings`` periodic job removes overdue members without any HTTP call."""
    from session_svc.app import db
    from session_svc.jobs import run_job

    s = apps["session"]
    env = _seed_wall_crossed_room(s, _tag())
    _expire(env["wc_id"])

    expired_count = run_job(db, "expire-wall-crossings")
    assert expired_count >= 1
    with _tx() as conn:
        still_member = conn.execute(
            "select 1 from space_member where space_id = %s and principal_id = %s",
            (env["room"], env["dana"]),
        ).fetchone()
        wc = conn.execute(
            "select status from wall_crossing where crossing_id = %s", (env["wc_id"],)
        ).fetchone()
    assert still_member is None
    assert wc["status"] == "expired"


def test_deactivated_account_refused_everywhere(apps):
    """Deactivated (active=false) users are blocked across grids, files, artifacts, question sets, spaces, and approvals."""
    s = apps["session"]
    t = _tag()
    env = _seed_wall_crossed_room(s, t)
    alice, room, grid_id, art = env["alice"], env["room"], env["grid_id"], env["art"]
    ps = s.post("/v1/spaces", json={"kind": "personal", "name": f"PS {t}", "created_by": alice}).json()["space_id"]

    with _tx() as conn:
        conn.execute("update principal set active = false where principal_id = %s", (alice,))

    assert s.get(f"/v1/spaces/{room}", params={"viewer": alice}).status_code == 403
    assert s.get("/v1/spaces", params={"principal_id": alice}).status_code == 403
    assert s.patch(f"/v1/spaces/{ps}", json={"actor": alice, "name": "Renamed"}).status_code == 403
    assert s.get("/v1/grids", params={"viewer": alice}).status_code == 403
    assert s.get(f"/v1/grids/{grid_id}", params={"viewer": alice}).status_code == 403
    assert s.get(f"/v1/grids/{grid_id}/rows", params={"viewer": alice}).status_code == 403
    assert s.get(f"/v1/spaces/{room}/files", params={"viewer": alice}).status_code == 403
    assert s.get(f"/v1/spaces/{room}/uploads/{art}/text", params={"viewer": alice}).status_code == 403
    assert s.get(f"/v1/spaces/{room}/artifacts", params={"viewer": alice}).status_code == 403
    assert s.get(f"/v1/artifacts/{art}", params={"viewer": alice}).status_code == 403
    assert s.get("/v1/question-sets", params={"viewer": alice}).status_code == 403
    assert s.post(f"/v1/spaces/{room}/python-session/reset", json={"actor": alice}).status_code == 403
    assert s.get("/v1/approvals", params={"principal_id": alice}).status_code == 403
    assert s.get("/v1/principals", params={"viewer": alice}).status_code == 403
    assert s.get("/v1/barriers/conflicts", params={"viewer": alice}).status_code == 403


def test_expired_wall_crossing_hides_division_space_playbooks_immediately(apps):
    """Sweep finding: can_view_playbook must expire overdue wall-crossings before checking space_member."""
    s = apps["session"]
    t = _tag()
    g_pub = f"pb_pub_{t}"
    s.post("/v1/groups", json={"group_id": g_pub, "display_name": g_pub, "allow_release": True}).raise_for_status()
    owner, crossed, comp = f"pb_owner_{t}", f"pb_crossed_{t}", f"pb_comp_{t}"
    s.post("/v1/principals", json={"principal_id": owner, "display_name": "PB Owner", "barrier": "public", "groups": [g_pub]}).raise_for_status()
    s.post("/v1/principals", json={"principal_id": crossed, "display_name": "PB Crossed", "barrier": "private", "groups": [g_pub]}).raise_for_status()
    s.post("/v1/principals", json={"principal_id": comp, "display_name": "PB Comp", "is_compliance": True, "groups": [g_pub]}).raise_for_status()

    div_space = s.post(
        "/v1/spaces",
        json={"kind": "division", "name": f"PBDiv {t}", "created_by": owner, "admission": [[g_pub]], "members": [owner]},
    ).json()["space_id"]
    pb_id = s.post(
        "/v1/playbooks",
        json={
            "actor": "system",
            "space_id": div_space,
            "slug": f"pb-wc-{t}",
            "name": f"WC Playbook {t}",
            "prompt_template": "Summarize the latest update",
            "role": "lead",
        },
    ).json()["playbook_id"]

    wc_id = s.post(
        "/v1/wall-crossings",
        json={"principal_id": crossed, "space_id": div_space, "requested_by": owner, "purpose": "deal", "duration_hours": 1},
    ).json()["crossing_id"]
    s.post(f"/v1/wall-crossings/{wc_id}/decide", json={"approver": comp, "allow": True, "auto_join": True}).raise_for_status()

    # While active, crossed sees the playbook
    assert s.get(f"/v1/playbooks/{pb_id}", params={"viewer": crossed}).status_code == 200
    assert pb_id in [p["playbook_id"] for p in s.get("/v1/playbooks", params={"viewer": crossed}).json()]

    # Immediately after expiry, FIRST call to /v1/playbooks refuses access
    _expire(wc_id)
    assert pb_id not in [p["playbook_id"] for p in s.get("/v1/playbooks", params={"viewer": crossed}).json()]
    assert s.get(f"/v1/playbooks/{pb_id}", params={"viewer": crossed}).status_code == 404


def assert_status(resp, expected: int) -> None:
    assert resp.status_code == expected, f"expected {expected}, got {resp.status_code}: {resp.text}"


def assert_not_in(item, seq) -> None:
    assert item not in seq, f"did not expect {item!r} in {seq!r}"


def assert_true(cond: bool) -> None:
    assert cond
