from __future__ import annotations

import json

from tests.conftest import ok
from tests.notifications.delivery.helpers import _brief_due


def test_the_personal_stream_says_what_changed_and_never_what_it_says(w):
    import asyncio

    from session_svc.app import db
    from session_svc.notifications.router import build_notifications_router

    endpoint = next(
        r.endpoint
        for r in build_notifications_router(db).routes
        if getattr(r, "path", "") == "/v1/me/live-stream"
    )

    async def run() -> list[dict]:
        gen = (await endpoint(viewer=w.ben)).body_iterator
        got = [json.loads((await anext(gen))[6:])]

        async def until(part: str) -> None:
            while not any(part in g.get("what", []) for g in got[1:]):
                line = await asyncio.wait_for(anext(gen), 8)
                if line.startswith("data:"):
                    got.append(json.loads(line[6:]))

        await asyncio.to_thread(w.say, w.ada, f"@{w.ben} confidential")
        await until("rooms")
        await asyncio.to_thread(w.settle)
        await until("notifications")
        await gen.aclose()
        return got

    got = asyncio.run(run())
    assert got[0]["what"] == ["all"] and "confidential" not in str(got) and w.room not in str(got)


def test_notifications_always_enforce_labels_and_hide_revoked_approval_deciders(w):
    """Access H8: labels are enforced regardless of safe_title, and approval.waiting is hidden & not sent once the person can no longer decide it."""
    from session_svc.notifications.delivery import visibility
    from session_svc.notifications.event_notices import work
    from session_svc.notifications.notify import notify

    comp = w.f.principal("comp", "ExComp", is_compliance=True)
    w.f.role(comp, "compliance_admin")
    ps_ada = w.f.space(w.ada, name=f"PS {w.tag}", kind="personal")
    tid, appr_id = w.task(w.ada, ps_ada), f"apr_ex_{w.tag}"
    with w.tx() as conn:
        conn.execute(
            "insert into approval (approval_id, task_id, approver, tool, args_digest, summary, status, stages, current_stage) "
            "values (%s, %s, %s, 'actions.email_send', %s, '{}', 'pending', %s, 0)",
            (
                appr_id,
                tid,
                w.ada,
                f"dig_ex_{w.tag}",
                json.dumps([{"stage": 1, "role": "compliance", "status": "pending"}]),
            ),
        )
        work._on_approval(conn, {"kind": "approval.requested", "ref_id": appr_id})
        row_before = conn.execute(
            "select * from notification where principal_id = %s and source->>'approval_id' = %s",
            (comp, appr_id),
        ).fetchone()
        assert row_before is not None and visibility.visible(conn, row_before)
        conn.execute(
            "delete from principal_role where principal_id = %s and role = 'compliance_admin'", (comp,)
        )
        assert not visibility.visible(conn, row_before)
    assert not any(appr_id in (n.get("link") or "") for n in w.news(comp))
    assert ok(w.s.get("/v1/unread", params={"principal_id": comp}))["notifications"] == 0

    with w.tx() as conn:
        notify(
            conn,
            [w.ben],
            kind="approval.waiting",
            severity="action",
            title=f"Approve action on SECRET_DEAL_{w.tag}",
            safe_title="",
            space_id=w.room,
            epoch=1,
            label_ids=[w.deal],
            dedupe_key=f"st_bob_{w.tag}",
        )
        row_ben = conn.execute(
            "select * from notification where principal_id = %s and dedupe_key = %s",
            (w.ben, f"st_bob_{w.tag}"),
        ).fetchone()
        assert not (row_ben and visibility.visible(conn, row_ben))
        notify(
            conn,
            [w.ada],
            kind="monitor.alert",
            severity="alert",
            title=f"Alert SECRET_DEAL_{w.tag}",
            safe_title="",
            space_id=w.room,
            epoch=1,
            label_ids=[w.deal],
            dedupe_key=f"st_ada_{w.tag}",
        )
    assert any(f"SECRET_DEAL_{w.tag}" in n["title"] for n in w.news(w.ada))
    ok(
        w.s.post(
            "/v1/entitlements/events",
            json={"principal_id": w.ada, "group_id": f"deal_{w.tag}", "op": "remove"},
        )
    )
    with w.tx() as conn:
        row_ada = conn.execute(
            "select * from notification where principal_id = %s and dedupe_key = %s",
            (w.ada, f"st_ada_{w.tag}"),
        ).fetchone()
        assert row_ada is not None and not visibility.visible(conn, row_ada)
    assert not any(f"SECRET_DEAL_{w.tag}" in n["title"] for n in w.news(w.ada))
    assert not any(f"SECRET_DEAL_{w.tag}" in n["title"] for n in w.news(w.ben))


def test_brief_hides_restricted_grid_columns_personal_titles_and_inactive_users(w):
    """Access H5.4, M2, L2: brief._grids enforces grid_column & artifact labels, personal workspace auto-titles never leave the app, and send_briefs skips inactive users."""
    from session_svc.notifications.delivery.composing import outside_message
    from session_svc.notifications.morning_brief.building import build_brief, outside_brief
    from session_svc.notifications.notify import notify

    art_pub = w.f.upload(w.room, w.ada, f"gp_{w.tag}.txt", kind="text", text="Public")
    grid_id = ok(
        w.s.post(
            f"/v1/spaces/{w.room}/grids",
            json={
                "created_by": w.ada,
                "title": f"Mixed Grid {w.tag}",
                "artifact_ids": [art_pub],
                "questions": [
                    {"title": "PublicQ", "question": "Public?", "answer_type": "text"},
                    {"title": "SecretQ", "question": "Secret?", "answer_type": "text"},
                ],
            },
        )
    )["grid_id"]
    col_sec = ok(w.s.get(f"/v1/grids/{grid_id}", params={"viewer": w.ada}))["columns"][1]["column_id"]
    row_pub = ok(w.s.get(f"/v1/grids/{grid_id}/rows", params={"viewer": w.ada}))["rows"][0]["row_id"]
    with w.tx() as conn:
        conn.execute("update grid_column set label_ids = %s where column_id = %s", ([w.deal], col_sec))
        conn.execute(
            "update grid_cell set state = 'answered', flag = 'agent', flag_reason = 'secret' where row_id = %s and column_id = %s",
            (row_pub, col_sec),
        )
        conn.execute("update grid set updated_at = now() where grid_id = %s", (grid_id,))
        br_ben = build_brief(conn, w.ben)
    grid_sec = next((sec for sec in br_ben["sections"] if sec["id"] == "grids"), None)
    assert not [ln for ln in (grid_sec["lines"] if grid_sec else []) if grid_id in (ln.get("link") or "")]

    secret_prompt = f"Acquisition bid for Project Zeus {w.tag}"
    ps_titled = w.f.space(w.ada, name="New chat", kind="personal")
    w.sql("update space set title_customized = false where space_id = %s", ps_titled)
    w.f.message(ps_titled, w.ada, secret_prompt)
    art_p = w.f.upload(ps_titled, w.ada, "p.txt", kind="text", text="x")
    g_p = ok(
        w.s.post(
            f"/v1/spaces/{ps_titled}/grids",
            json={
                "created_by": w.ada,
                "title": "SecretGridTitle",
                "questions": [{"title": "Q", "question": "Q?", "answer_type": "text"}],
                "artifact_ids": [art_p],
            },
        )
    )["grid_id"]
    with w.tx() as conn:
        conn.execute("update grid_cell set state = 'answered' where grid_id = %s", (g_p,))
        conn.execute("update grid set updated_at = now() where grid_id = %s", (g_p,))
        notify(
            conn,
            [w.ada],
            kind="monitor.alert",
            severity="alert",
            title=f"Monitor alert in {secret_prompt}",
            safe_title=f"Monitor alert in {secret_prompt}",
            space_id=ps_titled,
            epoch=1,
            dedupe_key=f"m2_{w.tag}",
        )
        n_row = conn.execute(
            "select * from notification where principal_id = %s and dedupe_key = %s", (w.ada, f"m2_{w.tag}")
        ).fetchone()
        out_msg = outside_message(conn, n_row, allow_body=False)
        ob_ada = outside_brief(conn, build_brief(conn, w.ada), allow_body=False)
    assert (
        "Project Zeus" not in json.dumps(ob_ada)
        and "SecretGridTitle" not in json.dumps(ob_ada)
        and "Project Zeus" not in out_msg["title"]
    )
    ok(w.s.delete(f"/v1/grids/{grid_id}", params={"actor": w.ada}))
    ok(w.s.delete(f"/v1/grids/{g_p}", params={"actor": w.ada}))

    w.prefs(
        w.cy,
        brief_enabled=True,
        brief_days=[1, 2, 3, 4, 5, 6, 7],
        time_zone="UTC",
        brief_channels=["email"],
        brief_when_empty="short",
    )
    _brief_due(w, w.cy)
    w.sql("update principal set active = false where principal_id = %s", w.cy)
    try:
        w.job("morning-brief")
        assert (
            w.sql(
                "select 1 from user_preference where principal_id = %s and brief_last_for_date is not null",
                w.cy,
            )
            == []
        )
    finally:
        w.sql("update principal set active = true where principal_id = %s", w.cy)
