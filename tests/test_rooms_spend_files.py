"""Closing rooms, spending caps, the layout of scanned pages, and the places files come from."""

import json
import os
import threading
import uuid

import psycopg
import pytest
from psycopg.rows import dict_row

P = "rsf_"


def _sql(q, *args):
    with psycopg.connect(os.environ["CONCLAVE_APP_DB_URL"], autocommit=True, row_factory=dict_row) as conn:
        cur = conn.execute(q, args)
        return cur.fetchall() if cur.description else None


@pytest.fixture(scope="module")
def core(apps):
    s = apps["session"]
    for g in ("g", "h"):
        s.post("/v1/groups", json={"group_id": P + g, "display_name": g}).raise_for_status()
    for who, groups in (
        ("super", ["g"]),
        ("comp", ["g"]),
        ("ana", ["g"]),
        ("ben", ["g"]),
        ("head", ["g"]),
        ("out", ["h"]),
    ):
        s.post(
            "/v1/principals",
            json={"principal_id": P + who, "display_name": who.title(), "groups": [P + g for g in groups]},
        ).raise_for_status()
    s.post(
        "/v1/divisions",
        json={"actor": "system", "division_id": P + "desk", "display_name": "Desk", "group_ids": [P + "g"]},
    ).raise_for_status()
    for who, role, scope in (
        ("super", "super_admin", "*"),
        ("comp", "compliance_admin", "*"),
        ("head", "division_admin", P + "desk"),
    ):
        s.post(
            "/v1/roles", json={"principal_id": P + who, "role": role, "scope_id": scope}
        ).raise_for_status()
    for role in ("lead", "extractor"):
        s.post(
            "/v1/agent-definitions",
            json={"role": role, "version": 1, "tools": ["docs.search"], "model": "m", "description": "d"},
        )
    yield s
    _sql("delete from principal_role where principal_id = %s", P + "super")


def _room(s, name="Falcon"):
    r = s.post(
        "/v1/spaces", json={"kind": "private", "name": name, "created_by": P + "ana", "members": [P + "ben"]}
    )
    assert r.status_code in (200, 201), r.text
    return r.json()["space_id"]


def _say(s, room, who, text="hello"):
    return s.post(
        f"/v1/spaces/{room}/messages", json={"author": P + who, "kind": "chat", "body": {"text": text}}
    )


def _ask(s, room, who="ana"):
    return s.post("/v1/tasks", json={"agent_role": "lead", "space_id": room, "requested_by": P + who})


def test_a_closed_room_can_be_read_but_not_changed(core):
    room = _room(core)
    assert _say(core, room, "ana").status_code == 200
    task = _ask(core, room)
    assert task.status_code in (200, 201), task.text
    assert core.post(f"/v1/spaces/{room}/close", json={"actor": P + "out"}).status_code == 404
    assert core.post(f"/v1/spaces/{room}/close", json={"actor": P + "super"}).status_code == 404, (
        "no role opens a private room"
    )
    assert core.post(f"/v1/spaces/{room}/close", json={"actor": P + "ben"}).status_code == 403
    done = core.post(f"/v1/spaces/{room}/close", json={"actor": P + "ana"})
    assert done.status_code == 200 and done.json()["closed_by"] == "Ana", done.text
    assert (
        _sql("select status from task where task_id = %s", task.json()["task_id"])[0]["status"] == "cancelled"
    )

    assert _say(core, room, "ana").status_code == 409
    assert _ask(core, room).status_code == 409
    r = core.post(f"/v1/spaces/{room}/members", json={"principal_id": P + "head", "added_by": P + "ana"})
    assert r.status_code == 409 and "closed" in r.json()["detail"], r.text
    r = core.post(f"/v1/spaces/{room}/memories", json={"title": "x", "body": "x", "created_by": P + "ana"})
    assert r.status_code == 409, r.text
    with pytest.raises(psycopg.DatabaseError, match="closed"):
        _sql("delete from message where space_id = %s", room)
    texts = [
        m["body"].get("text", "")
        for m in core.get(f"/v1/spaces/{room}/messages", params={"viewer": P + "ben"}).json()
    ]
    assert "hello" in texts and any("closed this room" in t for t in texts)
    ids = [x["space_id"] for x in core.get("/v1/spaces", params={"principal_id": P + "ben"}).json()]
    assert room not in ids, "out of the way"
    every = core.get("/v1/spaces", params={"principal_id": P + "ben", "include_archived": True}).json()
    assert next(x for x in every if x["space_id"] == room)["closed"] is True

    assert core.delete(f"/v1/spaces/{room}/members/{P}ben").status_code == 200, "people can still leave"
    assert core.post(f"/v1/spaces/{room}/reopen", json={"actor": P + "ana"}).status_code == 200
    assert _say(core, room, "ana").status_code == 200


def test_anyone_left_can_close_a_room_its_maker_has_left(core):
    room = _room(core, "Orphan")
    assert not core.get(f"/v1/spaces/{room}", params={"viewer": P + "ben"}).json()["can_close"]
    core.delete(f"/v1/spaces/{room}/members/{P}ana").raise_for_status()
    assert core.get(f"/v1/spaces/{room}", params={"viewer": P + "ben"}).json()["can_close"]
    assert core.post(f"/v1/spaces/{room}/close", json={"actor": P + "ben"}).status_code == 200


def test_holds_and_keeping_are_for_compliance_and_show_no_content(core):
    room = _room(core, "Held deal")
    _say(core, room, "ana", "the secret number is 7")
    hold = f"/v1/closed-rooms/{room}/hold"
    assert core.put(hold, json={"actor": P + "comp", "held": True, "reason": "case 1"}).status_code == 404, (
        "not closed yet"
    )
    core.post(f"/v1/spaces/{room}/close", json={"actor": P + "ana"}).raise_for_status()
    assert core.put(hold, json={"actor": P + "ana", "held": True, "reason": "x"}).status_code == 403
    assert core.put(hold, json={"actor": P + "comp", "held": True}).status_code == 400
    assert core.put(hold, json={"actor": P + "comp", "held": True, "reason": "case 1"}).status_code == 200
    r = core.post(f"/v1/spaces/{room}/reopen", json={"actor": P + "ana"})
    assert r.status_code == 409 and "legal hold" in r.json()["detail"]
    assert (
        core.put("/v1/closed-rooms/keeping", json={"actor": P + "comp", "keep_days": 30}).status_code == 200
    )
    _sql("update space set archived_at = now() - interval '31 days' where space_id = %s", room)
    listed = core.get("/v1/closed-rooms", params={"viewer": P + "comp"})
    mine = next(x for x in listed.json()["rooms"] if x["space_id"] == room)
    assert mine["past_keeping"] and mine["hold_reason"] == "case 1" and "secret" not in listed.text
    assert core.get("/v1/closed-rooms", params={"viewer": P + "ana"}).status_code == 403
    assert _sql("select 1 from message where space_id = %s", room), "nothing is deleted by itself"
    core.put(hold, json={"actor": P + "comp", "held": False}).raise_for_status()
    assert core.post(f"/v1/spaces/{room}/reopen", json={"actor": P + "ana"}).status_code == 200
    core.put("/v1/closed-rooms/keeping", json={"actor": P + "comp", "keep_days": None}).raise_for_status()


def _division_room(s):
    r = s.post(
        f"/v1/divisions/{P}desk/spaces",
        json={"actor": P + "head", "name": "Desk room", "admission": [[P + "g"]]},
    )
    assert r.status_code in (200, 201), r.text
    sid = r.json()["space_id"]
    s.post(
        f"/v1/spaces/{sid}/members", json={"principal_id": P + "ana", "added_by": P + "head"}
    ).raise_for_status()
    return sid


def test_a_division_space_is_closed_by_whoever_manages_it(core):
    sid = _division_room(core)
    assert core.post(f"/v1/spaces/{sid}/close", json={"actor": P + "ana"}).status_code == 403
    assert core.post(f"/v1/spaces/{sid}/close", json={"actor": P + "head"}).status_code == 200


def _cost(task_id, usd, when="now()"):
    usage = {"cost_usd": usd, "models": {"maker/big": {"cost_usd": usd}}}
    _sql(
        f"update task set usage = %s, status = 'done', created_at = {when} where task_id = %s",
        json.dumps(usage),
        task_id,
    )


def test_spend_is_shown_by_division_and_caps_stop_new_runs(core):
    desk, room = _division_room(core), _room(core, "Costly")
    _cost(_ask(core, desk).json()["task_id"], 4)
    _cost(_ask(core, room).json()["task_id"], 6)
    old = _ask(core, desk).json()["task_id"]
    _cost(old, 100, "date_trunc('month', now() at time zone 'utc') at time zone 'utc' - interval '1 hour'")
    assert core.get("/v1/spend", params={"viewer": P + "ana"}).status_code == 403

    firm = core.get("/v1/spend", params={"viewer": P + "super"}).json()
    assert firm["usd"] >= 10 and firm["last_month_usd"] >= 100
    assert any(d["name"] == "Chats and private rooms" and d["usd"] >= 6 for d in firm["divisions"])
    assert "Costly" not in json.dumps(firm)
    head = core.get("/v1/spend", params={"viewer": P + "head"}).json()
    assert (
        head["usd"] == 4
        and head["last_month_usd"] == 100
        and not head["whole_firm"]
        and not head["can_set_caps"]
    )
    assert [d["id"] for d in head["divisions"]] == [P + "desk"] and head["models"][0]["usd"] == 4

    cap = {"actor": P + "super", "scope_id": P + "desk", "monthly_usd": 4}
    assert core.put("/v1/spend/caps", json={**cap, "actor": P + "head"}).status_code == 403
    assert core.put("/v1/spend/caps", json=cap).status_code == 200
    stopped = _ask(core, desk)
    assert stopped.status_code == 429 and "This division" in stopped.json()["detail"], stopped.text
    assert _ask(core, room).status_code in (200, 201), "other places go on"
    core.put("/v1/spend/caps", json={**cap, "scope_id": "*", "monthly_usd": 1}).raise_for_status()
    assert "The firm" in _ask(core, room).json()["detail"]
    for scope in ("*", P + "desk"):
        core.put("/v1/spend/caps", json={**cap, "scope_id": scope, "monthly_usd": None}).raise_for_status()
    assert _ask(core, desk).status_code in (200, 201)


def test_whoever_sets_the_caps_sees_what_they_cap(core):
    role = core.post(
        "/v1/access/roles", json={"actor": P + "super", "name": "Cap keeper", "permissions": ["spend.manage"]}
    ).json()["role_id"]
    core.post(
        f"/v1/access/roles/{role}/members", json={"actor": P + "super", "principal_id": P + "ben"}
    ).raise_for_status()
    try:
        seen = core.get("/v1/spend", params={"viewer": P + "ben"})
        assert seen.status_code == 200 and seen.json()["can_set_caps"], seen.text
    finally:
        core.delete(f"/v1/access/roles/{role}", params={"actor": P + "super"}).raise_for_status()


def test_file_sources_are_set_by_admins_and_sign_ins_stay_personal(core):
    ms = {
        "actor": P + "super",
        "kind": "microsoft",
        "name": "Microsoft 365",
        "tenant_id": "firm.example",
        "client_id": "00000000-1111-2222-3333-444444444444",
        "client_secret": "app-secret",
    }
    assert core.post("/v1/admin/file-sources", json={**ms, "actor": P + "comp"}).status_code == 403
    assert core.post("/v1/admin/file-sources", json={**ms, "client_id": "../x"}).status_code == 400
    assert core.post("/v1/admin/file-sources", json={**ms, "client_secret": None}).status_code == 400
    sid = core.post("/v1/admin/file-sources", json=ms).json()["source_id"]
    listed = core.get("/v1/admin/file-sources", params={"viewer": P + "super"})
    assert (
        "app-secret" not in listed.text
        and next(x for x in listed.json() if x["source_id"] == sid)["has_secret"]
    )

    sign = f"/v1/file-sources/{sid}/sign-in"
    core.put(
        sign, json={"viewer": P + "ana", "token": '{"refresh_token":"ana-token"}', "account": "ana@firm"}
    ).raise_for_status()
    access = f"/v1/file-sources/{sid}/access"
    mine = core.get(access, params={"viewer": P + "ana"}).json()
    assert mine["client_secret"] == "app-secret" and "ana-token" in mine["token"]
    assert core.get(access, params={"viewer": P + "ben"}).json()["token"] is None
    assert b"ana-token" not in bytes(
        _sql(
            "select ciphertext from encrypted_secret where scope_kind = 'file_source_user' and file_source_id = %s",
            sid,
        )[0]["ciphertext"]
    )

    state = "s" * 40
    core.post(
        f"/v1/file-sources/{sid}/pending", json={"viewer": P + "ana", "state": state, "verifier": "v" * 43}
    ).raise_for_status()
    claim = "/v1/file-sources/claim-pending"
    assert core.post(claim, json={"viewer": P + "ben", "state": state}).status_code == 400, (
        "someone else's sign-in"
    )
    assert core.post(claim, json={"viewer": P + "ana", "state": state}).json()["verifier"] == "v" * 43
    assert core.post(claim, json={"viewer": P + "ana", "state": state}).status_code == 400, "used once"

    moved = {**ms, "client_id": "99999999-1111-2222-3333-444444444444"}
    assert core.put(f"/v1/admin/file-sources/{sid}", json={**moved, "client_secret": None}).status_code == 400
    assert core.put(f"/v1/admin/file-sources/{sid}", json=moved).status_code == 200
    assert core.get(access, params={"viewer": P + "ana"}).json()["token"] is None

    folder = {"actor": P + "super", "kind": "folder", "name": "Deal drive", "path": "/mnt/deals"}
    assert core.post("/v1/admin/file-sources", json=folder).status_code == 400, "must say who may browse it"
    assert (
        core.post(
            "/v1/admin/file-sources", json={**folder, "path": "/mnt/../etc", "allowed_groups": [P + "h"]}
        ).status_code
        == 400
    )
    fid = core.post("/v1/admin/file-sources", json={**folder, "allowed_groups": [P + "h"]}).json()[
        "source_id"
    ]
    assert fid in [x["source_id"] for x in core.get("/v1/file-sources", params={"viewer": P + "out"}).json()]
    assert fid not in [
        x["source_id"] for x in core.get("/v1/file-sources", params={"viewer": P + "ana"}).json()
    ]
    assert core.get(f"/v1/file-sources/{fid}/access", params={"viewer": P + "ana"}).status_code == 404
    logged = json.dumps(_sql("select record from audit_event where stream = 'file_source'"), default=str)
    assert "app-secret" not in logged and "ana-token" not in logged


def test_the_layout_of_a_scanned_page_is_kept_with_the_file(core):
    room = _room(core, "Scans")
    up = core.post(
        f"/v1/spaces/{room}/uploads",
        json={
            "uploaded_by": P + "ana",
            "uri": "file:///x",
            "name": "s.pdf",
            "kind": "pdf",
            "size_bytes": 9,
            "text_pending": True,
            "chunks": [],
            "meta": {"raw_sha256": "sha256:" + "0" * 64},
        },
    )
    assert up.status_code in (200, 201), up.text
    aid = up.json()["artifact_id"]
    while (f := core.post("/v1/file-text/claim", json={}).json()["file"]) and f["artifact_id"] != aid:
        pass
    line = ["Net leverage 4.1x", 0.1, 0.2, 0.5, 0.02]
    batch = {
        "claim": f["claim"],
        "from_ord": 0,
        "sections": [{"page": 1, "ord": 0, "text": line[0]}],
        "pages_read": 1,
        "layouts": [{"page": 1, "lines": [line]}],
    }
    for _ in range(2):
        assert core.post(f"/v1/file-text/{aid}/sections", json=batch).status_code == 200
    core.post(f"/v1/file-text/{aid}/finish", json={"claim": f["claim"], "page_count": 1}).raise_for_status()
    url = f"/v1/spaces/{room}/uploads/{aid}/scanned-pages"
    assert core.get(url, params={"viewer": P + "ben"}).json() == {"pages": [1]}
    assert core.get(url, params={"viewer": P + "ben", "page": 1}).json()["lines"] == [line]
    assert core.get(url, params={"viewer": P + "super"}).status_code == 404


def _file(s, room, name="Loan.pdf"):
    r = s.post(
        f"/v1/spaces/{room}/uploads",
        json={
            "uploaded_by": P + "ana",
            "uri": f"file:///x/{uuid.uuid4().hex}",
            "name": name,
            "kind": "pdf",
            "size_bytes": 9,
            "post_message": False,
            "meta": {"raw_sha256": uuid.uuid4().hex},
            "page_count": 1,
            "chunks": [{"page": 1, "text": "CREDIT AGREEMENT governed by the laws of New York."}],
        },
    )
    assert r.status_code in (200, 201), r.text
    return r.json()["artifact_id"]


def test_what_is_in_a_closed_room_cannot_be_edited(core):
    room = _room(core, "Evidence")
    art = _file(core, room)
    url = f"/v1/spaces/{room}/artifacts/{art}/comments"
    note = core.post(url, json={"author": P + "ben", "body": "The covenant was breached."}).json()[
        "comment_id"
    ]
    question = {"title": "Law", "question": "Which law governs?", "answer_type": "text"}
    grid = core.post(
        f"/v1/spaces/{room}/grids",
        json={"created_by": P + "ana", "title": "Loans", "questions": [question], "artifact_ids": [art]},
    )
    assert grid.status_code == 201, grid.text
    signed = {"principal_id": P + "ben", "subject_kind": "artifact", "subject_id": art}
    approval = core.post("/v1/desk-approvals", json=signed).json()["approvals"][0]["desk_approval_id"]
    core.post(f"/v1/spaces/{room}/close", json={"actor": P + "ana"}).raise_for_status()

    tries = [
        core.post(f"/v1/desk-approvals/{approval}/withdraw", json={"principal_id": P + "ben"}),
        core.patch(f"{url}/{note}", json={"actor": P + "ben", "body": "Nothing to see."}),
        core.patch(f"{url}/{note}", json={"actor": P + "ben", "status": "resolved"}),
        core.delete(f"{url}/{note}", params={"actor": P + "ben"}),
        core.patch(f"/v1/grids/{grid.json()['grid_id']}", json={"actor": P + "ana", "title": "Other"}),
        core.put(f"/v1/spaces/{room}/verification-setting", json={"principal_id": P + "ana", "mode": "on"}),
    ]
    assert [r.status_code for r in tries] == [409] * len(tries), [r.text for r in tries]
    assert (
        _sql("select body from artifact_comment where comment_id = %s", note)[0]["body"]
        == "The covenant was breached."
    )
    for change in ("name = 'x'", "archived_at = null"):
        with pytest.raises(psycopg.DatabaseError, match="closed"):
            _sql(f"update space set {change} where space_id = %s", room)

    shown = core.get(f"/v1/grids/{grid.json()['grid_id']}", params={"viewer": P + "ana"}).json()
    assert not shown["can_delete"] and not shown["can_edit"]
    sign = {"principal_id": P + "ben", "subject_kind": "artifact", "subject_id": art}
    can = core.get(
        "/v1/desk-approvals", params={"viewer": P + "ben", "subject_kind": "artifact", "subject_id": art}
    ).json()
    assert not can["can_approve"] and can["why_not"] == "This room is closed."
    assert core.post("/v1/desk-approvals", json=sign).status_code in (403, 409)
    with pytest.raises(psycopg.DatabaseError, match="closed"):
        _sql(
            """insert into desk_approval (desk_approval_id, subject_kind, subject_id, space_id, epoch, approved_by)
               values ('rsf_da', 'artifact', %s, %s, 1, %s)""",
            art,
            room,
            P + "ben",
        )

    listed = core.get("/v1/grids", params={"viewer": P + "ana", "space_id": room}).json()
    assert [g["title"] for g in listed] == ["Loans"], "the record needs a closed room's data rooms"
    assert room not in [g["space_id"] for g in core.get("/v1/grids", params={"viewer": P + "ana"}).json()]

    core.post(f"/v1/spaces/{room}/exported", json={"actor": P + "ana"}).raise_for_status()
    events = core.get("/v1/audit/events", params={"actor": P + "comp", "stream": "room_export"})
    assert events.status_code == 200 and P + "ana" in events.text, (
        "who took the copy is on record: " + events.text[:300]
    )


def test_a_closed_division_space_keeps_its_rules(core):
    made = core.post(
        f"/v1/divisions/{P}desk/spaces", json={"actor": P + "head", "name": "Rules", "admission": [[P + "g"]]}
    ).json()["space_id"]
    core.post(f"/v1/spaces/{made}/close", json={"actor": P + "head"}).raise_for_status()
    r = core.patch(
        f"/v1/spaces/{made}/admission",
        json={"actor": P + "head", "admission": [[P + "g"], [P + "g", P + "h"]]},
    )
    assert r.status_code == 409 and "closed" in r.json()["detail"]


def test_a_message_sent_while_the_room_closes_never_lands_after(core):
    room = _room(core, "Race")
    with psycopg.connect(os.environ["CONCLAVE_APP_DB_URL"]) as closing:
        closing.execute("select 1 from space where space_id = %s for update", (room,))
        closing.execute(
            "update space set archived_at = now(), closed_by = %s where space_id = %s", (P + "ana", room)
        )
        out = []

        def late():
            try:
                _sql(
                    "insert into memory (memory_id, space_id, epoch, title, body, created_by) values ('rsf_late', %s, 1, 'a', 'b', %s)",
                    room,
                    P + "ana",
                )
                out.append("landed")
            except psycopg.DatabaseError as exc:
                out.append(exc.sqlstate)

        t = threading.Thread(target=late)
        t.start()
        t.join(0.5)
        assert t.is_alive(), f"it waits for the closing to finish: {out}"
        closing.commit()
        t.join(10)
    assert out == ["CL001"]


def test_closing_does_not_lock_up_with_a_run_that_is_reporting_back(core):
    room = _room(core, "Busy")
    task = _ask(core, room).json()["task_id"]
    with psycopg.connect(os.environ["CONCLAVE_APP_DB_URL"]) as run:
        run.execute("select 1 from task where task_id = %s for update", (task,))
        out = []
        t = threading.Thread(
            target=lambda: out.append(
                core.post(f"/v1/spaces/{room}/close", json={"actor": P + "ana"}).status_code
            )
        )
        t.start()
        t.join(0.7)
        assert t.is_alive(), "it waits to stop the run"
        with pytest.raises(psycopg.DatabaseError, match="closed"):
            run.execute(
                "insert into memory (memory_id, space_id, epoch, title, body, created_by) values ('rsf_run', %s, 1, 'a', 'b', %s)",
                (room, P + "ana"),
            )
        run.rollback()
        t.join(10)
    assert out == [200]
    assert _sql("select status from task where task_id = %s", task)[0]["status"] == "cancelled"


def test_strange_costs_and_months_do_no_harm(core):
    room = _room(core, "Costly")
    task = _ask(core, room).json()["task_id"]
    core.put(
        "/v1/spend/caps", json={"actor": P + "super", "scope_id": "*", "monthly_usd": 1_000_000}
    ).raise_for_status()
    try:
        _sql(
            "update task set status = 'done', usage = %s where task_id = %s",
            json.dumps({"cost_usd": "n/a", "models": {"m": {"cost_usd": None}}}),
            task,
        )
        assert _ask(core, room).status_code in (200, 201)
        assert core.get("/v1/spend", params={"viewer": P + "super"}).status_code == 200
        for month in ("9999-12", "0001-01", "2026-13"):
            assert core.get("/v1/spend", params={"viewer": P + "super", "month": month}).status_code == 400
    finally:
        core.put(
            "/v1/spend/caps", json={"actor": P + "super", "scope_id": "*", "monthly_usd": None}
        ).raise_for_status()


def test_files_read_again_after_an_upgrade_wait_for_new_ones(core):
    room = _room(core, "Queue")
    old, new = _file(core, room, "Old.pdf"), _file(core, room, "New.pdf")
    _sql("update file_text set state = 'ready' where state <> 'ready'")
    _sql(
        """insert into file_text (artifact_id, space_id, state, later, created_at)
           values (%s, %s, 'waiting', true, now() - interval '1 year'), (%s, %s, 'waiting', false, now())
           on conflict (artifact_id) do update set state = 'waiting', later = excluded.later, created_at = excluded.created_at""",
        old,
        room,
        new,
        room,
    )
    got = [core.post("/v1/file-text/claim", json={}).json()["file"]["artifact_id"] for _ in range(2)]
    assert got == [new, old]


def test_a_reached_cap_also_stops_work_in_the_background(core):
    room = _room(core, "Capped")
    art = _file(core, room)
    core.put(
        "/v1/spend/caps", json={"actor": P + "super", "scope_id": "*", "monthly_usd": 0}
    ).raise_for_status()
    try:
        question = {"title": "Law", "question": "Which law governs?", "answer_type": "text"}
        grid = core.post(
            f"/v1/spaces/{room}/grids",
            json={"created_by": P + "ana", "title": "Loans", "questions": [question], "artifact_ids": [art]},
        )
        assert grid.status_code == 201, grid.text
        core.post("/v1/launches/claim", json={"limit": 10}).raise_for_status()
        assert not _sql("select 1 from task where space_id = %s", room)
        [cell] = _sql("select state, error from grid_cell where grid_id = %s", grid.json()["grid_id"])
        assert cell["state"] == "failed" and "spending cap" in cell["error"], cell
    finally:
        core.put(
            "/v1/spend/caps", json={"actor": P + "super", "scope_id": "*", "monthly_usd": None}
        ).raise_for_status()
