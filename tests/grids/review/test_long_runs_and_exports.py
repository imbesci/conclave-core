from __future__ import annotations

import json
import threading
import uuid

from tests.conftest import ok
from tests.grids.review.helpers import LAW, add_member, get, make, rows, upload, work


def test_tending_a_grid_does_not_overwrite_newly_completed_run_and_advances_truly_stuck_runs(cf, world, room):
    from session_svc.grids.runs import ending, lifecycle

    s, ann = cf.s, world["ann"]
    grid = make(s, room, ann, [upload(s, room, ann, "Race.pdf")], [LAW])
    row_id = cf.sql("select row_id from grid_row where grid_id = %s", grid)[0]["row_id"]
    run_id = f"grn_{uuid.uuid4().hex[:8]}"
    cf.sql(
        """insert into grid_run (run_id, grid_id, batch_id, row_id, space_id, column_ids, requested_by, state, launch_id, attempts)
           values (%s, %s, %s, %s, %s, '{}', %s, 'started', null, '{1}')""",
        run_id,
        grid,
        f"bat_{uuid.uuid4().hex[:8]}",
        row_id,
        room,
        ann,
    )

    selected, proceed = threading.Event(), threading.Event()
    orig_lock = ending.lock_grid

    def _delayed_lock(conn, gid):
        if gid == grid:
            selected.set()
            proceed.wait(timeout=5)
        return orig_lock(conn, gid)

    ending.lock_grid = _delayed_lock
    try:

        def _tend():
            with cf.tx() as c:
                ending.tend_grid(c, grid)

        t = threading.Thread(target=_tend)
        t.start()
        assert selected.wait(timeout=5)
        cf.sql("update grid_run set state = 'done', finished_at = now() where run_id = %s", run_id)
        proceed.set()
        t.join(timeout=5)
    finally:
        ending.lock_grid = orig_lock

    assert cf.sql("select state from grid_run where run_id = %s", run_id)[0]["state"] == "done"

    stuck_id = f"grn_{uuid.uuid4().hex[:8]}"
    with cf.tx() as conn:
        col_id = conn.execute("select column_id from grid_column where grid_id = %s", (grid,)).fetchone()[
            "column_id"
        ]
        conn.execute("update grid set updated_at = now() - interval '1 hour' where grid_id = %s", (grid,))
        before_ts = conn.execute("select updated_at from grid where grid_id = %s", (grid,)).fetchone()[
            "updated_at"
        ]
        conn.execute(
            "update grid_cell set state = 'running', attempt = 9 where row_id = %s and column_id = %s",
            (row_id, col_id),
        )
        conn.execute(
            """insert into grid_run (run_id, grid_id, batch_id, row_id, space_id, column_ids, requested_by, state, launch_id, attempts)
               values (%s, %s, %s, %s, %s, %s, %s, 'started', null, '{9}')""",
            (stuck_id, grid, f"bat_{uuid.uuid4().hex[:8]}", row_id, room, [col_id], ann),
        )
        assert ending.tend_grid(conn, grid) == 60
        st = conn.execute("select state from grid_run where run_id = %s", (stuck_id,)).fetchone()["state"]
        after_ts = conn.execute("select updated_at from grid where grid_id = %s", (grid,)).fetchone()[
            "updated_at"
        ]
    assert st == "failed" and after_ts > before_ts


def test_questions_reject_excel_control_characters_while_legacy_stored_questions_load_and_export(
    cf, world, room
):
    s, ann = cf.s, world["ann"]
    for bad_q in (
        {"title": "Margin", "question": "What is the margin?", "answer_type": "number", "unit": "$m\x07"},
        {"title": "Margin", "question": "What is the margin?", "answer_type": "number", "unit": "\x0b$m"},
        {"title": "Title\x01", "question": "What is the title?", "answer_type": "text"},
        {"title": "Law", "question": "Which\x1f law?", "answer_type": "text"},
        {"title": "Notes", "question": "Any notes?", "answer_type": "text", "guidance": "Look\x0c here"},
    ):
        r = s.post(
            f"/v1/spaces/{room}/grids", json={"created_by": ann, "title": "Bad Q", "questions": [bad_q]}
        )
        assert r.status_code == 422 and "control characters" in str(r.json()["detail"]).lower()
        rs = s.post("/v1/question-sets", json={"actor": ann, "name": "Bad Set", "questions": [bad_q]})
        assert rs.status_code == 422 and "control characters" in str(rs.json()["detail"]).lower()

    file_id = upload(s, room, ann, "Legacy.pdf")
    grid = make(
        s,
        room,
        ann,
        [file_id],
        [{"title": "Size", "question": "Facility size?", "answer_type": "number", "unit": "$m"}],
    )
    col_id = get(s, grid, ann)["columns"][0]["column_id"]
    row_id = rows(s, grid, ann)["rows"][0]["row_id"]
    ok(
        s.post(
            f"/v1/grids/{grid}/cells/{row_id}/{col_id}",
            json={"actor": ann, "action": "correct", "stated": True, "value": "125"},
        )
    )
    qset = s.post(
        "/v1/question-sets",
        json={
            "actor": ann,
            "name": "Legacy Set",
            "questions": [{"title": "Size", "question": "Size?", "answer_type": "number", "unit": "$m"}],
        },
    ).json()["set_id"]

    with cf.tx() as conn:
        conn.execute(
            "update grid_column set title = %s, question = %s, unit = %s, guidance = %s where column_id = %s",
            ("Size\x01", "Facility\x02 size?", "$m\x07", "Check\x0b table", col_id),
        )
        conn.execute(
            "update question_set set questions = %s where set_id = %s",
            (
                json.dumps(
                    [
                        {
                            "title": "Size\x01",
                            "question": "Size\x1f?",
                            "answer_type": "number",
                            "unit": "$m\x0c",
                            "options": [],
                            "guidance": "",
                            "flag_rule": None,
                        }
                    ]
                ),
                qset,
            ),
        )

    assert ok(s.get(f"/v1/grids/{grid}", params={"viewer": ann}), 200)["columns"][0]["column_id"] == col_id
    assert any(x["set_id"] == qset for x in ok(s.get("/v1/question-sets", params={"viewer": ann}), 200))

    exp_col = ok(s.post(f"/v1/grids/{grid}/export", json={"viewer": ann}), 200)["columns"][0]
    assert (exp_col["title"], exp_col["question"], exp_col["unit"], exp_col["guidance"]) == (
        "Size",
        "Facility size?",
        "$m",
        "Check table",
    )
    bad_edit = s.patch(
        f"/v1/grids/{grid}/columns/{col_id}",
        json={
            "actor": ann,
            "question": {"title": "Size", "question": "Size?", "answer_type": "number", "unit": "$m\x07"},
        },
    )
    assert bad_edit.status_code == 422 and "control characters" in str(bad_edit.json()["detail"]).lower()


def test_grid_export_save_reason_audit_and_archived_rooms(cf, world, room):
    """Grid detail and export report one plain sentence before/during download when late joiners or archival
    prevent saving in the room, and download-only exports still record a grid_export audit entry."""
    s, ann, cat = cf.s, world["ann"], world["cat"]
    grid = make(s, room, ann, [upload(s, room, ann, "Loan.pdf")], [LAW])
    work(s)

    initial = get(s, grid, ann)
    assert (
        initial["archived"] is False
        and initial["can_save_export"] is True
        and initial["export_save_reason"] == ""
    )

    add_member(s, room, cat, ann)
    after_join = get(s, grid, ann)
    assert after_join["can_save_export"] is False
    assert after_join["export_save_reason"] == (
        "Someone joined this room after this grid was created, so the Excel file can't be saved in the room."
    )
    ed = ok(s.post(f"/v1/grids/{grid}/export", json={"viewer": ann}), 200)
    assert ed["can_save"] is False and ed["save_reason"] == after_join["export_save_reason"]
    audit_rows = cf.sql(
        "select op, record from audit_event where stream = 'grid_export' and record_id = %s", ed["export_id"]
    )
    assert (
        len(audit_rows) == 1
        and audit_rows[0]["record"]["exported_by"] == ann
        and audit_rows[0]["record"]["artifact_id"] is None
    )

    cf.space(ann, name="Keep Active", kind="personal")
    p2 = cf.space(ann, name="Archive Grid Room", kind="personal")
    p_grid = make(s, p2, ann, [upload(s, p2, ann, "ArchivedLoan.pdf")], [LAW])
    work(s)
    ok(s.patch(f"/v1/spaces/{p2}", json={"actor": ann, "archived": True}))

    arch = get(s, p_grid, ann)
    assert arch["archived"] is True and arch["can_edit"] is False and arch["can_ask"] is False
    assert arch["can_save_export"] is False
    assert (
        arch["export_save_reason"] == "This room is archived, so the Excel file can't be saved in the room."
    )

    aed = ok(s.post(f"/v1/grids/{p_grid}/export", json={"viewer": ann}), 200)
    assert aed["can_save"] is False and aed["save_reason"] == arch["export_save_reason"]
    assert (
        cf.sql(
            "select count(*)::int as n from audit_event where stream = 'grid_export' and record_id = %s",
            aed["export_id"],
        )[0]["n"]
        == 1
    )
