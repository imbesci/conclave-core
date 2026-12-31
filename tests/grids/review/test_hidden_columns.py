from __future__ import annotations

import uuid

from tests.conftest import ok, settle
from tests.grids.review.helpers import get, loan, make, rows, upload


def _secret_pair(cf):
    g_sec = cf.group("gsec")
    lbl_sec = cf.label([g_sec])
    alice = cf.principal("alice", "Alice", groups=[g_sec])
    bob = cf.principal("bob", "Bob", groups=[])
    rm = cf.space(alice, [bob], name="Deal")
    return g_sec, lbl_sec, alice, bob, rm


def test_hidden_rows_and_columns_cannot_be_changed_counted_or_dropped_from_taint(cf, world):
    s = cf.s
    _, lbl_sec, alice, bob, rm = _secret_pair(cf)
    art_pub1 = upload(s, rm, alice, "pub1.pdf")
    art_sec = upload(s, rm, alice, "sec.pdf", **loan(leverage=f"9.{uuid.uuid4().hex[:4]}"))
    art_pub2 = upload(s, rm, alice, "pub2.pdf")
    art_new = upload(s, rm, alice, "new.pdf")
    grid = make(
        s,
        rm,
        alice,
        [art_pub1, art_sec, art_pub2],
        [
            {"title": "PublicQ", "question": "Public?", "answer_type": "text"},
            {"title": "SecretQ", "question": "Secret?", "answer_type": "text"},
        ],
    )
    col_sec = get(s, grid, alice)["columns"][1]["column_id"]
    by_art = {r["artifact_id"]: r["row_id"] for r in rows(s, grid, alice)["rows"]}
    row_pub1, row_sec, row_pub2 = by_art[art_pub1], by_art[art_sec], by_art[art_pub2]

    with cf.tx() as conn:
        conn.execute("update grid_column set label_ids = %s where column_id = %s", ([lbl_sec], col_sec))
        conn.execute("update artifact set label_ids = %s where artifact_id = %s", ([lbl_sec], art_sec))
        conn.execute("update grid_row set label_ids = %s where row_id = %s", ([lbl_sec], row_sec))
        conn.execute(
            "update grid_cell set state = 'answered' where row_id = %s and column_id = %s",
            (row_pub1, col_sec),
        )
        conn.execute(
            "update grid_run set state = 'waiting' where grid_id = %s and row_id = %s", (grid, row_sec)
        )

    bob_rows = rows(s, grid, bob)["rows"]
    assert [r["row_id"] for r in bob_rows] == [row_pub1, row_pub2]
    assert [r["position"] for r in bob_rows] == [1, 2]

    assert ok(s.post(f"/v1/grids/{grid}/ask-again", json={"actor": bob, "column_ids": [col_sec]}), 200) == {
        "asked": 0,
        "corrected_kept": 0,
    }

    ok(s.post(f"/v1/grids/{grid}/stop", json={"actor": bob}), 200)
    sec_states = [
        r["state"]
        for r in cf.sql("select state from grid_run where grid_id = %s and row_id = %s", grid, row_sec)
    ]
    assert all(st != "cancelled" for st in sec_states)

    new_col_id = ok(
        s.post(
            f"/v1/grids/{grid}/columns",
            json={"actor": bob, "questions": [{"title": "NewQ", "question": "New?", "answer_type": "text"}]},
        ),
        200,
    )["column_ids"][0]
    assert (
        cf.sql(
            "select count(*)::int as n from grid_run where grid_id = %s and row_id = %s and %s = any(column_ids)",
            grid,
            row_sec,
            new_col_id,
        )[0]["n"]
        == 0
    )

    assert (
        ok(s.post(f"/v1/grids/{grid}/rows", json={"actor": bob, "artifact_ids": [art_new]}), 200)["added"]
        == 1
    )
    new_row_id = cf.sql("select row_id from grid_row where grid_id = %s and artifact_id = %s", grid, art_new)[
        0
    ]["row_id"]
    assert (
        cf.sql(
            "select count(*)::int as n from grid_cell where row_id = %s and column_id = %s",
            new_row_id,
            col_sec,
        )[0]["n"]
        == 0
    )

    rm2 = cf.space(alice, name="Deal")
    art_r2_pub, art_r2_sec = (
        upload(s, rm2, alice, "pub.pdf"),
        upload(s, rm2, alice, "sec.pdf", **loan(leverage=f"8.{uuid.uuid4().hex[:4]}")),
    )
    g2 = make(
        s, rm2, alice, [art_r2_pub, art_r2_sec], [{"title": "Q", "question": "Q?", "answer_type": "text"}]
    )
    with cf.tx() as conn:
        conn.execute("update artifact set label_ids = %s where artifact_id = %s", ([lbl_sec], art_r2_sec))
        conn.execute(
            "update grid_row set label_ids = %s where grid_id = %s and artifact_id = %s",
            ([lbl_sec], g2, art_r2_sec),
        )
    tid_list = cf.task(rm2, alice, role="gridder")["task_id"]
    assert ok(s.post(f"/v1/tasks/{tid_list}/grids/list", json={}), 200)["items"][0]["files"] == 2
    assert lbl_sec in {
        r["label_id"] for r in cf.sql("select label_id from read_log where root_task_id = %s", tid_list)
    }

    tid_read = cf.task(rm2, alice, role="gridder")["task_id"]
    ok(s.post(f"/v1/tasks/{tid_read}/grids/read", json={"grid_id": g2, "file": "pub.pdf"}), 200)
    assert lbl_sec in {
        r["label_id"] for r in cf.sql("select label_id from read_log where root_task_id = %s", tid_read)
    }


def test_hidden_column_edits_do_not_change_columns_key_or_since_poll_and_future_answers_are_bounded(
    cf, world
):
    from session_svc.grids.reading import Reader, read_rows

    s = cf.s
    _, lbl_sec, alice, bob, rm = _secret_pair(cf)
    art = upload(s, rm, alice, "pub.pdf")
    grid = make(
        s,
        rm,
        alice,
        [art],
        [
            {"title": "PublicQ", "question": "Public?", "answer_type": "text"},
            {"title": "SecretQ", "question": "Secret?", "answer_type": "text"},
        ],
    )
    cols = get(s, grid, alice)["columns"]
    col_pub, col_sec = cols[0]["column_id"], cols[1]["column_id"]
    with cf.tx() as conn:
        conn.execute("update grid_column set label_ids = %s where column_id = %s", ([lbl_sec], col_sec))
        conn.execute(
            "update file_text set finished_at = now() - interval '1 hour' where artifact_id = %s", (art,)
        )

    settle()
    before_bob, before_alice = rows(s, grid, bob), rows(s, grid, alice)
    row_id = before_bob["rows"][0]["row_id"]

    ok(
        s.patch(
            f"/v1/grids/{grid}/columns/{col_sec}",
            json={
                "actor": alice,
                "question": {"title": "SecretQ Renamed", "question": "Secret?", "answer_type": "text"},
            },
        )
    )
    cf.sql(
        "update grid_cell set flag = 'agent', flag_reason = 'secret' where row_id = %s and column_id = %s",
        row_id,
        col_sec,
    )

    after_bob = rows(s, grid, bob, since=before_bob["cursor"])
    after_alice = rows(s, grid, alice, since=before_alice["cursor"])
    assert after_bob["columns_key"] == before_bob["columns_key"] and after_bob["rows"] == []
    assert after_alice["columns_key"] != before_alice["columns_key"] and len(after_alice["rows"]) == 1

    ok(
        s.post(
            f"/v1/grids/{grid}/cells/{row_id}/{col_pub}",
            json={"actor": alice, "action": "correct", "stated": True, "value": "Epoch 2 answer"},
        )
    )
    with cf.tx() as conn:
        conn.execute(
            "update grid_answer set epoch = 2 where row_id = %s and column_id = %s", (row_id, col_pub)
        )
        bounded = read_rows(conn, grid, Reader(floor=0, labels=[], ceiling=1))
        unbounded = read_rows(conn, grid, Reader(floor=0, labels=[], ceiling=2))
    assert "text" not in bounded[0]["cells"][col_pub]
    assert unbounded[0]["cells"][col_pub]["text"] == "Epoch 2 answer"
