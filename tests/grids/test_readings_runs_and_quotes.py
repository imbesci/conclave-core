"""What the December 2026 audit found in grids, monitors, calculators, quotes and background work, each as a test."""

from __future__ import annotations

import os
import uuid

import psycopg
import pytest

from tests.grids.review.conftest import world
from tests.grids.review.helpers import (
    LAW,
    LEVERAGE,
    answers_for,
    claim,
    get,
    ids,
    make,
    new_room,
    table,
    tx,
    upload,
    work,
)


@pytest.fixture()
def room(apps, world):
    work(apps["session"])
    yield new_room(apps["session"], world["ann"], world["ann"], world["ben"])
    from session_svc.app import db

    with db.tx() as conn:
        conn.execute("delete from agent_launch where status = 'queued'")


def test_a_transaction_left_open_in_another_database_holds_nothing_up(apps, world, room, tx):
    from session_svc.app import db
    from session_svc.automation.events import draining, emitting, pruning

    name = f"other_{uuid.uuid4().hex[:8]}"
    server = os.environ["CONCLAVE_APP_DB_URL"].rsplit("/", 1)[0]
    with psycopg.connect(f"{server}/postgres", autocommit=True) as admin:
        admin.execute(f"create database {name}")
        try:
            with psycopg.connect(f"{server}/{name}") as other:
                other.execute("create table t (a int)")
                other.execute("insert into t values (1)")
                who = f"probe-{uuid.uuid4().hex[:6]}"
                with tx() as conn:
                    draining.drain(conn, who)
                with tx() as conn:
                    emitting.emit(conn, "test.other", ref_id=who)
                with tx() as conn:
                    assert [e["ref_id"] for e in draining.drain(conn, who, kinds={"test.other"})] == [who]

                with db.pool.connection() as slow:
                    emitting.emit(slow, "test.other", ref_id=f"{who}-slow")
                    with tx() as conn:
                        emitting.emit(conn, "test.other", ref_id=f"{who}-fast")
                    with tx() as conn:
                        assert draining.drain(conn, who, kinds={"test.other"}) == []
                        conn.execute(
                            "update domain_event set created_at = now() - interval '5 minutes' where ref_id = %s",
                            (f"{who}-fast",),
                        )
                    with tx() as conn:
                        assert pruning.warn_when_late(conn) >= 1
                    slow.commit()
                with tx() as conn:
                    got = [e["ref_id"] for e in draining.drain(conn, who, kinds={"test.other"})]
                assert got == [f"{who}-slow", f"{who}-fast"]
        finally:
            admin.execute(f"drop database {name} with (force)")


def test_lost_background_runs_end_and_free_their_place(apps, world, room, tx, monkeypatch):
    from session_svc.app import db
    from session_svc.automation.jobs import run_job

    s = apps["session"]
    monkeypatch.setenv("CONCLAVE_BACKGROUND_MAX_RUNS", "2")
    run_job(db, "launch-outcomes")
    first = make(
        s, room, world["ann"], [upload(s, room, world["ann"], f"{i}.pdf") for i in range(2)], [LEVERAGE]
    )
    lost = claim(s)
    assert len(lost) == 2
    second = make(s, room, world["ben"], [upload(s, room, world["ben"], "z.pdf")], [LEVERAGE])
    assert claim(s) == []
    assert run_job(db, "lost-runs") == 0
    with tx() as conn:
        conn.execute(
            "update task set created_at = created_at - interval '1 day' where status = 'running' and purpose <> 'chat'"
        )
    assert run_job(db, "lost-runs") == 2
    run_job(db, "launch-outcomes")
    work(s)
    assert {c["Leverage"]["state"] for c in table(s, first, world["ann"]).values()} == {"answered"}
    assert table(s, second, world["ben"])["z.pdf"]["Leverage"]["state"] == "answered"


def test_a_chat_run_waiting_for_an_approval_is_not_taken_for_lost(apps, world, room, tx):
    from session_svc.app import db
    from session_svc.automation.jobs import run_job

    s = apps["session"]
    s.post(
        "/v1/agent-definitions",
        json={"role": "lead", "version": 77, "tools": ["store1.*"], "description": "t"},
    ).raise_for_status()
    new = lambda: s.post(
        "/v1/tasks", json={"space_id": room, "requested_by": world["ann"], "agent_role": "lead"}
    ).json()["task_id"]
    waits, gone = new(), new()
    with tx() as conn:
        conn.execute(
            "update task set created_at = now() - interval '3 days' where task_id = any(%s)", ([waits, gone],)
        )
        conn.execute(
            """insert into approval (approval_id, task_id, approver, tool, args_digest, summary, expires_at)
               values (%s, %s, %s, 'email.send', 'x', '{}', now() + interval '1 day')""",
            (f"apr_{uuid.uuid4().hex[:8]}", waits, world["ann"]),
        )
    run_job(db, "lost-runs")
    with tx() as conn:
        state = {
            r["task_id"]: r["status"]
            for r in conn.execute(
                "select task_id, status from task where task_id = any(%s)", ([waits, gone],)
            )
        }
    assert state == {waits: "running", gone: "failed"}


def test_a_background_run_never_ends_as_a_chat_message(apps, world, room):
    s = apps["session"]
    grid = make(s, room, world["ann"], [upload(s, room, world["ann"], "a.pdf")], [LEVERAGE])
    (run,) = claim(s)
    said = s.post(
        f"/v1/tasks/{run['task_id']}/deliver",
        json={"body": {"text": "It is 4.50x."}, "author": "agent:extractor"},
    )
    assert said.status_code == 409
    assert s.post(f"/v1/tasks/{run['task_id']}/status", json={"status": "done"}).status_code == 409
    from tests.grids.review.helpers import GOOD

    s.post(
        f"/v1/tasks/{run['task_id']}/result", json={"result": answers_for(run["prompt"], GOOD)}
    ).raise_for_status()
    assert table(s, grid, world["ann"])["a.pdf"]["Leverage"]["text"] == "4.5x"


def test_an_answer_to_the_old_wording_is_dropped_and_the_new_one_is_asked(apps, world, room):
    s = apps["session"]
    grid = make(s, room, world["ann"], [upload(s, room, world["ann"], "a.pdf")], [LEVERAGE, LAW])
    (run,) = claim(s)
    _, column = ids(s, grid, world["ann"], "a.pdf", "Leverage")
    new = {**LEVERAGE, "question": "What is the minimum interest coverage ratio?"}
    r = s.patch(f"/v1/grids/{grid}/columns/{column}", json={"actor": world["ben"], "question": new})
    assert r.status_code == 200, r.text
    from tests.grids.review.helpers import GOOD

    s.post(
        f"/v1/tasks/{run['task_id']}/result", json={"result": answers_for(run["prompt"], GOOD)}
    ).raise_for_status()
    cells = table(s, grid, world["ann"])["a.pdf"]
    assert cells["Law"]["state"] == "answered"
    assert cells["Leverage"]["state"] in ("queued", "running") and not cells["Leverage"].get("text")
    (again,) = claim(s)
    assert "minimum interest coverage" in again["prompt"] and "maximum leverage" not in again["prompt"]


def test_a_decimal_comma_is_refused_not_cut():
    from session_svc.grids.questions.dates import parse_answer

    with pytest.raises(ValueError, match="decimal point"):
        parse_answer("4,50x", "number", "x", lenient=True)
    assert parse_answer("4.50x, up from 4.10x", "number", "x", lenient=True) == 4.5
    assert parse_answer("1,250x", "number", "x", lenient=True) == 1250


def test_a_quote_that_turns_the_sentence_round_is_not_in_the_source():
    from session_svc.claims.evidence.quotes import match_quote, source_words

    text = "Terms. The Borrower shall not permit Liquidity to be less than $25,000,000 at any time. Other terms follow."
    assert match_quote("The Borrower shall not permit Liquidity to be less than $25,000,000", text) == "exact"
    assert match_quote("The Borrower shall permit Liquidity to be less than $25,000,000", text) == "missing"
    assert (
        match_quote("The Borrower shall not permit Liquidity to be more than $25,000,000", text) == "missing"
    )
    slip = "The Borrower shall not permit Liquidity be less than $25,000,000 at any time"
    assert match_quote(slip, text) == "close"
    assert (
        source_words(slip, text)
        == "The Borrower shall not permit Liquidity to be less than $25,000,000 at any time."
    )


@pytest.mark.parametrize(
    ("subject", "text", "quote", "value", "status"),
    [
        (
            "Northwind",
            "Peers. Harbor Corp net leverage rose to 6.8x. Northwind net leverage was 4.1x.",
            "Harbor Corp net leverage rose to 6.8x",
            "6.8x",
            "unverified",
        ),
        (
            "Northwind",
            "Peers. Harbor net leverage rose to 6.8x. Northwind net leverage was 4.1x.",
            "net leverage rose to 6.8x",
            "6.8x",
            "unverified",
        ),
        (
            "Northwind",
            "Peers. Harbor Corp net leverage rose to 6.8x. Northwind net leverage was 4.1x.",
            "Northwind net leverage was 4.1x",
            "4.1x",
            "value",
        ),
        (
            "Northwind",
            "Harbor Corp stood at 6.8x while Northwind stood at 4.1x.",
            "Harbor Corp stood at 6.8x while Northwind stood at 4.1x",
            "6.8x",
            "unverified",
        ),
        (
            "Northwind",
            "Harbor Corp stood at 6.8x while Northwind stood at 4.1x.",
            "Harbor Corp stood at 6.8x while Northwind stood at 4.1x",
            "4.1x",
            "value",
        ),
        (
            "Northwind Logistics",
            "Northwind Logistics quarterly update. Net leverage rose to 6.8x.",
            "Net leverage rose to 6.8x",
            "6.8x",
            "value",
        ),
        (
            "Northwind",
            "| Name | Leverage (x) |\n|---|---|\n| Harbor | 6.8 |\n| Northwind | 4.1 |",
            "| Harbor | 6.8 |",
            "6.8x",
            "unverified",
        ),
        (
            "Northwind",
            "| Name | Leverage (x) |\n|---|---|\n| Harbor | 6.8 |\n| Northwind | 4.1 |",
            "| Northwind | 4.1 |",
            "4.1x",
            "value",
        ),
        (
            "Harbour Holdings",
            "Harbour Holdings Credit Agreement\nSection 6.1 Leverage. The Borrower shall not permit the Total Net Leverage Ratio to exceed 4.50 to 1.00 as of the last day of any fiscal quarter.",
            "Section 6.1 Leverage. The Borrower shall not permit the Total Net Leverage Ratio to exceed 4.50 to 1.00 as of the last day of any fiscal quarter.",
            "4.50 to 1.00",
            "value",
        ),
        (
            "Harbour Holdings",
            "Meridian Foods net leverage is 5.25x. Harbour Holdings net leverage is 4.50x.",
            "Meridian Foods net leverage is 5.25x. Harbour Holdings net leverage is 4.50x.",
            "5.25x",
            "unverified",
        ),
        (
            "Harbour Holdings",
            "Meridian Foods net leverage is 5.25x. Harbour Holdings net leverage is 4.50x.",
            "Meridian Foods net leverage is 5.25x. Harbour Holdings net leverage is 4.50x.",
            "4.50x",
            "value",
        ),
    ],
)
def test_a_reading_must_be_about_the_watched_name(apps, world, room, tx, subject, text, quote, value, status):
    from session_svc.monitors.readings.confirming import confirm

    s = apps["session"]
    s.post(
        "/v1/agent-definitions",
        json={"role": "lead", "version": 77, "tools": ["store1.*"], "description": "t"},
    )
    task = s.post(
        "/v1/tasks", json={"space_id": room, "requested_by": world["ann"], "agent_role": "lead"}
    ).json()["task_id"]
    with tx() as conn:
        free = conn.execute("select label_id from label where all_of = '{}' and any_of = '{}'").fetchone()[
            "label_id"
        ]
    s.post(
        f"/v1/tasks/{task}/reads",
        json={
            "server": "docs",
            "items": [
                {
                    "label_id": free,
                    "object_ref": "peer#1",
                    "evidence": {"kind": "passage", "doc_id": "peer", "title": "Peer review", "text": text},
                }
            ],
        },
    ).raise_for_status()
    with tx() as conn:
        found = confirm(
            conn,
            task,
            subject,
            {"status": "found", "server": "docs", "source_id": "peer#1", "quote": quote, "value": value},
        )
    assert found.status == status, found.problem


def test_a_calculator_input_shows_a_source_only_when_the_source_gives_that_figure(apps, world, room, tx):
    s = apps["session"]
    s.post(
        "/v1/agent-definitions",
        json={
            "role": "lead",
            "version": 78,
            "description": "t",
            "tools": ["store1.*", "room_files.*", "scenarios.create", "scenarios.read", "scenarios.update"],
        },
    ).raise_for_status()
    with tx() as conn:
        free = conn.execute("select label_id from label where all_of = '{}' and any_of = '{}'").fetchone()[
            "label_id"
        ]
    task = s.post(
        "/v1/tasks", json={"space_id": room, "requested_by": world["ann"], "agent_role": "lead"}
    ).json()["task_id"]
    s.post(
        f"/v1/tasks/{task}/reads",
        json={
            "server": "store1",
            "items": [
                {
                    "label_id": free,
                    "object_ref": "exp-nw",
                    "evidence": {
                        "kind": "sql_row",
                        "title": "Northwind",
                        "fields": {"ebitda": "52m", "debt": 410000000, "margin": "7.5%"},
                    },
                }
            ],
        },
    ).raise_for_status()
    art = upload(
        s,
        room,
        world["ann"],
        "cim.pdf",
        chunks=[{"page": 1, "text": "Northwind floating debt is $410m."}],
        page_count=1,
    )

    def create(ebitda, debt, ebitda_source, debt_source, rate_source=None):
        doc = {
            "title": "Cover",
            "description": "d",
            "inputs": [
                {
                    "name": "ebitda",
                    "label": "EBITDA",
                    "type": "currency",
                    "unit": "$m",
                    "default": ebitda,
                    "min": 1,
                    "max": 900,
                    "source": ebitda_source,
                },
                {
                    "name": "debt",
                    "label": "Debt",
                    "type": "currency",
                    "unit": "$m",
                    "default": debt,
                    "min": 1,
                    "max": 900,
                    "source": debt_source,
                },
                {
                    "name": "rate",
                    "label": "Rate",
                    "type": "percent",
                    "default": 7.5,
                    "min": 2,
                    "max": 15,
                    **({"source": rate_source} if rate_source else {}),
                },
            ],
            "formulas": [
                {"name": "cover", "label": "Cover", "formula": "ebitda / (debt * rate)", "format": "multiple"}
            ],
            "outputs": ["cover"],
        }
        return s.post(f"/v1/tasks/{task}/scenarios", json={"document": doc})

    record = lambda quote: {"server": "store1", "object_ref": "exp-nw", "quote": quote}
    file = lambda quote: {
        "server": "room_files",
        "object_ref": f"{art}#0",
        "artifact_id": art,
        "quote": quote,
    }
    good_e, good_d = record("ebitda: 52m"), file("Northwind floating debt is $410m.")

    ok = create(52, 410, good_e, good_d, record("margin: 7.5%"))
    assert ok.status_code == 201, ok.text
    assert create(52, 410, record('"ebitda": "52m"'), record('"debt": 410000000')).status_code == 201, create(
        52, 410, record('"ebitda": "52m"'), record('"debt": 410000000')
    ).text
    for bad, why in (
        (
            create(80, 410, record("ebitda: 80m"), good_d),
            "inputs.ebitda.source: the quoted words aren't in it",
        ),
        (create(80, 410, good_e, good_d), "inputs.ebitda.source: 80"),
        (
            create(52, 300, good_e, file("Northwind floating debt is $300m.")),
            "inputs.debt.source: the quoted words aren't in it",
        ),
        (create(52, 300, good_e, good_d), "inputs.debt.source: 300"),
    ):
        assert bad.status_code == 422 and why in bad.text and "omit `source`" in bad.text, bad.text


def test_a_confirmation_is_for_the_answer_on_the_screen(apps, world, room):
    s, ann = apps["session"], world["ann"]
    grid = make(s, room, ann, [upload(s, room, ann, "confirm.pdf")], [LEVERAGE])
    work(s)
    row, column = ids(s, grid, ann, "confirm.pdf", "Leverage")
    path = f"/v1/grids/{grid}/cells/{row}/{column}"
    shown = s.get(path, params={"viewer": ann}).json()
    old = shown["answer"]["answer_id"]
    s.post(
        path, json={"actor": ann, "action": "correct", "value": "5.5x", "answer_id": old}
    ).raise_for_status()
    stale = s.post(path, json={"actor": ann, "action": "withdraw", "answer_id": old})
    assert stale.status_code == 409 and "changed" in stale.json()["detail"]
    assert (
        s.post(path, json={"actor": ann, "action": "confirm", "agent_answer_id": "gra_other"}).status_code
        == 409
    )
    now = s.get(path, params={"viewer": ann}).json()
    s.post(
        path,
        json={
            "actor": ann,
            "action": "confirm",
            "answer_id": now["answer"]["answer_id"],
            "agent_answer_id": now["agent_answer"]["answer_id"],
        },
    ).raise_for_status()
