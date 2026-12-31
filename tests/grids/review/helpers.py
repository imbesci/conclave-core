"""Review grids end to end in core: asking, answering, correcting, exporting, and who may see what."""

from __future__ import annotations

import re
import uuid

import pytest

from tests.conftest import ok

LEVERAGE = {
    "title": "Leverage",
    "question": "What is the maximum leverage ratio?",
    "answer_type": "number",
    "unit": "x",
    "flag_rule": {"when": "above", "value": "5"},
}


LAW = {"title": "Law", "question": "Which law governs?", "answer_type": "text"}


@pytest.fixture()
def tx(apps):
    from session_svc.app import db

    return db.tx


def new_room(s, creator, *members):
    return ok(
        s.post(
            "/v1/spaces",
            json={"kind": "private", "name": "Deal", "created_by": creator, "members": list(members)},
        )
    )["space_id"]


def add_member(s, space, who, by):
    ok(s.post(f"/v1/spaces/{space}/members", json={"principal_id": who, "added_by": by}))


def loan(leverage="4.50", law="New York", **kw):
    return {
        "chunks": [
            {
                "page": 1,
                "text": f"CREDIT AGREEMENT. This Agreement is governed by the laws of the State of {law}.",
            },
            {
                "page": 2,
                "text": f"The Leverage Ratio shall not exceed {leverage} to 1.00. The Maturity Date is June 30, 2029.",
            },
        ],
        "page_count": 2,
        **kw,
    }


def upload(s, space, who, name, **kw):
    body = {
        "uploaded_by": who,
        "uri": f"file:///x/{uuid.uuid4().hex}",
        "name": name,
        "kind": "pdf",
        "size_bytes": 9,
        "post_message": False,
        "meta": {"raw_sha256": uuid.uuid4().hex},
        **(kw or loan()),
    }
    return ok(s.post(f"/v1/spaces/{space}/uploads", json=body))["artifact_id"]


def make(s, space, who, files, questions=(LEVERAGE, LAW), **kw):
    body = {
        "created_by": who,
        "title": "Loan review",
        "questions": list(questions),
        "artifact_ids": files,
        **kw,
    }
    return ok(s.post(f"/v1/spaces/{space}/grids", json=body))["grid_id"]


def get(s, grid, who):
    return s.get(f"/v1/grids/{grid}", params={"viewer": who}).json()


def rows(s, grid, who, **kw):
    return ok(s.get(f"/v1/grids/{grid}/rows", params={"viewer": who, **kw}))


def table(s, grid, who):
    """{file name: {question title: cell}}"""
    titles = {c["column_id"]: c["title"] for c in get(s, grid, who)["columns"]}
    return {
        r["name"]: {titles[c]: cell for c, cell in r["cells"].items()} for r in rows(s, grid, who)["rows"]
    }


def ids(s, grid, who, file, title):
    row = next(r for r in rows(s, grid, who)["rows"] if r["name"] == file)
    return row["row_id"], next(c["column_id"] for c in get(s, grid, who)["columns"] if c["title"] == title)


def claim(s):
    return s.post("/v1/launches/claim", json={"limit": 20}).json()


def answers_for(prompt, said):
    """What an agent would send back: one answer per question it was asked, taken from ``said`` by a word in the question."""
    out = []
    for qid, text in re.findall(r"^(q\d+)\. (.+)$", prompt, re.MULTILINE):
        for word, answer in said.items():
            if word in text:
                out.append({"question": qid, "stated": True, "confidence": "high", **answer})
    return {"answers": out}


GOOD = {
    "leverage": {
        "value": "4.50x",
        "sources": [{"quote": "The Leverage Ratio shall not exceed 4.50 to 1.00", "page": 2}],
    },
    "governs": {
        "value": "New York",
        "sources": [{"quote": "governed by the laws of the State of New York", "page": 1}],
    },
    "mature": {
        "value": "2029-06-30",
        "sources": [{"quote": "The Maturity Date is June 30, 2029", "page": 1}],
    },
}


def work(s, said=GOOD, *, rounds=200):
    """Answer everything that is queued, the way the agents service does."""
    done = []
    for _ in range(rounds):
        claimed = claim(s)
        if not claimed:
            return done
        for c in claimed:
            ok(s.post(f"/v1/tasks/{c['task_id']}/result", json={"result": answers_for(c["prompt"], said)}))
            done.append(c)
    raise AssertionError("never finished")
