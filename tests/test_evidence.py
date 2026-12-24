"""The shared citation checker: what counts as "the source says so"."""

from __future__ import annotations

from decimal import Decimal

import pytest
from conclave_contracts import EvidenceRef
from session_svc.evidence import (
    check_evidence,
    date_supported,
    dates_in,
    figure_supported,
    figures_in,
    match_quote,
)

CALL = """Revenue for the full year was $1.18 billion, up 9.4%. Net leverage ended the quarter at 4.10x, and we
expect to reach 3.50x by year-end 2027. Cold-chain margins were 18.2 percent. Free cash flow was ($12.5) million.
The spread widened 45 bps. Head-\ncount stayed at 1,204."""
TABLE = "Q4 results ($M) | Revenue | 344 | Adj. EBITDA | 57.4 | Margin (%) | 16.7"


def one(text: str):
    (f,) = figures_in(text)
    return f


@pytest.mark.parametrize(
    ("text", "value", "kind"),
    [
        ("$1.18B", "1180000000", "amount"),
        ("4.10x", "4.10", "multiple"),
        ("18.2 percent", "18.2", "percent"),
        ("45 bps", "0.45", "percent"),
        ("($12.5) million", "-12500000", "amount"),
        ("-3.5%", "-3.5", "percent"),
        ("1,204", "1204", "amount"),
    ],
)
def test_figures_are_read_with_scale_and_sign(text, value, kind):
    f = figures_in(text)[0]
    assert (f.value, f.kind) == (Decimal(value), kind)


@pytest.mark.parametrize("claim", ["$1.18B", "$1.2 billion", "4.1x", "4.10x", "18.2%", "18%", "0.45%", "1,204"])
def test_a_figure_or_its_rounding_is_supported(claim):
    assert figure_supported(one(claim), CALL)


@pytest.mark.parametrize("claim", ["$1.19B", "4.2x", "4.12x", "18.3%", "$1.18M", "4.10%", "9.4x", "1,205"])
def test_a_wrong_number_unit_or_false_precision_is_not(claim):
    assert not figure_supported(one(claim), CALL)


@pytest.mark.parametrize(("claim", "ok"), [("$344M", True), ("$57M", True), ("16.7%", True), ("$345M", False), ("17.7%", False)])
def test_table_numbers_take_their_unit_from_the_header(claim, ok):
    assert figure_supported(one(claim), TABLE) is ok


@pytest.mark.parametrize(
    ("claim", "source", "ok"),
    [
        ("$182M", "exposure: 182000000", True),  # a warehouse field in full
        ("18.2%", "margin: 0.182", True),  # a spreadsheet stores a percentage as a fraction
        ("18.2%", "dividend $0.182", False),
        ("-$12.5M", "Net income ($12.5) million", True),
        ("-$12.5M", "P&L ($M) | Net income | (12.5)", True),
        ("$12.5M", "P&L ($M) | Net income | (12.5)", False),  # accounting brackets mean a loss, not a positive figure
        ("$12.5M", "Net income (12.5)", False),  # bare unitless loss must not pass as +$12.5M
        ("4.1x", "net leverage (4.10x) improved", True),
        ("(3.5)%", "down -3.5%", True),
        ("-3.5%", "rose 3.5%", False),
        ("$340M", "guidance of $340–350M", True),  # the unit after a range covers both ends
        ("3.0x", "a range of 3.0 to 3.5x", True),
        ("$345M", "guidance of $340–350M", False),
        ("1.2pp", "widened 120 basis points", True),
        ("4.1 times", "covered 4.1x", True),
        ("$344M", "Revenue¹ was $344¹ million", True),  # footnote marks aren't digits
        ("$344M", "Revenue - $344M", True),  # a dash between words isn't a minus sign
    ],
)
def test_the_same_figure_written_another_way(claim, source, ok):
    assert figure_supported(one(claim), source) is ok


@pytest.mark.parametrize(
    ("claim", "source", "ok"),
    [
        ("31 December 2026", "as at December 31, 2026", True),
        ("Dec 2026", "2026-12-31", True),
        ("2027", "a recovery in Q2 2027", True),
        ("Q2 2027", "sometime in 2027", False),  # the source is less precise than the claim
        ("Q3 2026", "3Q26 results", True),
        ("the third quarter of 2026", "Q3 2026", True),
        ("FY26", "fiscal 2026", True),
        ("4 March 2026", "03/04/2026", True),  # either order, as written it could be both
        ("5 March 2026", "03/04/2026", False),
        ("2026", "$2,026 million", False),
        ("H1 2026", "H2 2026", False),
    ],
)
def test_dates_match_when_the_source_is_at_least_as_precise(claim, source, ok):
    assert date_supported(dates_in(claim)[0], source) is ok


@pytest.mark.parametrize(
    ("claim", "source", "ok"),
    [
        ("$100M", "Debt is ¥100M", False),
        ("$100M", "Debt is €100M", False),
        ("$100M", "Debt is USD 100 million", True),
        ("$50M", "Net Income: ($50M)", False),
        ("-$50M", "Net Income: ($50M)", True),
        ("$344B", "Fee was $344", False),
        ("$344M", "Fee was $344", False),
        ("12%", "Facility has 12 lenders", False),
        ("$344M", "Revenue was 344", False),  # bare number with no scale header must not auto-scale
        ("$344B", TABLE, False),  # table is in ($M), not ($B)
        ("€344M", TABLE, False),  # table is in ($M), not (€M)
        ("$350M", "guidance of $340–350M", True),  # second end of range inherits $ currency
        ("€350M", "guidance of $340–350M", False),  # range currency mismatch
    ],
)
def test_currency_sign_and_unitless_inflation_are_rejected(claim, source, ok):
    assert figure_supported(one(claim), source) is ok


def test_positions_point_into_the_text_as_written():
    text = "Umsatz stieg auf €1.2bn – ein Plus von 9.4% im Jahr 2026"
    assert [text[f.start : f.end] for f in figures_in(text)][:2] == ["€1.2bn", "9.4%"]
    assert [text[d.start : d.end] for d in dates_in(text)] == ["2026"]


def test_quotes_survive_typography_but_not_changed_numbers():
    assert match_quote("Net leverage ended the quarter at 4.10x", CALL) == "exact"
    assert match_quote("net  leverage ended\nthe quarter at 4.10x", CALL) == "exact"
    assert match_quote("Headcount stayed at 1,204", CALL) == "exact"
    assert match_quote("Net leverage ended this quarter at 4.10x, and we expect to reach 3.50x", CALL) == "close"
    assert match_quote("Net leverage ended the quarter at 4.90x, and we expect to reach 3.50x", CALL) == "missing"
    assert match_quote("Management is confident about demand", CALL) == "missing"
    assert match_quote("anything", "") == "no_source"


def test_only_what_the_run_itself_read_can_confirm_a_quote(apps):
    from session_svc.app import db

    s = apps["session"]
    s.post("/v1/principals", json={"principal_id": "ev_ada", "display_name": "Ada", "groups": []}).raise_for_status()
    s.post("/v1/agent-definitions", json={"role": "ev_role", "version": 1, "tools": ["docs.read"]}).raise_for_status()
    room = s.post(
        "/v1/spaces", json={"kind": "private", "name": "Ev", "created_by": "ev_ada", "members": ["ev_ada"]}
    ).json()["space_id"]
    a, b = (
        s.post("/v1/tasks", json={"space_id": room, "requested_by": "ev_ada", "agent_role": "ev_role"}).json()["task_id"]
        for _ in range(2)
    )
    lbl = apps["policy"].post("/v1/labels:intern", json={"all_of": [], "any_of": []}).json()["label_id"]
    s.post(
        f"/v1/tasks/{a}/reads",
        json={"server": "room_files", "items": [
            {"label_id": lbl, "object_ref": "art_1#4", "evidence": {"kind": "passage", "artifact_id": "art_1", "page": 4, "text": CALL}},
            {"label_id": lbl, "object_ref": "art_1#9", "evidence": {"kind": "passage", "artifact_id": "art_1", "page": 9, "text": "Other"}},
        ]},
    ).raise_for_status()  # fmt: skip
    ref = EvidenceRef(server="room_files", object_ref="art_1", artifact_id="art_1", page=4, quote="ended the quarter at 4.10x")
    with db.tx() as conn:
        assert check_evidence(conn, a, ref) == "exact"
        assert check_evidence(conn, a, ref.model_copy(update={"page": 9})) == "missing"
        assert check_evidence(conn, b, ref) == "no_source"
        rows = conn.execute("select evidence from read_log where root_task_id = %s", (a,)).fetchall()
        assert len(rows) == 2


def test_a_document_read_whole_covers_its_later_pages_and_long_passages_are_complete(apps):
    from session_svc.app import db

    s = apps["session"]
    s.post("/v1/principals", json={"principal_id": "ev_bo", "display_name": "Bo", "groups": []}).raise_for_status()
    s.post("/v1/agent-definitions", json={"role": "ev_role", "version": 1, "tools": ["docs.read"]}).raise_for_status()
    room = s.post(
        "/v1/spaces", json={"kind": "private", "name": "Ev2", "created_by": "ev_bo", "members": ["ev_bo"]}
    ).json()["space_id"]
    task = s.post("/v1/tasks", json={"space_id": room, "requested_by": "ev_bo", "agent_role": "ev_role"}).json()["task_id"]
    lbl = apps["policy"].post("/v1/labels:intern", json={"all_of": [], "any_of": []}).json()["label_id"]
    with db.tx() as conn:
        conn.execute(
            """insert into artifact (artifact_id, space_id, epoch, label_ids, uri, kind, name, uploaded_by, series_id, version)
               values ('art_long', %s, 1, '{}', 'file:///x', 'pdf', 'Long.pdf', 'ev_bo', 'art_long', 1)""",
            (room,),
        )
        conn.execute(
            """insert into space_file_chunk (chunk_id, artifact_id, space_id, epoch, page, ord, heading, text)
               values ('art_long#0', 'art_long', %s, 1, 1, 0, '', %s)""",
            (room, "filler " * 900 + "Leverage was 3.9x."),
        )
    s.post(
        f"/v1/tasks/{task}/reads",
        json={"server": "docs", "items": [
            {"label_id": lbl, "object_ref": "doc_1", "evidence": {"kind": "passage", "doc_id": "doc_1", "page": 1, "pages": 6, "text": CALL}},
        ]},
    ).raise_for_status()  # fmt: skip
    s.post(
        f"/v1/tasks/{task}/reads",
        json={"server": "room_files", "items": [
            {"label_id": lbl, "object_ref": "art_long#0", "evidence": {"kind": "passage", "artifact_id": "art_long", "page": 1, "text": "filler"}},
        ]},
    ).raise_for_status()  # fmt: skip
    doc = EvidenceRef(server="docs", object_ref="doc_1", page=5, quote="Net leverage ended the quarter at 4.10x")
    long = EvidenceRef(server="room_files", object_ref="art_long#0", artifact_id="art_long", page=1, quote="Leverage was 3.9x.")
    with db.tx() as conn:
        assert check_evidence(conn, task, doc) == "exact"
        assert check_evidence(conn, task, doc.model_copy(update={"page": 7})) == "no_source"
        assert check_evidence(conn, task, long) == "exact"
