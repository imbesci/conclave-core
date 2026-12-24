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


def test_parenthetical_prose_vs_accounting_losses():
    """W-1: inline prose appositives like 'Facility ($150M)' and 'fee (50 bps)' are positive,
    while accounting losses ('Net Income: ($50M)', '| Net Income | (50.0) |', 'Free cash flow was ($12.5M)')
    remain strictly negative."""
    memo = (
        "The borrower maintains a Revolving Credit Facility ($150M) with a commitment fee (50 bps) "
        "and available liquidity ($85M), providing covenant headroom (12.4%)."
    )
    for claim in ("$150M", "50 bps", "0.5%", "$85M", "12.4%"):
        assert figure_supported(one(claim), memo), f"expected positive prose figure {claim!r} to match"
    for wrong_sign in ("-$150M", "-50 bps", "-$85M", "-12.4%"):
        assert not figure_supported(one(wrong_sign), memo), f"positive prose figure must not match {wrong_sign!r}"

    # Reverse direction: parenthetical positive figure in claim matches plain source.
    assert figure_supported(figures_in("Available liquidity ($85M) exceeds minimum.")[0], "Available liquidity is $85M.")

    # Accounting losses MUST remain strictly negative.
    for loss_text, neg_claim, pos_claim in (
        ("Net Income: ($50M)", "-$50M", "$50M"),
        ("| Net Income | (50.0) |\nSummary ($ in millions)", "-$50M", "$50M"),
        ("Summary ($ in millions)\n| Metric | FY2025 |\n| --- | --- |\n| Net Income | (50.0) |", "-$50M", "$50M"),
        ("Free cash flow was ($12.5M).", "-$12.5M", "$12.5M"),
        ("Operating loss ($18.2M) widened in Q4.", "-$18.2M", "$18.2M"),
        ("Net cash used in operating activities ($14.2M).", "-$14.2M", "$14.2M"),
        ("Net Income    ($50M)", "-$50M", "$50M"),  # space-aligned table column
    ):
        assert figure_supported(one(neg_claim), loss_text), f"expected {neg_claim!r} to match {loss_text!r}"
        assert not figure_supported(one(pos_claim), loss_text), f"loss must reject positive {pos_claim!r}: {loss_text!r}"


def test_unified_table_reader_headers_whole_word_safety_and_cell_context():
    """W-2 / W-5: common SEC scale headers work, ordinary words ending in mn/bn never scale, and
    table_context_for / table_cell_context propagate table scale, currency, column headers, and row labels."""
    from session_svc.evidence import header_context, table_cell_context, table_context_for

    for hdr in ("($ in '000s)", "Amounts in $000s", "($ in '000)", "Amounts in $'000s", "In thousands"):
        hc = header_context(hdr)
        assert 3 in hc.scales, f"{hdr!r} missing scale 3: {hc}"
        figs = figures_in(f"{hdr}\n| Revenue | 344,000 |")
        rev = next(f for f in figs if f.raw == "344,000")
        assert 3 in rev.header_scales

    # Ordinary words ending in mn/bn/k/m and state abbreviation "in MN" must NOT declare a scale.
    for plain in ("Autumn", "Column", "ABN", "Maximum", "Section (b)", "Headquartered in MN"):
        hc = header_context(plain)
        assert not hc.scales and not hc.kinds, f"{plain!r} falsely declared header context: {hc}"

    # Multi-column Markdown table with banner + per-column unit override.
    tbl = (
        "Consolidated Financial Summary ($ in millions)\n"
        "| Metric | FY2024 | FY2025 | Margin (%) | Spread (bps) |\n"
        "| --- | --- | --- | --- | --- |\n"
        "| Revenue | 310.0 | 344.0 | 24.4 | 350 |"
    )
    row_quote = "| Revenue | 310.0 | 344.0 | 24.4 | 350 |"
    row_ctx = table_context_for(tbl, row_quote)
    assert row_ctx.header.scales == frozenset({6}) and row_ctx.header.currencies == frozenset({"USD"})
    assert row_ctx.columns == ("Metric", "FY2024", "FY2025", "Margin (%)", "Spread (bps)")
    assert row_ctx.row_label == "Revenue"
    assert figure_supported(one("$344.0M"), row_quote, context=row_ctx.header)
    assert not figure_supported(one("€344.0M"), row_quote, context=row_ctx.header)

    # Cell-level override: 24.4 is percent (not $24.4M), 350 is 350 bps = 3.5% (not 350% or $350M).
    assert figure_supported(one("$344.0M"), tbl)
    assert figure_supported(one("24.4%"), tbl)
    assert not figure_supported(one("$24.4M"), tbl)
    assert figure_supported(one("350 bps"), tbl)
    assert figure_supported(one("3.5%"), tbl)
    assert not figure_supported(one("350%"), tbl)
    assert not figure_supported(one("$350M"), tbl)

    # Exact cell coordinates inside table.
    pos_344 = tbl.index("344.0")
    cell = table_cell_context(tbl, pos_344, pos_344 + 5)
    assert cell and cell.row_label == "Revenue" and cell.columns[cell.col_index] == "FY2025"

    # Multi-chunk sheet extra_header inheritance (tab-delimited).
    top = "Income Statement ($ in millions)\nMetric\tFY2024\tFY2025\nGross Profit\t180.0\t205.0"
    later = "Revenue\t310.0\t344.0\nAdjusted EBITDA\t74.5\t84.0"
    later_ctx = table_context_for(later, "Revenue\t310.0\t344.0", extra_header=top)
    assert later_ctx.header.scales == frozenset({6}) and later_ctx.columns == ("Metric", "FY2024", "FY2025")
    assert figure_supported(one("$344M"), "Revenue\t310.0\t344.0", context=later_ctx.header)


@pytest.mark.parametrize(
    ("text", "expected_val"),
    [
        ("6.50 to 1.00", "6.50"),
        ("6.50:1.00", "6.50"),
        ("6.50 : 1.0", "6.50"),
        ("6.50x", "6.50"),
        ("4.5:1", "4.5"),
        ("5.25 : 1.0", "5.25"),
        ("4.50 to 1", "4.50"),
        ("1.00 to 1.00", "1.00"),
        ("1.00:1.00", "1.00"),
        ("0.75 to 1.00", "0.75"),
    ],
)
def test_a9_covenant_ratios_are_multiples(text, expected_val):
    figs = figures_in(text)
    assert len(figs) == 1
    assert (figs[0].value, figs[0].kind, figs[0].has_unit) == (Decimal(expected_val), "multiple", True)


def test_a9_covenant_ratio_equivalences_and_non_multiples():
    forms = ["6.50 to 1.00", "6.50:1.00", "6.50 : 1.0", "6.50x"]
    for a in forms:
        for b in forms:
            assert figure_supported(one(a), f"Maximum Leverage Ratio shall not exceed {b}."), f"{a!r} vs {b!r}"
    assert not figure_supported(one("6.50x"), "Maximum Leverage Ratio shall not exceed 5.50 to 1.00.")
    assert not figure_supported(one("1.00"), "Maximum Leverage Ratio shall not exceed 6.50 to 1.00.")

    # Ranges, clock times, 1:1 meetings, and year spans must NEVER become multiples.
    for non_mult in ("10 to 12", "5:30 pm", "1:1 meeting", "2024 to 2025", "12:01 pm", "5:1 pm", "from 10% to 1%"):
        assert not any(f.kind == "multiple" for f in figures_in(non_mult)), f"falsely parsed as multiple: {non_mult!r}"
