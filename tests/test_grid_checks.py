"""What the grid's checker decides by rule: typed values, where a quote is, which cell it is, and how sure to be."""

from __future__ import annotations

import pytest
from session_svc.grids.checks import FileText, cell_of, check_answer, find_quote
from session_svc.grids.questions.dates import dates_in, display_value, parse_answer, rule_flag
from session_svc.grids.questions.number_words import spell_out
from session_svc.grids.questions.rules import Question
from session_svc.grids.questions.starter_sets import STARTER_SETS

PAGES = {
    1: "CREDIT AGREEMENT dated as of the 4th day of March, 2024, among Meridian Holdings LLC and the Lenders.",
    12: "The Borrower shall not permit the Leverage Ratio to exceed 4.50 to 1.00 on the last day of any fiscal quarter.",
    40: "The aggregate Commitments are $250,000,000. Notices must be given within ninety days. The term is two (2) years.",
    41: "Any assignment requires the prior written",
    42: "consent of the Administrative Agent, which may not be unreasonably withheld.",
}
SHEET = [
    {
        "heading": "Sheet: Debt · rows 1-3",
        "text": "Tranche | Amount | Leverage\nTerm Loan B | 250 | 4.5\n | 1,204 | ",
    },
    {"heading": "Sheet: Cash · rows 11-12", "text": "Opening | 57.4\nTerm Loan B | 12"},
]


class Pages(FileText):
    """The same lookups as the database makes, over a few pages held here."""

    def __init__(self, chunks):
        super().__init__(None, "art_1")
        self.chunks = [
            {"chunk_id": f"art_1#{i}", "page": None, "heading": "", **c, "ord": i}
            for i, c in enumerate(chunks)
        ]

    def page(self, page):
        return [c for c in self.chunks if c["page"] == page]

    def candidates(self, quote, sheet):
        return [c for c in self.chunks if not sheet or c["heading"].startswith(f"Sheet: {sheet}")]


DOC = Pages([{"page": p, "text": t} for p, t in PAGES.items()])
BOOK = Pages(SHEET)


def col(answer_type="number", unit="", options=()):
    return {"answer_type": answer_type, "unit": unit, "options": list(options)}


def ans(value, quote, page=None, sheet=None, confidence="high", **kw):
    return {
        "stated": True,
        "value": value,
        "sources": [{"quote": quote, "page": page, "sheet": sheet}],
        "confidence": confidence,
        **kw,
    }


@pytest.mark.parametrize(
    ("raw", "kind", "unit", "value", "shown"),
    [
        ("4.50x", "number", "x", 4.5, "4.5x"),
        ("$250 million", "number", "$m", 250, "$250m"),
        ("$1.2bn", "number", "$m", 1200, "$1,200m"),
        ("3.25%", "number", "bps", 325, "325 bps"),
        ("(12.5)", "number", "$m", -12.5, "-$12.5m"),
        ("2 years", "number", "months", 24, "24 months"),
        ("June 30, 2027", "date", "", "2027-06-30", "30 Jun 2027"),
        ("Yes, both parties", "yes_no", "", True, "Yes"),
        ("- Term loan\n- Revolver", "list", "", ["Term loan", "Revolver"], "Term loan; Revolver"),
    ],
)
def test_answers_become_typed_values(raw, kind, unit, value, shown):
    assert parse_answer(raw, kind, unit) == value
    assert display_value(value, kind, unit) == shown


@pytest.mark.parametrize(
    ("raw", "kind", "unit"),
    [
        ("about", "number", ""),
        ("1 or 2", "number", ""),
        ("30 days", "number", "months"),
        ("4.5x", "number", "%"),
        ("03/04/2024", "date", ""),
        ("soon", "date", ""),
        ("maybe", "yes_no", ""),
        ("Other", "choice", ""),
        ("", "text", ""),
    ],
)
def test_an_unclear_answer_is_refused_with_a_reason(raw, kind, unit):
    with pytest.raises(ValueError, match=r"^(write|answer|pick)"):
        parse_answer(raw, kind, unit, ["Yes", "No"])


def test_dates_and_number_words_are_read():
    assert dates_in("the 4th day of March, 2024") == {"2024-03-04"}
    assert dates_in("30 June 2027 or Jun 2028") >= {"2027-06-30", "2028-06"}
    assert dates_in("99/99/2024") == set()
    assert "120 days" in spell_out("one hundred and twenty days")


def test_a_right_answer_is_confirmed_and_a_wrong_page_put_right():
    out = check_answer(DOC, col(unit="x"), ans("4.50x", "exceed 4.50 to 1.00", page=11), task_id="t")
    assert (out.value, out.confidence, out.check_flag) == (4.5, "high", "")
    assert out.evidence[0]["page"] == 12 and any("page number was corrected" in r for r in out.reasons)
    out = check_answer(
        DOC, col(unit="$m"), ans("250", "aggregate Commitments are $250,000,000", page=40), task_id="t"
    )
    assert (out.confidence, out.check_flag) == ("high", "")
    out = check_answer(DOC, col("date"), ans("2024-03-04", "4th day of March, 2024", page=1), task_id="t")
    assert out.confidence == "high"
    out = check_answer(DOC, col(unit="months"), ans("24", "The term is two (2) years", page=40), task_id="t")
    assert (out.confidence, out.check_flag) == ("high", "")


def test_what_the_file_does_not_say_is_flagged_however_sure_the_agent_is():
    out = check_answer(
        DOC, col(unit="x"), ans("4.50x", "Leverage shall never exceed 5.25 to 1.00", page=12), task_id="t"
    )
    assert (out.confidence, out.check_flag) == ("low", "Couldn't find this in the document")
    assert out.evidence[0]["missing"] is True
    out = check_answer(DOC, col(unit="x"), ans("5.25x", "exceed 4.50 to 1.00", page=12), task_id="t")
    assert (out.confidence, out.check_flag) == ("low", "The number isn't in the quoted words")
    out = check_answer(
        DOC, col("yes_no"), {"stated": True, "value": "yes", "sources": [], "confidence": "high"}, task_id="t"
    )
    assert (out.confidence, out.check_flag) == ("low", "No supporting quote was given")
    out = check_answer(
        DOC, col("text"), ans("Meridian, with $900 million", "Meridian Holdings LLC", page=1), task_id="t"
    )
    assert out.check_flag == "The figure isn't in the quoted words"


def test_the_agents_doubt_lowers_confidence_and_never_raises_it():
    out = check_answer(
        DOC, col(unit="x"), ans("4.5", "exceed 4.50 to 1.00", page=12, confidence="low"), task_id="t"
    )
    assert out.confidence == "low" and out.check_flag == ""
    none = check_answer(DOC, col(), {"stated": False, "confidence": "high"}, task_id="t")
    assert (none.display, none.confidence) == ("Not stated", "medium")
    cut = check_answer(
        DOC,
        col(),
        {"stated": False, "confidence": "high"},
        task_id="t",
        notice="Pages 2,001 on were not read.",
    )
    assert cut.confidence == "low" and "Pages 2,001 on" in cut.reasons[-1]


def test_a_quote_over_a_page_break_is_found():
    place = find_quote(DOC, "prior written consent of the Administrative Agent", 42)
    assert place and place.match == "exact" and place.chunk["page"] == 41


def test_the_cell_is_worked_out_from_the_sheet():
    out = check_answer(BOOK, col(unit="x"), ans("4.5", "Term Loan B | 250 | 4.5", sheet="Debt"), task_id="t")
    assert (out.evidence[0]["sheet"], out.evidence[0]["cell"]) == ("Debt", "C2")
    place = find_quote(BOOK, "1,204", sheet="Debt")
    assert cell_of(place, "1,204") == ("Debt", "B3")
    assert cell_of(find_quote(BOOK, "Term Loan B | 12", sheet="Cash"), "Term Loan B | 12") == (
        "Cash",
        "A12:B12",
    )


def test_flag_rules_compare_values():
    num = col(unit="x")
    assert rule_flag({"when": "above", "value": "6x", "note": "High."}, True, 6.5, num) == "Above 6x. High."
    assert rule_flag({"when": "above", "value": "6"}, True, 6.0, num) == ""
    assert rule_flag({"when": "above", "value": "6"}, False, None, num) == ""
    assert rule_flag({"when": "not_stated"}, False, None, num) == "Not stated in the document"
    date = col("date")
    assert rule_flag({"when": "before", "value": "2027-06-30"}, True, "2026-01", date).startswith(
        "Before 30 Jun 2027"
    )
    assert rule_flag({"when": "after", "value": "2027-06-30"}, True, "2027", date) == ""
    assert rule_flag({"when": "contains", "value": "affiliate"}, True, ["Lenders", "Affiliates"], col("list"))


def test_questions_must_make_sense():
    base = {"title": "T", "question": "Q?"}
    for bad in (
        {**base, "answer_type": "choice", "options": ["Only one"]},
        {**base, "answer_type": "text", "flag_rule": {"when": "above", "value": "1"}},
        {**base, "answer_type": "number", "flag_rule": {"when": "above", "value": "lots"}},
        {**base, "title": "nul\x00"},
        {**base, "title": "bel\x07"},
        {**base, "title": "\x0bMargin"},
        {**base, "question": "What\x01?"},
        {**base, "answer_type": "number", "unit": "$m\x0c"},
        {**base, "answer_type": "number", "unit": "bps\x1f"},
        {**base, "guidance": "note\x08here"},
        {**base, "answer_type": "choice", "options": ["Yes", "No\x0e"]},
        {**base, "flag_rule": {"when": "contains", "value": "bad\x02"}},
        {**base, "flag_rule": {"when": "not_stated", "note": "flag\x1b"}},
        {**base, "question": " "},
    ):
        with pytest.raises(ValueError):
            Question(**bad)
    ok = Question(
        title="Margin", question="Line 1\nLine 2\t(bps)", answer_type="number", unit="bps", guidance="A\r\nB"
    )
    assert ok.unit == "bps" and "\n" in ok.question
    assert len(STARTER_SETS) == 4 and all(
        len({q["title"] for q in s["questions"]}) == len(s["questions"]) for s in STARTER_SETS
    )


def test_bps_table_quotes_and_fractional_year_month_conversions_confirm_while_wrong_answers_flag():
    from session_svc.claims.evidence import figures
    from session_svc.grids.questions import number_words

    bps_claims = number_words.number_claims(350, "bps")
    assert any(
        figures.matching_figures(c, figures.figures_in("Term Loan B | 350 | SOFR + 350")) for c in bps_claims
    )
    yr_claims = number_words.number_claims(1.5, "years")
    assert any(
        figures.matching_figures(c, figures.figures_in("Initial maturity is 18 months from closing."))
        for c in yr_claims
    )

    doc = Pages(
        [
            {"page": 1, "text": "Term Loan B | 350 | SOFR + 350"},
            {
                "page": 2,
                "text": "Applicable Margin is SOFR + 250 bps. Facility size is $350M. Closing fee is $350. Default rate is 350%.",
            },
            {"page": 3, "text": "Initial maturity is 18 months from closing."},
            {"page": 4, "text": "Renewal term is 1.5 years."},
            {"page": 5, "text": "Long-dated facility matures in 18 years."},
            {"page": 6, "text": "Short extension is 1.5 months."},
            {"page": 7, "text": "Facility size ($M) | 350"},
        ]
    )

    ok_bps = check_answer(
        doc, col(unit="bps"), ans("350", "Term Loan B | 350 | SOFR + 350", page=1), task_id="t"
    )
    assert (ok_bps.confidence, ok_bps.check_flag) == ("high", "")

    for bad_quote, pg in (
        ("Applicable Margin is SOFR + 250 bps", 2),
        ("Facility size is $350M", 2),
        ("Closing fee is $350", 2),
        ("Default rate is 350%", 2),
        ("Facility size ($M) | 350", 7),
    ):
        bad_bps = check_answer(doc, col(unit="bps"), ans("350", bad_quote, page=pg), task_id="t")
        assert bad_bps.check_flag == "The number isn't in the quoted words", (
            f"expected flag for {bad_quote!r}: {bad_bps}"
        )

    ok_yr = check_answer(
        doc, col(unit="years"), ans("1.5", "Initial maturity is 18 months from closing", page=3), task_id="t"
    )
    assert (ok_yr.confidence, ok_yr.check_flag) == ("high", "")
    ok_mo = check_answer(doc, col(unit="months"), ans("18", "Renewal term is 1.5 years", page=4), task_id="t")
    assert (ok_mo.confidence, ok_mo.check_flag) == ("high", "")

    bad_yr_unit = check_answer(
        doc, col(unit="years"), ans("1.5", "Long-dated facility matures in 18 years", page=5), task_id="t"
    )
    assert bad_yr_unit.check_flag == "The number isn't in the quoted words"
    bad_mo_unit = check_answer(
        doc, col(unit="months"), ans("18", "Short extension is 1.5 months", page=6), task_id="t"
    )
    assert bad_mo_unit.check_flag == "The number isn't in the quoted words"
    bad_yr_val = check_answer(
        doc, col(unit="years"), ans("2", "Initial maturity is 18 months from closing", page=3), task_id="t"
    )
    assert bad_yr_val.check_flag == "The number isn't in the quoted words"
    bad_mo_val = check_answer(
        doc, col(unit="months"), ans("24", "Renewal term is 1.5 years", page=4), task_id="t"
    )
    assert bad_mo_val.check_flag == "The number isn't in the quoted words"


def test_grid_checks_parenthetical_prose_and_large_sheet_headers():
    """W-1 / W-2: positive parenthetical prose confirms without flags, and sheet scale headers travel to cell_of
    and to rows in later chunks of large sheets."""
    prose = Pages(
        [
            {
                "page": 1,
                "text": "The borrower maintains a Revolving Credit Facility ($150M) with a commitment fee (50 bps) and covenant headroom (12.4%).",
            }
        ]
    )
    ok_rcf = check_answer(
        prose, col(unit="$M"), ans("150", "Revolving Credit Facility ($150M)", page=1), task_id="t"
    )
    assert (ok_rcf.confidence, ok_rcf.check_flag) == ("high", "")
    ok_hdrm = check_answer(
        prose, col(unit="%"), ans("12.4", "covenant headroom (12.4%)", page=1), task_id="t"
    )
    assert (ok_hdrm.confidence, ok_hdrm.check_flag) == ("high", "")

    one_sheet = Pages(
        [
            {
                "heading": "Sheet: Income Statement (rows 1–50)",
                "text": "Income Statement ($ in millions)\nMetric\tFY2024\tFY2025\nRevenue\t310.0\t344.0",
            }
        ]
    )
    chk_one = check_answer(
        one_sheet, col(unit="$M"), ans("344", "Revenue\t310.0\t344.0", sheet="Income Statement"), task_id="t"
    )
    assert (
        chk_one.check_flag == ""
        and chk_one.evidence[0]["sheet"] == "Income Statement"
        and chk_one.evidence[0]["cell"] == "C3"
    )

    big_sheet = Pages(
        [
            {
                "heading": "Sheet: Income Statement (rows 1–50)",
                "text": "Income Statement ($ in millions)\nMetric\tFY2024\tFY2025\nGross Profit\t180.0\t205.0",
            },
            {"heading": "Sheet: Income Statement (rows 51–100)", "text": "OpEx\t50.0\t55.0"},
            {"heading": "Sheet: Income Statement (rows 101–150)", "text": "D&A\t20.0\t22.0"},
            {
                "heading": "Sheet: Income Statement (rows 151–200)",
                "text": "Revenue\t310.0\t344.0\nAdjusted EBITDA\t74.5\t84.0",
            },
        ]
    )
    chk_big = check_answer(
        big_sheet, col(unit="$M"), ans("344", "Revenue\t310.0\t344.0", sheet="Income Statement"), task_id="t"
    )
    assert chk_big.check_flag == "" and chk_big.evidence[0]["cell"] == "C151"


@pytest.mark.parametrize(
    ("raw", "unit"),
    [
        ("€250m", "$m"),
        ("€250 million", "$m"),
        ("€250", "$m"),
        ("EUR 250m", "$m"),
        ("250 million EUR", "$m"),
        ("£100m", "$m"),
        ("$250m", "€m"),
        ("USD 250m", "€m"),
        ("C$250m", "$m"),
        ("CA$250m", "$m"),
        ("A$250m", "$m"),
        ("AU$250m", "$m"),
        ("HK$250m", "$m"),
        ("NZ$250m", "$m"),
        ("S$250m", "$m"),
        ("CAD 250m", "$m"),
        ("C$250m", "US$m"),
        ("US$250m", "C$m"),
        ("$250m", "C$m"),
        ("A$250m", "C$m"),
        ("HK$250m", "A$m"),
    ],
)
def test_a4_currency_mismatch_is_refused(raw, unit):
    with pytest.raises(ValueError, match=r"^write .*not "):
        parse_answer(raw, "number", unit)
    with pytest.raises(ValueError, match=r"^write .*not "):
        parse_answer(raw, "number", unit, lenient=True)


@pytest.mark.parametrize(
    ("raw", "unit", "value", "shown"),
    [
        ("250", "$m", 250, "$250m"),
        ("250 million", "$m", 250, "$250m"),
        ("$250m", "$m", 250, "$250m"),
        ("US$250m", "$m", 250, "$250m"),
        ("USD 250 million", "$m", 250, "$250m"),
        ("$250m", "US$m", 250, "US$250m"),
        ("C$250m", "C$m", 250, "C$250m"),
        ("CA$250 million", "C$m", 250, "C$250m"),
        ("CAD 250m", "C$m", 250, "C$250m"),
        ("250", "C$m", 250, "C$250m"),
        ("A$500m", "A$m", 500, "A$500m"),
        ("HK$1.2bn", "HK$m", 1200, "HK$1,200m"),
        ("€250m", "€m", 250, "€250m"),
        ("€250 million", "EUR m", 250, "250 EUR m"),
    ],
)
def test_a4_same_currency_or_no_currency_is_accepted(raw, unit, value, shown):
    assert parse_answer(raw, "number", unit) == value
    assert display_value(value, "number", unit) == shown


def test_a4_check_answer_refuses_wrong_currency_and_flags_quoted_other_currency():
    doc = Pages(
        [
            {"page": 1, "text": "The aggregate Commitments are €250,000,000 (EUR 250 million)."},
            {
                "page": 2,
                "text": "The Canadian Tranche is C$250 million and the US Tranche is US$250 million.",
            },
            {
                "page": 3,
                "text": "European Holdings (€ in millions)\n| Metric | FY2025 |\n| --- | --- |\n| Revenue | 250 |",
            },
            {
                "page": 4,
                "text": "Summary (in millions)\n| Metric | FY2025 |\n| --- | --- |\n| Revenue | 250 |",
            },
        ]
    )
    with pytest.raises(ValueError, match=r"EUR"):
        check_answer(doc, col(unit="$m"), ans("€250m", "Commitments are €250,000,000", page=1), task_id="t")
    with pytest.raises(ValueError, match=r"CAD"):
        check_answer(
            doc, col(unit="$m"), ans("C$250m", "Canadian Tranche is C$250 million", page=2), task_id="t"
        )

    eur_chk = check_answer(
        doc, col(unit="$m"), ans("250", "Commitments are €250,000,000", page=1), task_id="t"
    )
    assert eur_chk.confidence == "low"
    assert "in another currency" in eur_chk.check_flag.casefold()

    cad_chk = check_answer(
        doc, col(unit="$m"), ans("250", "Canadian Tranche is C$250 million", page=2), task_id="t"
    )
    assert cad_chk.confidence == "low"
    assert "in another currency" in cad_chk.check_flag.casefold()

    tbl_chk = check_answer(doc, col(unit="$m"), ans("250", "| Revenue | 250 |", page=3), task_id="t")
    assert tbl_chk.confidence == "low"
    assert "in another currency" in tbl_chk.check_flag.casefold()

    usd_chk = check_answer(
        doc, col(unit="$m"), ans("250", "US Tranche is US$250 million", page=2), task_id="t"
    )
    assert (usd_chk.confidence, usd_chk.check_flag) == ("high", "")
    cad_ok = check_answer(
        doc, col(unit="C$m"), ans("250", "Canadian Tranche is C$250 million", page=2), task_id="t"
    )
    assert (cad_ok.confidence, cad_ok.check_flag) == ("high", "")
    cad_bad = check_answer(
        doc, col(unit="C$m"), ans("250", "US Tranche is US$250 million", page=2), task_id="t"
    )
    assert cad_bad.confidence == "low" and "in another currency" in cad_bad.check_flag.casefold()
    bare_ok = check_answer(doc, col(unit="$m"), ans("250", "| Revenue | 250 |", page=4), task_id="t")
    assert (bare_ok.confidence, bare_ok.check_flag) == ("high", "")


def test_a9_grid_parses_and_checks_covenant_ratio_wording():
    for raw in ("6.50 to 1.00", "6.50:1.00", "6.50 : 1.0", "6.50x"):
        assert parse_answer(raw, "number", "x") == 6.5
        assert display_value(parse_answer(raw, "number", "x"), "number", "x") == "6.5x"
    with pytest.raises(ValueError, match=r"^write "):
        parse_answer("6.50 to 1.00", "number", "%")
    for bad in ("10 to 12", "5:30 pm", "1:1 meeting", "2024 to 2025"):
        with pytest.raises(ValueError, match=r"^write "):
            parse_answer(bad, "number", "x")
    doc = Pages(
        [
            {"page": 1, "text": "Leverage Ratio shall not exceed 6.50 to 1.00."},
            {"page": 2, "text": "Maximum Net Leverage is 6.50:1.00 and Interest Coverage is 2.50 : 1.0."},
        ]
    )
    for val, quote, pg in (
        ("6.50x", "exceed 6.50 to 1.00", 1),
        ("6.50 to 1.00", "exceed 6.50 to 1.00", 1),
        ("6.50 : 1.0", "Maximum Net Leverage is 6.50:1.00", 2),
        ("2.50x", "Interest Coverage is 2.50 : 1.0", 2),
    ):
        chk = check_answer(doc, col(unit="x"), ans(val, quote, page=pg), task_id="t")
        assert (chk.confidence, chk.check_flag) == ("high", ""), f"{val!r} against {quote!r}: {chk}"
