from __future__ import annotations

from decimal import Decimal

import pytest
from session_svc.claims.rechecking.verdict import recheck
from session_svc.claims.splitting import split_claims

from tests.claims.rules.helpers import calc, said, src, verdict, verdicts


def test_parenthetical_prose_tables_headers_and_credit_terms():
    """W-1, W-2, W-5, W-6: positive parenthetical prose, table scale/column propagation in check_by_rule & recheck,
    whole-word header unit rules, multi-column tables, and ordinary credit terms."""
    from session_svc.verification.checks import prompting

    memo = src(
        "The borrower maintains a Revolving Credit Facility ($150M) with a commitment fee (50 bps) "
        "and available liquidity ($85M), providing covenant headroom (12.4%).",
        ref="memo#0",
    )
    loc_memo = prompting._locator([memo])
    for answer, quote in (
        ("The Revolving Credit Facility is $150M.", "Revolving Credit Facility ($150M)"),
        ("The commitment fee is 50 bps.", "commitment fee (50 bps)"),
        ("Available liquidity is $85M.", "available liquidity ($85M)"),
        ("Covenant headroom is 12.4%.", "providing covenant headroom (12.4%)"),
    ):
        assert verdict(answer, memo).verdict == "supported", answer
        f = recheck(split_claims(answer)[0], said("supported", [quote], ref="memo#0"), loc_memo)
        assert f.verdict == "supported", f"{answer!r}: {f.note}"

    plain = src("Available liquidity is $85M.", ref="liq#0")
    c_paren = split_claims("Available liquidity ($85M) exceeds the minimum threshold.")[0]
    assert (
        recheck(c_paren, said("supported", [plain.text], ref="liq#0"), prompting._locator([plain])).verdict
        == "supported"
    )
    assert verdict("Net income was $50M.", src("Net Income: ($50M).", ref="loss#0")) is None

    table_src = src(
        "Consolidated Financial Summary ($ in millions)\n"
        "| Metric | FY2024 | FY2025 | YoY Change |\n| --- | --- | --- | --- |\n"
        "| Revenue | 310.0 | 344.0 | +11.0% |\n| Adjusted EBITDA | 74.5 | 84.0 | +12.8% |\n| Net Leverage | 4.30x | 4.10x | -0.20x |",
        ref="q4#0",
    )
    assert verdict("FY2025 revenue was $344.0M.", table_src).verdict == "supported"
    assert verdict("FY2025 net leverage was 4.10x.", table_src).verdict == "supported"
    assert verdict("FY2024 revenue was $344.0M.", table_src) is None

    loc_tbl = prompting._locator([table_src])
    rev_row, ebitda_row = "| Revenue | 310.0 | 344.0 | +11.0% |", "| Adjusted EBITDA | 74.5 | 84.0 | +12.8% |"
    f_direct = recheck(
        split_claims("FY2025 revenue was $344.0M.")[0], said("supported", [rev_row], ref="q4#0"), loc_tbl
    )
    assert f_direct.verdict == "supported", f_direct.note
    assert (
        recheck(
            split_claims("FY2024 revenue was $344.0M.")[0], said("supported", [rev_row], ref="q4#0"), loc_tbl
        ).verdict
        != "supported"
    )
    f_calc = recheck(
        split_claims("FY2025 EBITDA margin was 24.4%.")[0],
        said(
            "calculated",
            calculations=[
                calc(
                    "ebitda / revenue * 100",
                    ref="q4#0",
                    key="formula",
                    ebitda=("$84.0M", ebitda_row),
                    revenue=("$344.0M", rev_row),
                )
            ],
        ),
        loc_tbl,
    )
    assert f_calc.verdict == "calculated", f_calc.note

    md = "| Metric | Value |\n| --- | --- |\n| Autumn | 50 |\n| Column | 12 |\n| ABN | 3 |\n"
    c_autumn = next(c for c in split_claims(md) if c.text == "50")
    assert c_autumn.figures[0].value == Decimal(50)
    src_true, src_big = src("Autumn is 50 units.", ref="u#0"), src("Autumn is 50 million.", ref="b#0")
    assert (
        recheck(
            c_autumn, said("supported", [src_true.text], ref="u#0"), prompting._locator([src_true])
        ).verdict
        == "supported"
    )
    assert (
        recheck(c_autumn, said("supported", [src_big.text], ref="b#0"), prompting._locator([src_big])).verdict
        == "unsupported"
    )

    credit = src(
        "An Event of Default occurs if consolidated net leverage exceeds 5.0x. "
        "The default interest rate is 2.0% above the applicable margin. "
        "Non-GAAP Adjusted EBITDA was $84M in FY2025. "
        "Non-current debt totaled $344M at year-end. "
        "Excluding one-time charges, Adjusted EBITDA was $84M.",
        ref="ca#0",
    )
    for ok_claim in (
        "Non-GAAP Adjusted EBITDA was $84M.",
        "Non-current debt totaled $344M.",
        "Excluding one-time charges, Adjusted EBITDA was $84M.",
    ):
        got = verdict(ok_claim, credit)
        assert got is not None and got.verdict == "supported", f"missed credit claim: {ok_claim!r}"
    for unsure in (
        "An Event of Default occurs above 5.0x net leverage.",
        "Default interest rate is 2.0%.",
        "An Event of Default occurs below 5.0x net leverage.",
    ):
        assert verdict(unsure, credit) is None
    assert (
        verdict(
            "An Event of Default occurred at 5.0x.",
            src("No Event of Default has occurred under the 5.0x covenant."),
        )
        is None
    )
    assert (
        verdict("Adjusted EBITDA was $84M.", src("Excluding one-time charges, Adjusted EBITDA was $84M."))
        is None
    )


@pytest.mark.parametrize(
    ("answer", "text"),
    [
        (
            "Northwind's revenue was $344M in FY2025.",
            "Harbor Corp revenue was $344M in FY2025. Northwind revenue was $290M in FY2025.",
        ),
        ("Northwind's leverage is 4.5x.", "Zephyr's leverage is 4.5x. Northwind's leverage is 6.1x."),
        ("Northwind's leverage is 4.5x.", "Northwind's leverage is 6.1x. Zephyr's leverage is 4.5x."),
        ("Northwind's leverage is 4.5x.", "Northwind and its peers: leverage at Zephyr is 4.5x."),
        (
            "Northwind had a hard year. Leverage is 4.5x.",
            "Zephyr's leverage is 4.5x. Northwind's leverage is 6.1x.",
        ),
        ("Leverage is 4.5x.", "In Q4 Zephyr's leverage is 4.5x. In Q4 Northwind's leverage is 6.1x."),
        ("Northwind's cash was $50M.", "Cash was $50M, at Harbor; Northwind held $5M."),
        (
            "Northwind's Q3 revenue was $88M.",
            "| Company | Q3 revenue ($M) |\n|---|---|\n| Harbor | 88 |\n| Northwind | 61 |",
        ),
        (
            "Northwind's Q3 revenue was $88M.",
            "Peers ($ in millions)\n| Metric | Harbor | Northwind |\n|---|---|---|\n| Q3 revenue | 88 | 61 |",
        ),
        (
            "Northwind's revenue was $88M.",
            "Harbor results ($ in millions)\n| Metric | FY2025 |\n|---|---|\n| Revenue | 88 |",
        ),
        ("HCX revenue was $88M.", "THQ revenue was $88M. HCX revenue was $61M."),
        (
            "Northwind EBITDA was $80M.",
            "Analysts had forecast Northwind EBITDA of $80M, but the company reported $52M.",
        ),
        ("Revenue grew 12% year over year.", "Revenue is expected to grow 12% year over year next year."),
        ("Default rate was 2.1%.", "Recovery rate was 2.1%; default rate was 4.0%."),
        ("EBITDA margin was 16.7%.", "Gross margin was 16.7%."),
        ("Net debt was $500M.", "Total debt was $500M and net debt was $410M."),
        ("Cash was $50M.", "Cash interest expense was $50M."),
        ("The leverage covenant is 5.0x.", "Leverage covenant was amended from 5.0x to 4.0x."),
        ("Headcount is 1,200.", "Headcount fell by 1,200."),
        ("Revenue was $310M.", "Revenue was previously reported as $310M."),
    ],
)
def test_the_right_number_about_something_else_goes_to_the_checker(answer, text):
    """The figure is in the source, but it is another company's, another metric's, a forecast, or a replaced value."""
    assert verdict(answer, src(text), idx=-1) is None


@pytest.mark.parametrize(
    ("answer", "text"),
    [
        ("Northwind's leverage is 6.1x.", "Zephyr's leverage is 4.5x. Northwind's leverage is 6.1x."),
        (
            "Northwind had a hard year. Leverage is 6.1x.",
            "Zephyr's leverage is 4.5x. Northwind's leverage is 6.1x.",
        ),
        (
            "Northwind's Q3 revenue was $61M.",
            "| Company | Q3 revenue ($M) |\n|---|---|\n| Harbor | 88 |\n| Northwind | 61 |",
        ),
        (
            "Northwind's Q3 revenue was $61M.",
            "Peers ($ in millions)\n| Metric | Harbor | Northwind |\n|---|---|---|\n| Q3 revenue | 88 | 61 |",
        ),
        (
            "Northwind's revenue was $88M.",
            "Northwind Logistics results ($ in millions)\n| Metric | FY2025 |\n|---|---|\n| Revenue | 88 |",
        ),
        ("Northwind's revenue was $344M.", "Northwind had a good year. Revenue was $344M."),
        ("Northwind EBITDA was $52M.", "Northwind EBITDA was $52M."),
        (
            "The leverage covenant was amended from 5.0x to 4.0x.",
            "The leverage covenant was amended from 5.0x to 4.0x.",
        ),
        ("Headcount fell by 1,200.", "Headcount fell by 1,200."),
        ("However, Northwind's leverage is 6.1x.", "Northwind's leverage is 6.1x."),
        ("Performance was strong. Overall, revenue was $344M.", "Revenue was $344M."),
    ],
)
def test_the_right_number_about_the_right_thing_still_passes_by_rule(answer, text):
    found = verdict(answer, src(text), idx=-1)
    assert found is not None and found.verdict == "supported"


def test_a_source_that_names_the_company_only_in_its_title_counts():
    assert (
        verdict(
            "Northwind's revenue was $344M.", src("Revenue was $344M.", title="Northwind_10-K_2025.pdf")
        ).verdict
        == "supported"
    )
    assert (
        verdict("Northwind's revenue was $344M.", src("Revenue was $344M.", title="Harbor_10-K_2025.pdf"))
        is None
    )


@pytest.mark.parametrize(
    ("answer", "text"),
    [
        ("Northwind's revenue was $344M.", "Harbor revenue was $344M."),
        ("Northwind's revenue was $344M.", "Harbor's revenue was $344M."),
        ("Target's revenue was $344M.", "Walmart's revenue was $344M. Target's revenue was $290M."),
        ("Total's revenue was $344M.", "Shell's revenue was $344M. Total's revenue was $290M."),
        ("First Solar's revenue was $344M.", "Sunrun's revenue was $344M. First Solar's revenue was $290M."),
        (
            "Capital One's revenue was $344M.",
            "Discover's revenue was $344M. Capital One's revenue was $290M.",
        ),
        ("US Steel's revenue was $344M.", "Nucor's revenue was $344M. US Steel's revenue was $290M."),
        ("Northwind's leverage is 4.5x.", "Leverage: Zephyr 4.5x, Northwind 6.1x."),
        ("Northwind's leverage is 4.5x.", "Zephyr (4.5x) is less levered than Northwind (6.1x)."),
        ("Northwind's leverage is 4.5x.", "Northwind is more levered than Zephyr, whose leverage is 4.5x."),
        ("Northwind's revenue was $344M.", "Revenue was $344M for Harbor and $290M for Northwind."),
        (
            "Northwind's revenue was $344M.",
            "Revenue of $344M was reported by Harbor, against $290M at Northwind.",
        ),
        ("Northwind's leverage is 4.5x.", "Northwind's peer Zephyr has leverage of 4.5x."),
        ("Northwind's leverage is 4.5x.", "Northwind's parent has leverage of 4.5x."),
        ("Northwind's leverage is 4.5x.", "Northwind's leverage is 6.1x. Its parent's leverage is 4.5x."),
        ("Northwind's leverage is 4.5x.", "Northwind's leverage is 6.1x. The sector's leverage is 4.5x."),
        ("Leverage is 4.5x.", "Sector leverage is 4.5x."),
        ("Leverage is 4.5x.", "Peer leverage is 4.5x."),
        ("Northwind's leverage is 4.5x.", "northwind and zephyr: zephyr leverage is 4.5x."),
        ("Acme's revenue was $344M.", "ACME EUROPE revenue was $344M."),
        ("Northwind's revenue was $344M.", "Northwind Europe's revenue was $344M."),
        (
            "Northwind's revenue was $344M.",
            "| Company | Revenue ($M) |\n|---|---|\n| Northwind Europe | 344 |\n| Northwind | 900 |",
        ),
        ("Revenue was $344M.", "Segment revenue was $344M."),
        ("Revenue was $344M.", "Deferred revenue was $344M."),
        ("Revenue was $344M.", "Cost of revenue was $344M."),
        ("Debt was $500M.", "Debt service was $500M."),
        ("Debt was $500M.", "Debt capacity was $500M."),
        ("Interest was $50M.", "Interest income was $50M."),
        ("The interest rate is 5%.", "The default interest rate is 5%."),
        ("Margin was 16.7%.", "Margin of safety was 16.7%."),
        ("Leverage is 4.5x.", "The leverage covenant is 4.5x."),
        ("Leverage is 4.5x.", "Maximum leverage is 4.5x."),
        ("Liquidity was $50M.", "Minimum liquidity was $50M."),
        ("Revenue grew 12%.", "Revenue per employee grew 12%."),
        ("Revenue was $344M.", "Revenue growth was $344M."),
        ("EBITDA was $80M.", "EBITDA less capex was $80M."),
        ("EBITDA was $80M.", "EBITDAR was $80M."),
        ("Net income was $80M.", "Net interest income was $80M."),
        ("Revenue was $344M.", "Quarterly revenue was $344M."),
        ("Revenue was $344M.", "Revenue will be $344M."),
        ("Revenue was $344M.", "Revenue should reach $344M."),
        ("Revenue was $344M.", "Revenue is likely to be $344M."),
        ("Revenue was $344M.", "Revenue may reach $344M."),
        ("Revenue was $344M.", "We forecast revenue of $344M."),
        ("Revenue was $344M.", "Revenue is seen at $344M."),
        ("Revenue was $344M.", "The budget has revenue at $344M."),
        ("Revenue was $344M.", "Revenue was $344M lower than last year."),
        ("Revenue was $344M.", "Revenue was $344M below plan."),
        ("Revenue was $344M.", "Revenue was up $344M."),
        ("Revenue was $344M.", "Revenue was $344M higher."),
        ("Leverage is 4.5x.", "If EBITDA falls 10%, leverage is 4.5x."),
        ("Leverage is 4.5x.", "In the stress case leverage is 4.5x."),
        ("Leverage is 4.5x.", "Leverage was 4.5x last year; it is now 6.1x."),
        ("Leverage is 4.5x.", "Leverage is no longer 4.5x."),
        ("Leverage is 4.5x.", "Leverage is 4.5x before the acquisition and 6.1x after."),
        ("Revenue was $344M.", "Revenue was restated to $310M from $344M."),
        ("Revenue was $344M.", "Revenue was $344M (prior year)."),
        ("Revenue was $344M.", "Prior-year revenue was $344M."),
        ("Revenue was $344M.", "Revenue was $310M (2024: $344M)."),
        ("Revenue was $344M.", "Revenue, which the company had guided to $344M, was $310M."),
        ("The covenant is 5.0x.", "The covenant steps down from 5.0x to 4.0x."),
        ("Leverage is 4.5x.", "Its parent's revenue was $500M and leverage is 4.5x."),
        ("Leverage is 4.5x.", "The sponsor's revenue was $500M and leverage is 4.5x."),
        ("Leverage is 4.5x.", "For the parent, revenue was $500M and leverage is 4.5x."),
        ("The covenant is 5.0x.", "The covenant was reset to 4.0x (previously 5.0x)."),
    ],
)
def test_a_source_that_says_more_than_the_claim_goes_to_the_checker(answer, text):
    """Everyday wording no list of words covers: the source's figure is qualified and the claim leaves that out."""
    assert verdict(answer, src(text), idx=-1) is None


def test_multi_doc_explicit_citations_pass_stage1_while_uncited_defers():
    """Explicitly citing multiple docs lets Stage-1 settle cross-doc claims deterministically; uncited multi-doc still defers.
    Also proves citation IDs containing quarter/year tokens like `doc-q4#0` do not pollute extracted claim dates."""
    s_rev = src("FY2025 revenue was $344M.", ref="doc-q4#0")
    s_cov = src("Senior covenant leverage limit is 5.0x.", ref="doc-credit#0")

    cited_claim = "FY2025 revenue was $344M (`doc-q4#0`) against a 5.0x senior covenant leverage limit (`doc-credit#0`)."
    got_cited = verdicts(cited_claim, s_rev, s_cov)[0][1]
    assert got_cited is not None and got_cited.verdict == "supported"
    cited_refs = {ev.object_ref for ev in got_cited.evidence}
    assert cited_refs == {"doc-q4#0", "doc-credit#0"}

    uncited_claim = "FY2025 revenue was $344M against a 5.0x senior covenant leverage limit."
    assert verdicts(uncited_claim, s_rev, s_cov)[0][1] is None
