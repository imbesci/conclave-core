from __future__ import annotations

from tests.claims.rules.helpers import _CREDIT_IDENTITIES, src, verdicts


def test_offsets_quotes_and_recheck_stay_sound():
    """Fable 5.2 audit regressions: C1 inline-math soundness & direction, C2 token-boundary citations,
    plain-date id protection, and C3 task_sources not flattened into evidence text."""
    from session_svc.claims.evidence.sources import _flatten

    s_rev = src("Revenue was $344M in FY2024 and revenue was $300M in FY2025.", ref="doc-rev#0")
    for bogus in (
        "Revenue was $344M in FY2024 and $300M in FY2025; net debt increased $44M.",
        "Revenue was $344M in FY2024 and $300M in FY2025; EBITDA was -$44M.",
        "Revenue was $344M in FY2024 and $300M in FY2025, up $44M.",
        "Revenue was $344M in FY2024 and $300M in FY2025, up 14.7%.",
    ):
        assert verdicts(bogus, s_rev)[0][1] is None, f"should not pass Stage-1: {bogus!r}"

    for true_decline in (
        "FY2024 revenue was $344M and FY2025 revenue was $300M, down $44M.",
        "FY2024 revenue was $344M and FY2025 revenue was $300M, down 12.8%.",
    ):
        got = verdicts(true_decline, s_rev)[0][1]
        assert got is not None and got.verdict == "calculated", f"true decline missed: {true_decline!r}"

    s_debt = src("Total debt was $500M and cash was $100M.", ref="doc-debt#0")
    for bogus_a in (
        "Total debt was $500M and cash was $100M ($500M / $100M), so interest coverage is 5.0x.",
        "Total debt was $500M and cash was $100M, so interest coverage is 5.0x ($500M / $100M).",
        "Total debt was $500M and cash was $100M, giving EBITDA of $400M ($500M - $100M).",
        "Total debt was $500M and cash was $100M, giving net debt of $600M ($500M + $100M).",
    ):
        assert verdicts(bogus_a, s_debt)[0][1] is None, f"Strategy A should reject: {bogus_a!r}"

    s_grow = src("Revenue was $200M in FY2024 and revenue was $250M in FY2025.", ref="doc-grow#0")
    for bad_rev in (
        "FY2025 revenue was $250M versus FY2024 revenue of $200M, down $50M.",
        "Revenue was $250M in FY2025 and $200M in FY2024, down 20%.",
        "Revenue was $250M in FY2025 and $200M prior, up $50M.",
    ):
        assert verdicts(bad_rev, s_grow)[0][1] is None, f"Strategy B should reject: {bad_rev!r}"
    got_rev_up = verdicts("FY2025 revenue was $250M versus FY2024 revenue of $200M, up $50M.", s_grow)[0][1]
    assert got_rev_up is not None and got_rev_up.verdict == "calculated"

    s_adv = src(
        "Total debt was $500M, senior debt was $400M, other debt was $500M, new debt was $500M, debt repayment was $500M, "
        "the increase in total debt was $500M, cash was $100M, cash flow was $100M, cash dividends were $100M, "
        "EBITDA was $100M, US EBITDA was $100M, EBITDA was €100M, EBITDA for the quarter was $100M, half year EBITDA was $100M, "
        "cloud EBITDA was $100M, net income was $100M, interest expense was $20M, interest income was $20M, "
        "interest cost was $20M, operating costs were $100M, revenue was $500M, other revenue was $500M, new revenue was $500M, "
        "revenue growth was $500M, cloud revenue was $500M, deferred revenue was $500M. "
        "FY2024 total debt was $500M, FY2024 net debt was $500M, FY2025 total debt was $400M, FY2025 net debt was $400M, "
        "the increase in debt was $200M in FY2023 and debt was $250M in FY2024, growth capex was $200M in FY2023 and capex was $250M in FY2024, "
        "debt ratio was 200 in FY2023 and debt was 250 in FY2024. "
        "FY2025 cash was $100M, FY2024 cash was $80M, FY2025 cash was $60M. "
        "Revenue was $200M in FY2020, $200M in FY2022, $200M in FY2023, $250M in FY2023, $250M in FY2024, $300M in FY2024, $350M in FY2025, $260M in FY2025, "
        "$200M in Q1 2024, $250M in Q2 2024, $250M in Q1 2025, $200M in Q1 2025, $250M in Q2 2025, $900M in FY2025, $75M in Q4 2024, "
        "$200M in YTD 2024, $200M in LTM 2024, and US revenue was $200M in FY2023. "
        "Operating loss was $20M in FY2024 and operating profit was $50M in FY2025. "
        "Term Loan A was $200M in FY2024, Term Loan B was $250M in FY2025, Tranche B1 was $200M in FY2023, Tranche B2 was $250M in FY2024, "
        "term loan b was $200M in FY2023, term loan c was $250M in FY2024, Class I debt was $200M in FY2023, Class debt was $250M in FY2024. "
        "Gross margin was 10% in FY2024 and 12% in FY2025; leverage was 3.0x and 2.5x. "
        "Acme revenue was $200M in FY2024 and Globex revenue was $250M in FY2025. "
        "Cloud revenue was $200M in FY2024 and hardware revenue was $250M in FY2025.",
        ref="doc-adv#0",
    )
    for bogus_a_h1 in (
        "Total debt was $500M and US EBITDA was $100M, giving total leverage of 5.0x ($500M / $100M).",
        "Total debt was $500M and EBITDA was €100M, giving total leverage of 5.0x ($500M / €100M).",
        "EBITDA was $100M and other revenue was $500M, giving EBITDA margin of 20% ($100M / $500M).",
        "EBITDA was $100M and new revenue was $500M, giving EBITDA margin of 20% ($100M / $500M).",
        "EBITDA was $100M and revenue growth was $500M, giving EBITDA margin of 20% ($100M / $500M).",
        "The increase in total debt was $500M and EBITDA was $100M, giving total leverage of 5.0x ($500M / $100M).",
        "Other debt was $500M and cash was $100M, giving net debt of $400M ($500M - $100M).",
        "New debt was $500M and cash was $100M, giving net debt of $400M ($500M - $100M).",
        "Total debt was $500M and EBITDA for the quarter was $100M, giving total leverage of 5.0x ($500M / $100M).",
        "Total debt was $500M and half year EBITDA was $100M, giving total leverage of 5.0x ($500M / $100M).",
        "FY2025 revenue was $260M versus FY2024 revenue of $250M, down $10M ($260M - $250M).",
        "FY2025 revenue was $260M versus FY2024 revenue of $250M, so revenue fell $10M ($260M - $250M).",
        "FY2023 revenue was $200M and FY2024 revenue was $250M, so revenue increased $450M ($200M + $250M).",
        "Q1 2025 revenue was $200M and Q2 2025 revenue was $250M, giving FY2025 revenue of $450M ($200M + $250M).",
        "FY2025 revenue was $900M and Q2 2025 revenue was $250M, giving total revenue of $1,150M ($900M + $250M).",
        "Leverage was 3.0x and 2.5x, giving total leverage of 5.5x (3.0x + 2.5x).",
        "FY2024 revenue was $250M and FY2023 revenue was $200M, so revenue was $50M ($250M - $200M).",
        "Q1 2025 revenue was $200M and Q2 2025 revenue was $250M, a change of -$50M ($200M - $250M).",
        "Total debt was $500M and cash was $100M, so total debt was $600M ($500M + $100M).",
        "EBITDA was $100M and interest expense was $20M, so total EBITDA was $120M ($100M + $20M).",
        "EBITDA was $100M and interest income was $20M, giving interest coverage of 5.0x ($100M / $20M).",
        "Total debt was $500M and cash flow was $100M, giving net debt of $400M ($500M - $100M).",
        "Total debt was $500M and cash dividends were $100M, giving net debt of $400M ($500M - $100M).",
        "Debt repayment was $500M and cash was $100M, giving net debt of $400M ($500M - $100M).",
        "Debt repayment was $500M and EBITDA was $100M, giving leverage of 5.0x ($500M / $100M).",
        "Cloud EBITDA was $100M and revenue was $500M, giving EBITDA margin of 20% ($100M / $500M).",
        "EBITDA was $100M and cloud revenue was $500M, giving EBITDA margin of 20% ($100M / $500M).",
        "EBITDA was $100M and deferred revenue was $500M, giving EBITDA margin of 20% ($100M / $500M).",
        "EBITDA was $100M and revenue was $500M, giving cloud EBITDA margin of 20% ($100M / $500M).",
        "Total debt was $500M and cloud EBITDA was $100M, giving total leverage of 5.0x ($500M / $100M).",
        "Total debt was $500M and cash was $100M, giving subsidiary net debt of $400M ($500M - $100M).",
        "EBITDA was $100M and revenue was $500M, giving net margin of 20% ($100M / $500M).",
        "EBITDA was $100M and revenue was $500M, giving gross margin of 20% ($100M / $500M).",
        "Net income was $100M and revenue was $500M, giving gross margin of 20% ($100M / $500M).",
        "Total debt was $500M and EBITDA was $100M, giving net leverage of 5.0x ($500M / $100M).",
        "Total debt was $500M and EBITDA was $100M, giving senior secured leverage of 5.0x ($500M / $100M).",
        "EBITDA was $100M and interest expense was $20M, giving fixed charge coverage of 5.0x ($100M / $20M).",
        "Revenue was $500M and interest cost was $20M, giving gross profit of $480M ($500M - $20M).",
        "Revenue was $500M and operating costs were $100M, giving gross profit of $400M ($500M - $100M).",
        "Senior debt was $400M and cash was $100M, giving net debt of $300M ($400M - $100M).",
        "FY2024 total debt was $500M and FY2025 cash was $100M, giving net debt of $400M ($500M - $100M).",
        "FY2024 operating loss was $20M and FY2025 operating profit was $50M, an increase of $30M ($50M - $20M).",
        "FY2024 net debt was $500M and FY2025 total debt was $400M, down $100M ($500M - $400M).",
    ):
        assert verdicts(bogus_a_h1, s_adv, identities=_CREDIT_IDENTITIES)[0][1] is None, (
            f"Strategy A H1 should reject: {bogus_a_h1!r}"
        )

    for bogus_b_h2 in (
        "Revenue was $200M in FY2023 and $250M in FY2024, and revenue grew 25% in FY2025.",
        "Revenue was $200M in FY2022 and $250M in FY2024, up 25% per year.",
        "Revenue was $200M in FY2022 and $250M in FY2024, up 25% annually.",
        "Revenue was $200M in FY2022 and $250M in FY2024, up 25% a year.",
        "Revenue was $200M in FY2020 and $500M in FY2025, up 150% YoY.",
        "Revenue was $200M in FY2020 and $500M in FY2025, up 150% p.a.",
        "Revenue was $200M in FY2020 and $350M in FY2025, up $150M each quarter.",
        "Q1 2025 revenue was $200M and Q2 2025 revenue was $250M, up 25% YoY.",
        "Revenue was $200M in FY2023 and $250M in FY2024, up 25% QoQ.",
        "Revenue was $200M in FY2023 and $250M in FY2024, up more than 25%.",
        "Revenue was $200M in FY2023 and $250M in FY2024, up less than $50M.",
        "Revenue was $200M in FY2023 and $250M in FY2024, up to 25%.",
        "Revenue was $200M in FY2023 and $250M in FY2024, net profit was up 25%.",
        "Revenue was $200M in FY2023 and $250M in FY2024, a net profit of $50M.",
        "FY2024 cash was $80M and FY2025 cash was $60M, a loss of $20M.",
        "FY2024 total debt was $500M and FY2025 net debt was $400M, down 20%.",
        "Term Loan A was $200M in FY2024 and Term Loan B was $250M in FY2025, up 25%.",
        "YTD 2024 revenue was $200M and FY2025 revenue was $260M, up 30%.",
        "LTM 2024 revenue was $200M and FY2025 revenue was $260M, up 30%.",
        "Gross margin was 10% in FY2024 and 12% in FY2025, up 0.2%.",
        "Gross margin was 10% in FY2024 and 12% in FY2025, up 2%.",
        "Revenue was $200M in FY2023 and $250M in FY2024; management expects revenue up 25%.",
        "Revenue was $200M in FY2023 and $250M in FY2024; revenue will increase 25% next year.",
        "Acme revenue was $200M in FY2024 and Globex revenue was $250M in FY2025, up 25%.",
        "Cloud revenue was $200M in FY2024 and hardware revenue was $250M in FY2025, up 25%.",
        "Revenue was $200M in FY2023 and $250M in FY2024, with cloud revenue up 25%.",
        "Revenue was $200M in FY2022, $250M in FY2023, and $300M in FY2024, up 50% in FY2024.",
        "Revenue was $200M in FY2022, $250M in FY2023, and $300M in FY2024, up 25%.",
        "Revenue was $200M in FY2020 and $250M in FY2024, up 25% in FY2024.",
        "Revenue was $200M in FY2020 and $250M in FY2024, up 25% year-on-year.",
        "Revenue was $200M in FY2020 and $250M in FY2024, up 25% y/y.",
        "Revenue was $200M in FY2020 and $250M in FY2024, up 25% this year.",
        "Revenue was $200M in FY2020 and $250M in FY2024, up 25%/year.",
        "Q1 2024 revenue was $200M and Q1 2025 revenue was $250M, up 25% q/q.",
        "Q1 2024 revenue was $200M and Q2 2024 revenue was $250M, up 25% year-on-year.",
        "Revenue was $200M in FY2023 and $250M in FY2024, with US revenue up 25%.",
        "US revenue was $200M in FY2023 and revenue was $250M in FY2024, up 25%.",
        "The increase in debt was $200M in FY2023 and debt was $250M in FY2024, up 25%.",
        "Growth capex was $200M in FY2023 and capex was $250M in FY2024, up 25%.",
        "Debt ratio was 200 in FY2023 and debt was 250 in FY2024, up 25%.",
        "Tranche B1 was $200M in FY2023 and Tranche B2 was $250M in FY2024, up 25%.",
        "term loan b was $200M in FY2023 and term loan c was $250M in FY2024, up 25%.",
        "Class I debt was $200M in FY2023 and Class debt was $250M in FY2024, up 25%.",
        "Revenue was $200M in FY2023 and $250M in FY2024; revenue could rise 25%.",
        "Revenue was $200M in FY2023 and $250M in FY2024; revenue can grow 25%.",
        "Revenue was $200M in FY2023 and $250M in FY2024, up 25% or more.",
        "Revenue was $200M in FY2023 and $250M in FY2024, up >25%.",
        "Revenue was $200M in FY2023 and $250M in FY2024, up 25%+.",
        "Q4 2024 revenue was $75M and FY2025 revenue was $260M, up 246.7%.",
    ):
        assert verdicts(bogus_b_h2, s_adv)[0][1] is None, f"Strategy B H2 should reject: {bogus_b_h2!r}"

    s_clean_pos = src(
        "Total debt was $500M, EBITDA was $100M, and revenue was $500M. Gross margin was 10% in FY2024 and 12% in FY2025.",
        ref="doc-pos#0",
    )
    got_lev = verdicts(
        "Total debt was $500M and EBITDA was $100M, giving total leverage of 5.0x ($500M / $100M).",
        s_clean_pos,
        identities=_CREDIT_IDENTITIES,
    )[0][1]
    assert got_lev is not None and got_lev.verdict == "calculated"
    got_mgn = verdicts(
        "EBITDA was $100M and revenue was $500M, giving EBITDA margin of 20% ($100M / $500M).",
        s_clean_pos,
        identities=_CREDIT_IDENTITIES,
    )[0][1]
    assert got_mgn is not None and got_mgn.verdict == "calculated"
    got_pp = verdicts(
        "Gross margin was 10% in FY2024 and 12% in FY2025, up 2 percentage points.", s_clean_pos
    )[0][1]
    assert got_pp is not None and got_pp.verdict == "calculated"

    s123 = src("FY2025 revenue was $344M.", ref="doc-123#0")
    s12 = src("Senior covenant leverage limit is 5.0x.", ref="doc-12#0")
    only_123 = "FY2025 revenue was $344M (`doc-123#0`) against a 5.0x senior covenant leverage limit."
    assert verdicts(only_123, s123, s12)[0][1] is None

    s_q3 = src("Revenue was $344M in Q3 2026.", ref="Q4 2026")
    assert verdicts("Revenue was $344M in Q4 2026.", s_q3)[0][1] is None

    flat = _flatten(
        {
            "kind": "sandbox_cell",
            "stdout": "ok",
            "task_sources": ["warehouse:orders/5120"],
            "session_id": "s999",
        }
    )
    assert "5120" not in flat and "s999" not in flat


def test_inline_math_and_sandbox_figures():
    """Opus v4 regressions: H-1 trailing delta attribution, H-2 level cues, H-3 evidence periods,
    H-4 negative bases & unit mismatches, M-1 sandbox AST/flow gaps, M-2 change-noun signatures,
    M-3 quarterly leverage, and L-1/L-2/L-3 cadence/pp/bps/sign handling."""
    s_rev = src(
        "Revenue was $200M in FY2023 and revenue was $250M in FY2024. EBITDA was $100M in FY2024. EBITDA was $100M.",
        ref="doc-v4#0",
    )
    s_rev_down = src("Revenue was $250M in FY2023 and revenue was $200M in FY2024.", ref="doc-v4d#0")
    s_tbl = src(
        "| $M | FY2023 | FY2024 |\n|---|---|---|\n"
        "| Revenue | $200M | $250M |\n| EBITDA | $90M | $100M |\n"
        "| Total debt | $500M | $450M |\n| Cash | $80M | $100M |",
        ref="doc-tbl#0",
    )

    for bogus_h1 in (
        "Revenue was $200M in FY2023 and $250M in FY2024, and EBITDA was $100M in FY2024, up 25%.",
        "Revenue was $200M in FY2023 and $250M in FY2024, while EBITDA was $100M, up $50M.",
        "FY2023 revenue was $200M and FY2024 revenue was $250M, while EBITDA was $100M, up $50M ($250M - $200M).",
    ):
        assert verdicts(bogus_h1, s_rev)[0][1] is None, f"H-1 should reject: {bogus_h1!r}"
    assert (
        verdicts(
            "Revenue was $200M in FY2023 and $250M in FY2024, and EBITDA was $100M in FY2024, up 25%.", s_tbl
        )[0][1]
        is None
    )

    for bogus_h2 in (
        "Revenue was $200M in FY2023 and $250M in FY2024, up from $50M.",
        "Revenue was $200M in FY2023 and $250M in FY2024, and revenue rose to $50M.",
        "Revenue was $200M in FY2023 and $250M in FY2024, and growth reached $50M.",
        "Revenue was $200M in FY2023 and $250M in FY2024, with the increase standing at $50M.",
        "Revenue was $200M in FY2023 and $250M in FY2024, to rise 25%.",
        "FY2023 revenue was $200M and FY2024 revenue was $250M, so revenue rose to $50M ($250M - $200M).",
    ):
        assert verdicts(bogus_h2, s_rev)[0][1] is None, f"H-2 should reject: {bogus_h2!r}"
    for bogus_h2d in (
        "Revenue was $250M in FY2023 and $200M in FY2024, down from $50M.",
        "Revenue was $250M in FY2023 and $200M in FY2024, and fell to $50M.",
    ):
        assert verdicts(bogus_h2d, s_rev_down)[0][1] is None, f"H-2 down should reject: {bogus_h2d!r}"

    s_mix_per = src("Total debt was $500M in FY2023. Cash was $100M in FY2025.", ref="doc-mp#0")
    s_q_ebitda = src("Total debt was $500M. Q1 2025 EBITDA was $100M.", ref="doc-qe#0")
    s_adj_ebitda = src("Total debt was $500M. Adjusted EBITDA was $100M.", ref="doc-ae#0")
    assert (
        verdicts(
            "Total debt was $500M and cash was $100M, giving net debt of $400M ($500M - $100M).",
            s_mix_per,
            identities=_CREDIT_IDENTITIES,
        )[0][1]
        is None
    )
    assert (
        verdicts(
            "Total debt was $500M and cash was $100M, giving net debt of $400M ($500M - $100M).",
            s_tbl,
            identities=_CREDIT_IDENTITIES,
        )[0][1]
        is None
    )
    assert (
        verdicts(
            "EBITDA was $90M and revenue was $250M, giving EBITDA margin of 36% ($90M / $250M).",
            s_tbl,
            identities=_CREDIT_IDENTITIES,
        )[0][1]
        is None
    )
    assert (
        verdicts(
            "Total debt was $500M and EBITDA was $100M, giving total leverage of 5.0x ($500M / $100M).",
            s_tbl,
            identities=_CREDIT_IDENTITIES,
        )[0][1]
        is None
    )
    assert (
        verdicts(
            "Total debt was $500M and EBITDA was $100M, giving total leverage of 5.0x ($500M / $100M).",
            s_q_ebitda,
            identities=_CREDIT_IDENTITIES,
        )[0][1]
        is None
    )
    assert (
        verdicts(
            "Total debt was $500M and Adjusted EBITDA was $100M, giving total leverage of 5.0x ($500M / $100M).",
            s_adj_ebitda,
            identities=_CREDIT_IDENTITIES,
        )[0][1]
        is None
    )

    s_neg = src(
        "Operating income was -$20M in FY2023 and operating income was -$30M in FY2024.", ref="doc-neg#0"
    )
    assert verdicts("Operating income was -$20M in FY2023 and -$30M in FY2024, up 50%.", s_neg)[0][1] is None
    assert verdicts("Revenue was $200M in FY2023 and $250M in FY2024, up 25 bps.", s_rev)[0][1] is None
    assert verdicts("Revenue was $200M in FY2023 and $250M in FY2024, up 25pp.", s_rev)[0][1] is None
    assert verdicts("Revenue was $200M in FY2023 and $250M in FY2024, up 25% in EUR.", s_rev)[0][1] is None
    assert verdicts("Revenue was $200M in FY2023 and $250M in FY2024, up 25%?.", s_rev)[0][1] is None
    s_loans = src("Loans were $200M in FY2023 and loans were $250M in FY2024.", ref="doc-ln#0")
    for bogus_m2 in (
        "with the spread up 25%",
        "with the gap up 25%",
        "with growth up 25%",
        "with the variance up 25%",
        "with the swing up 25%",
    ):
        assert verdicts(f"Loans were $200M in FY2023 and $250M in FY2024, {bogus_m2}.", s_loans)[0][1] is None
    s_lvl = src(
        "| Item | FY2023 | FY2024 |\n|---|---|---|\n| Level 2 assets | $200M | $240M |\n| Level 3 assets | $210M | $250M |",
        ref="doc-lvl#0",
    )
    assert (
        verdicts("Level 2 assets was $200M in FY2023 and Level 3 assets was $250M in FY2024, up 25%.", s_lvl)[
            0
        ][1]
        is None
    )
    s_greek = src("α revenue was $200M in FY2023 and β revenue was $250M in FY2024.", ref="doc-gr#0")
    assert (
        verdicts("α revenue was $200M in FY2023 and β revenue was $250M in FY2024, up 25%.", s_greek)[0][1]
        is None
    )
    s_3yr = src("Revenue was $200M in FY2022, $250M in FY2023, and $300M in FY2024.", ref="doc-3yr#0")
    assert (
        verdicts(
            "Revenue was $200M in FY2022, $250M in FY2023, and $300M in FY2024, up 25% vs FY2023.", s_3yr
        )[0][1]
        is None
    )

    s_gm = src("Gross margin was 10% in FY2023 and gross margin was 12% in FY2024.", ref="doc-gm#0")
    for ok_pp in ("up 2pp", "up 200bps", "up 200 bps"):
        got = verdicts(f"Gross margin was 10% in FY2023 and 12% in FY2024, {ok_pp}.", s_gm)[0][1]
        assert got is not None and got.verdict == "calculated", ok_pp
    for ok_l2 in ("+25% YoY", "+25%", "up 25% year over year"):
        got = verdicts(f"FY2023 revenue was $200M and FY2024 revenue was $250M, {ok_l2}.", s_rev)[0][1]
        assert got is not None and got.verdict == "calculated", ok_l2

    from session_svc.claims.code_check.provenance import _sandbox_code_provenance_ok as sb_ok

    pd_hdr = "import pandas as pd\nimport numpy as np\ndf = pd.read_csv('sales.csv')\n"
    j_hdr = "import json\nwith open('a.json') as f:\n    d = json.load(f)\n"
    for bad_sb in (
        pd_hdr + "print(df.shape)\nrev = 3442 / 10\nrev",
        pd_hdr + "if (x := 3442 / 10) > 0:\n    pass\nprint(x)",
        pd_hdr + "assert (x := 3442 / 10)\nprint(x)",
        pd_hdr + "_ = [(y := 3442 / 10) for _ in [1]]\nprint(y)",
        "try:\n    import numpy as np\nexcept ImportError:\n    pass\nprint(np.float64(3442 / 10))",
        pd_hdr + "if True:\n    f = lambda x: 3442 / 10\nprint(f(df))",
        pd_hdr + "rows = []\nif True:\n    rows.append(3442 / 10)\nrows.append(df['a'].sum())\nprint(rows)",
        j_hdr + "for row in d:\n    row['rev'] = 3442 / 10\nprint(d[0]['rev'])",
        j_hdr + "for k, v in d.items():\n    v['rev'] = 3442 / 10\nprint(d['x']['rev'])",
        pd_hdr + "x = df['a'].sum()\nfor c in df.columns:\n    print(x)\n    x = 3442 / 10",
        pd_hdr + "r = 3442 / 10\nfor c in []:\n    r = df['a'].sum()\nprint(r)",
        pd_hdr
        + "r = df['a'].sum()\nfor c in df.columns:\n    r = 3442 / 10\n    break\n    r = df['a'].sum()\nprint(r)",
        pd_hdr + "def fix(x):\n    x['a'] = 3442 / 10\nfix(df)\nprint(df['a'].iloc[0])",
        pd_hdr + "print(np.full(len(df), fill_value=344.2)[0])",
        pd_hdr + "m = df.merge(pd.DataFrame({'v': [3442 / 10]}), how='cross')\nprint(m['v'].iloc[0])",
        pd_hdr + "from pprint import pprint\npprint({'rev': 3442 / 10})\nprint(len(df))",
        pd_hdr + "import logging\nlogging.warning(3442 / 10)\nprint(len(df))",
        pd_hdr + "print('34', '4.2', sep='')\nprint(len(df))",
        pd_hdr + "import os\nos.system('echo 344.2 > t.csv')\nprint(pd.read_csv('t.csv'))",
        "import sqlite3\nc = sqlite3.connect('x.db')\nprint(c.execute('select 3442/10.0').fetchone()[0])",
        pd_hdr + "def h(x, *, y=3442 / 10):\n    return y\nprint(h(df))",
        pd_hdr + "f = lambda x, y=3442 / 10: y\nprint(f(df))",
    ):
        assert not sb_ok(bad_sb, None), f"M-1 sandbox should reject:\n{bad_sb}"

    assert sb_ok(
        "try:\n    import pandas as pd\nexcept ImportError:\n    raise SystemExit\ndf = pd.read_csv('x.csv')\nprint(df.a.sum())",
        None,
    )


def test_gap_evidence_periods_tables_and_sandbox_figures():
    """Opus v5 regressions: H-A intervening un-numbered metric gap, H-B Strategy B & Strategy A- evidence periods,
    M-B undated quarterly wording & headings, M-C cross-column/row entity/segment tables, M-A/M-D/M-E sandbox
    helpers/recursion/print-digits/loaders/mutators & legitimate idioms."""
    from session_svc.claims.code_check.provenance import _sandbox_code_provenance_ok as sb_ok

    s_rev = src("Revenue was $200M in FY2023 and revenue was $250M in FY2024.", ref="doc-v5#0")
    for bogus_ha in (
        "Revenue was $200M in FY2023 and $250M in FY2024, and EBITDA grew strongly, up 25%.",
        "Revenue was $200M in FY2023 and $250M in FY2024, while EBITDA surged, up 25%.",
        "Revenue was $200M in FY2023 and $250M in FY2024, EBITDA, +25%.",
        "Revenue was $200M in FY2023 and $250M in FY2024, with margins widening, up 25%.",
        "Revenue was $200M in FY2023 and $250M in FY2024, and net debt moved, up $50M ($250M - $200M).",
    ):
        assert verdicts(bogus_ha, s_rev)[0][1] is None, f"H-A should reject: {bogus_ha!r}"

    s_q4_tbl = src(
        "| Metric | Q4 2023 | FY2024 |\n|---|---|---|\n| Revenue | $200M | $250M |", ref="doc-q4#0"
    )
    s_q4_prose = src("Revenue was $200M in Q4 2023. Revenue was $250M in 2024.", ref="doc-q4p#0")
    assert verdicts("Revenue was $200M in FY2023 and $250M in FY2024, up 25%.", s_q4_tbl)[0][1] is None
    assert verdicts("Revenue was $200M in FY2023 and $250M in FY2024, up 25%.", s_q4_prose)[0][1] is None
    assert (
        verdicts("Revenue was $200M in FY2023 and $250M in FY2024, up $50M ($250M - $200M).", s_q4_tbl)[0][1]
        is None
    )

    s_q_word = src("Total debt was $500M. EBITDA for the quarter was $100M.", ref="doc-qw#0")
    s_q_hdr = src(
        "## FY2024 Balance Sheet\nTotal debt was $500M.\n\n## Q3 2024\nEBITDA was $100M.", ref="doc-qh#0"
    )
    assert (
        verdicts(
            "Total debt was $500M and EBITDA was $100M, giving total leverage of 5.0x ($500M / $100M).",
            s_q_word,
            identities=_CREDIT_IDENTITIES,
        )[0][1]
        is None
    )
    assert (
        verdicts(
            "Total debt was $500M and EBITDA was $100M, giving total leverage of 5.0x ($500M / $100M).",
            s_q_hdr,
            identities=_CREDIT_IDENTITIES,
        )[0][1]
        is None
    )

    s_ent_tbl = src(
        "| Metric | Acme | Globex |\n|---|---|---|\n| Total debt | $500M | $300M |\n| Cash | $50M | $100M |",
        ref="doc-ent#0",
    )
    s_seg_tbl = src(
        "| Metric | Cloud | Hardware |\n|---|---|---|\n| EBITDA | $100M | $80M |\n| Revenue | $200M | $500M |",
        ref="doc-seg#0",
    )
    s_geo_tbl = src(
        "| Metric | FY2023 | FY2024 |\n|---|---|---|\n| Revenue - US | $200M | $210M |\n| Revenue - EU | $180M | $250M |",
        ref="doc-geo#0",
    )
    assert (
        verdicts(
            "Total debt was $500M and cash was $100M, giving net debt of $400M ($500M - $100M).",
            s_ent_tbl,
            identities=_CREDIT_IDENTITIES,
        )[0][1]
        is None
    )
    assert (
        verdicts(
            "EBITDA was $100M and revenue was $500M, giving EBITDA margin of 20% ($100M / $500M).",
            s_seg_tbl,
            identities=_CREDIT_IDENTITIES,
        )[0][1]
        is None
    )
    assert verdicts("Revenue was $200M in FY2023 and $250M in FY2024, up 25%.", s_geo_tbl)[0][1] is None

    pd_hdr = "import pandas as pd\nimport numpy as np\ndf = pd.read_csv('sales.csv')\n"
    for bad_v5 in (
        pd_hdr
        + "def adj(d):\n    if d is None:\n        return None\n    d['a'] = 3442 / 10\n    return d\nadj(df)\nprint(df['a'].iloc[0])",
        pd_hdr + "def poison():\n    df['a'] = 3442 / 10\npoison()\nprint(df['a'].iloc[0])",
        pd_hdr + "print('$344' + '.2M', len(df))",
        pd_hdr
        + "r = df['a'].sum()\nfor c in df.columns:\n    if True:\n        r = 3442 / 10\n        break\n    r = df['a'].sum()\nprint(r)",
        pd_hdr + "a = df['a'].to_numpy()\na.put(0, 3442 / 10)\nprint(a[0])",
        pd_hdr + "a = df['a'].to_numpy()\nnp.copyto(a, np.array([3442 / 10]))\nprint(a[0])",
        pd_hdr + "df.isetitem(0, [3442 / 10])\nprint(df.iloc[0, 0])",
        pd_hdr + "print(df['a'].multiply(344.2).iloc[0])",
        pd_hdr + "s = set(df['a'])\ns.add(3442 / 10)\nprint(s)",
        pd_hdr + "rows = list(df['a'])\nb = rows\nb += [3442 / 10]\nprint(rows[-1])",
        pd_hdr + "a, b = df['a'].sum(), 3442 / 10\na, b = b, a\nprint(a)",
        "import sqlite3\nc = sqlite3.connect('x.db')\nprint(c.execute('select 3442/10.0 from t').fetchone()[0])",
        "import pandas as pd\nq = '[{\"a\": 344.2}]'\nprint(pd.read_json(path_or_buf=q)['a'].sum())",
        pd_hdr
        + "try:\n    assert False, 3442 / 10\nexcept AssertionError as e:\n    print(e)\nprint(len(df))",
        pd_hdr + "def walk(x):\n    return walk(x)\nprint(walk(df))",
        pd_hdr + "f = lambda x: f(x)\nprint(f(df))",
    ):
        assert not sb_ok(bad_v5, None), f"M-A/M-D sandbox should reject:\n{bad_v5}"

    for good_v5 in (
        "import json\nwith open('a.json') as f:\n    rows = json.load(f)\nt = 0\nfor r in rows:\n    if r['active']:\n        t += r['rev']\nprint(t)",
        pd_hdr + "print('=== Revenue 2024 ===')\nprint(df['a'].sum())",
        "import json\nwith open('a.json') as f:\n    d = json.load(f)\nprint(sorted(d, key=lambda r: r['x'])[0]['rev'])",
        pd_hdr
        + "def adj(d):\n    if d is None:\n        return None\n    return d['a'].sum()\nprint(adj(df))",
    ):
        assert sb_ok(good_v5, None), f"M-E valid sandbox idiom failed:\n{good_v5}"
