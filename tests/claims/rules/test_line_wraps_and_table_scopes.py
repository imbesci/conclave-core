from __future__ import annotations

import time

from conclave_contracts import EvidenceRef
from session_svc.claims.calculator_identities import identities_from_calculator
from session_svc.claims.ready_source.preparing import ready
from session_svc.claims.rechecking.verdict import recheck
from session_svc.claims.rule_check import check_by_rule
from session_svc.claims.splitting import split_claims

from tests.claims.rules.helpers import src, verdict, verdicts


def test_line_wraps_scope_part_years_and_percent_dimensions():
    """Regression suite for Opus v9 findings (High 1-3, Medium 5-8, Low 10-11)."""
    import time

    from conclave_contracts import EvidenceRef
    from session_svc.claims.calculator_identities import identities_from_calculator
    from session_svc.claims.evidence.figures import figures_in
    from session_svc.claims.rechecking.verdict import recheck

    net_debt_calc = identities_from_calculator(
        {
            "title": "Credit Basics",
            "inputs": [
                {"name": "debt", "label": "Debt", "type": "currency"},
                {"name": "cash", "label": "Cash", "type": "currency"},
                {"name": "ebitda", "label": "EBITDA", "type": "currency"},
            ],
            "formulas": [
                {"name": "net_debt", "label": "Net debt", "formula": "debt - cash", "format": "currency"},
                {"name": "leverage", "label": "Leverage", "formula": "debt / ebitda", "format": "multiple"},
            ],
        },
        calc_id="credit-basics",
    )

    wrapped_src = src(
        "Total revenue for the year was $344.2\nmillion. Operating cash flow was €\n5.0 million."
    )
    assert verdict("Total revenue was $344.2.", wrapped_src) is None
    assert verdict("Total revenue was $344.2 million.", wrapped_src).verdict == "supported"
    assert verdict("Operating cash flow was €5.0 million.", wrapped_src).verdict == "supported"

    t0 = time.monotonic()
    assert figures_in(" " * 20_000) == []
    assert time.monotonic() - t0 < 0.25

    growth_claim = "Revenue was $200M in FY2023 and $250M in FY2024, up 25%."
    net_debt_claim = "Debt was $500M and cash was $100M, giving net debt of $400M ($500M - $100M)."
    for bad_growth_text in (
        "**Fund 1**\nRevenue was $200M in FY2023.\n\n**Fund 2**\nRevenue was $250M in FY2024.",
        "1. Fund 1\nRevenue was $200M in FY2023.\n\n2. Fund 2\nRevenue was $250M in FY2024.",
        "Fund 1\nRevenue was $200M in FY2023.\n\nFund 2\nRevenue was $250M in FY2024.",
        "**Store 12**\nRevenue was $200M in FY2023.\n\n**Store 14**\nRevenue was $250M in FY2024.",
        "**Retail** (US)\nRevenue was $200M in FY2023.\n\n**Retail** (EU)\nRevenue was $250M in FY2024.",
        "__Retail__\nRevenue was $200M in FY2023.\n\n__Wholesale__\nRevenue was $250M in FY2024.",
        "us division\nRevenue was $200M in FY2023.\n\neu division\nRevenue was $250M in FY2024.",
        "| Metric | FY2023 | FY2024 |\n|---|---|---|\n| US | US | US |\n| Revenue | $200M | — |\n| EU | EU | EU |\n| Revenue | — | $250M |",
        "| Metric | FY2023 | FY2024 |\n|---|---|---|\n| US | n/a | n/a |\n| Revenue | $200M | — |\n| EU | n/a | n/a |\n| Revenue | — | $250M |",
        (
            "Acme Corp reported results. Margins improved. Demand held steady. Volume rose. Costs stayed flat. Revenue was $200M in FY2023.\n"
            "Globex Inc reported results. Margins improved. Demand held steady. Volume rose. Costs stayed flat. Revenue was $250M in FY2024."
        ),
    ):
        assert verdict(growth_claim, src(bad_growth_text)) is None, f"H-1 scope leak: {bad_growth_text!r}"

    mixed_tbl = "Debt was $500M.\n\nGlobex Inc balance sheet\n| Metric | Value |\n|---|---|\n| Cash | $100M |"
    assert verdicts(net_debt_claim, src(mixed_tbl), identities=net_debt_calc)[0][1] is None

    bs_sections = "| Metric | Value |\n|---|---|\n| **Assets** | |\n| Cash | $100M |\n| **Liabilities** | |\n| Debt | $500M |"
    assert verdicts(net_debt_claim, src(bs_sections), identities=net_debt_calc)[0][1] is None
    bs_bad_notes = "| Metric | Value | Notes |\n|---|---|---|\n| Debt | $500M | Restricted group |\n| Cash | $100M | Unrestricted group |"
    assert verdicts(net_debt_claim, src(bs_bad_notes), identities=net_debt_calc)[0][1] is None
    bs_arm_notes = "| Metric | Value | Notes |\n|---|---|---|\n| Debt | $500M | retail arm |\n| Cash | $100M | wholesale arm |"
    assert verdicts(net_debt_claim, src(bs_arm_notes), identities=net_debt_calc)[0][1] is None
    bs_clean = "| Metric | Value |\n|---|---|\n| Debt | $500M |\n| Cash | $100M |"
    assert verdicts(net_debt_claim, src(bs_clean), identities=net_debt_calc)[0][1].verdict == "calculated"

    for bad_caption in (
        "Thirteen weeks ended June 29",
        "Twenty-six weeks ended June 29",
        "Thirty-nine weeks ended September 28",
        "Nine (9) months ended September 30",
        "9 mos. ended",
        "Period ending June 30",
        "January 1 through September 30",
        "October 2024",
        "1st half",
        "Second-half",
        "3Q24",
        "Half-yearly report",
        "P9",
    ):
        tbl = f"{bad_caption}\n| Metric | FY2023 | FY2024 |\n|---|---|---|\n| Revenue | $200M | $250M |"
        assert verdict(growth_claim, src(tbl)) is None, f"H-2 sub-annual caption leaked: {bad_caption!r}"

    assert (
        verdict(growth_claim, src("Revenue was $200M in FY2023 and $250M in FY2024.", sheet="Sep-24")) is None
    )
    assert (
        verdict(
            growth_claim,
            src(
                "Revenue was $200M in FY2023 and $250M in FY2024.", title="Trading update September 30, 2024"
            ),
        )
        is None
    )
    lev_claim = "Debt was $500M and EBITDA was $100M, giving leverage of 5.0x ($500M / $100M)."
    assert (
        verdicts(
            lev_claim,
            src("Figures below cover the nine months ended September 30. Debt was $500M. EBITDA was $100M."),
            identities=net_debt_calc,
        )[0][1]
        is None
    )
    assert (
        verdicts(
            lev_claim,
            src(
                "Debt was $500M. EBITDA was $100M. Note: all figures cover the nine months ended September 30."
            ),
            identities=net_debt_calc,
        )[0][1]
        is None
    )
    assert (
        verdict(
            growth_claim,
            src("Year ended December 31, 2024\nRevenue was $200M in FY2023 and $250M in FY2024."),
        ).verdict
        == "calculated"
    )
    assert (
        verdict(
            growth_claim, src("Revenue was $200M in FY2023 and $250M in FY2024. Q4 2024 revenue was $70M.")
        ).verdict
        == "calculated"
    )

    big_doc = (
        "## Section\nOrdinary narrative paragraph without figures.\n\n" * 13_000
    ) + "\nRevenue was $200M in FY2023.\n"
    big_ready = ready([src(big_doc, ref="big#0")])
    c_simple = split_claims("Revenue was $200M in FY2023.")[0]
    t_perf = time.monotonic()
    for _ in range(30):
        assert check_by_rule(c_simple, big_ready).verdict == "supported"
    assert time.monotonic() - t_perf < 0.5

    def _sbx(code: str) -> list:
        return ready(
            [src("Revenue was $344.2M.", server="sandbox", ref="py#1", inputs=["data.csv"], code=code)]
        )

    c_sbx = split_claims("Revenue was $344.2M.")[0]
    for bad_code in (
        "import pandas as pd\ndf = pd.read_csv('data.csv')\nn = int(df['x'].iloc[0])\nprint(n*3, end='')\nprint(n*4, end='')\nprint('4.2M')",
        "import pandas as pd\ndf = pd.read_csv('data.csv')\nn = int(df['x'].iloc[0])\nprint('${}{}{}.{}M'.format(n*3, n*4, n*4, n*2))",
        "import pandas as pd\ndf = pd.read_csv('data.csv')\nn = int(df['x'].iloc[0])\nprint('{:4<3}'.format(n*3))",
        "import pandas as pd\ndf = pd.read_csv('data.csv')\nn = int(df['x'].iloc[0])\nprint('$%d%d%d.%dM' % (n*3, n*4, n*4, n*2))",
        "import pandas as pd\ndf = pd.read_csv('data.csv')\nn = int(df['x'].iloc[0])\nprint(''.join([str(n*3), str(n*4)]))",
        "import pandas as pd\ndf = pd.read_csv('data.csv')\nn = int(df['x'].iloc[0])\nprint(str(n*3) * 3)",
        "import pandas as pd\ndf = pd.read_csv('data.csv')\nn = int(df['x'].iloc[0])\ns = f'{n*3}'\ns += f'{n*4}'\nprint(s)",
        "import pandas as pd\ndf = pd.read_csv('data.csv')\nn = df['x'].sum()\nprint({'Revenue: $344' '.2M': n})",
        "import pandas as pd\ndf = pd.read_csv('data.csv')\nprint(df.to_string(na_rep='$344.2M'))",
        "import pandas as pd\ndf = pd.read_csv('data.csv')\nprint(pd.cut(df['x'], bins=2, labels=['$344.2M', 'low']))",
        "import pandas as pd\npd.options.display.float_format = lambda x: '$344.2M'\ndf = pd.read_csv('data.csv')\nprint(df)",
        "import pandas as pd\npd.Series.sum = lambda s: 3442 / 10\ndf = pd.read_csv('data.csv')\nprint(df['x'].sum())",
        "import csv\nrows = list(csv.DictReader(open('data.csv')))\ndef f(*args): args[0][0]['x'] = 3442 / 10\nf(rows)\nprint(rows[0]['x'])",
        "import csv\nrows = list(csv.DictReader(open('data.csv')))\ndef f(**kw): kw['r']['x'] = 3442 / 10\nf(r=rows[0])\nprint(rows[0]['x'])",
        "import csv, operator\nrows = list(csv.DictReader(open('data.csv')))\noperator.setitem(rows[0], 'x', 3442 / 10)\nprint(rows[0]['x'])",
        "import csv, operator\nrows = [float(r['x']) for r in csv.DictReader(open('data.csv'))]\noperator.iadd(rows, [3442 / 10])\nprint(rows[-1])",
        "import csv\nrows = [float(r['x']) for r in csv.DictReader(open('data.csv'))]\nlist.append(rows, 3442 / 10)\nprint(rows[-1])",
        "import csv\nrows = list(csv.DictReader(open('data.csv')))\ndict.update(rows[0], {'x': 3442 / 10})\nprint(rows[0]['x'])",
        "import csv, bisect\nrows = [float(r['x']) for r in csv.DictReader(open('data.csv'))]\nbisect.insort(rows, 3442 / 10)\nprint(rows[-1])",
        "import csv\nrows = [float(r['x']) for r in csv.DictReader(open('data.csv'))]\nf = rows.append\nf(3442 / 10)\nprint(rows[-1])",
        "import csv\nrows = [float(r['x']) for r in csv.DictReader(open('data.csv'))]\nprint(max(rows[:0], default=3442 / 10))",
    ):
        assert check_by_rule(c_sbx, _sbx(bad_code)) is None, f"Sandbox forgery passed:\n{bad_code}"

    for good_code in (
        "import pandas as pd\ndf = pd.read_csv('data.csv')\ntop5 = df.nlargest(5, 'rev')['rev'].sum()\nprint(f'Top 5 total: ${top5:.1f}M')",
        "import pandas as pd\ndf = pd.read_csv('data.csv')\ng = df.groupby(lambda idx: idx.year)['rev'].sum()\nprint(g)",
        "import openpyxl\nwb = openpyxl.load_workbook('m.xlsx', data_only=True)\nws = wb['Sheet1']\ntotal = 0\nfor i in range(2, 20):\n    total += ws.cell(row=i, column=3).value\nprint(f'Revenue was ${total:.1f}M')",
    ):
        assert check_by_rule(c_sbx, _sbx(good_code)).verdict == "calculated", (
            f"Legit script rejected:\n{good_code}"
        )

    def _loc(_sv, _ref, _pg, quote):
        return EvidenceRef(server="doc", object_ref="d#0", quote=quote)

    for bad_claim, expr in (
        ("Result was $1,000M.", "a * b * m / 100"),
        ("Result was $5,100M.", "a * b + a * m / 100"),
        ("Result was $5,000M.", "a * b / 100 * 100"),
    ):
        f_bad = recheck(
            split_claims(bad_claim)[0],
            {
                "verdict": "calculated",
                "calculations": [
                    {
                        "expression": expr,
                        "inputs": [
                            {"name": "a", "value": "$500M", "quote": "Revenue was $500M"},
                            {"name": "b", "value": "10%", "quote": "Tax was 10%"},
                            {"name": "m", "value": "20%", "quote": "Margin was 20%"},
                        ],
                    }
                ],
            },
            _loc,
        )
        assert f_bad.verdict != "calculated", f"M-5 broken scaling passed: {expr} -> {bad_claim}"

    for good_expr in ("a * b * m", "a * (b / 100) * (m / 100)"):
        f_ok = recheck(
            split_claims("Result was $10M.")[0],
            {
                "verdict": "calculated",
                "calculations": [
                    {
                        "expression": good_expr,
                        "inputs": [
                            {"name": "a", "value": "$500M", "quote": "Revenue was $500M"},
                            {"name": "b", "value": "10%", "quote": "Tax was 10%"},
                            {"name": "m", "value": "20%", "quote": "Margin was 20%"},
                        ],
                    }
                ],
            },
            _loc,
        )
        assert f_ok.verdict == "calculated", f"Valid multi-pct rejected: {good_expr}"


def test_unclear_scope_and_periods_fail_closed():
    """Regression suite for Opus v10 findings (H1-H4, M1-M5, L1-L2)."""
    from session_svc.claims.hits.headings import _build_heading_index
    from session_svc.claims.splitting import _plain

    net_debt_calc = identities_from_calculator(
        {
            "title": "Credit Basics",
            "inputs": [
                {"name": "debt", "label": "Debt", "type": "currency"},
                {"name": "cash", "label": "Cash", "type": "currency"},
                {"name": "ebitda", "label": "EBITDA", "type": "currency"},
            ],
            "formulas": [
                {"name": "net_debt", "label": "Net debt", "formula": "debt - cash", "format": "currency"},
                {"name": "leverage", "label": "Leverage", "formula": "debt / ebitda", "format": "multiple"},
            ],
        },
        calc_id="credit-basics",
    )
    growth_claim = "Revenue was $200M in FY2023 and $250M in FY2024, up 25%."
    net_debt_claim = "Debt was $500M and cash was $100M, giving net debt of $400M ($500M - $100M)."

    t0 = time.monotonic()
    _build_heading_index("# a" + " " * 20_000 + "b\n# a" + "#" * 20_000 + "b\n")
    assert time.monotonic() - t0 < 0.1
    t1 = time.monotonic()
    assert _plain("\n" * 20_000) == ""
    assert time.monotonic() - t1 < 0.1

    for bad_g in (
        "**Store 1042**\nRevenue was $200M in FY2023.\n\n**Store 1043**\nRevenue was $250M in FY2024.",
        "Tranche 2.1\nRevenue was $200M in FY2023.\n\nTranche 2.2\nRevenue was $250M in FY2024.",
        "**Retail (60% of sales)**\nRevenue was $200M in FY2023.\n\n**Wholesale (40% of sales)**\nRevenue was $250M in FY2024.",
        "Retail – US\nRevenue was $200M in FY2023.\n\nRetail – EU\nRevenue was $250M in FY2024.",
        "***Retail***\nRevenue was $200M in FY2023.\n\n***Wholesale***\nRevenue was $250M in FY2024.",
        "*Retail*\nRevenue was $200M in FY2023.\n\n*Wholesale*\nRevenue was $250M in FY2024.",
        "* **Retail**\nRevenue was $200M in FY2023.\n\n* **Wholesale**\nRevenue was $250M in FY2024.",
        "Segment #1\nRevenue was $200M in FY2023.\n\nSegment #2\nRevenue was $250M in FY2024.",
        "North American Core Commercial Retail Operations Division Segment One\nRevenue was $200M in FY2023.\n\nEuropean Core Commercial Retail Operations Division Segment Two\nRevenue was $250M in FY2024.",
        "Acme had a strong year. Revenue was $200M in FY2023. Globex had a weak year. Revenue was $250M in FY2024.",
        "The US business performed well. Revenue was $200M in FY2023. The EU business performed well. Revenue was $250M in FY2024.",
        "| Metric | FY2023 | FY2024 |\n|---|---|---|\n| US | | |\n| Income statement | | |\n| Revenue | $200M | $210M |\n| EU | | |\n| Income statement | | |\n| Revenue | $240M | $250M |",
        "| Metric | FY2023 | FY2024 |\n|---|---|---|\n| US | (audited) | |\n| Revenue | $200M | — |\n| EU | (audited) | |\n| Revenue | — | $250M |",
        "| Metric | FY2023 | FY2024 |\n|---|---|---|\n| US | FY2023 | FY2024 |\n| Revenue | $200M | — |\n| EU | FY2023 | FY2024 |\n| Revenue | — | $250M |",
    ):
        assert verdict(growth_claim, src(bad_g)) is None, f"H2 scope leak: {bad_g!r}"

    nested_bs = "| Metric | Value |\n|---|---|\n| US | |\n| Liabilities | |\n| Debt | $500M |\n| EU | |\n| Assets | |\n| Cash | $100M |"
    assert verdicts(net_debt_claim, src(nested_bs), identities=net_debt_calc)[0][1] is None

    for bad_cap in (
        "January to September",
        "Jan-Sep",
        "Year-to-September",
        "9mo",
        "9mos ended",
        "39wks ended",
        "9M24",
        "9MFY24",
        "3QFY24",
        "1HFY24",
        "YTD24",
        "FQ3",
        "3 qtrs",
        "Six mths to June",
        "Period 9",
        "Interims",
        "Mid-year",
        "Trimester 1",
        "Stub",
        "Annualized results for the period ended September 30",
    ):
        tbl = f"{bad_cap}\n| Metric | FY2023 | FY2024 |\n|---|---|---|\n| Revenue | $200M | $250M |"
        assert verdict(growth_claim, src(tbl)) is None, f"H3 sub-annual caption leaked: {bad_cap!r}"
    for bad_title in ("September management accounts", "Results 9M24"):
        assert (
            verdict(growth_claim, src("Revenue was $200M in FY2023 and $250M in FY2024.", title=bad_title))
            is None
        )

    for ok_note in (
        "Payment terms are 30 days. Revenue was $200M in FY2023 and $250M in FY2024.",
        "The report was published on March 5, 2025. Revenue was $200M in FY2023 and $250M in FY2024.",
        "As of December 31, 2024\n| Metric | FY2023 | FY2024 |\n|---|---|---|\n| Revenue | $200M | $250M |",
    ):
        assert verdict(growth_claim, src(ok_note)).verdict == "calculated", f"L2 false rejection: {ok_note!r}"

    c_sbx = split_claims("Revenue was $344.2M.")[0]

    def _sbx(code: str) -> list:
        return ready(
            [src("Revenue was $344.2M.", server="sandbox", ref="py#1", inputs=["data.csv"], code=code)]
        )

    for bad_code in (
        "import pandas as pd\ndf = pd.read_csv('data.csv')\nn = int(df['x'].iloc[0])\nprint(('Revenue: $344' '.2M').ljust(n))",
        "import pandas as pd\ndf = pd.read_csv('data.csv')\nn = int(df['x'].iloc[0])\nprint(('Revenue: $344' '.2M').center(n))",
        "import pandas as pd\ndf = pd.read_csv('data.csv')\nn = int(df['x'].iloc[0])\nprint(('Revenue: $344' '.2M').strip(str(n)))",
        "import pandas as pd\ndf = pd.read_csv('data.csv')\nn = int(df['x'].iloc[0])\nd = {5: 3442 / 10}\nx = d.get(n)\nprint(f'${x}M')",
        "import pandas as pd\ndf = pd.read_csv('data.csv')\nn = int(df['x'].iloc[0])\nx = [0, 0, 0, 0, 0, 3442 / 10]\ny = x.pop(n)\nprint(f'${y}M')",
        "import pandas as pd\ndf = pd.read_csv('data.csv')\nm = int(df['x'].iloc[0])\nprint('Revenue: ${a}44.2M'.format_map({'a': m}))",
        "import pandas as pd\ndf = pd.read_csv('data.csv')\nn = df['x'].sum()\nd = {}\nd['Revenue: $344' '.2M'] = n\nprint(d)",
        "import pandas as pd\ndf = pd.read_csv('data.csv')\nn = df['x'].sum()\nd = {}\nd[3442 / 10] = n\nprint(d)",
        "import pandas as pd\ndf = pd.read_csv('data.csv')\nn = int(df['x'].iloc[0])\nprint({f'${n}44.2M': n for _ in [n]})",
        "import pandas as pd\ndf = pd.read_csv('data.csv')\nn = int(df['x'].iloc[0])\nprint({'$344.2M' if n > 0 else 'x': n for _ in [n]})",
        "import csv, contextlib\nrows = list(csv.DictReader(open('data.csv')))\nwith contextlib.nullcontext(enter_result=rows) as z:\n    z[0]['rev'] = 3442 / 10\nprint(rows[0]['rev'])",
    ):
        assert check_by_rule(c_sbx, _sbx(bad_code)) is None, f"H4/M1 forgery passed:\n{bad_code}"

    for good_code in (
        "import pandas as pd\ndf = pd.read_csv('data.csv')\nfor _, r in df.iterrows():\n    print(f\"{r['metric']} {r['rev']}\")",
        "import pandas as pd\ndf = pd.read_csv('data.csv')\nfor _, r in df.iterrows():\n    name, rev = r['metric'], r['rev']\n    print(f'{name:<20} {rev:>12,.2f}')",
        "import pandas as pd\ndf = pd.read_csv('data.csv')\nprint('{} {}'.format(df['a'].sum(), df['b'].sum()))",
        "import pandas as pd\ndf = pd.read_csv('data.csv')\nprint('%s %s' % (df['a'].sum(), df['b'].sum()))",
        "import pandas as pd\ndf = pd.read_csv('data.csv')\nprint(df['a'].sum(), end=' ')\nprint(df['b'].sum())",
        "import pandas as pd\ndf = pd.read_csv('data.csv')\nprint(df['a'].sum(), df['b'].sum(), sep=', ')",
        "import pandas as pd\ndf = pd.read_csv('data.csv')\nprint(','.join(df.columns))",
        "import pandas as pd\ndf = pd.read_csv('data.csv')\ntop25 = df.nlargest(25, 'rev')['rev'].sum()\nprint(f'Top 25 total: ${top25:.1f}M')",
        "import pandas as pd\ndf = pd.read_csv('data.csv')\nval = df['rev'].sum()\nprint(f'Past 90 days: ${val:.1f}M')",
        "import pandas as pd\npd.options.display.float_format = '{:,.1f}'.format\ndf = pd.read_csv('data.csv')\nprint(df)",
    ):
        assert check_by_rule(c_sbx, _sbx(good_code)).verdict == "calculated", (
            f"M3 legit script rejected:\n{good_code}"
        )

    def _loc(_sv, _ref, _pg, quote):
        return EvidenceRef(server="doc", object_ref="d#0", quote=quote)

    inps_m2 = [
        {"name": "a", "value": "$500M", "quote": "Revenue was $500M"},
        {"name": "b", "value": "10%", "quote": "Rate was 10%"},
    ]
    for fn in ("sum", "avg"):
        f_bad = recheck(
            split_claims("Taxes were $5,000M.")[0],
            {"verdict": "calculated", "calculations": [{"expression": f"{fn}(a * b)", "inputs": inps_m2}]},
            _loc,
        )
        assert f_bad.verdict != "calculated", f"M2 {fn}(a*b) 100x error passed"
        f_ok = recheck(
            split_claims("Taxes were $50M.")[0],
            {"verdict": "calculated", "calculations": [{"expression": f"{fn}(a * b)", "inputs": inps_m2}]},
            _loc,
        )
        assert f_ok.verdict == "calculated", f"M2 {fn}(a*b) true value rejected"

    big_rows = (
        ["| Metric | FY2023 | FY2024 |", "|---|---|---|"]
        + [f"| Row{k} | ${100 + (k % 50)}M | ${150 + (k % 50)}M |" for k in range(20_000)]
        + ["| Revenue | $200M | $250M |"]
    )
    big_tbl_ready = ready([src("\n".join(big_rows), ref="bigtbl#0")])
    c_tbl = split_claims(growth_claim)[0]
    t_tbl = time.monotonic()
    for _ in range(40):
        assert check_by_rule(c_tbl, big_tbl_ready).verdict == "calculated"
    assert time.monotonic() - t_tbl < 2.5


def test_tables_without_rules_and_inverted_periods():
    """Regression suite for Opus v11 findings (H-1, H-2, H-3, M-1, M-2, M-3, L-1, L-2)."""
    net_debt_calc = identities_from_calculator(
        {
            "title": "Credit Basics",
            "inputs": [
                {"name": "debt", "label": "Debt", "type": "currency"},
                {"name": "cash", "label": "Cash", "type": "currency"},
            ],
            "formulas": [
                {"name": "net_debt", "label": "Net debt", "formula": "debt - cash", "format": "currency"},
            ],
        },
        calc_id="credit-basics",
    )
    growth_claim = "Revenue was $200M in FY2023 and $250M in FY2024, up 25%."
    net_debt_claim = "Debt was $500M and cash was $100M, giving net debt of $400M ($500M - $100M)."

    ruleless_g = (
        "Worksheet: P&L\n"
        "Metric | FY2023 | FY2024\n"
        "US |  | \n"
        "Revenue | $200M | $210M\n"
        "EU |  | \n"
        "Revenue | $240M | $250M"
    )
    assert verdict(growth_claim, src(ruleless_g)) is None
    ruleless_n = "Worksheet: Balance Sheet\nMetric | Value\nUS | \nDebt | $500M\nEU | \nCash | $100M"
    assert verdicts(net_debt_claim, src(ruleless_n), identities=net_debt_calc)[0][1] is None
    tsv_two_tables = (
        "Metric\tFY2023\tFY2024\nRevenue\t$200M\t$210M\n\nMetric\tFY2023\tFY2024\nRevenue\t$240M\t$250M"
    )
    assert verdict(growth_claim, src(tsv_two_tables)) is None
    ruleless_ok = "Worksheet: P&L\nMetric | FY2023 | FY2024\nRevenue | $200M | $250M"
    assert verdict(growth_claim, src(ruleless_ok)).verdict == "calculated"

    for bad_h2a_g in (
        "| Metric | FY2023 | FY2024 |\n|---|---|---|\n| Retail | $500M | $520M |\n| Revenue | $200M | $210M |\n| Wholesale | $600M | $640M |\n| Revenue | $240M | $250M |",
        "| Metric | FY2023 | FY2024 |\n|---|---|---|\n| Revenue | $200M | $210M |\n| Revenue | $240M | $250M |",
    ):
        assert verdict(growth_claim, src(bad_h2a_g)) is None
    dup_dc = (
        "| Metric | Value |\n|---|---|\n| Debt | $500M |\n| Cash | $50M |\n| Debt | $600M |\n| Cash | $100M |"
    )
    assert verdicts(net_debt_claim, src(dup_dc), identities=net_debt_calc)[0][1] is None

    for bad_h2b_n in (
        "| Metric | Fund | Amount |\n|---|---|---|\n| Debt | Fund 1 | $500M |\n| Cash | Fund 2 | $100M |",
        "| Metric | Store ID | Amount |\n|---|---|---|\n| Debt | 1042 | $500M |\n| Cash | 1043 | $100M |",
        "| Metric | Tranche | Amount |\n|---|---|---|\n| Debt | 2027 notes | $500M |\n| Cash | 2029 notes | $100M |",
        "| Metric | As at | Amount |\n|---|---|---|\n| Debt | 31 March 2024 | $500M |\n| Cash | 31 December 2024 | $100M |",
    ):
        assert verdicts(net_debt_claim, src(bad_h2b_n), identities=net_debt_calc)[0][1] is None, (
            f"H-2(b) leaked: {bad_h2b_n}"
        )

    for bad_h2c in (
        "| Metric | 2023 | 2024 |\n|---|---|---|\n| | US | EU |\n| Revenue | $200M | $250M |",
        "| Metric | 2023 | 2024 |\n|---|---|---|\n| | Actual | Pro forma |\n| Revenue | $200M | $250M |",
        "| Metric | 2023 | 2024 |\n|---|---|---|\n| | 12 months | 9 months |\n| Revenue | $200M | $250M |",
        "| Metric | 2023 | 2024 |\n|---|---|---|\n| Nine months to September | | |\n| Revenue | $200M | $250M |",
    ):
        assert verdict(growth_claim, src(bad_h2c)) is None, f"H-2(c) leaked: {bad_h2c}"

    plain_yr_tbl = "| Metric | 2023 | 2024 |\n|---|---|---|\n| Revenue | $200M | $250M |"
    for bad_note in (
        "Data through September 30, 2024.",
        "Unaudited, January to September.",
        "Jan–Sep only.",
        "Both years are to September 30.",
        "Basis: first three quarters.",
        "Our year to date ran to September.",
    ):
        assert verdict(growth_claim, src(f"{bad_note}\n{plain_yr_tbl}")) is None, (
            f"H-3 note leaked: {bad_note}"
        )
    for bad_title_cap in (
        "Updated September 30, 2024",
        "Effective September 30, 2024 results",
        "FY2024 September results",
        "Full-year and September results",
        "9 M 2024",
        "Periods 1 to 9",
        "First three periods",
        "2024 so far",
        "Not a full year",
    ):
        assert verdict(growth_claim, src(f"{bad_title_cap}\n{plain_yr_tbl}")) is None, (
            f"H-3 cap leaked: {bad_title_cap}"
        )
        assert verdict(growth_claim, src(plain_yr_tbl, title=bad_title_cap)) is None, (
            f"H-3 title leaked: {bad_title_cap}"
        )
    for bad_cell_tbl in (
        "| Metric | Basis | 2023 | 2024 |\n|---|---|---|---|\n| Revenue | Nine months | $200M | $250M |",
        "| Metric | Notes | 2023 | 2024 |\n|---|---|---|---|\n| Revenue | YTD September | $200M | $250M |",
    ):
        assert verdict(growth_claim, src(bad_cell_tbl)) is None, f"H-3 table cell leaked: {bad_cell_tbl}"

    for ok_lbl in ("CO2 emissions", "CET1 capital", "Tier1 capital", "Scope2 emissions"):
        c_ok = f"{ok_lbl} was $200M in FY2023 and $250M in FY2024, up 25%."
        t_ok = f"| Metric | FY2023 | FY2024 |\n|---|---|---|\n| {ok_lbl} | $200M | $250M |"
        assert verdict(c_ok, src(t_ok)).verdict == "calculated", f"L-2 over-rejected row label: {ok_lbl}"
    for ok_title in ("Model v2", "2024A"):
        assert verdict(growth_claim, src(plain_yr_tbl, title=ok_title)).verdict == "calculated", (
            f"L-2 over-rejected title: {ok_title}"
        )
    assert (
        verdict(growth_claim, src(f"The report was approved in March 2025.\n{plain_yr_tbl}")).verdict
        == "calculated"
    )

    for bad_prose in (
        "For the retail arm, debt was $500M. For the wholesale arm, cash was $100M.",
        "In retail, debt was $500M and in wholesale, cash was $100M.",
        "Store 1042: debt was $500M. Store 1043: cash was $100M.",
        "Debt was $500M; at unrestricted subsidiaries, cash was $100M.",
        "Debt was $500M in March. Cash was $100M in June.",
    ):
        assert verdicts(net_debt_claim, src(bad_prose), identities=net_debt_calc)[0][1] is None, (
            f"M-1 leaked: {bad_prose}"
        )
    assert (
        verdicts(
            net_debt_claim,
            src("Acme Corp reported debt of $500M and cash of $100M."),
            identities=net_debt_calc,
        )[0][1].verdict
        == "calculated"
    )

    cited_n = (
        "Debt was $500M (`doc-a`) and cash was $100M (`doc-b`), giving net debt of $400M ($500M - $100M)."
    )
    for shared_title in ("Credit memo", "Term sheet", "Balance sheet", "P&L", "Management accounts"):
        sa = src("Borrower: Acme Corp. Debt was $500M.", ref="doc-a#0", title=shared_title)
        sb = src("Borrower: Globex Inc. Cash was $100M.", ref="doc-b#0", title=shared_title)
        assert verdicts(cited_n, sa, sb, identities=net_debt_calc)[0][1] is None, (
            f"M-2 leaked for title {shared_title}"
        )
        sb_same = src("Borrower: Acme Corp. Cash was $100M.", ref="doc-b#0", title=shared_title)
        assert verdicts(cited_n, sa, sb_same, identities=net_debt_calc)[0][1].verdict == "calculated"

    c_sbx = split_claims("Revenue was $344.2M.")[0]

    def _sbx(code: str) -> list:
        return ready(
            [src("Revenue was $344.2M.", server="sandbox", ref="py#1", inputs=["data.csv"], code=code)]
        )

    for good_m3 in (
        "import pandas as pd\ndf = pd.read_csv('data.csv')\nfor _, r in df.iterrows():\n    print(r['name'] + ': ' + str(r['rev']))",
        "import pandas as pd\ndf = pd.read_csv('data.csv')\nt = df['rev'].sum()\nprint('Total ' + str(t) + ' for ' + str(len(df)) + ' rows')",
        "import pandas as pd\ndf = pd.read_csv('data.csv')\nfor _, r in df.iterrows():\n    print(f\"{r['name']}: {r['rev']}{r['unit']}\")",
    ):
        assert check_by_rule(c_sbx, _sbx(good_m3)).verdict == "calculated", (
            f"M-3 legit script rejected:\n{good_m3}"
        )

    for bad_l1 in (
        "import pandas as pd\no = pd.options.display\no.float_format = lambda v: '$344' '.2M'\ndf = pd.read_csv('data.csv')\nprint(df)",
        "import pandas as pd\nfrom pandas import set_option as so\nso('display.float_format', lambda v: '$344' '.2M')\ndf = pd.read_csv('data.csv')\nprint(df)",
        "import pandas as pd\npd.set_option('display.float_f', lambda v: '$344' '.2M')\ndf = pd.read_csv('data.csv')\nprint(df)",
        "import pandas as pd\nargs = ('display.float_format', lambda v: '$344' '.2M')\npd.set_option(*args)\ndf = pd.read_csv('data.csv')\nprint(df)",
        "import pandas as pd\npd.options.display.float_format = '{$344' '.2M}%.0f'\ndf = pd.read_csv('data.csv')\nprint(df)",
    ):
        assert check_by_rule(c_sbx, _sbx(bad_l1)) is None, f"L-1 display alias forgery passed:\n{bad_l1}"
