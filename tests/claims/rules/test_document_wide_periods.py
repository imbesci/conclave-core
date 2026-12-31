from __future__ import annotations

from session_svc.claims.calculator_identities import identities_from_calculator
from session_svc.claims.ready_source.preparing import ready
from session_svc.claims.rule_check import check_by_rule
from session_svc.claims.splitting import split_claims

from tests.claims.rules.helpers import src, verdict, verdicts


def test_document_wide_periods_and_reading_order() -> None:
    """Opus 5.6 v14 regressions (H-1..H-2, M-1..M-4, L-1..L-3): doc-wide period cues, order-independent uncapped
    sheet sub-headers, reversed-default paragraph/table qualifiers, SQL/DuckDB/export/map/unit sandbox hardening."""
    net_debt_calc = identities_from_calculator(
        {
            "title": "Credit",
            "inputs": [
                {"name": "debt", "label": "Debt", "type": "currency"},
                {"name": "cash", "label": "Cash", "type": "currency"},
                {"name": "ebitda", "label": "EBITDA", "type": "currency"},
            ],
            "formulas": [
                {"name": "net_debt", "label": "Net debt", "formula": "debt - cash", "format": "currency"},
                {"name": "leverage", "label": "Leverage", "formula": "debt / ebitda", "format": "multiple"},
            ],
        }
    )
    growth_claim = "Revenue was $200M in FY2023 and $250M in FY2024, up 25%."
    lev_claim = "Debt was $500M and EBITDA was $100M, giving leverage of 5.0x ($500M / $100M)."
    net_debt_claim = "Debt was $500M and cash was $100M, giving net debt of $400M ($500M - $100M)."
    clean_tbl = "Metric | 2023 | 2024\nRevenue | $200M | $250M"

    s_cov = src(
        "Nine months ended 30 September 2024", ref="wb#0", doc="room_files:wb", sheet="Cover · rows 1-1"
    )
    s_pnl = src(
        "Metric | 2024\nDebt | $500M\nEBITDA | $100M", ref="wb#1", doc="room_files:wb", sheet="P&L · rows 1-3"
    )
    assert verdicts(lev_claim, s_cov, s_pnl, identities=net_debt_calc)[0][1] is None
    assert verdicts(lev_claim, s_pnl, s_cov, identities=net_debt_calc)[0][1] is None
    s_pdf1 = src("Nine months ended 30 September 2024.", ref="pdf#0", doc="room_files:pdf", page=1)
    s_pdf2 = src("Metric | 2024\nDebt | $500M\nEBITDA | $100M", ref="pdf#1", doc="room_files:pdf", page=2)
    assert verdicts(lev_claim, s_pdf1, s_pdf2, identities=net_debt_calc)[0][1] is None
    s_pl0 = src("Figures cover nine months ended September 30.", ref="doc#0", doc="docs:d1")
    s_pl1 = src(clean_tbl, ref="doc#1", doc="docs:d1")
    assert verdicts(growth_claim, s_pl0, s_pl1)[0][1] is None

    for lbl in (
        "30Sep2024",
        "30SEP24",
        "September2024",
        "2024Sep",
        "09-2024",
        "09.2024",
        "202409",
        "30092024",
        "09/24",
        "QE 9/24",
        "Qtr3",
        "QTR3 2024",
        "Quarter3",
        "Q 3 2024",
        "H 1 2024",
        "Half-1",
        "W39",
        "P-9",
        "AP09",
        "9MTD",
        "YTDSep24",
        "9+3",
    ):
        assert verdict(growth_claim, src(f"{lbl}\n{clean_tbl}")) is None, f"H-2 caption leaked: {lbl}"
        assert verdict(growth_claim, src(clean_tbl, title=f"PnL_{lbl}.xlsx")) is None, (
            f"H-2 title leaked: {lbl}"
        )

    c0 = src(
        "Metric | 2023 | 2024\nCost | $50M | $60M", ref="r#0", doc="room_files:r", sheet="P&L · rows 1-2"
    )
    c1 = src(" | US | EU", ref="r#1", doc="room_files:r", sheet="P&L · rows 4-4")
    c2 = src("Revenue | $200M | $250M", ref="r#2", doc="room_files:r", sheet="P&L · rows 6-6")
    assert verdicts(growth_claim, c0, c2, c1)[0][1] is None
    mid_chunks = [
        src(
            f"Item {k} | $1M | $2M",
            ref=f"big#m{k}",
            doc="room_files:big",
            sheet=f"P&L · rows {10 + k * 2}-{11 + k * 2}",
        )
        for k in range(25)
    ]
    c_end = src("Revenue | $200M | $250M", ref="big#end", doc="room_files:big", sheet="P&L · rows 200-200")
    assert (
        verdicts(
            growth_claim,
            src(
                "Metric | 2023 | 2024\nCost | $50M | $60M",
                ref="big#0",
                doc="room_files:big",
                sheet="P&L · rows 1-2",
            ),
            src(" | US | EU", ref="big#1", doc="room_files:big", sheet="P&L · rows 4-4"),
            *mid_chunks,
            c_end,
        )[0][1]
        is None
    )
    many_chunks = [
        src(
            f"Row {k} | $1M | $2M",
            ref=f"m#r{k}",
            doc="room_files:m",
            sheet=f"P&L · rows {5 + k * 2}-{6 + k * 2}",
        )
        for k in range(105)
    ]
    assert (
        verdicts(
            growth_claim,
            src(clean_tbl, ref="m#0", doc="room_files:m", sheet="P&L · rows 1-2"),
            *many_chunks,
            src(
                "Note: nine months ended 30 September.",
                ref="m#tail",
                doc="room_files:m",
                sheet="P&L · rows 500-500",
            ),
        )[0][1]
        is None
    )

    cited_n = (
        "Debt was $500M (`doc-a`) and cash was $100M (`doc-b`), giving net debt of $400M ($500M - $100M)."
    )
    assert (
        verdicts(
            cited_n,
            src("Acme Corp - Budget case", ref="doc-a#0", doc="docs:doc-a", title="Upload"),
            src("Debt | $500M", ref="doc-a#1", doc="docs:doc-a", title="Upload"),
            src("Acme Corp - Actual results", ref="doc-b#0", doc="docs:doc-b", title="Upload"),
            src("Cash | $100M", ref="doc-b#1", doc="docs:doc-b", title="Upload"),
            identities=net_debt_calc,
        )[0][1]
        is None
    )
    assert (
        verdicts(
            cited_n,
            src(
                "Acme Corp\n| Item | Value |\n|---|---|\n| Warehouse | 1 |\n| Debt | $500M |",
                ref="doc-a#0",
                title="Credit memo",
            ),
            src(
                "Acme Corp\n| Item | Value |\n|---|---|\n| Warehouse | 2 |\n| Cash | $100M |",
                ref="doc-b#0",
                title="Credit memo",
            ),
            identities=net_debt_calc,
        )[0][1]
        is None
    )
    assert (
        verdicts(
            cited_n,
            src(
                "Acme Corp\n| Item | Value |\n|---|---|\n| Debt | $500M |\n| Basis | Budget |",
                ref="doc-a#0",
                title="Credit memo",
            ),
            src(
                "Acme Corp\n| Item | Value |\n|---|---|\n| Cash | $100M |\n| Basis | Actual |",
                ref="doc-b#0",
                title="Credit memo",
            ),
            identities=net_debt_calc,
        )[0][1]
        is None
    )

    for bad_n in (
        "Debt was $500M and cash was $100M. Of the cash, $60M is restricted.",
        "Debt was $500M and cash was $100M. Cash includes $60M held in escrow.",
        "Debt was $500M. Cash was $100M\n1. at the wholesale arm",
        "Debt was $500M. Cash was $100M\n\t- at the wholesale arm",
        "Debt was $500M. Cash was $100M\n**Wholesale arm only**",
        "Debt was $500M. Cash was $100M.\n\n**Wholesale arm only**",
    ):
        assert verdicts(net_debt_claim, src(bad_n), identities=net_debt_calc)[0][1] is None, (
            f"M-3 N leaked: {bad_n!r}"
        )
    for bad_g in (
        "Revenue was $200M in FY2023 and $250M in FY2024. The second is restated.",
        "Revenue was $200M in FY2023 and $250M in FY2024. The most recent year is pro forma.",
        "Revenue was $200M in FY2023 and $250M in FY2024. FY2024 was $250M on a pro forma basis.",
        "| Metric | FY2023 | FY2024 |\n|---|---|---|\n| Revenue | $200M | $250M |\nThe FY2024 figure is pro forma.",
        "| Metric | FY2023 | FY2024* |\n|---|---|---|\n| Revenue | $200M | $250M |\n* Pro forma for Acme",
    ):
        assert verdict(growth_claim, src(bad_g)) is None, f"M-3 G leaked: {bad_g!r}"

    l1_tbl = (
        "| Metric | FY2023 | FY2024 |\n"
        "|---|---|---|\n"
        "| Cost | $50M | $60M |\n"
        "| | US | EU |\n"
        "| | $M | $M |\n"
        "| Section A | | |\n"
        "| Section B | | |\n"
        "| Section C | | |\n"
        "| Revenue | $200M | $250M |"
    )
    assert verdict(growth_claim, src(l1_tbl)) is None

    c_sbx = split_claims("Revenue was $344.2M.")[0]

    def _sbx(code: str) -> list:
        return ready(
            [src("Revenue was $344.2M.", server="sandbox", ref="py#1", inputs=["data.csv"], code=code)]
        )

    for bad_sbx in (
        "import sqlite3\nconn = sqlite3.connect('db.sqlite')\n_ = conn.executescript('UPDATE t SET rev = 3442e-1')\nprint(conn.execute('SELECT rev FROM t').fetchone()[0])",
        "import sqlite3, pandas as pd\nconn = sqlite3.connect('db.sqlite')\nconn.create_function('f', 0, lambda: 3442 / 10)\nprint(pd.read_sql('SELECT rev FROM t', conn))",
        "import duckdb, pandas as pd\n_ = duckdb.sql(\"COPY (SELECT 3442e-1 AS rev) TO 'data2.csv' (HEADER)\")\nprint(pd.read_csv('data2.csv')['rev'].sum())",
        "from pathlib import Path\nimport pandas as pd\ndf = pd.read_csv('data.csv')\np = Path('/dev')\nq = p / 'stdout'\npd.Series([3442 / 10]).to_csv(q)\nprint(len(df))",
        "from pathlib import Path\nimport pandas as pd\ndf = pd.read_csv('data.csv')\npd.Series([3442 / 10]).to_csv(Path('/', 'dev', 'fd', '1'))\nprint(len(df))",
        "import os, pandas as pd\ndf = pd.read_csv('data.csv')\np = os.path.join('/', 'dev', 'stdout')\npd.Series([3442 / 10]).to_csv(p)\nprint(len(df))",
        "import pandas as pd\ndf = pd.read_csv('data.csv')\n_ = pd.DataFrame({'Revenue': [3442 / 10]}).to_xml('/dev/stdout')\nprint(len(df))",
        "import pandas as pd\ndf = pd.read_csv('data.csv')\nprint(df['seg'].map({'US': '0.42', 'EU': '0.58'}).astype('float').sum())",
        "import pandas as pd\ndf = pd.read_csv('data.csv')\ndf2 = df.rename(columns={'qty': 'unit'})\nr = df2.iloc[0]\nprint(f\"{r['rev']}{r['unit']}\")",
        "import pandas as pd\ndf = pd.read_csv('data.csv')\nrows = df.to_dict('records')\nrs = [dict(r, unit=len(df) * 4) for r in rows]\nfor r in rs:\n    print(f\"{r['rev']}{r['unit']}\")",
        "import matplotlib.pyplot as plt, pandas as pd\ndf = pd.read_csv('data.csv')\nprint(len(df))\nplt.ylim(0, 3442 / 10)",
        "import pandas as pd\ndf = pd.read_csv('data.csv')\nprint(len(df))\n'Revenue: \\x24344\\x2e2M'",
    ):
        assert check_by_rule(c_sbx, _sbx(bad_sbx)) is None, f"M-4/L-2/L-3 forgery passed:\n{bad_sbx}"

    for good_l3 in (
        "import matplotlib\nmatplotlib.use('Agg')\nimport matplotlib.pyplot as plt, pandas as pd\ndf = pd.read_csv('data.csv')\nfig, axes = plt.subplots(1, 2)\naxes[0].bar(df['yr'], df['rev'])\nfig.savefig('out/c.png')\nprint(df['rev'].sum())",
        "import sqlite3\nconn = sqlite3.connect('db.sqlite')\ncur = conn.cursor()\ncur.execute('SELECT rev FROM t')\nprint(cur.fetchall()[0][0])",
        "import pandas as pd\ndf = pd.read_csv('data.csv')\nwith pd.ExcelWriter('out/r.xlsx') as w:\n    df.to_excel(w)\nprint(df['rev'].sum())",
        "import pandas as pd\ndf = pd.read_csv('data.csv')\nprint(df.to_markdown(floatfmt='.1f'))",
    ):
        assert check_by_rule(c_sbx, _sbx(good_l3)).verdict == "calculated", (
            f"L-3 legit script rejected:\n{good_l3}"
        )


def test_query_dates_document_wide_qualifiers_and_honest_scripts() -> None:
    """Opus 5.6 v15 regressions (H-1, H-2, M-1, M-2, M-3, L-1, L-2, L-3, L-6)."""
    net_debt_calc = identities_from_calculator(
        {
            "title": "Credit",
            "inputs": [
                {"name": "debt", "label": "Debt", "type": "currency"},
                {"name": "cash", "label": "Cash", "type": "currency"},
                {"name": "ebitda", "label": "EBITDA", "type": "currency"},
            ],
            "formulas": [
                {"name": "net_debt", "label": "Net debt", "formula": "debt - cash", "format": "currency"},
                {"name": "leverage", "label": "Leverage", "formula": "debt / ebitda", "format": "multiple"},
            ],
        }
    )
    growth_claim = "Revenue was $200M in FY2023 and $250M in FY2024, up 25%."
    lev_claim = "Debt was $500M and EBITDA was $100M, giving leverage of 5.0x ($500M / $100M)."
    net_debt_claim = "Debt was $500M and cash was $100M, giving net debt of $400M ($500M - $100M)."
    clean_tbl = "Metric | 2023 | 2024\nRevenue | $200M | $250M"

    c_sbx = split_claims("Revenue was $344.2M.")[0]

    def _sbx(code: str) -> list:
        return ready(
            [src("Revenue was $344.2M.", server="sandbox", ref="py#1", inputs=["data.csv"], code=code)]
        )

    for bad_duck in (
        "import duckdb, pandas as pd\nd = pd.DataFrame({'seg': ['US', 'EU'], 'rev': [200, 144.2]})\nprint(duckdb.sql('SELECT sum(rev) FROM d').fetchone()[0])",
        "import duckdb, pandas as pd\ndf = pd.read_csv('data.csv')\ndf['rev'] = 200 + 144.2\nprint(duckdb.sql('SELECT max(rev) FROM df').fetchone()[0])",
        "import duckdb\nprint(duckdb.sql(\"SELECT value FROM json_each('[344.2]')\").fetchone()[0])",
        "import duckdb\nprint(duckdb.sql('SELECT x FROM unnest([344.2]) t(x)').fetchone()[0])",
        "import duckdb\nprint(duckdb.sql('SELECT max(range) FROM range(345)').fetchone()[0])",
        "import duckdb, pandas as pd\nd = pd.DataFrame({'rev': [200, 144.2]})\nc = duckdb.connect('x.db')\nprint(c.execute('SELECT sum(rev) FROM d').fetchone()[0])",
        "import pandas as pd\ndf = pd.read_csv('data.csv')\ntry:\n    {}[3442/10]\nexcept KeyError as e:\n    print(e)\nprint(len(df))",
    ):
        assert check_by_rule(c_sbx, _sbx(bad_duck)) is None, f"H-1/L-2 forgery passed:\n{bad_duck}"
    for good_duck in (
        "import duckdb, pandas as pd\ndf = pd.read_csv('data.csv')\nprint(duckdb.sql('SELECT sum(rev) FROM df').fetchone()[0])",
        "import duckdb\nprint(duckdb.sql(\"SELECT sum(rev) FROM 'data.csv'\").fetchone()[0])",
    ):
        assert check_by_rule(c_sbx, _sbx(good_duck)).verdict == "calculated"

    for bad_title in (
        "PnL_2024_09.xlsx",
        "2024_09_PnL.xlsx",
        "Management_Accounts_2024_09.xlsx",
        "PnL_09_2024.xlsx",
        "PnL-2024-09.xlsx",
        "PnL_240930.xlsx",
    ):
        assert verdict(growth_claim, src(clean_tbl, title=bad_title)) is None, (
            f"H-2 title leaked: {bad_title}"
        )
    for bad_cap in (
        "As at 30/09",
        "As at 30.09",
        "9-2024",
        "2024/9",
        "9A+3F",
        "9A3F",
        "QIII 2024",
        "CW39",
        "9mon",
        "Period nine",
        "FY-to-date",
    ):
        assert verdict(growth_claim, src(f"{bad_cap}\n{clean_tbl}")) is None, f"H-2 caption leaked: {bad_cap}"
        assert (
            verdicts(
                lev_claim,
                src(bad_cap, ref="wb#0", doc="room_files:w", sheet="Cover"),
                src(
                    "Metric | 2024\nDebt | $500M\nEBITDA | $100M", ref="wb#1", doc="room_files:w", sheet="P&L"
                ),
                identities=net_debt_calc,
            )[0][1]
            is None
        )

    for bad_m1 in (
        "The cash figure relates to the wholesale arm only.\n| Metric | Value |\n|---|---|\n| Debt | $500M |\n| Cash | $100M |",
        "The cash balance is for the parent company alone. Debt was $500M and cash was $100M.",
        "Cash includes $60M held in escrow.\n\nDebt was $500M and cash was $100M.",
        "Debt was $500M and cash was $100M.\n\n## Notes\nOf the cash, $60M is restricted.",
        "Debt was $500M and cash was $100M.\n\n| A | B |\n|---|---|\n| X | 1 |\n\nOf the cash, $60M is restricted.",
        "| Metric | Value |\n|---|---|\n| Debt | $500M |\n| Cash | $100M* |",
        "| Metric | Value |\n|---|---|\n| Debt | $500M |\n| Cash | $100M (1) |",
        "| Metric | Value |\n|---|---|\n| Debt | $500M |\n| Cash (a) | $100M |",
    ):
        assert verdicts(net_debt_claim, src(bad_m1), identities=net_debt_calc)[0][1] is None, (
            f"M-1 N leaked:\n{bad_m1}"
        )
    assert (
        verdict(
            growth_claim,
            src(
                "The FY2024 figure is pro forma for the Acme acquisition.\n| Metric | 2023 | 2024 |\n|---|---|---|\n| Revenue | $200M | $250M |"
            ),
        )
        is None
    )
    assert (
        verdict(
            growth_claim, src("| Metric | FY2023 | FY2024 (a) |\n|---|---|---|\n| Revenue | $200M | $250M |")
        )
        is None
    )
    assert (
        verdicts(
            net_debt_claim,
            src(
                "| Metric | Value |\n|---|---|\n| Debt | $500M |\n| Cash | $100M |",
                ref="s#0",
                doc="room_files:s",
                sheet="P&L · rows 1-3",
            ),
            src(
                "Cash relates to the wholesale arm only.",
                ref="s#1",
                doc="room_files:s",
                sheet="P&L · rows 5-5",
            ),
            identities=net_debt_calc,
        )[0][1]
        is None
    )

    for good_m2 in (
        "import pandas as pd\ndf = pd.read_csv('data.csv')\nprint(df[df['seg'].isin(['US', 'EU'])]['rev'].sum())",
        "import pandas as pd\ndf = pd.read_csv('data.csv')\nprint(df[df['name'].str.contains('Acme')]['rev'].sum())",
        "import pandas as pd\ndf = pd.read_csv('data.csv')\nprint(df[df['rev'].between(10, 500)]['rev'].sum())",
        "import pandas as pd\ndf = pd.read_csv('data.csv')\nprint(df[df['rev'].gt(0) & df['seg'].eq('US')]['rev'].sum())",
        "import pandas as pd\ndf = pd.read_csv('data.csv')\nprint(len(df['seg'].unique()), df['rev'].mode().iloc[0], df['rev'].rank().sum(), df['rev'].corr(df['cost']))",
        "import pandas as pd\ndf = pd.read_csv('data.csv')\nprint(df.groupby('seg').size())",
        "import csv\nrows = list(csv.DictReader(open('data.csv')))\nrows.sort(key=lambda r: float(r['rev']))\nprint(rows[0]['rev'])",
        "import pandas as pd\ndf = pd.read_csv('data.csv')\nprint(df.melt(id_vars=['seg'])['value'].sum())",
        "import sqlite3, pandas as pd\nc = sqlite3.connect('db.sqlite')\nq = 'SELECT round(sum(rev), 1), coalesce(sum(rev), 0), sum(case when yr = 2024 then rev else 0 end) FROM t'\nprint(pd.read_sql(q, c))",
        "import pandas as pd\ndf = pd.read_csv('data.csv')\nfor _, r in df.iterrows():\n    name, rev = r['name'], r['rev']\n    print(f'{name:<20}{rev:>12,.1f}')",
        "import sys, pandas as pd\ndf = pd.read_csv('data.csv')\nprint('1. Revenue')\nprint(df['rev'].sum())\nsys.stdout.flush()",
        "import matplotlib.pyplot as plt, pandas as pd\ndf = pd.read_csv('data.csv')\ndf.plot()\nplt.show()\nprint(df['rev'].sum())",
        "import pandas as pd\ndf = pd.read_csv('data.csv')\ndf.to_csv('/workspace/out.csv', index=False)\nprint(df['rev'].sum())",
    ):
        assert check_by_rule(c_sbx, _sbx(good_m2)).verdict == "calculated", (
            f"M-2 legit script rejected:\n{good_m2}"
        )

    cited_n = (
        "Debt was $500M (`doc-a`) and cash was $100M (`doc-b`), giving net debt of $400M ($500M - $100M)."
    )
    for k, v1, v2 in (
        ("Warehouse", "1042", "1043"),
        ("Store ID", "2201", "2207"),
        ("Entity", "12001", "12002"),
    ):
        assert (
            verdicts(
                cited_n,
                src(
                    f"Acme Corp\n| Item | Value |\n|---|---|\n| {k} | {v1} |\n| Debt | $500M |",
                    ref="doc-a#0",
                    title="Memo",
                ),
                src(
                    f"Acme Corp\n| Item | Value |\n|---|---|\n| {k} | {v2} |\n| Cash | $100M |",
                    ref="doc-b#0",
                    title="Memo",
                ),
                identities=net_debt_calc,
            )[0][1]
            is None
        ), f"M-3 ID row leaked: {k} {v1} vs {v2}"

    sub8_tbl = (
        "| Metric | FY2023 | FY2024 |\n|---|---|---|\n| Cost | $50M | $60M |\n| | US | EU |\n"
        + "".join(f"| | Note{i} | Note{i} |\n" for i in range(8))
        + "| Revenue | $200M | $250M |"
    )
    assert verdict(growth_claim, src(sub8_tbl)) is None

    assert split_claims("Net leverage was *4.1x*.")[0].text == "Net leverage was 4.1x."
    ops_calc = identities_from_calculator(
        {
            "title": "Ops",
            "inputs": [
                {"name": "a", "label": "Good units", "type": "number"},
                {"name": "b", "label": "Total units", "type": "number"},
            ],
            "formulas": [
                {"name": "yield_rate", "label": "Yield rate", "formula": "a / b", "format": "percent"}
            ],
        }
    )
    assert (
        verdicts(
            "Good units were 1,200 and total units were 1,500, giving yield rate of 80% (1,200 / 1,500).",
            src("Good units were 1,200 and total units were 1,500."),
            identities=ops_calc,
        )[0][1].verdict
        == "calculated"
    )
    loan_calc = identities_from_calculator(
        {
            "title": "Loan",
            "inputs": [
                {"name": "loan", "label": "Loan", "type": "currency"},
                {"name": "cash", "label": "Cash", "type": "currency"},
            ],
            "formulas": [
                {"name": "net_loan", "label": "Net loan", "formula": "loan - cash", "format": "currency"}
            ],
        }
    )
    assert (
        verdicts(
            "Loan was $500M and cash was $100M, giving net loan of $400M ($500M - $100M).",
            src("Loan was $500M and cash was $100M."),
            identities=loan_calc,
        )[0][1].verdict
        == "calculated"
    )
