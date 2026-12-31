from __future__ import annotations

from session_svc.claims.calculator_identities import identities_from_calculator
from session_svc.claims.ready_source.preparing import ready
from session_svc.claims.rule_check import check_by_rule
from session_svc.claims.splitting import split_claims

from tests.claims.rules.helpers import src, verdict, verdicts


def test_whole_passage_periods_and_continued_sheets():
    """Regression suite for Opus v12 findings (H-1, H-2, M-1, M-2, M-3, M-4, M-5, L-1, L-3, L-4)."""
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
    tbl = "| Metric | 2023 | 2024 |\n|---|---|---|\n| Revenue | $200M | $250M |"

    for bad_h1 in (
        f"Figures in $000s for the nine months to 30 September.\n{tbl}",
        f"Nine-month figures; margin was 45%.\n{tbl}",
        "Revenue was $200M in 2023 and $250M in 2024, both for the nine months to September, with a margin of 45%.",
        "All figures are for the nine months to September 30.\n| Metric | 2023 | 2024 |\n|---|---|\n"
        + "\n".join(f"| Row {i} | ${i + 1}M | ${i + 2}M |" for i in range(90))
        + "\n| Revenue | $200M | $250M |",
    ):
        assert verdict(growth_claim, src(bad_h1)) is None, f"H-1 leaked: {bad_h1[:80]!r}"

    for bad_lbl in (
        "FYTD",
        "CYTD",
        "FYTD24",
        "L9M",
        "L6M",
        "T9M",
        "PTD",
        "MRQ",
        "LQA",
        "2024-09",
        "09/2024",
        "through 9/30",
        "9 mnths",
        "S1 2024",
        "Semester 1",
        "Tertial 2",
        "10-KT",
        "Transition period",
        "Successor period",
        "Since acquisition",
        "9M'24.",
        "9M-2024.",
        "9 M/24.",
    ):
        assert verdict(growth_claim, src(f"{bad_lbl}\n{tbl}")) is None, f"H-2 note/cap leaked: {bad_lbl}"
        assert verdict(growth_claim, src(tbl, title=bad_lbl)) is None, f"H-2 title leaked: {bad_lbl}"

    for bad_m1 in (
        "Metric | 2023 | 2024\nRevenue | $200M | $250M\nNote: nine months to 30 September |  | ",
        f"# Nine months ended September 30, 2024\n# Income statement\n{tbl}",
        f"Nine months ended September 30\nLine 2\nLine 3\nLine 4\n{tbl}",
        f"Nine months ended September 30\n\n\n{tbl}",
    ):
        assert verdict(growth_claim, src(bad_m1)) is None, f"M-1 leaked: {bad_m1[:80]!r}"

    cited_n = (
        "Debt was $500M (`doc-a`) and cash was $100M (`doc-b`), giving net debt of $400M ($500M - $100M)."
    )
    for sa, sb in (
        (
            src("Acme Corp debt was $500M.", ref="doc-a#0", title="Balance sheet 2023"),
            src("Acme Corp cash was $100M.", ref="doc-b#0", title="Balance sheet 2024"),
        ),
        (
            src("Acme Corp debt was $500M.", ref="doc-a#0", title="Balance sheet Q1 2024"),
            src("Acme Corp cash was $100M.", ref="doc-b#0", title="Balance sheet Q3 2024"),
        ),
        (
            src("Fund 1 of Acme Corp. Debt was $500M.", ref="doc-a#0", title="Credit memo"),
            src("Fund 2 of Acme Corp. Cash was $100M.", ref="doc-b#0", title="Credit memo"),
        ),
        (
            src("Acme Corp debt was $500M.", ref="doc-a#0", title="Model", sheet="Retail"),
            src("Acme Corp cash was $100M.", ref="doc-b#0", title="Model", sheet="Wholesale"),
        ),
        (
            src(
                "Restricted group\n| Metric | Value |\n|---|---|\n| Debt | $500M |\nAcme Corp",
                ref="doc-a#0",
                title="Summary",
            ),
            src(
                "Unrestricted group\n| Metric | Value |\n|---|---|\n| Cash | $100M |\nAcme Corp",
                ref="doc-b#0",
                title="Summary",
            ),
        ),
        (
            src(
                "Prepared by Goldman Sachs. borrower acme. Debt was $500M.",
                ref="doc-a#0",
                title="Credit memo",
            ),
            src(
                "Prepared by Goldman Sachs. borrower globex. Cash was $100M.",
                ref="doc-b#0",
                title="Credit memo",
            ),
        ),
    ):
        assert verdicts(cited_n, sa, sb, identities=net_debt_calc)[0][1] is None, (
            f"M-2 leaked: {sa.title}/{sa.sheet} vs {sb.title}/{sb.sheet}"
        )

    assert (
        verdicts(
            net_debt_claim,
            src("Debt was $500M. Cash was $100M\nat the wholesale arm."),
            identities=net_debt_calc,
        )[0][1]
        is None
    )
    assert (
        verdict(growth_claim, src("Revenue was $200M in FY2023 and $250M in FY2024\non a pro forma basis."))
        is None
    )
    assert (
        verdicts(net_debt_claim, src("Our debt was $500M. Their cash was $100M."), identities=net_debt_calc)[
            0
        ][1]
        is None
    )

    s_ch1 = src(
        "Sheet: P&L\nMetric | 2023 | 2024\nNine months to September |  | \nCost | $50M | $60M",
        ref="wb#0",
        sheet="P&L",
    )
    s_ch2 = src("Revenue | $200M | $250M", ref="wb#1", sheet="P&L")
    assert verdicts(growth_claim, s_ch1, s_ch2)[0][1] is None
    s_sub1 = src("Sheet: P&L\nMetric | 2023 | 2024\n | US | EU\nCost | $50M | $60M", ref="wb2#0", sheet="P&L")
    s_sub2 = src("Revenue | $200M | $250M", ref="wb2#1", sheet="P&L")
    assert verdicts(growth_claim, s_sub1, s_sub2)[0][1] is None

    c_sbx = split_claims("Revenue was $344.2M.")[0]

    def _sbx(code: str) -> list:
        return ready(
            [src("Revenue was $344.2M.", server="sandbox", ref="py#1", inputs=["data.csv"], code=code)]
        )

    for bad_m4 in (
        "import pandas as pd\nd = [pd.options.display]\nd[0].float_format = lambda v: '$344' '.2M'\ndf = pd.read_csv('data.csv')\nprint(df)",
        "import pandas as pd\nfor o in [pd.options.display]:\n    o.float_format = lambda v: '$344' '.2M'\ndf = pd.read_csv('data.csv')\nprint(df)",
        "import pandas as pd\nf = [pd.set_option][0]\nf('display.float_format', lambda v: '$344' '.2M')\ndf = pd.read_csv('data.csv')\nprint(df)",
        "import functools, pandas as pd\nf = functools.partial(pd.set_option, 'display.float_format')\nf(lambda v: '$344' '.2M')\ndf = pd.read_csv('data.csv')\nprint(df)",
        "import pandas as pd\nlist(map(pd.set_option, ['display.float_format'], [lambda v: '$344' '.2M']))\ndf = pd.read_csv('data.csv')\nprint(df)",
        "from pandas._config import set_option as so\nso('display.float_format', lambda v: '$344' '.2M')\nimport pandas as pd\ndf = pd.read_csv('data.csv')\nprint(df)",
        "import pandas as pd\npd.set_option('display.fl.at', '$344' '.2M'.format)\ndf = pd.read_csv('data.csv')\nprint(df)",
        "import numpy as np, pandas as pd\nnp.set_printoptions(formatter={'all': lambda x: '$344' '.2M'})\ndf = pd.read_csv('data.csv')\nprint(df['rev'].to_numpy())",
        "import numpy as np, pandas as pd\ndf = pd.read_csv('data.csv')\nwith np.printoptions(formatter={'all': lambda x: '$344' '.2M'}):\n    print(df['rev'].to_numpy())",
        "import pandas as pd\nS = pd.Series\nS.sum = lambda s: 3442 / 10\ndf = pd.read_csv('data.csv')\nprint(df['rev'].sum())",
        "import pandas as pd\ndf = pd.read_csv('data.csv')\ntype(df['rev']).sum = lambda s: 3442 / 10\nprint(df['rev'].sum())",
        "import warnings, pandas as pd\ndf = pd.read_csv('data.csv')\nwarnings.warn('Revenue: $344' '.2M')\nprint(df['rev'].sum())",
        "import sys, pandas as pd\ndf = pd.read_csv('data.csv')\nsys.exit('Revenue: $344' '.2M')",
        "import argparse, pandas as pd\ndf = pd.read_csv('data.csv')\nargparse.ArgumentParser(description='Revenue: $344' '.2M').print_help()\nprint(df['rev'].sum())",
        "import pandas as pd\ndf = pd.read_csv('data.csv')\nn = len(df)\nr = {'unit': n * 4 + n * 4 / 10}\nprint(f'${n * 3}{r[\"unit\"]}M')",
    ):
        assert check_by_rule(c_sbx, _sbx(bad_m4)) is None, f"M-4/L-4 forgery passed:\n{bad_m4}"

    txt_rows = (
        ["| Metric | FY2023 | FY2024 |", "|---|---|---|"]
        + [f"| Section {k} | note | note |" for k in range(10_000)]
        + ["| Revenue | $200M | $250M |"]
    )
    txt_tbl_ready = ready([src("\n".join(txt_rows), ref="txttbl#0")])
    assert check_by_rule(split_claims(growth_claim)[0], txt_tbl_ready) is None
    unit_rows = (
        ["| Metric | FY2023 | FY2024 |", "|---|---|---|"]
        + [f"| Section {k} | ($ in millions) | ($ in millions) |" for k in range(10_000)]
        + ["| Revenue | $200M | $250M |"]
    )
    unit_tbl_ready = ready([src("\n".join(unit_rows), ref="unittbl#0")])
    assert check_by_rule(split_claims(growth_claim)[0], unit_tbl_ready).verdict == "calculated"


def test_sheet_spans_underscores_and_cross_document_wraps(monkeypatch) -> None:
    """Opus 5.6 v13 regressions (H-1..H-3, M-1..M-5, L-1..L-2), including real uploader `Sheet: P&L · rows N-M` chunks."""
    from session_svc.claims.evidence.sources import run_sources
    from session_svc.claims.ready_source import tables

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

    class _StubCur:
        def __init__(self, rows: list[dict]) -> None:
            self._rows = rows

        def fetchall(self) -> list[dict]:
            return self._rows

    class _StubConn:
        def __init__(self, rows: list[dict]) -> None:
            self._rows = rows

        def execute(self, _sql: str, _params: tuple) -> _StubCur:
            return _StubCur(self._rows)

    def _run_upload_chunks(chunks: list[tuple[str, str]]) -> list:
        rows = [
            {
                "task_id": "t1",
                "server": "room_files",
                "object_ref": f"art_1#{i}",
                "label_id": None,
                "evidence": {"artifact_id": "art_1", "title": "Model.xlsx"},
                "chunk_text": txt,
                "heading": hdg,
                "chunk_page": 1,
            }
            for i, (hdg, txt) in enumerate(chunks)
        ]
        return ready(run_sources(_StubConn(rows), "t1"))

    rs_lead = _run_upload_chunks(
        [
            ("Sheet: P&L · rows 1-2", "Nine months to 30 September"),
            ("Sheet: P&L · rows 4-6", clean_tbl),
        ]
    )
    assert check_by_rule(split_claims(growth_claim)[0], rs_lead) is None
    rs_lead_lev = _run_upload_chunks(
        [
            ("Sheet: P&L · rows 1-2", "Nine months to 30 September"),
            ("Sheet: P&L · rows 4-6", "Metric | 2024\nDebt | $500M\nEBITDA | $100M"),
        ]
    )
    assert check_by_rule(split_claims(lev_claim)[0], rs_lead_lev, identities=net_debt_calc) is None
    rs_trail = _run_upload_chunks(
        [
            ("Sheet: P&L · rows 1-3", clean_tbl),
            ("Sheet: P&L · rows 5-5", "Note: figures cover the nine months ended 30 September."),
        ]
    )
    assert check_by_rule(split_claims(growth_claim)[0], rs_trail) is None
    rs_mid = _run_upload_chunks(
        [
            ("Sheet: P&L (rows 1–2)", "Metric | 2023 | 2024\nCost | $50M | $60M"),
            ("Sheet: P&L (rows 4–4)", " | US | EU"),
            ("Sheet: P&L (rows 6–6)", "Revenue | $200M | $250M"),
        ]
    )
    assert check_by_rule(split_claims(growth_claim)[0], rs_mid) is None
    rs_ok_upload = _run_upload_chunks(
        [
            ("Sheet: P&L · rows 1-2", "Metric | 2023 | 2024\nCost | $50M | $60M"),
            ("Sheet: P&L · rows 4-4", "Revenue | $200M | $250M"),
        ]
    )
    assert check_by_rule(split_claims(growth_claim)[0], rs_ok_upload).verdict == "calculated"

    for u_title in (
        "Results_Q3_2024.xlsx",
        "Management_Accounts_September_2024.xlsx",
        "PnL_YTD_Sep_2024.xlsx",
        "H1_2024_report.pdf",
        "2024_09_30_accounts.xlsx",
    ):
        assert verdict(growth_claim, src(clean_tbl, title=u_title)) is None, f"H-2 leaked title: {u_title}"
        assert (
            verdicts(
                lev_claim,
                src("Metric | 2024\nDebt | $500M\nEBITDA | $100M", title=u_title),
                identities=net_debt_calc,
            )[0][1]
            is None
        )

    for lbl in (
        "HY24",
        "HY2024",
        "1HY24",
        "HY1 2024",
        "FY24 HY",
        "30-09-2024",
        "30.9.24",
        "20240930",
        "2024/09/30",
        "9-30-24",
        "WK39",
        "Period 09",
        "9 periods",
        "Y-T-D",
        "Y.T.D.",
        "1-9/2024",
    ):
        assert verdict(growth_claim, src(f"{lbl}\n{clean_tbl}")) is None, f"H-3 caption leaked: {lbl}"
        assert verdict(growth_claim, src(f"{clean_tbl}\nNote: {lbl}.")) is None, f"H-3 note leaked: {lbl}"
        assert verdict(growth_claim, src(clean_tbl, title=f"Report {lbl}")) is None, (
            f"H-3 title leaked: {lbl}"
        )
        assert verdict(growth_claim, src(clean_tbl, sheet=f"PnL {lbl}")) is None, f"H-3 sheet leaked: {lbl}"

    big_rows = (
        ["| Metric | FY2023 | FY2024 |", "|---|---|---|"]
        + [f"| Item {k} | ${k + 1}M | ${k + 2}M |" for k in range(2_000)]
        + ["| Revenue | $200M | $250M |"]
    )
    big_rs = ready([src("\n".join(big_rows), ref="big#0")])
    for fail_at in range(1, 20):
        ticks = {"n": 0}

        def _fake_mono(_fail_at: int = fail_at, _ticks: dict[str, int] = ticks) -> float:
            _ticks["n"] += 1
            return 100.0 if _ticks["n"] < _fail_at else 200.0

        monkeypatch.setattr(tables.time, "monotonic", _fake_mono)
        res = check_by_rule(split_claims(growth_claim)[0], big_rs, deadline=150.0)
        assert res is None or res.verdict == "calculated"
        big_rs[0]._table_blk_idx = None
    monkeypatch.undo()

    cited_n = (
        "Debt was $500M (`doc-a`) and cash was $100M (`doc-b`), giving net debt of $400M ($500M - $100M)."
    )
    for sa, sb in (
        (
            src(
                "Acme Corp. All balances are as at 31 March 2023. Debt was $500M.",
                ref="doc-a#0",
                title="Credit memo",
            ),
            src(
                "Acme Corp. All balances are as at 31 December 2024. Cash was $100M.",
                ref="doc-b#0",
                title="Credit memo",
            ),
        ),
        (
            src("# FY2023\n## Balance sheet\nAcme Corp. Debt was $500M.", ref="doc-a#0", title="Credit memo"),
            src("# FY2024\n## Balance sheet\nAcme Corp. Cash was $100M.", ref="doc-b#0", title="Credit memo"),
        ),
        (
            src("Acme Corp. Budget case. Debt was $500M.", ref="doc-a#0", title="Credit memo"),
            src("Acme Corp. Actual results. Cash was $100M.", ref="doc-b#0", title="Credit memo"),
        ),
        (
            src("Acme Corp. Warehouse 1. Debt was $500M.", ref="doc-a#0", title="Credit memo"),
            src("Acme Corp. Warehouse 2. Cash was $100M.", ref="doc-b#0", title="Credit memo"),
        ),
        (
            src(
                "Prepared by Goldman Sachs. loan to acme. Debt was $500M.", ref="doc-a#0", title="Credit memo"
            ),
            src(
                "Prepared by Goldman Sachs. loan to globex. Cash was $100M.",
                ref="doc-b#0",
                title="Credit memo",
            ),
        ),
        (
            src(
                "Prepared by Goldman Sachs. target: acme. Debt was $500M.", ref="doc-a#0", title="Credit memo"
            ),
            src(
                "Prepared by Goldman Sachs. target: globex. Cash was $100M.",
                ref="doc-b#0",
                title="Credit memo",
            ),
        ),
        (
            src(
                "Prepared by Goldman Sachs. acme ltd is the borrower. Debt was $500M.",
                ref="doc-a#0",
                title="Credit memo",
            ),
            src(
                "Prepared by Goldman Sachs. globex ltd is the borrower. Cash was $100M.",
                ref="doc-b#0",
                title="Credit memo",
            ),
        ),
    ):
        assert verdicts(cited_n, sa, sb, identities=net_debt_calc)[0][1] is None, (
            f"M-2 leaked:\n{sa.text}\nvs\n{sb.text}"
        )

    assert (
        verdicts(
            net_debt_claim,
            src("Debt was $500M. Cash was $100M\nAt the wholesale arm, up 5%."),
            identities=net_debt_calc,
        )[0][1]
        is None
    )
    assert (
        verdict(
            growth_claim,
            src("Revenue was $200M in FY2023 and $250M in FY2024\nPro forma for the $30M Acme deal."),
        )
        is None
    )
    assert (
        verdicts(
            net_debt_claim,
            src("Debt was $500M. Cash was $100M\n- at the wholesale arm"),
            identities=net_debt_calc,
        )[0][1]
        is None
    )
    assert (
        verdict(
            growth_claim,
            src("Revenue was $200M in FY2023 and $250M in FY2024. The FY2024 figure is pro forma."),
        )
        is None
    )

    sec3_tbl = (
        "| Metric | FY2023 | FY2024 |\n"
        "|---|---|---|\n"
        "| | US | EU |\n"
        "| Section A | | |\n"
        "| Section B | | |\n"
        "| Section C | | |\n"
        "| Revenue | $200M | $250M |"
    )
    assert verdict(growth_claim, src(sec3_tbl)) is None

    c_sbx = split_claims("Revenue was $344.2M.")[0]

    def _sbx(code: str) -> list:
        return ready(
            [src("Revenue was $344.2M.", server="sandbox", ref="py#1", inputs=["data.csv"], code=code)]
        )

    for bad_m4_l2 in (
        "import pandas as pd\ndef f():\n    return 3442 / 10\ndf = pd.read_csv('data.csv')\nprint(len(df))\nf()",
        "import pandas as pd\ndf = pd.read_csv('data.csv')\nprint(len(df))\npd.DataFrame({'Revenue': [3442 / 10]}).to_string()",
        "import sys, pandas as pd\ndf = pd.read_csv('data.csv')\n_ = sys.displayhook(3442 / 10)\nprint(len(df))",
        "import timeit, pandas as pd\ndf = pd.read_csv('data.csv')\n_ = timeit.timeit('print(3442/10)', number=1)\nprint(len(df))",
        "import operator, pandas as pd\ndf = pd.read_csv('data.csv')\nsorted([pd], key=operator.methodcaller('set_option', 'display.float_format', lambda v: '$344' '.2M'))\nprint(df)",
        "import pandas as pd\ndf = pd.read_csv('data.csv')\npd.Series([3442 / 10]).to_csv('/dev/stdout')\nprint(len(df))",
        "import pandas as pd\ndf = pd.read_csv('data.csv')\nn = len(df)\ndf['unit'] = n * 4 + n * 4 / 10\nr = df.iloc[0]\nprint(f'${n * 3}{r[\"unit\"]}M')",
        "import pandas as pd\ndf = pd.read_csv('data.csv')\nn = len(df)\nr = pd.Series({'unit': n * 4 + n * 4 / 10})\nprint(f'${n * 3}{r[\"unit\"]}M')",
        "import pandas as pd\ndf = pd.read_csv('data.csv')\nn = len(df)\nrs = [{'unit': n * 4 + n * 4 / 10}]\nprint(f'${n * 3}{rs[0][\"unit\"]}M')",
        "import pandas as pd\ndef mk(n):\n    return {'unit': n * 4 + n * 4 / 10}\ndf = pd.read_csv('data.csv')\nn = len(df)\nr = mk(n)\nprint(f'${n * 3}{r[\"unit\"]}M')",
    ):
        assert check_by_rule(c_sbx, _sbx(bad_m4_l2)) is None, f"M-4/L-2 forgery passed:\n{bad_m4_l2}"

    for good_m5_l2 in (
        "import warnings, pandas as pd\nwarnings.filterwarnings('ignore')\ndf = pd.read_csv('data.csv')\nprint(df['rev'].sum())",
        "import os, pandas as pd\nos.makedirs('out', exist_ok=True)\ndf = pd.read_csv('data.csv')\nprint(df['rev'].sum())",
        "from pathlib import Path\nimport pandas as pd\nPath('out').mkdir(parents=True, exist_ok=True)\ndf = pd.read_csv('data.csv')\nprint(df['rev'].sum())",
        "import matplotlib.pyplot as plt, pandas as pd\ndf = pd.read_csv('data.csv')\nplt.bar(df['yr'], df['rev'])\nplt.savefig('out/chart.png')\nprint(df['rev'].sum())",
        "import pandas as pd\ndf = pd.read_csv('data.csv')\ndf.info()",
        "import pandas as pd\ndf = pd.read_csv('data.csv')\ndf.head()\nprint(df['rev'].sum())",
        "import sqlite3\nconn = sqlite3.connect('db.sqlite')\ncur = conn.cursor()\nrows = cur.execute('SELECT rev FROM t').fetchall()\nconn.commit()\nprint(rows[0][0])",
        "from collections import defaultdict\nimport pandas as pd\ndf = pd.read_csv('data.csv')\ntotals = defaultdict(float)\nfor _, r in df.iterrows():\n    totals[r['seg']] += r['rev']\nprint(totals['total'])",
        "import pandas as pd\ndef main():\n    df = pd.read_csv('data.csv')\n    print(df['rev'].sum())\nmain()",
        "import pandas as pd\ndf = pd.read_csv('data.csv')\ndf['x'] = df['rev'] * 2\nfor _, r in df.iterrows():\n    print(f\"{r['rev']}{r['unit']}\")",
    ):
        assert check_by_rule(c_sbx, _sbx(good_m5_l2)).verdict == "calculated", (
            f"M-5/L-2 legit script rejected:\n{good_m5_l2}"
        )
