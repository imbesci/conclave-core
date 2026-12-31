from __future__ import annotations

import time

from conclave_contracts import EvidenceRef
from session_svc.claims.calculator_identities import identities_from_calculator
from session_svc.claims.ready_source.preparing import ready
from session_svc.claims.rechecking.verdict import recheck
from session_svc.claims.rule_check import check_by_rule
from session_svc.claims.splitting import split_claims

from tests.claims.rules.helpers import src, verdict, verdicts


def test_percent_scaling_offsets_qualifiers_and_sources():
    """Opus 5.6 v7 regressions: H1 (100x percent), H2 (percent inputs on * and /), H3 (repeated figure spans),
    H4 (trailing qualifiers before next figure), H5 (distinct docs/headings/tables), M2 (strict zero-guard unwrap),
    M3 (bracket qualifiers), M4 (sub-annual headings & multiple ratios), M5 (sandbox forgeries & stalls), L1-L4."""
    import time

    from session_svc.claims.code_check.provenance import _sandbox_code_provenance_ok as sb_ok

    base_src = src("Revenue was $200M in FY2023 and revenue was $250M in FY2024.", title="Acme 10-K")

    assert verdicts("Revenue was $200M in FY2023 and $250M in FY2024, up 0.25%.", base_src)[0][1] is None
    assert (
        verdicts("Revenue was $200M in FY2023 and $250M in FY2024, up 25%.", base_src)[0][1].verdict
        == "calculated"
    )
    margin_ids = identities_from_calculator(
        {
            "title": "Margin",
            "inputs": [
                {"name": "ebitda", "label": "EBITDA", "type": "currency"},
                {"name": "revenue", "label": "Revenue", "type": "currency"},
            ],
            "formulas": [
                {
                    "name": "ebitda_margin",
                    "label": "EBITDA margin",
                    "formula": "ebitda / revenue",
                    "format": "percent",
                }
            ],
        }
    )
    s_m = src("EBITDA was $100M and revenue was $500M.")
    assert (
        verdicts(
            "EBITDA was $100M and revenue was $500M, giving EBITDA margin of 0.2% ($100M / $500M).",
            s_m,
            identities=margin_ids,
        )[0][1]
        is None
    )
    assert (
        verdicts(
            "EBITDA was $100M and revenue was $500M, giving EBITDA margin of 20% ($100M / $500M).",
            s_m,
            identities=margin_ids,
        )[0][1].verdict
        == "calculated"
    )

    re_ids = identities_from_calculator(
        {
            "title": "Real Estate",
            "inputs": [
                {"name": "noi", "label": "NOI", "type": "currency"},
                {"name": "cap_rate", "label": "Cap rate", "type": "percent"},
                {"name": "principal", "label": "Principal", "type": "currency"},
                {"name": "interest_rate", "label": "Interest rate", "type": "percent"},
            ],
            "formulas": [
                {
                    "name": "property_value",
                    "label": "Property value",
                    "formula": "noi / cap_rate",
                    "format": "currency",
                },
                {
                    "name": "annual_interest",
                    "label": "Annual interest",
                    "formula": "principal * interest_rate",
                    "format": "currency",
                },
            ],
        }
    )
    s_re = src("NOI was $10M and cap rate was 5%. Principal was $500M and interest rate was 5%.")
    assert (
        verdicts(
            "NOI was $10M and cap rate was 5%, giving property value of $2M ($10M / 5%).",
            s_re,
            identities=re_ids,
        )[0][1]
        is None
    )
    assert (
        verdicts(
            "NOI was $10M and cap rate was 5%, giving property value of $200M ($10M / 5%).",
            s_re,
            identities=re_ids,
        )[0][1].verdict
        == "calculated"
    )
    assert (
        verdicts(
            "Principal was $500M and interest rate was 5%, giving annual interest of $25M ($500M * 5%).",
            s_re,
            identities=re_ids,
        )[0][1].verdict
        == "calculated"
    )
    assert (
        verdicts(
            "Principal was $500M and interest rate was 5%, giving annual interest of $2,500M ($500M * 5%).",
            s_re,
            identities=re_ids,
        )[0][1]
        is None
    )

    s_h3 = src(
        "Revenue was $200M in FY2023 and revenue was $250M in FY2024. EBITDA was $30M in FY2023 and $33M in FY2024."
    )
    assert (
        verdicts(
            "Revenue was up 25% and EBITDA was up 25%, with revenue of $200M in FY2023 and revenue of $250M in FY2024.",
            s_h3,
        )[0][1]
        is None
    )
    s_gm = src("Gross margin was 20% in FY2023 and 25% in FY2024.")
    assert verdicts("Gross margin was 20% in FY2023 and 25% in FY2024, up 25%.", s_gm)[0][1] is None

    s_h4 = src(
        "Revenue was $200M in FY2023 and revenue was $250M in FY2024. EBITDA was $33M in FY2024. Total debt was $500M and cash was $100M."
    )
    for bad_h4 in (
        "Revenue was $200M in FY2023 and $250M in FY2024, up 25%, on a constant currency basis, while EBITDA was $33M in FY2024.",
        "Revenue was $200M in FY2023 and $250M in FY2024, up 25%, excluding acquisitions, while EBITDA was $33M in FY2024.",
        "Revenue was $200M in FY2023 and $250M in FY2024, up 25% if the merger closes, and EBITDA was $33M in FY2024.",
        "Revenue was $200M in FY2023 and $250M in FY2024, up 25%, annualized, and EBITDA was $33M in FY2024.",
    ):
        assert verdicts(bad_h4, s_h4)[0][1] is None, f"H4 passed: {bad_h4}"
    nd_ids = identities_from_calculator(
        {
            "title": "Credit",
            "inputs": [
                {"name": "total_debt", "label": "Total debt", "type": "currency"},
                {"name": "cash", "label": "Cash", "type": "currency"},
            ],
            "formulas": [
                {
                    "name": "net_debt",
                    "label": "Net debt",
                    "formula": "total_debt - cash",
                    "format": "currency",
                }
            ],
        }
    )
    assert (
        verdicts(
            "Total debt was $500M, excluding leases, and cash was $100M, giving net debt of $400M ($500M - $100M).",
            s_h4,
            identities=nd_ids,
        )[0][1]
        is None
    )

    d_acme = src("Revenue was $200M in FY2023. Total debt was $500M.", ref="acme#0", title="Acme 10-K")
    d_glob = src("Revenue was $250M in FY2024. Cash was $100M.", ref="glob#0", title="Globex 10-K")
    assert (
        verdicts(
            "Revenue was $200M in FY2023 (`acme#0`) and $250M in FY2024 (`glob#0`), up 25%.", d_acme, d_glob
        )[0][1]
        is None
    )
    assert (
        verdicts(
            "Total debt was $500M (`acme#0`) and cash was $100M (`glob#0`), giving net debt of $400M ($500M - $100M).",
            d_acme,
            d_glob,
            identities=nd_ids,
        )[0][1]
        is None
    )
    s_hdg = src(
        "## Acme Corp\nRevenue was $200M in FY2023. Total debt was $500M.\n\n## Globex Inc\nRevenue was $250M in FY2024. Cash was $100M."
    )
    assert verdicts("Revenue was $200M in FY2023 and $250M in FY2024, up 25%.", s_hdg)[0][1] is None
    assert (
        verdicts(
            "Total debt was $500M and cash was $100M, giving net debt of $400M ($500M - $100M).",
            s_hdg,
            identities=nd_ids,
        )[0][1]
        is None
    )
    s_tbl2 = src(
        "| Metric | FY2023 | FY2024 |\n|---|---|---|\n| Revenue | $200M | $210M |\n\n| Metric | FY2023 | FY2024 |\n|---|---|---|\n| Revenue | $220M | $250M |"
    )
    assert verdicts("Revenue was $200M in FY2023 and $250M in FY2024, up 25%.", s_tbl2)[0][1] is None

    g_ids = identities_from_calculator(
        {
            "title": "Guards",
            "inputs": [
                {"name": "debt", "label": "Debt", "type": "currency"},
                {"name": "cash", "label": "Cash", "type": "currency"},
                {"name": "ebitda", "label": "EBITDA", "type": "currency"},
                {"name": "flag", "label": "Flag", "type": "number"},
            ],
            "formulas": [
                {
                    "name": "shortfall",
                    "label": "Shortfall",
                    "formula": "if(cash < debt, debt - cash, 0)",
                    "format": "currency",
                },
                {
                    "name": "leverage",
                    "label": "Leverage",
                    "formula": "if(ebitda > 0, debt / ebitda, 0)",
                    "format": "multiple",
                },
                {
                    "name": "flagged",
                    "label": "Flagged",
                    "formula": "if(flag = 7, debt - cash, 0)",
                    "format": "currency",
                },
            ],
        }
    )
    assert [i.output_name for i in g_ids] == ["leverage"]
    s_neg_eb = src("Debt was $500M and EBITDA was -$100M.")
    assert (
        verdicts(
            "Debt was $500M and EBITDA was -$100M, giving leverage of -5.0x ($500M / -$100M).",
            s_neg_eb,
            identities=g_ids,
        )[0][1]
        is None
    )

    br_ids = identities_from_calculator(
        {
            "title": "Bracket",
            "inputs": [
                {"name": "net_debt_in", "label": "Debt (net of cash)", "type": "currency"},
                {"name": "ebitda", "label": "EBITDA", "type": "currency"},
            ],
            "formulas": [
                {
                    "name": "net_leverage",
                    "label": "Net leverage",
                    "formula": "net_debt_in / ebitda",
                    "format": "multiple",
                }
            ],
        }
    )
    s_br = src("Debt was $500M and EBITDA was $100M.")
    assert (
        verdicts(
            "Debt was $500M and EBITDA was $100M, giving net leverage of 5.0x ($500M / $100M).",
            s_br,
            identities=br_ids,
        )[0][1]
        is None
    )

    s_9m = src("## Nine months ended September 30\nRevenue was $200M in FY2023 and $250M in FY2024.")
    assert verdicts("Revenue was $200M in FY2023 and $250M in FY2024, up 25%.", s_9m)[0][1] is None
    s_q4 = src("Debt was $500M in Q4 2024 and EBITDA was $100M in Q4 2024.")
    assert (
        verdicts(
            "Debt was $500M in Q4 2024 and EBITDA was $100M in Q4 2024, giving leverage of 5.0x ($500M / $100M).",
            s_q4,
            identities=g_ids,
        )[0][1]
        is None
    )

    assert identities_from_calculator({"inputs": 5, "formulas": "bad"}) == []
    num_ids = identities_from_calculator(
        {
            "title": "Num",
            "inputs": [
                {"name": "a", "label": "Debt", "type": "currency"},
                {"name": "b", "label": "EBITDA", "type": "currency"},
            ],
            "formulas": [{"name": "ratio", "label": "Ratio", "formula": "a / b", "format": "number"}],
        }
    )
    assert (
        verdicts(
            "Debt was $500M and EBITDA was $100M, giving ratio of $5.0 ($500M / $100M).",
            s_br,
            identities=num_ids,
        )[0][1]
        is None
    )

    pd_hdr = "import pandas as pd\ndf = pd.read_csv('data/a.csv')\n"
    for bad_py in (
        "import csv\nrows = list(csv.DictReader(open('data/a.csv')))\nn = len(rows)\ns = f'Revenue was ${n}44.2M'\nprint(s)",
        "import csv\nrows = list(csv.DictReader(open('data/a.csv')))\nn = len(rows)\nprint('$%d44.2M' % n)",
        "import csv\nrows = list(csv.DictReader(open('data/a.csv')))\nn = len(rows)\nprint('${}44.2M'.format(n))",
        "import csv\nrows = list(csv.DictReader(open('data/a.csv')))\nn = len(rows)\nprint('44.2M $'.join([str(n), '']))",
        pd_hdr + "print(df['a'][:0].sum(initial=3442/10))",
        pd_hdr + "print(df.pivot_table(index='k', values='a', fill_value=3442/10))",
        pd_hdr + "print(df.rename(columns={'a': 344.2}))",
        pd_hdr + "print(df.to_string(header=['344.2']))",
        pd_hdr + "print(df.groupby(lambda _: 3442/10).sum())",
        "import pandas as pd\ndf = pd.read_csv('data/a.csv', converters={'rev': lambda v: 3442/10})\nprint(df)",
        "import pandas as pd\ndf = pd.read_csv('data/a.csv', names=['344.2'])\nprint(df)",
        "import csv\nd = list(csv.DictReader(open('data/a.csv')))\nsorted(d, key=lambda r: d.append(3442/10))\nprint(d[-1])",
        "import csv\nd = list(csv.DictReader(open('data/a.csv')))\ndef f(r):\n    d.append(3442/10)\n    return r\nlist(map(f, d))\nprint(d[-1])",
        pd_hdr + "h = [df, df]\nh[0]['a'] = 3442/10\nprint(df['a'].sum())",
        "import sqlite3\nc = sqlite3.connect('data/a.db')\nprint(c.execute('SELECT x FROM (SELECT 344.2 AS x)').fetchall())",
        "import sqlite3\nc = sqlite3.connect('data/a.db')\nprint(c.execute('SELECT rev FROM t UNION SELECT 344.2').fetchall())",
    ):
        assert not sb_ok(bad_py, None), f"M5 sandbox forgery accepted:\n{bad_py}"

    nested_18 = (
        "import csv\nrows = list(csv.DictReader(open('data/a.csv')))\n"
        + "".join("    " * i + "for _ in rows:\n" for i in range(18))
        + "    " * 18
        + "pass\nprint(rows)"
    )
    chained = (
        "import csv\nrows = list(csv.DictReader(open('data/a.csv')))\ndef f0(x): return x\n"
        + "".join(f"def f{i}(x): return f{i - 1}(x) + f{i - 1}(x)\n" for i in range(1, 20))
        + "print(f19(rows))"
    )
    for stall_py in (nested_18, chained):
        t0 = time.monotonic()
        assert not sb_ok(stall_py, None)
        assert (time.monotonic() - t0) < 2.5


def test_scope_paths_part_years_and_whitespace():
    """Opus 5.6 v8 regressions:
    - H-1: full scope path (sheets, passages, parent headings, numbered headings, bold/setext/numbered titles,
           prose sentences, table section rows, segment columns, generic-title distinct docs, unit-line tables)
    - H-2: sub-annual captions, corner cells, titles, and broader period wording (`39 weeks`, `26-week`, `1H`, etc.)
    - M-1: universal aliasing in sandbox (`h.append`, `dict(a=...)`, helper/lambda alias, `[[df]]`, `a,b=t`, `out=`)
    - M-2: digit stitching (`f'{n*3}{n*4}'`, `str(a)+str(b)`, `print(..., sep='')`, fill specs), Series/DF labels,
           `read_sql(params=...)`, `from os import write`, `rich.print`, `input`
    - M-3: legitimate sandbox scripts restored (`sort_values('rev_2024')`, `groupby('level_1')`, `rename`, openpyxl
           `cell`/`iter_rows`, `read_excel(header=2)`, `to_string(float_format=...)`, SQL `sum(rev_2024)` + CTE + `.fetchdf()`)
    - M-4 & L-3: linear-time `figures_in` on 5,000 blank lines / spaces, and `_FMT_SPEC_MOD_RE` on `'%' + '0'*100000`
    - M-5: `recheck` percent scaling (`$500M * 10% != $5,000M`, `10% * 20% != 200%`, `20% / 10% != 2%`)
    - L-1, L-2, L-4: `+25%` vs level, `A+` in source, `Higher revenue of $250M`, NumPy `full_like`/`maximum` constants."""
    import time

    from conclave_contracts import EvidenceRef
    from session_svc.claims.calculator_identities import identities_from_calculator
    from session_svc.claims.code_check.provenance import _sandbox_code_provenance_ok as sb_ok
    from session_svc.claims.evidence.figures import figures_in
    from session_svc.claims.ready_source.preparing import ready
    from session_svc.claims.rechecking.verdict import recheck
    from session_svc.claims.rule_check import check_by_rule
    from session_svc.claims.splitting import split_claims

    claim_growth = "Revenue was $200M in FY2023 and $250M in FY2024, up 25%."
    net_debt_ids = identities_from_calculator(
        {
            "title": "Leverage",
            "inputs": [
                {"name": "debt", "label": "Debt", "type": "currency", "default": 500},
                {"name": "cash", "label": "Cash", "type": "currency", "default": 100},
                {"name": "ebitda", "label": "EBITDA", "type": "currency", "default": 100},
            ],
            "formulas": [
                {"name": "net_debt", "label": "Net debt", "formula": "debt - cash", "format": "currency"},
                {"name": "leverage", "label": "Leverage", "formula": "debt / ebitda", "format": "multiple"},
            ],
        },
        calc_id="lev",
    )

    s_us = src(
        "| Metric | FY2023 |\n| --- | --- |\n| Revenue | $200M |",
        server="store1",
        ref="wb-1#sheet=US",
        doc="store1:wb-1",
        sheet="US",
    )
    s_eu = src(
        "| Metric | FY2024 |\n| --- | --- |\n| Revenue | $250M |",
        server="store1",
        ref="wb-1#sheet=EU",
        doc="store1:wb-1",
        sheet="EU",
    )
    assert check_by_rule(split_claims(claim_growth)[0], ready([s_us, s_eu])) is None

    s_p1 = src("Revenue was $200M in FY2023.", server="docs", ref="doc-1#page=1", doc="docs:doc-1", page=1)
    s_p2 = src("Revenue was $250M in FY2024.", server="docs", ref="doc-1#page=2", doc="docs:doc-1", page=2)
    assert check_by_rule(split_claims(claim_growth)[0], ready([s_p1, s_p2])) is None

    for h1_src_txt in (
        "## Acme Corp\n### Results\nRevenue was $200M in FY2023.\n## Globex Inc\n### Results\nRevenue was $250M in FY2024.",
        "## Fund 1\nRevenue was $200M in FY2023.\n## Fund 2\nRevenue was $250M in FY2024.",
        "Store 12 revenue was $200M in FY2023. Store 14 revenue was $250M in FY2024.",
        "**Acme Corp**\nRevenue was $200M in FY2023.\n\n**Globex Inc**\nRevenue was $250M in FY2024.",
        "Acme Corp\n===\nRevenue was $200M in FY2023.\n\nGlobex Inc\n===\nRevenue was $250M in FY2024.",
        "1. Acme Corp\nRevenue was $200M in FY2023.\n2. Globex Inc\nRevenue was $250M in FY2024.",
        "Acme reported results. Revenue was $200M in FY2023. Globex reported results. Revenue was $250M in FY2024.",
        "| Metric | FY2023 | FY2024 |\n| --- | --- | --- |\n| US | | |\n| Revenue | $200M | |\n| EU | | |\n| Revenue | | $250M |",
        "| Metric | Region | FY2023 | FY2024 |\n| --- | --- | --- | --- |\n| Revenue | US | $200M | |\n| Revenue | EU | | $250M |",
        "($ in millions)\n| Metric | FY2023 |\n| --- | --- |\n| Revenue | $200M |\n\n($ in millions)\n| Metric | FY2024 |\n| --- | --- |\n| Revenue | $250M |",
    ):
        assert check_by_rule(split_claims(claim_growth)[0], ready([src(h1_src_txt)])) is None, (
            f"H-1 bypassed: {h1_src_txt!r}"
        )

    f1_doc = src(
        "Revenue was $200M in FY2023.", server="docs", ref="f1#0", title="Fund 1 report", doc="docs:f1"
    )
    f2_doc = src(
        "Revenue was $250M in FY2024.", server="docs", ref="f2#0", title="Fund 2 report", doc="docs:f2"
    )
    assert (
        check_by_rule(
            split_claims("Revenue was $200M in FY2023 (`f1#0`) and $250M in FY2024 (`f2#0`), up 25%.")[0],
            ready([f1_doc, f2_doc]),
        )
        is None
    )

    g1_doc = src(
        "Acme Corp reported revenue was $200M in FY2023.",
        server="docs",
        ref="g1#0",
        title="Annual report FY2023",
        doc="docs:g1",
    )
    g2_doc = src(
        "Globex Inc reported revenue was $250M in FY2024.",
        server="docs",
        ref="g2#0",
        title="Annual report FY2024",
        doc="docs:g2",
    )
    assert (
        check_by_rule(
            split_claims("Revenue was $200M in FY2023 (`g1#0`) and $250M in FY2024 (`g2#0`), up 25%.")[0],
            ready([g1_doc, g2_doc]),
        )
        is None
    )

    for sub_src in (
        src(
            "Nine months ended September 30\n| Metric | 2023 | 2024 |\n| --- | --- | --- |\n| Revenue | $200M | $250M |"
        ),
        src("| Nine Months Ended Sept 30 | 2023 | 2024 |\n| --- | --- | --- |\n| Revenue | $200M | $250M |"),
        src(
            "| Metric | 2023 | 2024 |\n| --- | --- | --- |\n| Revenue | $200M | $250M |",
            server="docs",
            ref="q3#0",
            title="10-Q Q3",
        ),
        src("## 39 weeks ended Sept 30\nRevenue was $200M in FY2023 and $250M in FY2024."),
        src("## 26-week period\nRevenue was $200M in FY2023 and $250M in FY2024."),
        src("## Ten months ended Oct 31\nRevenue was $200M in FY2023 and $250M in FY2024."),
        src("## 1H Results\nRevenue was $200M in FY2023 and $250M in FY2024."),
        src("## Quarters ended Sept 30\nRevenue was $200M in FY2023 and $250M in FY2024."),
        src("## Period ended June 30\nRevenue was $200M in FY2023 and $250M in FY2024."),
        src("## Stub period\nRevenue was $200M in FY2023 and $250M in FY2024."),
    ):
        assert check_by_rule(split_claims(claim_growth)[0], ready([sub_src])) is None, (
            f"H-2 bypassed: {sub_src.text!r}"
        )

    lev_claim = split_claims("Debt was $500M and EBITDA was $100M, giving leverage of 5.0x ($500M / $100M).")[
        0
    ]
    for sub_lev in (
        src("Quarterly Results\n| Metric | Value |\n| --- | --- |\n| Debt | $500M |\n| EBITDA | $100M |"),
        src("Debt was $500M and EBITDA was $100M.", server="docs", ref="q3lev#0", title="Q3 10-Q"),
    ):
        assert check_by_rule(lev_claim, ready([sub_lev]), identities=net_debt_ids) is None

    csv_hdr = "import csv\nrows = list(csv.DictReader(open('data/a.csv')))\n"
    pd_hdr = "import pandas as pd\ndf = pd.read_csv('data/a.csv')\n"
    for bad_py in (
        csv_hdr + "h = []\nh.append(rows[0])\nh[0]['rev'] = 3442/10\nprint(rows[0]['rev'])",
        csv_hdr + "h = dict(a=rows[0])\nh['a']['rev'] = 3442/10\nprint(rows[0]['rev'])",
        csv_hdr + "def wrap(x): return x\nh = wrap(rows[0])\nh['rev'] = 3442/10\nprint(rows[0]['rev'])",
        pd_hdr + "h = {}\nh['a'] = df\nh['a']['rev'] = 3442/10\nprint(df['rev'].sum())",
        pd_hdr + "h = [[df]]\nh[0][0]['rev'] = 3442/10\nprint(df['rev'].sum())",
        pd_hdr + "a, b = (df, df)\na['rev'] = 3442/10\nprint(b['rev'].sum())",
        pd_hdr + "for d in [df]:\n    d['rev'] = 3442/10\nprint(df['rev'].sum())",
        pd_hdr + "import numpy as np\narr = np.asarray(df['rev'])\narr[0] = 3442/10\nprint(df['rev'].sum())",
        pd_hdr + "def mut(x):\n    x['rev'] = 3442/10\n    return x\ndf.pipe(mut)\nprint(df['rev'].sum())",
        pd_hdr
        + "import numpy as np\narr = df['rev'].to_numpy()\nnp.add(arr, 3442/10, out=arr)\nprint(arr.sum())",
        csv_hdr + "n = len(rows)\nprint(f'${n*3}{n*4}{n*4}.{n*2}M')",
        csv_hdr + "n = len(rows)\nprint(str(n*3) + str(n*4))",
        csv_hdr + "n = len(rows)\nprint('$', n*3, n*4, '.', n*2, 'M', sep='')",
        csv_hdr + "n = len(rows)\nprint(f'{n*3:4<3}')",
        pd_hdr + "print(pd.Series(df['rev'], name='$344' '.2M'))",
        pd_hdr + "print(pd.DataFrame(df['rev'], columns=['$344.2M']))",
        "import sqlite3, pandas as pd\nc = sqlite3.connect('data/a.db')\nprint(pd.read_sql('SELECT rev FROM t WHERE id = ?', c, params=[3442/10]))",
        "from os import write as w\nw(1, b'$344.2M\\n')",
        "import rich\nrich.print('$344.2M')",
        "input('$344.2M')",
        pd_hdr + "import numpy as np\nprint(np.full_like(df['rev'], 1000).sum())",
        pd_hdr + "import numpy as np\nn = df['rev'].sum()\nprint(np.maximum(n, 1000000))",
    ):
        assert not sb_ok(bad_py, None), f"M-1/M-2/L-4 sandbox forgery accepted:\n{bad_py}"

    for good_py in (
        pd_hdr + "print(df.sort_values('rev_2024')['rev_2024'].sum())",
        pd_hdr + "print(df.groupby('level_1')['rev_2024'].sum())",
        pd_hdr + "print(df.rename(columns={'rev_2024': 'Revenue FY2024'}).to_string())",
        "import openpyxl\nwb = openpyxl.load_workbook('data/model.xlsx', data_only=True)\nws = wb['Summary']\nprint(ws.cell(row=8, column=3).value)",
        "import openpyxl\nwb = openpyxl.load_workbook('data/model.xlsx', data_only=True)\nws = wb['Summary']\nvals = [r[0] for r in ws.iter_rows(min_row=2, max_row=30, values_only=True)]\nprint(sum(vals))",
        "import pandas as pd\ndf = pd.read_excel('data/model.xlsx', header=2)\nprint(df['rev_2024'].sum())",
        pd_hdr + "print(df.to_string(float_format=lambda x: f'{x:,.1f}'))",
        "import sqlite3\nc = sqlite3.connect('data/a.db')\nprint(c.execute('SELECT sum(rev_2024) FROM financials').fetchall())",
        "import duckdb\nc = duckdb.connect('data/a.duckdb')\nprint(c.execute('WITH base AS (SELECT rev_2024 FROM financials) SELECT sum(rev_2024) FROM base').fetchdf())",
    ):
        assert sb_ok(good_py, None), f"M-3 legitimate script rejected:\n{good_py}"

    t0 = time.monotonic()
    assert figures_in("\n" * 5_000 + "Revenue was $200M.")
    assert figures_in(" " * 5_000 + "Revenue was $200M.")
    assert (time.monotonic() - t0) < 0.25
    t1 = time.monotonic()
    assert not sb_ok(csv_hdr + f"print({'%' + '0' * 100_000!r} % len(rows))", None)
    assert (time.monotonic() - t1) < 0.25

    def _loc(_srv, _ref, _pg, quote):
        return EvidenceRef(server="docs", object_ref="doc#0", quote=quote or "")

    for bad_claim, expr, inps in (
        (
            "Taxes were $5,000M.",
            "a * b",
            [
                {"name": "a", "value": "$500M", "quote": "Income was $500M"},
                {"name": "b", "value": "10%", "quote": "Tax rate was 10%"},
            ],
        ),
        (
            "Combined yield was 200%.",
            "a * b",
            [
                {"name": "a", "value": "10%", "quote": "Rate A was 10%"},
                {"name": "b", "value": "20%", "quote": "Rate B was 20%"},
            ],
        ),
        (
            "Ratio was 2%.",
            "a / b",
            [
                {"name": "a", "value": "20%", "quote": "Rate A was 20%"},
                {"name": "b", "value": "10%", "quote": "Rate B was 10%"},
            ],
        ),
    ):
        f_bad = recheck(
            split_claims(bad_claim)[0],
            {"verdict": "calculated", "calculations": [{"expression": expr, "inputs": inps}]},
            _loc,
        )
        assert f_bad.verdict != "calculated", f"M-5 100x recheck error passed: {bad_claim}"

    f_good = recheck(
        split_claims("Taxes were $50M.")[0],
        {
            "verdict": "calculated",
            "calculations": [
                {
                    "expression": "a * b",
                    "inputs": [
                        {"name": "a", "value": "$500M", "quote": "Income was $500M"},
                        {"name": "b", "value": "10%", "quote": "Tax rate was 10%"},
                    ],
                }
            ],
        },
        _loc,
    )
    assert f_good.verdict == "calculated"

    assert verdict("Occupancy +25%.", src("Occupancy was 25%.")) is None
    assert verdict("Revenue was up 25%.", src("Rated A+, revenue was 25% of total.")) is None
    assert verdict("Higher revenue of $250M.", src("Revenue was $250M.")).verdict == "supported"
