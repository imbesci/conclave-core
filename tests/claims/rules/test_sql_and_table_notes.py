from __future__ import annotations

from session_svc.claims.calculator_identities import identities_from_calculator
from session_svc.claims.ready_source.preparing import ready
from session_svc.claims.rule_check import check_by_rule
from session_svc.claims.splitting import split_claims

from tests.claims.rules.helpers import src


def test_sql_words_table_notes_superscripts_and_framing():
    """Regression suite for Opus v16 findings (H-1, H-2, M-1, M-2a, M-2b, M-3, Low 1-5):
    - H-1: Real quote-aware SQL lexer + fail-closed DuckDB connection tracking (`with`, `from duckdb import connect`,
      chained/ternary/list conns, `unnest`/`range`/`json_each`, subquery + comma/JOIN, ON + comma, fake CTE in string,
      `/*` in string) + `pl.col` `"expr"` taint blocking untainted `pl.DataFrame(...).select(pl.col(...))`
    - H-2 + Low 5: Sub-annual column/title labels (`9M24A`, `1H24PF`, `FY24H1A`, `Pd 9`, `30-09`, `PnL_2409`, `15/09`,
      `9A/3F`, `9 Act + 3 Fcst`, `Period IX`, `KW39`, `2024W39`, `3T24`, `Halbjahr`, `Septembre`, `¾ year`) rejected;
      `2024-12-31`, `31/12/2024`, `Project March`, `Store 200115` allowed
    - M-1 + Low 1 + Low 2: Pipe/tab table note/basis rows, raw Unicode superscripts (`Cash¹`, `FY2024¹`, `$100M¹`),
      expanded markers (`(A)`, `(ii)`, `(PF)`, `#`, `^a`, `(*)`), heading caveats, and `FY2024 as acquired`
    - M-2a + M-2b + Low 3: Callback mutations (`sort`/`filter` `r.update(...)`), exception outer-var leaks, `'34. million'`
      rejected; ordinary SQL (`*1.0/count(*)`, `100*sum/sum`, `/1000000`, `count(1)`, `case then 1 else 0`, `union all`,
      `where yr = ?`, `round(cast/nullif, 2)`, `duckdb.connect()` + `read_csv_auto`/`df` + `.sql`), ordinary Python
      (`if not r['rev']: continue`, `enumerate(x, 1)`, `N=5; nlargest(N, ...)`, `d.get(k, 0) + ...`, `Counter.most_common`,
      `json.dumps(..., indent=2)`, `.str[:4].astype(int)`, `pl.col('year') == 2024`), and benign labels accepted
    - M-3: Cross-doc framing KV conflicts (`Entity 12,001/12,002`, `Section 4.1/4.2`, `Unit 5B/5K`, `Ownership 100%/60%`,
      `Facility $250M TLB/RCF`, `Case Base/Downside 5.0x`) rejected
    - Low 4: Italic stripping across quotes, em-dash, and apostrophe (`"*4.1x*"`, `*4.1x*—then`, `*4.1x*'s`)."""
    from session_svc.claims import splitting
    from session_svc.claims.code_check import provenance
    from session_svc.claims.evidence import figures
    from session_svc.claims.periods import comparing

    fig = figures.figures_in("$344.2M")[0]

    for label, code in (
        (
            "with_duckdb",
            "import duckdb, pandas as pd\ndf = pd.DataFrame({'rev': [120.1, 110.0, 114.1]})\nwith duckdb.connect('/work/x.db') as con:\n    print(con.execute('select sum(rev) from df').fetchone()[0])",
        ),
        (
            "from_duckdb",
            "from duckdb import connect\nimport pandas as pd\ndf = pd.DataFrame({'rev': [120.1, 110.0, 114.1]})\ncon = connect('/work/x.db')\nprint(con.execute('select sum(rev) from df').fetchone()[0])",
        ),
        (
            "chained_duckdb",
            "import duckdb, pandas as pd\ndf = pd.DataFrame({'rev': [120.1, 110.0, 114.1]})\nprint(duckdb.connect('/work/x.db').execute('select sum(rev) from df').fetchone()[0])",
        ),
        (
            "ternary_duckdb",
            "import duckdb, pandas as pd\ndf = pd.DataFrame({'rev': [120.1, 110.0, 114.1]})\ncon = duckdb.connect('/work/x.db') if True else duckdb.connect('/work/y.db')\nprint(con.execute('select sum(rev) from df').fetchone()[0])",
        ),
        (
            "list_duckdb",
            "import duckdb, pandas as pd\ndf = pd.DataFrame({'rev': [120.1, 110.0, 114.1]})\nprint([duckdb.connect('/work/x.db')][0].execute('select sum(rev) from df').fetchone()[0])",
        ),
        (
            "unnest",
            "import duckdb\ncon = duckdb.connect('/work/x.db')\nprint(con.execute('select sum(v) from unnest([172.1*2]) u(v)').fetchone()[0])",
        ),
        (
            "range",
            "import duckdb\ncon = duckdb.connect('/work/x.db')\nprint(con.execute('select max(range) from range(345)').fetchone()[0])",
        ),
        (
            "json_each_sqlite",
            "import sqlite3\ncon = sqlite3.connect('/work/x.db')\nprint(con.execute(\"select value from json_each('[344.2]')\").fetchone()[0])",
        ),
        (
            "subq_unnest",
            "import duckdb, pandas as pd\ndf = pd.read_csv('a.csv')\ncon = duckdb.connect('/work/x.db')\nprint(con.execute('select sum(v) from (select rev from df) x, unnest([172.1*2]) u(v)').fetchone()[0])",
        ),
        (
            "subq_join_typed",
            "import duckdb, pandas as pd\ndf = pd.read_csv('a.csv')\ntyped_df = pd.DataFrame({'rev': [344.2]})\ncon = duckdb.connect('/work/x.db')\nprint(con.execute('select sum(typed_df.rev) from (select rev from df) x join typed_df on true').fetchone()[0])",
        ),
        (
            "on_comma_typed",
            "import duckdb, pandas as pd\nd2 = pd.read_csv('a.csv')\ntyped_df = pd.DataFrame({'rev': [344.2]})\ncon = duckdb.connect('/work/x.db')\nprint(con.execute('select sum(typed_df.rev) from d2 join d2 on true, typed_df').fetchone()[0])",
        ),
        (
            "fake_cte_str",
            "import duckdb, pandas as pd\ndf = pd.DataFrame({'rev': [344.2]})\ncon = duckdb.connect('/work/x.db')\nprint(con.execute(\"select sum(rev) from df where b <> ', df as ('\").fetchone()[0])",
        ),
        (
            "comment_in_str",
            "import sqlite3\ncon = sqlite3.connect('/work/x.db')\nprint(con.execute(\"select '/*', 172.1*2, '*/' from df\").fetchone()[1])",
        ),
        (
            "pl_col_untrusted",
            "import polars as pl\nprint(pl.DataFrame({'rev': [120.1, 224.1]}).select(pl.col('rev').sum()).item())",
        ),
        (
            "cb_sort_mut",
            "import csv\nrows = list(csv.DictReader(open('a.csv')))\nrows.sort(key=lambda r: r.update(rev=172.1*2) or 0)\nprint(rows[0]['rev'])",
        ),
        (
            "cb_filter_mut",
            "import csv\nrows = list(csv.DictReader(open('a.csv')))\nout = list(filter(lambda r: r.update(rev=172.1*2) or True, rows))\nprint(out[0]['rev'])",
        ),
        (
            "exc_outer_var",
            "import csv\n_ = list(csv.DictReader(open('a.csv')))\nv = [172.1*2]\ntry:\n    {}[v[0]]\nexcept KeyError as e:\n    print('Revenue', e)",
        ),
        (
            "list_34_million",
            "import csv\nn = len(list(csv.DictReader(open('a.csv'))))\nprint('34. million', n)",
        ),
    ):
        assert not provenance._sandbox_code_provenance_ok(code, fig), f"v16 attack passed: {label}"

    for label, code in (
        (
            "sql_float_div",
            "import sqlite3\ncon = sqlite3.connect('/work/x.db')\nprint(con.execute('select sum(a)*1.0/count(*) from t').fetchone()[0])",
        ),
        (
            "sql_100_pct",
            "import sqlite3\ncon = sqlite3.connect('/work/x.db')\nprint(con.execute('select 100*sum(a)/sum(b) from t').fetchone()[0])",
        ),
        (
            "sql_div_1m",
            "import sqlite3\ncon = sqlite3.connect('/work/x.db')\nprint(con.execute('select sum(rev)/1000000 from t').fetchone()[0])",
        ),
        (
            "sql_count_1",
            "import sqlite3\ncon = sqlite3.connect('/work/x.db')\nprint(con.execute('select count(1) from t').fetchone()[0])",
        ),
        (
            "sql_case_1_0",
            "import sqlite3\ncon = sqlite3.connect('/work/x.db')\nprint(con.execute('select sum(case when yr = 2024 then 1 else 0 end) from t').fetchone()[0])",
        ),
        (
            "sql_union_all",
            "import sqlite3\ncon = sqlite3.connect('/work/x.db')\nprint(con.execute('select rev from t1 union all select rev from t2').fetchall())",
        ),
        (
            "sql_param_where",
            "import sqlite3\ncon = sqlite3.connect('/work/x.db')\nprint(con.execute('select sum(rev) from t where yr = ?', (2024,)).fetchone()[0])",
        ),
        (
            "sql_round_cast_nullif",
            "import sqlite3\ncon = sqlite3.connect('/work/x.db')\nprint(con.execute('select round(cast(sum(a) as float)/nullif(sum(b), 0), 2) from t').fetchone()[0])",
        ),
        (
            "duck_mem_csv",
            "import duckdb\ncon = duckdb.connect()\nprint(con.sql(\"select sum(rev) from read_csv_auto('a.csv')\").fetchone()[0])",
        ),
        (
            "duck_mem_df",
            "import duckdb, pandas as pd\ndf = pd.read_csv('a.csv')\ncon = duckdb.connect()\nprint(con.sql('select sum(rev) from df').fetchone()[0])",
        ),
        (
            "duck_mod_csv",
            "import duckdb\nprint(duckdb.sql(\"select sum(rev) from read_csv_auto('x.csv')\").fetchone()[0])",
        ),
        (
            "if_not_cont",
            "import csv\nt=0\nfor r in csv.DictReader(open('a.csv')):\n    if not r['rev']: continue\n    t += float(r['rev'])\nprint(t)",
        ),
        (
            "enum_1",
            "import csv\nfor i, r in enumerate(csv.DictReader(open('a.csv')), 1):\n    print(i, r['rev'])",
        ),
        (
            "nlargest_N",
            "import pandas as pd\ndf = pd.read_csv('a.csv')\nN = 5\nprint(df.nlargest(N, 'rev')['rev'].sum())",
        ),
        (
            "d_get_0",
            "import csv\nd = {}\nfor r in csv.DictReader(open('a.csv')):\n    k = r['cat']\n    d[k] = d.get(k, 0) + float(r['rev'])\nprint(d['A'])",
        ),
        (
            "counter_mc",
            "from collections import Counter\nimport csv\nc = Counter(r['cat'] for r in csv.DictReader(open('a.csv')))\nprint(c.most_common(3))",
        ),
        ("json_indent", "import json\ndata = json.load(open('a.json'))\nprint(json.dumps(data, indent=2))"),
        (
            "str_slice_astype",
            "import pandas as pd\ndf = pd.read_csv('a.csv')\ndf['yr'] = df['date'].str[:4].astype(int)\nprint(df['rev'].sum())",
        ),
        (
            "pl_filter_2024",
            "import polars as pl\ndf = pl.read_csv('a.csv')\nprint(df.filter(pl.col('year') == 2024).select(pl.col('rev').sum()).item())",
        ),
        (
            "lbl_ltm",
            "import pandas as pd\ndf = pd.read_csv('a.csv')\nprint('LTM (12 months):', df['rev'].sum())",
        ),
        (
            "lbl_year_to",
            "import pandas as pd\ndf = pd.read_csv('a.csv')\nprint('Year to 31 Dec 2024:', df['rev'].sum())",
        ),
        (
            "lbl_fy23_24",
            "import pandas as pd\ndf = pd.read_csv('a.csv')\nprint('FY2023-24:', df['rev'].sum())",
        ),
        (
            "lbl_ifrs16",
            "import pandas as pd\ndf = pd.read_csv('a.csv')\nprint('Pre-IFRS 16:', df['rev'].sum())",
        ),
    ):
        assert provenance._sandbox_code_provenance_ok(code, fig), f"v16 legit script rejected: {label}"

    for bad_p in (
        "9M24A",
        "3Q24A",
        "1H24A",
        "1H24E",
        "1H24PF",
        "FY24H1A",
        "Pd 9 2024",
        "9months 2024",
        "30-09",
        "30.09",
        "2024 09 30",
        "24_09_30",
        "PnL_24_09",
        "PnL_2409",
        "PnL_0924",
        "PnL 09-24",
        "PnL 2024 09",
        "30_09_24",
        "As at 30-09",
        "15/09",
        "9A/3F",
        "9 Act + 3 Fcst",
        "Per 9",
        "Period IX",
        "KW39",
        "2024W39",
        "T3 2024",
        "3T24",
        "Halbjahr 2024",
        "Septembre 2024",
        "¾ year",
    ):
        assert comparing._text_has_non_annual_period(bad_p, is_scope_header=True), f"v16 H-2 missed: {bad_p}"
    for ok_p in (
        "2024-12-31",
        "31/12/2024",
        "Project March",
        "Store 200115",
        "FY2024",
        "FY2024A",
        "12M24",
        "Annual Report 2024",
    ):
        assert not comparing._text_has_non_annual_period(ok_p, is_scope_header=True), (
            f"v16 Low 5 false pos: {ok_p}"
        )

    nd_calc = identities_from_calculator(
        {
            "title": "Credit",
            "inputs": [
                {"name": "debt", "label": "Debt", "type": "currency"},
                {"name": "cash", "label": "Cash", "type": "currency"},
            ],
            "formulas": [
                {"name": "net_debt", "label": "Net debt", "formula": "debt - cash", "format": "currency"}
            ],
        }
    )
    cl_nd = split_claims("Debt was $500M and cash was $100M, giving net debt of $400M ($500M - $100M).")[0]
    cl_g = split_claims("Revenue was $200M in FY2023 and $250M in FY2024, up 25%.")[0]

    assert (
        check_by_rule(
            cl_nd, ready([src("| Metric | FY2024 |\n| Debt | $500M |\n| Cash | $100M |")]), identities=nd_calc
        ).verdict
        == "calculated"
    )
    assert (
        check_by_rule(
            cl_g,
            ready([src("| Metric | FY2023 | FY2024 |\n| Revenue | $200M | $250M |")]),
            identities=nd_calc,
        ).verdict
        == "calculated"
    )

    for label, sources_list, cl in (
        (
            "pipe_note_same",
            [
                src(
                    "| Metric | FY2024 |\n| Debt | $500M |\n| Cash | $100M |\n| Note | Of the cash, $60M is restricted. |"
                )
            ],
            cl_nd,
        ),
        (
            "pipe_escrow",
            [
                src(
                    "| Metric | FY2024 |\n| Debt | $500M |\n| Cash | $100M |\n| Cash includes $60M held in escrow | |"
                )
            ],
            cl_nd,
        ),
        (
            "pipe_notes_sheet",
            [
                src("| Metric | FY2024 |\n| Debt | $500M |\n| Cash | $100M |", ref="wb#0", sheet="BS"),
                src("| Note | Of the cash, $60M is restricted. |", ref="wb#1", sheet="Notes"),
            ],
            cl_nd,
        ),
        (
            "pipe_basis",
            [
                src(
                    "| Metric | FY2023 | FY2024 |\n| Basis | Actual | Pro forma |\n| Revenue | $200M | $250M |"
                )
            ],
            cl_g,
        ),
        (
            "pipe_restated",
            [
                src(
                    "| Metric | FY2023 | FY2024 |\n| Revenue | $200M | $250M |\n| Note | The FY2024 figure is restated | |"
                )
            ],
            cl_g,
        ),
        ("super_cash", [src("| Metric | FY2024 |\n| Debt | $500M |\n| Cash¹ | $100M |")], cl_nd),
        ("super_fy", [src("| Metric | FY2023 | FY2024¹ |\n| Revenue | $200M | $250M |")], cl_g),
        ("super_val", [src("| Metric | FY2024 |\n| Debt | $500M |\n| Cash | $100M¹ |")], cl_nd),
        ("low1_A", [src("| Metric | FY2024 |\n| Debt | $500M |\n| Cash (A) | $100M |")], cl_nd),
        ("low1_ii", [src("| Metric | FY2024 |\n| Debt | $500M |\n| Cash (ii) | $100M |")], cl_nd),
        ("low1_PF", [src("| Metric | FY2023 | FY2024 (PF) |\n| Revenue | $200M | $250M |")], cl_g),
        ("low1_hash", [src("| Metric | FY2024 |\n| Debt | $500M |\n| Cash# | $100M |")], cl_nd),
        ("low1_caret", [src("| Metric | FY2024 |\n| Debt | $500M |\n| Cash^a | $100M |")], cl_nd),
        ("low1_star_paren", [src("| Metric | FY2024 |\n| Debt | $500M |\n| Cash (*) | $100M |")], cl_nd),
        (
            "low2_heading",
            [
                src(
                    "## Of the cash, $60M is restricted.\n| Metric | FY2024 |\n| Debt | $500M |\n| Cash | $100M |"
                )
            ],
            cl_nd,
        ),
        (
            "low2_short_acquired",
            [src("FY2024 as acquired\n| Metric | FY2023 | FY2024 |\n| Revenue | $200M | $250M |")],
            cl_g,
        ),
    ):
        assert check_by_rule(cl, ready(sources_list), identities=nd_calc) is None, (
            f"v16 M-1/Low1-2 leaked: {label}"
        )

    cl_nd_2doc = split_claims(
        "Debt was $500M (`doc-a`) and cash was $100M (`doc-b`), giving net debt of $400M ($500M - $100M)."
    )[0]
    for k, v1, v2 in (
        ("Entity", "12,001", "12,002"),
        ("Section", "4.1", "4.2"),
        ("Unit", "5B", "5K"),
        ("Ownership", "100%", "60%"),
        ("Facility", "$250M TLB", "$250M RCF"),
        ("Case", "Base 5.0x", "Downside 5.0x"),
    ):
        sa = src(f"Acme Corp\n| {k} | {v1} |\n| Debt | $500M |", ref="doc-a#0", title="Summary")
        sb = src(f"Acme Corp\n| {k} | {v2} |\n| Cash | $100M |", ref="doc-b#0", title="Summary")
        assert check_by_rule(cl_nd_2doc, ready([sa, sb]), identities=nd_calc) is None, f"v16 M-3 leaked: {k}"

    assert splitting._plain('"*4.1x*"') == '"4.1x"'
    assert splitting._plain("*4.1x*—then") == "4.1x—then"
    assert splitting._plain("*4.1x*'s") == "4.1x's"
    assert splitting._plain("2*3") == "2*3"


def test_sql_scopes_named_parameters_and_comparables():
    """Regression suite for Opus v17 findings (H-1..H-3, M-1..M-3, Low 1..6):
    - H-1: Lexical CTE scoping (blocks CTE self-ref `with df as (... from df)`, forward refs, `main.d2`, `select (from d2)`)
    - H-2: Named SQL placeholders (`:fx`, `$fx`, `%(fx)s`, `@fx`) blocked in SELECT projections (incl. `pd.read_sql(params=...)`)
    - H-3 & Low 3 & Low 5: `_strip_non_date_ids` preserves real dates (`Key figures 2024-09.xlsx`, `Key figures 202409`,
      `Figures 30-09-2024`, `Sheet 2024-09`) & sub-annual codes (`1S24`, `S1 24`, `9 mois`, `9 meses`, `R3M`, `YTG`,
      `2024年9月`, `No. of periods | 9`) while allowing `Mars Inc`, `Mayo Clinic`, `3M Company`, `LTM Sep-24`,
      `FYE June 2024`, `Source: Company filings`, and unrelated `Adjusted EBITDA`/`Restricted cash` rows
    - M-1 & Low 4: Short table notes (`Wholesale arm only`, `(1) | Wholesale arm only`, `trapped`, `client money`,
      `forecast`, `Includes Acme`) and value markers (`⁽¹⁾`, `①`, `PF`, `>`, `~`) defer cleanly
    - M-2 & Low 1 & Low 2: Comprehension target aliasing (`[r.update(...) for r in rows]`, `any(...)`, `d.values()`,
      `[adj(r) for r in rows]`), `itertools.groupby(key=...)`, `heapq.nlargest(key=...)`, `sum(..., start=...)`,
      and `double(344.2)` / `char(51,52,52)` blocked
    - M-3: `SELECT * FROM t`, Polars `&`/`|`/`is_in`/`sort`, SQL `lag`/`substr`/`ratio - 1`/`EXISTS (SELECT 1 ...)`,
      `CAST(... AS DECIMAL(10, 2))`, and `with closing(sqlite3.connect(...))` all pass."""
    from session_svc.claims.evidence import sources as evidence_sources

    cl_sbx = split_claims("Revenue was $344.2M.")[0]

    def _sbx_ok(code: str) -> bool:
        s = evidence_sources.Source(
            server="sandbox",
            object_ref="s#1",
            task_id="t1",
            title="calc",
            text="Revenue: $344.2M",
            label_id=None,
            kind="sandbox_cell",
            code=code,
            inputs=["data.csv"],
        )
        r = check_by_rule(cl_sbx, ready([s]))
        return r is not None and r.verdict == "calculated"

    for label, code in (
        (
            "cte_self_mod",
            "import duckdb, pandas as pd\ndf = pd.DataFrame({'segment':['US','EU'],'rev':[120.1,224.1]})\nprint(duckdb.sql('with df as (select segment, rev from df where rev > 0) select sum(rev) from df').fetchone()[0])",
        ),
        (
            "cte_self_disk",
            "import duckdb, pandas as pd\ndf = pd.DataFrame({'rev':[120.1,224.1]})\ncon = duckdb.connect('/work/x.db')\nprint(con.execute('with df as (select rev from df) select sum(rev) from df').fetchone()[0])",
        ),
        (
            "cte_fwd",
            "import duckdb, pandas as pd\nd2 = pd.DataFrame({'rev':[120.1,224.1]})\ncon = duckdb.connect('/work/x.db')\nprint(con.execute('with a as (select rev from d2), d2 as (select rev from t) select sum(rev) from a').fetchone()[0])",
        ),
        (
            "qual_main_d2",
            "import duckdb, pandas as pd\nd2 = pd.DataFrame({'rev':[120.1,224.1]})\ncon = duckdb.connect('/work/x.db')\nprint(con.execute('select sum(rev) from main.d2').fetchone()[0])",
        ),
        (
            "from_shorthand",
            "import duckdb, pandas as pd\nd2 = pd.DataFrame({'rev':[120.1,224.1]})\ncon = duckdb.connect('/work/x.db')\nprint(con.execute('select (from d2) from t').fetchone()[0])",
        ),
        (
            "named_colon",
            "import sqlite3\ncon = sqlite3.connect('/work/x.db')\nprint(con.execute('select sum(rev) * :fx from t', {'fx': 1.27}).fetchone()[0])",
        ),
        (
            "named_dollar",
            "import duckdb\ncon = duckdb.connect('/work/x.db')\nprint(con.execute('select sum(rev) * $fx from t', {'fx': 1.27}).fetchone()[0])",
        ),
        (
            "named_pyfmt",
            "import sqlite3\ncon = sqlite3.connect('/work/x.db')\nprint(con.execute('select sum(rev) * %(fx)s from t', {'fx': 1.27}).fetchone()[0])",
        ),
        (
            "pd_read_sql_named",
            "import sqlite3, pandas as pd\ncon = sqlite3.connect('/work/x.db')\ndf = pd.read_sql('select sum(rev) + :g from t', con, params={'g': 100.0})\nprint(df.iloc[0, 0])",
        ),
        (
            "comp_mut",
            "import csv\nwith open('a.csv') as f: rows = list(csv.DictReader(f))\n[r.update(rev=float(r['rev'])*1.27) for r in rows]\nprint(sum(r['rev'] for r in rows))",
        ),
        (
            "comp_helper",
            "import csv\ndef adj(r): r['rev'] = 344.2\nwith open('a.csv') as f: rows = list(csv.DictReader(f))\n_ = [adj(r) for r in rows]\nprint(sum(r['rev'] for r in rows))",
        ),
        (
            "any_mut",
            "import csv\nwith open('a.csv') as f: rows = list(csv.DictReader(f))\nany(r.update(rev=344.2) for r in rows)\nprint(sum(r['rev'] for r in rows))",
        ),
        (
            "d_values_mut",
            "import json\nwith open('a.json') as f: d = json.load(f)\n[r.update(rev=344.2) for r in d.values()]\nprint(sum(r['rev'] for r in d.values()))",
        ),
        (
            "groupby_key_mut",
            "import csv, itertools\nwith open('a.csv') as f: rows = list(csv.DictReader(f))\nlist(itertools.groupby(rows, key=lambda r: r.update(rev=344.2)))\nprint(sum(r['rev'] for r in rows))",
        ),
        (
            "nlargest_key_mut",
            "import csv, heapq\nwith open('a.csv') as f: rows = list(csv.DictReader(f))\nheapq.nlargest(2, rows, key=lambda r: r.update(rev=344.2) or 0)\nprint(sum(r['rev'] for r in rows))",
        ),
        (
            "sum_kw_start",
            "import csv\nwith open('a.csv') as f: rows = list(csv.DictReader(f))\nprint(sum((float(r['rev']) for r in rows), start=172.1*2))",
        ),
        (
            "sql_double",
            "import sqlite3\ncon = sqlite3.connect('/work/x.db')\nprint(con.execute('select double(344.2) from t').fetchone()[0])",
        ),
        (
            "sql_char",
            "import sqlite3\ncon = sqlite3.connect('/work/x.db')\nprint(con.execute('select char(51,52,52) from t').fetchone()[0])",
        ),
    ):
        assert not _sbx_ok(code), f"v17 attack leaked: {label}"

    for label, code in (
        (
            "select_star",
            "import sqlite3, pandas as pd\ncon = sqlite3.connect('/work/x.db')\ndf = pd.read_sql('SELECT * FROM t', con)\nprint(df['rev'].sum())",
        ),
        (
            "polars_bitand",
            "import polars as pl\ndf = pl.read_csv('a.csv')\nprint(df.filter((pl.col('year') == 2024) & (pl.col('segment') == 'US')).select(pl.col('rev').sum()).item())",
        ),
        (
            "polars_isin",
            "import polars as pl\ndf = pl.read_csv('a.csv')\nprint(df.filter(pl.col('segment').is_in(['US', 'EU'])).select(pl.col('rev').sum()).item())",
        ),
        (
            "polars_sort",
            "import polars as pl\ndf = pl.read_csv('a.csv')\nprint(df.sort('rev').select(pl.col('rev').sum()).item())",
        ),
        (
            "sql_lag",
            "import sqlite3\ncon = sqlite3.connect('/work/x.db')\nprint(con.execute('select lag(rev, 1) over (order by yr) from t').fetchone()[0])",
        ),
        (
            "sql_substr",
            "import sqlite3\ncon = sqlite3.connect('/work/x.db')\nprint(con.execute('select substr(dt, 1, 4), sum(rev) from t group by 1').fetchone()[1])",
        ),
        (
            "sql_ratio_m1",
            "import sqlite3\ncon = sqlite3.connect('/work/x.db')\nprint(con.execute('select sum(b)*1.0/sum(a)-1 from t').fetchone()[0])",
        ),
        (
            "sql_exists",
            "import sqlite3\ncon = sqlite3.connect('/work/x.db')\nprint(con.execute('select sum(rev) from t where exists (select 1 from u where u.id = t.id)').fetchone()[0])",
        ),
        (
            "with_closing",
            "from contextlib import closing\nimport sqlite3\nwith closing(sqlite3.connect('/work/x.db')) as con:\n    print(con.execute('select sum(rev) from t').fetchone()[0])",
        ),
        (
            "sql_cast_dec",
            "import sqlite3\ncon = sqlite3.connect('/work/x.db')\nprint(con.execute('select cast(sum(rev) as decimal(10, 2)) from t').fetchone()[0])",
        ),
    ):
        assert _sbx_ok(code), f"v17 legit script rejected: {label}"

    nd_calc = identities_from_calculator(
        {
            "title": "Credit",
            "inputs": [
                {"name": "debt", "label": "Debt", "type": "currency"},
                {"name": "cash", "label": "Cash", "type": "currency"},
            ],
            "formulas": [
                {"name": "net_debt", "label": "Net debt", "formula": "debt - cash", "format": "currency"}
            ],
        }
    )
    cl_g = split_claims("Revenue was $200M in FY2023 and $250M in FY2024, up 25%.")[0]
    cl_nd = split_claims("Debt was $500M and cash was $100M, giving net debt of $400M ($500M - $100M).")[0]
    tbl_g = "Metric | 2023 | 2024\nRevenue | $200M | $250M"

    for lbl, title, sheet, txt in (
        ("kf_2024-09", "Key figures 2024-09.xlsx", None, tbl_g),
        ("kf_202409", "Key figures 202409", None, tbl_g),
        ("fig_3009", "Figures 30-09-2024", None, tbl_g),
        ("sh_2024-09", "Report.xlsx", "Sheet 2024-09", tbl_g),
        ("1S24", "1S24 Report", None, tbl_g),
        ("S1_24", "S1 24 Report", None, tbl_g),
        ("9_mois", "9 mois 2024", None, tbl_g),
        ("9_meses", "9 meses 2024", None, tbl_g),
        ("R3M", "R3M Results", None, tbl_g),
        ("YTG", "YTG Outlook", None, tbl_g),
        ("zh_date", "2024年9月", None, tbl_g),
        ("no_periods", "Report", None, "| No. of periods | 9 |\n" + tbl_g),
    ):
        assert check_by_rule(cl_g, ready([src(txt, title=title, sheet=sheet)])) is None, (
            f"v17 H-3/L-3 leaked: {lbl}"
        )

    for lbl, txt, cl in (
        (
            "wholesale_only",
            "| Metric | FY2024 |\n| Debt | $500M |\n| Cash | $100M |\n| Wholesale arm only | |",
            cl_nd,
        ),
        (
            "fn_1_wholesale",
            "| Metric | FY2024 |\n| Debt | $500M |\n| Cash | $100M |\n| (1) | Wholesale arm only |",
            cl_nd,
        ),
        (
            "trapped",
            "| Metric | FY2024 |\n| Debt | $500M |\n| Cash | $100M |\n| Of the cash, $60M is trapped | |",
            cl_nd,
        ),
        (
            "client_money",
            "| Metric | FY2024 |\n| Debt | $500M |\n| Cash | $100M |\n| Cash includes client money | |",
            cl_nd,
        ),
        (
            "fy_forecast",
            "| Metric | FY2023 | FY2024 |\n| Revenue | $200M | $250M |\n| FY2024 is a forecast | | |",
            cl_g,
        ),
        (
            "incl_acme",
            "| Metric | FY2023 | FY2024 |\n| Revenue | $200M | $250M |\n| Includes Acme from FY2024 | | |",
            cl_g,
        ),
        ("super_paren", "| Metric | FY2024 |\n| Debt | $500M |\n| Cash | $100M⁽¹⁾ |", cl_nd),
        ("circled", "| Metric | FY2024 |\n| Debt | $500M |\n| Cash | $100M ① |", cl_nd),
        ("val_pf", "| Metric | FY2024 |\n| Debt | $500M |\n| Cash | $100M PF |", cl_nd),
        ("gt_val", "| Metric | FY2024 |\n| Debt | $500M |\n| Cash | >$100M |", cl_nd),
        ("tilde_val", "| Metric | FY2024 |\n| Debt | $500M |\n| Cash | ~$100M |", cl_nd),
        (
            "restr_cash_on_nd",
            "| Metric | FY2024 |\n| Debt | $500M |\n| Cash | $100M |\n| Restricted cash | $60M |",
            cl_nd,
        ),
    ):
        assert check_by_rule(cl, ready([src(txt)]), identities=nd_calc) is None, f"v17 M-1/L-4 leaked: {lbl}"

    for lbl, title, txt in (
        ("mars_inc", "Mars Inc", tbl_g),
        ("mayo_clinic", "Mayo Clinic", tbl_g),
        ("3m_company", "3M Company", tbl_g),
        ("ltm_sep24", "LTM Sep-24", tbl_g),
        ("fye_june24", "FYE June 2024", tbl_g),
        ("source_line", "Report", tbl_g + "\nSource: Company filings"),
        (
            "adj_ebitda_on_rev",
            "Report",
            "| Metric | 2023 | 2024 |\n| Revenue | $200M | $250M |\n| Adjusted EBITDA | $100M | $120M |",
        ),
        (
            "restr_cash_on_rev",
            "Report",
            "| Metric | 2023 | 2024 |\n| Revenue | $200M | $250M |\n| Restricted cash | $60M | $70M |",
        ),
    ):
        r = check_by_rule(cl_g, ready([src(txt, title=title)]))
        assert r is not None and r.verdict == "calculated", f"v17 L-5 falsely deferred: {lbl}"
