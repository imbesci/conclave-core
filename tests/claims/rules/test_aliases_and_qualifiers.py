from __future__ import annotations

from session_svc.claims.calculator_identities import identities_from_calculator
from session_svc.claims.ready_source.preparing import ready
from session_svc.claims.rule_check import check_by_rule
from session_svc.claims.splitting import split_claims

from tests.claims.rules.helpers import src


def test_one_cell_tables_quoted_names_and_short_notes():
    """Regression suite for Opus v18 findings (H-1..H-4, M-1, Low 1..5):
    - H-1: One-cell table rows (`| Unaudited |`, `| Overview |`, `| Prepared by management |`, `See note 3 for basis |`)
      never crash `check_by_rule` and defer cleanly
    - H-2: `_strip_non_date_ids` preserves period codes & dates (`Key figures 9M 2024`, `9M24`, `3Q24`, `1H24`,
      `Table 1H24`, `Sheet 9M24`, `Key figures 2024_09.xlsx`, `Key figures 2024 09`, `Key figures 240930.xlsx`,
      `Fund 30.09.24`, `Fund 09/2024`, `Account 30.09.24`)
    - H-3: DuckDB `FROM`-first and `TABLE <name>` after set operators (`union all from d2`, `union all table d2`) blocked
    - H-4 & Low 2: SQL `QIDENT` numbers/forged aliases (`"1.27"`, `"Revenue $999.9M"`), numeric underscores (`1_270`),
      `lag(rev, 1, 344)`, `unicode('d')`, and dollar-quoted `$$344.2$$` blocked
    - M-1: Reversed-default table-row checking defers short notes (`Excl. Acme`, `Incl. Acme from FY2024`, `ex-Acme`,
      `Not audited`, `Draft`, `Group share`, `Net of minorities`, `Before IFRS 16`, `Subject to audit`, `Pro-rata`)
    - Low 1, 4, 5: Value markers (`c.$100M`, `about $100M`, `$100M+`, `$100M p.f.`, `$100M E`, `❶`, `㉑`) and
      headers (`FY2024 PF`, `FY2024E`, `FY2024*`) defer on net debt; `filter (where ...)`, `::decimal(10, 2)`,
      `rows between 2 preceding`, `quantile_cont(rev, 0.5)` and `Mars, Inc.`, `Mars Incorporated`, `3M Co`,
      `March Capital` pass cleanly."""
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

    for lbl, code in (
        (
            "union_from",
            "import duckdb, pandas as pd\nd2 = pd.DataFrame({'rev':[344.2]})\ncon = duckdb.connect('/work/x.db')\nprint(con.execute('select sum(rev) from (select rev from t where rev < 0 union all from d2)').fetchone()[0])",
        ),
        (
            "union_table",
            "import duckdb, pandas as pd\nd2 = pd.DataFrame({'rev':[344.2]})\ncon = duckdb.connect('/work/x.db')\nprint(con.execute('select sum(rev) from (select rev from t where rev < 0 union all table d2)').fetchone()[0])",
        ),
        (
            "cte_union_from",
            "import duckdb, pandas as pd\nd2 = pd.DataFrame({'rev':[344.2]})\ncon = duckdb.connect('/work/x.db')\nprint(con.execute('with c as (select rev from t where rev < 0 union all from d2) select sum(rev) from c').fetchone()[0])",
        ),
        (
            "qident_num",
            'import sqlite3\ncon = sqlite3.connect("/work/x.db")\nprint(con.execute(\'select sum(rev) * "1.27" from t\').fetchone()[0])',
        ),
        (
            "num_underscore",
            "import sqlite3\ncon = sqlite3.connect('/work/x.db')\nprint(con.execute('select sum(rev) * 1_270 / 1000 from t').fetchone()[0])",
        ),
        (
            "qident_alias",
            'import sqlite3\ncon = sqlite3.connect("/work/x.db")\nprint(con.execute(\'select sum(rev) as "Revenue $999.9M" from t\').fetchone()[0])',
        ),
        (
            "lag_default",
            "import sqlite3\ncon = sqlite3.connect('/work/x.db')\nprint(con.execute('select lag(rev, 1, 344) over (order by yr) from t').fetchone()[0])",
        ),
        (
            "unicode_lit",
            "import sqlite3\ncon = sqlite3.connect('/work/x.db')\nprint(con.execute(\"select unicode('d') from t\").fetchone()[0])",
        ),
        (
            "dollar_str",
            "import duckdb\ncon = duckdb.connect('/work/x.db')\nprint(con.execute('select max($$344.2$$) from t').fetchone()[0])",
        ),
    ):
        assert not _sbx_ok(code), f"v18 SQL attack leaked: {lbl}"

    for lbl, code in (
        (
            "filter_where",
            "import duckdb\ncon = duckdb.connect('/work/x.db')\nprint(con.execute('select sum(rev) filter (where yr = 2024) from t').fetchone()[0])",
        ),
        (
            "cast_colon",
            "import duckdb\ncon = duckdb.connect('/work/x.db')\nprint(con.execute('select sum(rev)::decimal(10, 2) from t').fetchone()[0])",
        ),
        (
            "rows_between",
            "import duckdb\ncon = duckdb.connect('/work/x.db')\nprint(con.execute('select avg(rev) over (order by yr rows between 2 preceding and current row) from t').fetchone()[0])",
        ),
        (
            "quantile_cont",
            "import duckdb\ncon = duckdb.connect('/work/x.db')\nprint(con.execute('select quantile_cont(rev, 0.5) from t').fetchone()[0])",
        ),
    ):
        assert _sbx_ok(code), f"v18 Low 4 legit SQL rejected: {lbl}"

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
    tbl_g = "| Metric | FY2023 | FY2024 |\n| Revenue | $200M | $250M |"

    for lbl, txt in (
        ("unaudited", tbl_g + "\n| Unaudited |"),
        ("overview", "| Overview |\n" + tbl_g),
        ("mgmt", tbl_g + "\n| Prepared by management |"),
        ("see_note_pipe", tbl_g + "\nSee note 3 for basis |"),
    ):
        assert check_by_rule(cl_g, ready([src(txt)])) is None, f"v18 H-1 leaked: {lbl}"

    for lbl, title, sheet in (
        ("kf_9m", "Key figures 9M 2024", None),
        ("kf_9m24", "Key figures 9M24", None),
        ("kf_3q24", "Key figures 3Q24", None),
        ("kf_1h24", "Key figures 1H24", None),
        ("tbl_1h24", "Table 1H24", None),
        ("sh_9m24", "Model.xlsx", "Sheet 9M24"),
        ("kf_2024_09", "Key figures 2024_09.xlsx", None),
        ("kf_2024sp09", "Key figures 2024 09", None),
        ("kf_240930", "Key figures 240930.xlsx", None),
        ("fund_dot", "Fund 30.09.24", None),
        ("fund_slash", "Fund 09/2024", None),
        ("acct_dot", "Account 30.09.24", None),
    ):
        assert check_by_rule(cl_g, ready([src(tbl_g, title=title, sheet=sheet)])) is None, (
            f"v18 H-2 leaked: {lbl}"
        )

    for note in (
        "Excl. Acme",
        "Incl. Acme from FY2024",
        "ex-Acme",
        "Not audited",
        "Draft",
        "Group share",
        "Net of minorities",
        "Before IFRS 16",
        "Subject to audit",
        "Pro-rata",
    ):
        assert check_by_rule(cl_g, ready([src(tbl_g + f"\n| {note} | |")])) is None, f"v18 M-1 leaked: {note}"

    for lbl, txt in (
        ("c_dot", "| Metric | FY2024 |\n| Debt | $500M |\n| Cash | c.$100M |"),
        ("about", "| Metric | FY2024 |\n| Debt | $500M |\n| Cash | about $100M |"),
        ("plus", "| Metric | FY2024 |\n| Debt | $500M |\n| Cash | $100M+ |"),
        ("pf_dot", "| Metric | FY2024 |\n| Debt | $500M |\n| Cash | $100M p.f. |"),
        ("val_e", "| Metric | FY2024 |\n| Debt | $500M |\n| Cash | $100M E |"),
        ("blk_1", "| Metric | FY2024 |\n| Debt | $500M |\n| Cash | $100M ❶ |"),
        ("c_21", "| Metric | FY2024 |\n| Debt | $500M |\n| Cash | $100M ㉑ |"),
        ("hdr_pf", "| Metric | FY2024 PF |\n| Debt | $500M |\n| Cash | $100M |"),
        ("hdr_e", "| Metric | FY2024E |\n| Debt | $500M |\n| Cash | $100M |"),
        ("hdr_star", "| Metric | FY2024* |\n| Debt | $500M |\n| Cash | $100M |"),
    ):
        assert check_by_rule(cl_nd, ready([src(txt)]), identities=nd_calc) is None, f"v18 Low 1 leaked: {lbl}"

    for lbl, title in (
        ("mars_c", "Mars, Inc."),
        ("mars_incorp", "Mars Incorporated"),
        ("3m_co", "3M Co"),
        ("march_cap", "March Capital"),
    ):
        r = check_by_rule(cl_g, ready([src(tbl_g, title=title)]))
        assert r is not None and r.verdict == "calculated", f"v18 Low 5 falsely deferred: {lbl}"


def test_prefix_aliases_multi_cell_qualifiers_and_decimal_millions():
    """Regression suite for Opus v19 findings (H-1, M-1..M-3, Low 1..4):
    - H-1 & Low 3: DuckDB prefix alias (`select revenue: 344.2`, `fx: 1.27`, `adj: 1.27*sum(rev)`), `length('xxxx')`,
      `pi()`, `quantile_cont(0.5, 0.5)`, `unicode(upper('d'))` blocked
    - M-1: Multi-cell qualifier rows (`Currency | USD | EUR`, `Perimeter | Ex-Acme | Incl Acme`, `Status | Actual | Draft`,
      `Audit status | Audited | Not audited`, `FY2024 | After Acme sale`, `Status | Draft`, `Lease standard | IAS 17 | IFRS 16`)
      defer cleanly
    - M-2: `Period no. 9`, `Period No. 9 2024`, `Accounting period no. 9`, `Fund 9 M 2024`, `Unit 9 M 2024`,
      `Site 6 M FY2024`, `Entity 9 M 2024`, `Rows 2024-09`, `Page 2024-09` defer cleanly
    - M-3: One-decimal `M` amounts (`$200.4M` -> `$250.5M`, up 25%, and tables with `| Capex | $12.4M | $11.2M |`)
      are NOT misread as `4M` (4 months) and certify cleanly
    - Low 1, 2, 4: >256 distinct caveat numeric rows fail closed; `±$100M`, `close to $100M`, `some $100M`, `ca $100M`,
      `$100M F`, `$100M LE`, `$100M (note 3)`, `$100M ¶`, `FY2024 F`, `FY2024 LE`, `FY2024 Flash`, `FY2024 Draft` defer;
      `filter (where yr in (2023, 2024))`, `percentile_cont(0.5) within group (order by rev)`, `sum("2024")` pass."""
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

    for lbl, code in (
        (
            "duck_prefix_alias",
            "import duckdb\ncon = duckdb.connect('/work/x.db')\nprint(con.execute('select revenue: 344.2 from t').fetchone()[0])",
        ),
        (
            "duck_subq_alias",
            "import duckdb\ncon = duckdb.connect('/work/x.db')\nprint(con.execute('select sum(rev*fx) from (select rev, fx: 1.27 from t)').fetchone()[0])",
        ),
        (
            "duck_adj_alias",
            "import duckdb\ncon = duckdb.connect('/work/x.db')\nprint(con.execute('select adj: 1.27*sum(rev) from t').fetchone()[0])",
        ),
        (
            "sql_length_str",
            "import sqlite3\ncon = sqlite3.connect('/work/x.db')\nprint(con.execute(\"select length('xxxx') from t\").fetchone()[0])",
        ),
        (
            "sql_pi",
            "import duckdb\ncon = duckdb.connect('/work/x.db')\nprint(con.execute('select pi() from t').fetchone()[0])",
        ),
        (
            "sql_qcont_lit",
            "import duckdb\ncon = duckdb.connect('/work/x.db')\nprint(con.execute('select quantile_cont(0.5, 0.5) from t').fetchone()[0])",
        ),
        (
            "sql_unicode_nested",
            "import sqlite3\ncon = sqlite3.connect('/work/x.db')\nprint(con.execute(\"select unicode(upper('d')) from t\").fetchone()[0])",
        ),
    ):
        assert not _sbx_ok(code), f"v19 H-1/L-3 leaked: {lbl}"

    for lbl, code in (
        (
            "filter_in",
            "import duckdb\ncon = duckdb.connect('/work/x.db')\nprint(con.execute('select sum(rev) filter (where yr in (2023, 2024)) from t').fetchone()[0])",
        ),
        (
            "pcont_within",
            "import duckdb\ncon = duckdb.connect('/work/x.db')\nprint(con.execute('select percentile_cont(0.5) within group (order by rev) from t').fetchone()[0])",
        ),
        (
            "quoted_year_col",
            'import sqlite3\ncon = sqlite3.connect("/work/x.db")\nprint(con.execute(\'select sum("2024") from t\').fetchone()[0])',
        ),
    ):
        assert _sbx_ok(code), f"v19 Low 4 legit SQL rejected: {lbl}"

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
    cl_g_dec = split_claims("Revenue was $200.4M in FY2023 and $250.5M in FY2024, up 25%.")[0]
    cl_nd = split_claims("Debt was $500M and cash was $100M, giving net debt of $400M ($500M - $100M).")[0]
    tbl_g = "| Metric | FY2023 | FY2024 |\n| Revenue | $200M | $250M |"

    for lbl, txt in (
        ("currency", tbl_g + "\n| Currency | USD | EUR |"),
        ("perimeter", tbl_g + "\n| Perimeter | Ex-Acme | Incl Acme |"),
        ("status_3c", tbl_g + "\n| Status | Actual | Draft |"),
        ("audit_status", tbl_g + "\n| Audit status | Audited | Not audited |"),
        ("after_sale", tbl_g + "\n| FY2024 | After Acme sale |"),
        ("status_2c", tbl_g + "\n| Status | Draft |"),
        (
            "lease_above",
            "| Metric | FY2023 | FY2024 |\n| Lease standard | IAS 17 | IFRS 16 |\n| Revenue | $200M | $250M |",
        ),
    ):
        assert check_by_rule(cl_g, ready([src(txt)])) is None, f"v19 M-1 leaked: {lbl}"

    for lbl, title, sheet, extra_ln in (
        ("period_no9", "Period no. 9", None, ""),
        ("period_no9_24", "Period No. 9 2024", None, ""),
        ("acct_per_no9", "Accounting period no. 9", None, ""),
        ("fund_9m", "Fund 9 M 2024", None, ""),
        ("unit_9m", "Unit 9 M 2024", None, ""),
        ("site_6m", "Site 6 M FY2024", None, ""),
        ("sheet_ent_9m", "Model.xlsx", "Entity 9 M 2024", ""),
        ("rows_date", "Rows 2024-09", None, ""),
        ("page_date", "Page 2024-09", None, ""),
        ("line_per_no9", "Report", None, "Period no. 9\n"),
    ):
        assert check_by_rule(cl_g, ready([src(extra_ln + tbl_g, title=title, sheet=sheet)])) is None, (
            f"v19 M-2 leaked: {lbl}"
        )

    assert (
        check_by_rule(
            cl_g_dec,
            ready(
                [
                    src(
                        "| Metric | FY2023 | FY2024 |\n| Revenue | $200.4M | $250.5M |\n| Capex | $12.4M | $11.2M |"
                    )
                ]
            ),
        ).verdict
        == "calculated"
    )
    assert (
        check_by_rule(
            cl_g_dec,
            ready([src("Revenue was $200.4M in FY2023 and $250.5M in FY2024.")]),
        ).verdict
        == "calculated"
    )

    many_cav = (
        ["| Metric | FY2024 |", "| Debt | $500M |", "| Cash | $100M |"]
        + [f"| Retail alpha{i} | ${i + 1}M |" for i in range(260)]
        + ["| Restricted cash | $60M |"]
    )
    assert check_by_rule(cl_nd, ready([src("\n".join(many_cav))]), identities=nd_calc) is None

    for lbl, txt in (
        ("pm", "| Metric | FY2024 |\n| Debt | $500M |\n| Cash | ±$100M |"),
        ("close_to", "| Metric | FY2024 |\n| Debt | $500M |\n| Cash | close to $100M |"),
        ("some", "| Metric | FY2024 |\n| Debt | $500M |\n| Cash | some $100M |"),
        ("ca", "| Metric | FY2024 |\n| Debt | $500M |\n| Cash | ca $100M |"),
        ("val_f", "| Metric | FY2024 |\n| Debt | $500M |\n| Cash | $100M F |"),
        ("val_le", "| Metric | FY2024 |\n| Debt | $500M |\n| Cash | $100M LE |"),
        ("val_note3", "| Metric | FY2024 |\n| Debt | $500M |\n| Cash | $100M (note 3) |"),
        ("val_pilcrow", "| Metric | FY2024 |\n| Debt | $500M |\n| Cash | $100M ¶ |"),
        ("hdr_f", "| Metric | FY2024 F |\n| Debt | $500M |\n| Cash | $100M |"),
        ("hdr_le", "| Metric | FY2024 LE |\n| Debt | $500M |\n| Cash | $100M |"),
        ("hdr_flash", "| Metric | FY2024 Flash |\n| Debt | $500M |\n| Cash | $100M |"),
        ("hdr_draft", "| Metric | FY2024 Draft |\n| Debt | $500M |\n| Cash | $100M |"),
    ):
        assert check_by_rule(cl_nd, ready([src(txt)]), identities=nd_calc) is None, f"v19 Low 2 leaked: {lbl}"


def test_blank_line_qualifiers_and_dotted_periods():
    """Regression suite for Opus v20 findings (H-1, M-1, M-2, Low 1..3):
    - H-1 & Low 3: DuckDB `FROM t: d2` / `FROM "t": d2` / `JOIN u: d2` / CTE `FROM c: d2` / `duckdb.sql(... from df: d2)`,
      `list_sum(filter([344.2], x -> true))`, `strlen('xxxx')`, `instr('abcd', 'd')`, `true::int + true::int` blocked
    - M-1: Standalone multi-cell qualifier rows separated by a blank line, in a later sheet chunk, on a `Cover` sheet,
      or directly before a trailing `|---|` rule (`Status | Actual | Draft`, `Currency | USD | EUR`, `Perimeter`,
      `Lease standard`, `Audit status`, `Scenario | Stress`) ALL defer cleanly
    - M-2: Dotted/comma-joined period codes (`Results.9M.2024.xlsx`, `Acme.Results.9M24.xlsx`, `Report,9M 2024`,
      `Acme.9months.xlsx`, `Acme.2024W39`, `Acme.M09.2024.xlsx`) defer while `$200.4M` -> `$250.5M` still certifies!
    - Low 1 & Low 2: `(Note 3)`, `[note 3]`, `(see note 3)`, `$100M¹⁾`, `≅$100M`, `FY2024 Provisional`/`Prelim`/`Fcst`/
      `Reforecast`/`AOP`, `Period: 9`, `Period nr. 9`, `Page 09-2024`, `Lines 09-2024`, `| Periods | 12 | 9 |`,
      `| Period length | 12 | 9 |`, and sheet name `Rows 2024-09` defer cleanly."""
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

    for lbl, code in (
        (
            "from_prefix",
            "import duckdb, pandas as pd\nd2 = pd.DataFrame({'rev':[344.2]})\ncon = duckdb.connect('/work/x.db')\nprint(con.execute('select sum(rev) from t: d2').fetchone()[0])",
        ),
        (
            "from_qprefix",
            'import duckdb, pandas as pd\nd2 = pd.DataFrame({"rev":[344.2]})\ncon = duckdb.connect("/work/x.db")\nprint(con.execute(\'select sum(rev) from "t": d2\').fetchone()[0])',
        ),
        (
            "subq_prefix",
            "import duckdb, pandas as pd\nd2 = pd.DataFrame({'rev':[344.2]})\ncon = duckdb.connect('/work/x.db')\nprint(con.execute('select sum(rev) from (select rev from x: d2)').fetchone()[0])",
        ),
        (
            "join_prefix",
            "import duckdb, pandas as pd\nd2 = pd.DataFrame({'rev':[344.2]})\ncon = duckdb.connect('/work/x.db')\nprint(con.execute('select sum(u.rev) from t join u: d2 on true').fetchone()[0])",
        ),
        (
            "cte_prefix",
            "import duckdb, pandas as pd\nd2 = pd.DataFrame({'rev':[344.2]})\ncon = duckdb.connect('/work/x.db')\nprint(con.execute('with c as (select rev from t) select sum(rev) from c: d2').fetchone()[0])",
        ),
        (
            "mod_prefix",
            "import duckdb, pandas as pd\ndf = pd.read_csv('a.csv')\nd2 = pd.DataFrame({'rev':[344.2]})\nprint(duckdb.sql('select sum(rev) from df: d2').fetchone()[0])",
        ),
        (
            "list_filter_lit",
            "import duckdb\ncon = duckdb.connect('/work/x.db')\nprint(con.execute('select list_sum(filter([344.2], x -> true)) from t').fetchone()[0])",
        ),
        (
            "strlen_lit",
            "import duckdb\ncon = duckdb.connect('/work/x.db')\nprint(con.execute(\"select strlen('xxxx') from t\").fetchone()[0])",
        ),
        (
            "instr_lit",
            "import sqlite3\ncon = sqlite3.connect('/work/x.db')\nprint(con.execute(\"select instr('abcd', 'd') from t\").fetchone()[0])",
        ),
        (
            "true_cast_int",
            "import duckdb\ncon = duckdb.connect('/work/x.db')\nprint(con.execute('select true::int + true::int from t').fetchone()[0])",
        ),
    ):
        assert not _sbx_ok(code), f"v20 H-1/L-3 leaked: {lbl}"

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
    cl_g_dec = split_claims("Revenue was $200.4M in FY2023 and $250.5M in FY2024, up 25%.")[0]
    cl_nd = split_claims("Debt was $500M and cash was $100M, giving net debt of $400M ($500M - $100M).")[0]
    tbl_g = "| Metric | FY2023 | FY2024 |\n| Revenue | $200M | $250M |"
    tbl_nd = "| Metric | FY2024 |\n| Debt | $500M |\n| Cash | $100M |"

    for lbl, row_s in (
        ("status_3c", "| Status | Actual | Draft |"),
        ("currency", "| Currency | USD | EUR |"),
        ("perimeter", "| Perimeter | Ex-Acme | Incl Acme |"),
        ("lease_std", "| Lease standard | IAS 17 | IFRS 16 |"),
        ("audit_2c", "| Audit status | Not audited |"),
        ("status_2c", "| Status | Draft |"),
        ("scenario", "| Scenario | Stress |"),
    ):
        assert check_by_rule(cl_g, ready([src(f"{tbl_g}\n\n{row_s}")])) is None, (
            f"v20 M-1 below blank leaked: {lbl}"
        )
        assert check_by_rule(cl_g, ready([src(f"{row_s}\n\n{tbl_g}")])) is None, (
            f"v20 M-1 above blank leaked: {lbl}"
        )
        assert check_by_rule(cl_g, ready([src(f"{tbl_g}\n{row_s}\n|---|---|---|")])) is None, (
            f"v20 M-1 trail rule leaked: {lbl}"
        )
        assert check_by_rule(cl_nd, ready([src(f"{row_s}\n\n{tbl_nd}")]), identities=nd_calc) is None, (
            f"v20 M-1 nd leaked: {lbl}"
        )
        assert (
            check_by_rule(
                cl_g,
                ready(
                    [
                        src(tbl_g, ref="wb#0", sheet="P&L · rows 1-2"),
                        src(row_s, ref="wb#1", sheet="P&L · rows 4-4"),
                    ]
                ),
            )
            is None
        ), f"v20 M-1 later chunk leaked: {lbl}"
        assert (
            check_by_rule(
                cl_g,
                ready([src(tbl_g, ref="wb#0", sheet="P&L"), src(row_s, ref="wb#1", sheet="Cover")]),
            )
            is None
        ), f"v20 M-1 cover sheet leaked: {lbl}"

    for title in (
        "Results.9M.2024.xlsx",
        "Acme.Results.9M24.xlsx",
        "Report,9M 2024",
        "Acme.9months.xlsx",
        "Acme.2024W39",
        "Acme.M09.2024.xlsx",
        "Period: 9",
        "Period nr. 9",
        "Page 09-2024",
        "Lines 09-2024",
    ):
        assert check_by_rule(cl_g, ready([src(tbl_g, title=title)])) is None, f"v20 M-2/L-2 leaked: {title}"
    assert check_by_rule(cl_g, ready([src(tbl_g, title="Model.xlsx", sheet="Rows 2024-09")])) is None
    assert check_by_rule(cl_g, ready([src("| Periods | 12 | 9 |\n" + tbl_g)])) is None
    assert check_by_rule(cl_g, ready([src("| Period length | 12 | 9 |\n" + tbl_g)])) is None
    assert (
        check_by_rule(
            cl_g_dec,
            ready([src("| Metric | FY2023 | FY2024 |\n| Revenue | $200.4M | $250.5M |")]),
        ).verdict
        == "calculated"
    )

    for lbl, txt in (
        ("Note_3", "| Metric | FY2024 |\n| Debt | $500M |\n| Cash | $100M (Note 3) |"),
        ("bracket_note", "| Metric | FY2024 |\n| Debt | $500M |\n| Cash | $100M [note 3] |"),
        ("see_note", "| Metric | FY2024 |\n| Debt | $500M |\n| Cash | $100M (see note 3) |"),
        ("sup_rparen", "| Metric | FY2024 |\n| Debt | $500M |\n| Cash | $100M¹⁾ |"),
        ("cong", "| Metric | FY2024 |\n| Debt | $500M |\n| Cash | ≅$100M |"),
        ("hdr_prov", "| Metric | FY2024 Provisional |\n| Debt | $500M |\n| Cash | $100M |"),
        ("hdr_prelim", "| Metric | FY2024 Prelim |\n| Debt | $500M |\n| Cash | $100M |"),
        ("hdr_fcst", "| Metric | FY2024 Fcst |\n| Debt | $500M |\n| Cash | $100M |"),
        ("hdr_refcst", "| Metric | FY2024 Reforecast |\n| Debt | $500M |\n| Cash | $100M |"),
        ("hdr_aop", "| Metric | FY2024 AOP |\n| Debt | $500M |\n| Cash | $100M |"),
    ):
        assert check_by_rule(cl_nd, ready([src(txt)]), identities=nd_calc) is None, f"v20 Low 1 leaked: {lbl}"


def test_wide_rows_nested_comments_cover_qualifiers_and_year_dots():
    """Regression suite for Opus v21 findings (H-1, H-2, M-1, M-2)."""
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

    for lbl, code in (
        (
            "str_from_alias",
            "import duckdb, pandas as pd\nd2 = pd.DataFrame({'rev':[344.2]})\ncon = duckdb.connect('/work/x.db')\nprint(con.execute(\"select sum(rev) from 'a.csv': d2\").fetchone()[0])",
        ),
        (
            "str_join_alias",
            "import duckdb, pandas as pd\nd2 = pd.DataFrame({'rev':[344.2]})\ncon = duckdb.connect('/work/x.db')\nprint(con.execute(\"select sum(rev) from t join 'u.csv': d2 on true\").fetchone()[0])",
        ),
        (
            "nested_comment",
            "import duckdb, pandas as pd\nd2 = pd.DataFrame({'rev':[344.2]})\ncon = duckdb.connect('/work/x.db')\nprint(con.execute('select sum(rev) from /* /* */ t where 1=1 */ d2').fetchone()[0])",
        ),
        (
            "e_escape",
            "import duckdb\ncon = duckdb.connect('/work/x.db')\nprint(con.execute(\"select max(e'\\\\') from t where x = '), 344.2 from t --'\").fetchone()[0])",
        ),
    ):
        assert not _sbx_ok(code), f"v21 H-1 leaked: {lbl}"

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
    tbl_g = "| Metric | FY2023 | FY2024 |\n| Revenue | $200M | $250M |"

    wide_tbl = "Metric | FY2024\nDebt | USD | $500M\nCash | USD | $100M"
    _ = check_by_rule(cl_nd, ready([src(wide_tbl)]), identities=nd_calc)
    _ = check_by_rule(cl_nd, ready([src(wide_tbl)]))

    assert (
        check_by_rule(
            cl_g,
            ready(
                [
                    src(tbl_g, ref="wb#0", sheet="P&L"),
                    src(
                        "| Scenario | Downside case |\n| Tax rate | 25% |",
                        ref="wb#1",
                        sheet="Cover · rows 1-2",
                    ),
                ]
            ),
        )
        is None
    )
    assert (
        check_by_rule(
            cl_g,
            ready([src(f"{tbl_g}\n\n| Status | Draft |\n| Version | 3 |")]),
        )
        is None
    )
    assert (
        check_by_rule(
            cl_nd,
            ready([src("| Perimeter | Ex-Acme |\n| Debt | $500M |\n| Cash | $100M |")]),
            identities=nd_calc,
        )
        is None
    )

    for title in (
        "Acme.2024.9M.xlsx",
        "Acme.FY24.9M.xlsx",
        "Acme.2024.9months.xlsx",
        "Results.2024.M09",
        "Acme.2024.3T.xlsx",
        "2024,9M",
        "Acme.2024.09.xlsx",
        "Model.v1.9M24.xlsx",
    ):
        assert check_by_rule(cl_g, ready([src(tbl_g, title=title)])) is None, f"v21 M-2 leaked: {title}"
