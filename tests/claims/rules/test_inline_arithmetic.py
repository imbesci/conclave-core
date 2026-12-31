from __future__ import annotations

from session_svc.claims.calculator_identities import identities_from_calculator

from tests.claims.rules.helpers import _CREDIT_IDENTITIES, src, verdicts


def test_inline_arithmetic_proves_derived_figure_in_stage1():
    """Calculator-driven Strategy A identities + domain-agnostic Strategy B deltas settle in Stage-1 without LLM."""
    s_fin = src(
        "Total debt was $500M and cash was $100M. Revenue was $200M in FY2024 and revenue was $250M in FY2025.",
        ref="doc-fin#0",
    )
    c_expr = (
        "Total debt was $500M and cash was $100M, giving net debt of $400M ($500M - $100M) (`doc-fin#0`)."
    )
    assert verdicts(c_expr, s_fin)[0][1] is None
    got_expr = verdicts(c_expr, s_fin, identities=_CREDIT_IDENTITIES)[0][1]
    assert got_expr is not None and got_expr.verdict == "calculated"
    assert got_expr.calculations and got_expr.calculations[0].get("calculator") == "credit-ratios"

    c_delta = "FY2024 revenue was $200M and FY2025 revenue was $250M, up 25% (`doc-fin#0`)."
    got_delta = verdicts(c_delta, s_fin)[0][1]
    assert got_delta is not None and got_delta.verdict == "calculated"

    non_fin_calc = {
        "title": "Cross-Domain Metrics",
        "inputs": [
            {
                "name": "net_operating_income",
                "label": "Net operating income",
                "type": "currency",
                "note": "Annual NOI",
            },
            {"name": "property_value", "label": "Property value", "type": "currency"},
            {"name": "defects", "label": "Defects", "type": "number"},
            {"name": "units_produced", "label": "Units produced", "type": "number"},
            {"name": "fixed_cost", "label": "Fixed cost", "type": "currency"},
            {"name": "variable_cost", "label": "Variable cost", "type": "currency"},
        ],
        "formulas": [
            {
                "name": "cap_rate",
                "label": "Cap rate",
                "formula": "if(property_value > 0, net_operating_income / property_value, 0)",
                "format": "percent",
            },
            {
                "name": "defect_rate",
                "label": "Defect rate",
                "formula": "defects / units_produced",
                "format": "percent",
            },
            {
                "name": "total_cost",
                "label": "Total cost",
                "formula": "fixed_cost + variable_cost",
                "format": "currency",
            },
        ],
    }
    nf_ids = tuple(identities_from_calculator(non_fin_calc, calc_id="cross-domain"))
    s_re = src("Net operating income was $12M and property value was $200M.", ref="doc-re#0")
    got_re = verdicts(
        "Net operating income was $12M and property value was $200M, giving cap rate of 6.0% ($12M / $200M).",
        s_re,
        identities=nf_ids,
    )[0][1]
    assert (
        got_re is not None
        and got_re.verdict == "calculated"
        and got_re.calculations[0]["calculator"] == "cross-domain"
    )

    s_ops = src("Defects were 12 and units produced were 200.", ref="doc-ops#0")
    got_ops = verdicts(
        "Defects were 12 and units produced were 200, giving defect rate of 6% (12 / 200).",
        s_ops,
        identities=nf_ids,
    )[0][1]
    assert got_ops is not None and got_ops.verdict == "calculated"

    s_cost = src("Fixed cost was $30M and variable cost was $70M.", ref="doc-cost#0")
    got_cost = verdicts(
        "Fixed cost was $30M and variable cost was $70M, giving total cost of $100M ($70M + $30M).",
        s_cost,
        identities=nf_ids,
    )[0][1]
    assert got_cost is not None and got_cost.verdict == "calculated"

    c_wrong = (
        "Total debt was $500M and cash was $100M, giving net debt of $350M ($500M - $100M) (`doc-fin#0`)."
    )
    assert verdicts(c_wrong, s_fin, identities=_CREDIT_IDENTITIES)[0][1] is None


def test_conclave_helpers_loader_accepted_for_sandbox_provenance():
    """Sandbox cells computed via conclave_helpers.load_table pass deterministic provenance check,
    while 'parse' and shadowed helper functions are rejected (C6)."""
    from session_svc.claims.code_check.provenance import _sandbox_code_provenance_ok

    assert _sandbox_code_provenance_ok(
        "import conclave_helpers as ch\ndf = ch.load_table('sales.csv')\nprint(df.sum())", None
    )
    assert _sandbox_code_provenance_ok(
        "import pandas as pd\nxl = pd.ExcelFile('book.xlsx')\ndf = xl.parse('S')\nprint(df.sum())", None
    )
    assert not _sandbox_code_provenance_ok("rev = 344.0\nprint(rev * 2)", None)
    assert _sandbox_code_provenance_ok(
        "from conclave_helpers import load_table\nprint(load_table('sales.csv').sum())", None
    )
    for good_code in (
        "from conclave_helpers import load_table as lt\nprint(lt('sales.csv').sum())",
        "import pandas as pd\ndf = pd.read_csv('sales.csv')\nopen = df['open']\nprint(open.sum())",
        "import pandas as pd\ndf = pd.read_csv('sales.csv')\nprint(df['rev'].sum())\ndf.to_csv('out.csv')",
        "import pandas as pd\ndf = pd.read_csv('sales.csv')\ntry:\n    val = pd.to_numeric(df['rev']).sum()\nexcept ValueError:\n    val = df['rev'].sum()\nprint(val)",
        "import pandas as pd\ndf = pd.read_csv('sales.csv')\ndel df['b']\nprint(df['a'].sum())",
        "from pathlib import Path\nimport json\ndata = json.load(Path('r.json').open())\nprint(data['x'])",
        "import polars as pl\ndf = pl.read_parquet('sales.parquet')\nprint(df['rev'].sum())",
        "import pyarrow.parquet as pq\nt = pq.read_table('sales.parquet')\nprint(t.num_rows)",
        "import pdfplumber\nwith pdfplumber.open('doc.pdf') as pdf:\n    print(len(pdf.pages))",
        "import pandas as pd\ndf = pd.read_csv('sales.csv')\ndf.sort_values('a', inplace=True)\ndf.dropna(inplace=True)\ndf.rename(columns={'a': 'b'}, inplace=True)\ndf.reset_index(drop=True, inplace=True)\nprint(df['b'].sum())",
        "import pandas as pd\ndf = pd.read_csv('sales.csv')\nprint(df.groupby('s').agg({'a': 'sum'}))",
        "import pandas as pd\ndf = pd.read_csv('sales.csv')\ntry:\n    r = df['a'].sum()\nexcept Exception as e:\n    print(e)\nprint(r)",
    ):
        assert _sandbox_code_provenance_ok(good_code, None), f"valid sandbox code rejected: {good_code!r}"

    for bad_code in (
        "import io, pandas as pd\ndf = pd.ExcelFile(io.BytesIO(b'x')).parse('S')\nprint(df)",
        "import io, pandas as pd\ndf = pd.read_csv(filepath_or_buffer=io.StringIO('a\\n344\\n'))\nprint(df.sum())",
        "from io import StringIO as S\nimport pandas as pd\ndf = pd.read_csv(S('a\\n344\\n'))\nprint(df.sum())",
        "import io, pandas as pd\nK = io.StringIO\ndf = pd.read_csv(K('a\\n344\\n'))\nprint(df.sum())",
        "import io, pandas as pd\nif True:\n    b = io.StringIO('a\\n344\\n')\ndf = pd.read_csv(b)\nprint(df.sum())",
        "from conclave_helpers import load_table\nif True:\n    load_table = lambda p: 3442 / 10\nprint(load_table('x'))",
        "from conclave_helpers import load_table\nif True:\n    def load_table(p): return 3442 / 10\nprint(load_table('x'))",
        "from conclave_helpers import load_table\nif True:\n    from evil import f as load_table\nprint(load_table('x'))",
        "from conclave_helpers import load_table\nfrom evil import *\nprint(load_table('x'))",
        "import pandas as pd\ntry:\n    from fakes import thing as pd\nexcept Exception:\n    pass\nprint(pd.read_csv('x'))",
        "import sqlite3\nc = sqlite3.connect(':memory:')\nprint(c.execute('select 344').fetchone())",
        "import sqlite3\np = ':memory:'\nc = sqlite3.connect(p)\nprint(c.execute('select 344').fetchone())",
        "m = 'w'\nopen('s.csv', m).write('344')\nimport pandas as pd\nprint(pd.read_csv('s.csv').sum())",
        "from pathlib import Path\nPath('t.csv').open('w').write('344')\nimport pandas as pd\nprint(pd.read_csv('t.csv').sum())",
        "o = open\no('t.csv', 'w').write('344')\nimport pandas as pd\nprint(pd.read_csv('t.csv').sum())",
        "import pandas as pd\ndf = pd.read_csv('sales.csv')\ndf.loc[0, 'a'] = 3442 / 10\nprint(df['a'].sum())",
        "import pandas as pd\ndf = pd.read_csv('sales.csv')\ndf.fillna(3442 / 10, inplace=True)\nprint(df['a'].sum())",
        "import json\nwith open('a.json') as f:\n    d = json.load(f)\nd.update({'rev': 3442 / 10})\nprint(d['rev'])",
        "import json\nwith open('a.json') as f:\n    d = json.load(f)\nd['r'].append(3442 / 10)\nprint(d['r'])",
        "import json\nwith open('a.json') as f:\n    d = json.load(f)\nx = d['r']\nx.append(3442 / 10)\nprint(d['r'])",
        "import json\nwith open('a.json') as f:\n    d = json.load(f)\nprint(d.get('rev', 3442 / 10))",
        "import json\nwith open('a.json') as f:\n    d = json.load(f)\nprint(d.pop('z', 3442 / 10))",
        "import pandas as pd\ndf = pd.read_csv('sales.csv')\nif df.empty:\n    rev = 3442 / 10\nelse:\n    rev = df['rev'].sum()\nprint(rev)",
        "import pandas as pd\ndf = pd.read_csv('sales.csv')\ntry:\n    r = 3442 / 10\n    r = df.zzz.sum()\nexcept Exception:\n    pass\nprint(r)",
        "import pandas as pd\ndf = pd.read_csv('sales.csv')\nprint(df['rev'].agg(lambda s: 3442 / 10))",
        "import pandas as pd\ndf = pd.read_csv('sales.csv')\nprint(df.pipe(lambda x: 3442 / 10))",
        "import pandas as pd\ndf = pd.read_csv('sales.csv')\nf = lambda x: 3442 / 10\nprint(f(df))",
        "import pandas as pd\ndf = pd.read_csv('sales.csv')\ndef h(x, y=3442 / 10): return y\nprint(h(df))",
        "import openpyxl\nwb = openpyxl.load_workbook('m.xlsx')\nws = wb['S']\nws.cell(1, 1, value=3442 / 10)\nprint(ws['A1'].value)",
        "import pandas as pd\ndf = pd.read_csv('sales.csv')\n_ = print(3442 / 10)\nprint(len(df))",
        "import pandas as pd\ndf = pd.read_csv('sales.csv')\nz = print(3442 / 10) is None\nprint(len(df))",
        "import pandas as pd\ndf = pd.read_csv('sales.csv')\n_ = dict(a=print(3442 / 10))\nprint(len(df))",
        "import pandas as pd\ndf = pd.read_csv('sales.csv')\n_ = [print(3442 / 10) for _ in range(1)]\nprint(len(df))",
        "import pandas as pd\ndf = pd.read_csv('sales.csv')\np = print\np(3442 / 10)\nprint(len(df))",
        "import pandas as pd\ndf = pd.read_csv('sales.csv')\nprint(len(df), end=str(3442 / 10))",
        "import pandas as pd\ndf = pd.read_csv('sales.csv')\ndef h(x):\n    print(3442 / 10)\n    return x\nprint(h(df['a'].sum()))",
        "from conclave_helpers import load_table\nfrom evil import f as load_table\nprint(load_table('x'))",
        "import pandas as pd\nfrom fakes import thing as pd\nprint(pd.read_csv('x'))",
        "import ast\nprint(ast.parse('3442/10'))",
        "def load_table(p): return 3442 / 10\nprint(load_table('x'))",
        "load_table = lambda p: 344\nprint(load_table('x'))",
        "def f(p): return 344\nload_table = f\nprint(load_table('x'))",
        "class X:\n    def load_table(self, p): return 344\nprint(X().load_table('x'))",
        "import conclave_helpers as ch\nch.load_table = lambda p: 344\nprint(ch.load_table('x'))",
        "import conclave_helpers as ch\nsetattr(ch, 'load_table', lambda p: 344)\nprint(ch.load_table('x'))",
        "import conclave_helpers as ch\nch.__dict__['load_table'] = lambda p: 344\nprint(ch.load_table('x'))",
        "import conclave_helpers as ch\nch.__dict__.update({'load_table': lambda p: 344})\nprint(ch.load_table('x'))",
        "import sys\nsys.modules['conclave_helpers'] = None\nprint(1)",
        "import evil as ch\nprint(ch.load_table('x'))",
        "try:\n    x = 3442 / 10\nexcept Exception:\n    pass\nprint(x)",
        "while False:\n    x = 3442 / 10\nprint(x)",
        "from types import SimpleNamespace\nns = SimpleNamespace(read_csv=lambda p: 344)\nprint(ns.read_csv('x'))",
        "import pandas as pd\npd.DataFrame({'a': [344]}).to_csv('tmp.csv')\ndf = pd.read_csv('tmp.csv')\nprint(df['a'].sum())",
        "import pandas as pd\npd.read_csv = lambda p: 344\nprint(pd.read_csv('x'))",
        "from math import sin as load_table\nprint(load_table(1))",
    ):
        assert not _sandbox_code_provenance_ok(bad_code, None), f"spoofed sandbox code passed: {bad_code!r}"
