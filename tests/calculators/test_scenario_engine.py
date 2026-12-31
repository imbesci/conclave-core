"""The calculator's formula language and document checks. `scenario_cases.json` is shared with the engine in the browser."""

from __future__ import annotations

import copy
import json
import math
from pathlib import Path

import pytest
from session_svc.calculators.formula.grammar import FormulaError
from session_svc.calculators.formula.parser import parse
from session_svc.calculators.model.formats import ScenarioProblems, format_value
from session_svc.calculators.model.normalising import load, normalise
from session_svc.calculators.plain_words import describe

CASES = json.loads((Path(__file__).parents[1] / "scenario_cases.json").read_text())


def _with(*formulas: tuple[str, str], **changes) -> dict:
    doc = copy.deepcopy(CASES["context"])
    doc["formulas"] += [{"name": n, "formula": f} for n, f in formulas]
    return {**doc, "outputs": [formulas[0][0]] if formulas else ["flow"], **changes}


def _problems(doc: dict) -> str:
    with pytest.raises(ScenarioProblems) as e:
        normalise(doc)
    return "\n".join(e.value.problems)


def agrees(got, want) -> bool:
    if isinstance(want, list):
        return (
            isinstance(got, list)
            and len(got) == len(want)
            and all(agrees(g, w) for g, w in zip(got, want, strict=True))
        )
    if want is None or isinstance(want, bool) or isinstance(got, bool):
        return got is want or (want is None and not isinstance(got, (int, float)))
    return isinstance(got, (int, float)) and math.isclose(got, want, rel_tol=1e-9, abs_tol=1e-12)


@pytest.mark.parametrize("case", CASES["expressions"], ids=lambda c: c[0])
def test_expressions_give_the_reference_answer(case):
    model = load(normalise(_with(("answer", case[0])))[0])
    got = model.run().values["answer"]
    assert agrees(got, case[1]), (case, got)


def test_whole_calculators_give_the_reference_answers():
    for case in CASES["documents"]:
        model = load(normalise(case["document"])[0])
        for run in case["runs"]:
            done = model.run(model.read_values(run["values"]))
            for name, want in run["expect"].items():
                assert agrees(done.values[name], want), (name, done.values[name], want)
            for r in model.results(done):
                assert r.tone == run.get("tones", {}).get(r.name, r.tone)


def test_normalising_twice_changes_nothing_and_fills_in_ranges():
    for case in [{"document": _with(("answer", "sum(flow)"))}, *CASES["documents"]]:
        doc, _ = normalise(case["document"])
        assert normalise(doc) == (doc, normalise(case["document"])[1])
        assert json.loads(json.dumps(doc)) == doc
        for i in doc["inputs"]:
            if i["type"] in ("number", "percent", "bps", "multiple", "currency"):
                values = i["default"] if isinstance(i["default"], list) else [i["default"]]
                assert i["min"] <= min(values) and max(values) <= i["max"] and i["step"] > 0
    for value in (-20, -0.3, 0, 7, 0.001, 250000):
        i = normalise(
            {
                "title": "t",
                "inputs": [{"name": "a", "default": value}],
                "formulas": [{"name": "b", "formula": "a"}],
                "outputs": ["b"],
            }
        )[0]["inputs"][0]
        assert i["min"] <= value <= i["max"] and i["min"] < i["max"]


@pytest.mark.parametrize(
    ("formula", "mentions"),
    [
        ("amuont * 2", ["`amuont`", "`amount`"]),
        ("averge(flow)", ["`averge`"]),
        ("average(flow)", ["`avg`"]),
        ("flow * 2 + last(growht)", ["`growth`"]),
        ("prev(amount, 0)", ["`amount`"]),
        ("prev(flow)", ["`prev`", "2"]),
        ("1 < 2 < 3", ["and"]),
        ("-amount ^ 2", ["-(a^b)"]),
        ("2 ^ 3 ^ 2", ["brackets"]),
        ("amount + flag", ["if(test, 1, 0)"]),
        ("if(amount, 1, 2)", ["x > 0"]),
        ('region = "Nroth"', ['"North"']),
        ("region + 1", ["a choice"]),
        ('"North"', ["choice"]),
        ("1,000 + 1", [","]),
        ("max(1,000)", ["1000000"]),
        ("$5 + 1", ["$"]),
        ("5m + 1", ["5m"]),
        ("amount * (1 + rate", [")"]),
        ("amount amount", ["amount"]),
        ("", ["missing"]),
        ("flow[3]", ["at("]),
        ("amount & flag", ["and"]),
        ("amount.real", ["dots"]),
        ("__import__('os')", ["__import__"]),
        ("margin * 2", ["lookup(margin"]),
        ("lookup(margin, region)", ["margin"]),
        ("lookup(flow, 2)", ["advance", "margin"]),
        ("last(amount)", ["`last`"]),
        ("prev(flow * 2, 0)", ["`prev`"]),
        ("(" * 30 + "1" + ")" * 30, ["nested"]),
        ("round(amount, 0.5)", ["whole number"]),
        ("round(amount, rate)", ["whole number"]),
        ("not " * 30 + "flag", ["nested"]),
        ("+".join(["1"] * 200), ["too long"]),
        ("1+" * 400 + "1", ["600"]),
    ],
)
def test_a_wrong_formula_says_what_to_change(formula, mentions):
    said = _problems(_with(("answer", formula)))
    assert "formulas.answer" in said
    for m in mentions:
        assert m in said, said


def test_circles_name_the_way_round():
    said = _problems(_with(("a", "c + 1"), ("b", "a * 2"), ("c", "b - 1")))
    assert "`a` needs `c`, `c` needs `b`, `b` needs `a`" in said
    assert "prev(a, start)" in _problems(_with(("a", "a + flow")))
    assert "goes round in a circle" in _problems(_with(("a", "prev(a, 1) + sum(a)")))
    doc, _ = normalise(_with(("total", "sum(b)"), ("a", "prev(b, 1) + 1"), ("b", "a * 2")))
    run = load(doc).run()
    assert run.values["a"] == [2, 5, 11, 23, 47] and run.values["total"] == 176


def test_a_document_says_everything_that_is_wrong_at_once():
    doc = _with(("answer", "amount"))
    doc["inputs"][0].update(defualt=5, type="percnt")
    doc["inputs"][2].update(default="100")
    doc["inputs"][5].update(options=["North", "north"])
    doc["inputs"].append({"name": "rate", "default": 1})
    doc["inputs"].append({"name": "Sum", "default": 1})
    doc["inputs"].append({"name": "period", "default": 1})
    said = _problems(doc)
    for m in (
        "`default`",
        "`percent`",
        "inputs.amount.default",
        "twice",
        "already used",
        "lower case",
        "another name",
    ):
        assert m in said, (m, said)


@pytest.mark.parametrize(
    ("change", "mentions"),
    [
        ({"outputs": ["flow"]}, "last(flow)"),
        ({"outputs": ["anwser"]}, "`answer`"),
        ({"outputs": []}, "output"),
        ({"outputs": [{"name": "answer", "good": "high"}]}, ">= 3"),
        ({"cases": [{"name": "Down", "values": {"rate": 500}}]}, "largest"),
        ({"cases": [{"name": "Down", "values": {"rte": 5}}]}, "`rate`"),
        ({"cases": [{"name": "Down"}, {"name": "down"}]}, "already used"),
        ({"cases": [{"name": "Down", "values": {"growth": [1, 2]}}]}, "5 values"),
        ({"cases": [{"name": "Down", "values": {"region": "East"}}]}, "North, South"),
        ({"cases": [{"name": "Down", "values": {"day": "31/12/2026"}}]}, "2026-12-31"),
        (
            {"sensitivity": {"output": "answer", "rows": {"input": "rate"}, "columns": {"input": "rate"}}},
            "different",
        ),
        (
            {"sensitivity": {"output": "answer", "rows": {"input": "growth"}, "columns": {"input": "rate"}}},
            "growth",
        ),
        ({"charts": [{"over": "periods", "show": ["answer"]}]}, "`answer`"),
        ({"charts": [{"over": "rate", "show": ["flow"]}]}, "`flow`"),
        ({"periods": 500}, "60"),
        ({"title": "a\x00b"}, "can't be shown"),
        ({"title": "\ud800"}, "can't be shown"),
        ({"code": "x"}, "`code`"),
        ({"inputs": [{"name": f"i{k}", "default": k} for k in range(60)]}, "40"),
    ],
)
def test_the_rest_of_a_document_is_checked(change, mentions):
    assert mentions in _problems(_with(("answer", "amount * rate"), **change))


@pytest.mark.parametrize(
    "raw",
    [
        None,
        [],
        "x",
        {},
        {"title": 1, "inputs": {}, "formulas": "x"},
        {"title": "t", "inputs": [None], "formulas": [3]},
        {"title": "t", "inputs": [{"name": ["a"]}], "outputs": [{"name": {}}]},
        {"title": "t", "tables": [{"name": "t", "keys": 1}]},
    ],
)
def test_nonsense_is_refused_not_a_crash(raw):
    with pytest.raises(ScenarioProblems):
        normalise(raw)


def test_a_calculator_that_would_take_too_long_is_refused():
    many = [(f"f{k}", "+".join(["sum(flow)"] * 20)) for k in range(70)]
    big = _with(("answer", "f0"), *many, periods=60)
    big["inputs"] = [i for i in big["inputs"] if not i.get("per_period")] + [
        {"name": "growth", "type": "percent", "default": 1}
    ]
    big["sensitivity"] = {
        "output": "answer",
        "rows": {"input": "amount", "values": list(range(1, 10))},
        "columns": {"input": "rate", "values": list(range(1, 10))},
    }
    assert "too many steps" in _problems(big)


def test_the_sensitivity_table_matches_running_each_pair():
    doc = _with(("answer", "sum(flow) * rate"), ("other", "answer / amount"))
    doc["sensitivity"] = {
        "output": "answer",
        "rows": {"input": "amount"},
        "columns": {"input": "rate", "values": [2, 4, 8]},
    }
    model = load(normalise(doc)[0])
    s = model.doc["sensitivity"]
    grid = model.grid()
    assert len(grid) == 5 and doc["inputs"][2]["default"] in s["rows"]["values"]
    for r, row in zip(s["rows"]["values"], grid, strict=True):
        for c, value in zip(s["columns"]["values"], row, strict=True):
            assert value == model.run({"amount": r, "rate": c}).values["answer"]


def test_results_read_the_way_people_write_them():
    assert format_value(0.0551, "percent") == "5.5%"
    assert format_value(0.0225, "bps") == "225 bps"
    assert format_value(3.4179, "multiple") == "3.42x"
    assert format_value(-1234.56, "currency", "$m") == "-$1,234.6m"
    assert format_value(1234567.0, "number") == "1,234,567"
    assert format_value(46387, "date") == "31 Dec 2026"
    assert format_value(True, "yes_no") == "Yes"
    assert format_value(1e300, "number") == "1.000e+300"


def test_the_description_uses_plain_names():
    doc = CASES["documents"][0]["document"]
    doc = {**doc, "cases": [{"name": "Higher rates", "values": {"rate": 12}}]}
    said = describe(load(normalise(doc)[0]))
    assert "Lowest cover = lowest of (Cover)" in said
    assert "Interest (each period) = Opening × Rate" in said
    assert "Higher rates: Rate 12%" in said and "lowest_cover" not in said


def test_formulas_are_never_run_as_code():
    for text in (
        "x.__class__",
        "lambda: 1",
        "[].append",
        "f'{1}'",
        "a := 1",
        "1 if 2 else 3",
        "import os",
        "a\nb",
    ):
        with pytest.raises(FormulaError):
            parse(text)


def test_xirr_rejects_same_day_and_offsetting_cash_flows():
    from session_svc.calculators.formula import finance, grammar

    def _run_xirr(cfs: list[float], dates: list[str]):
        doc = {
            "title": "XIRR edge",
            "periods": len(cfs),
            "inputs": [
                {
                    "name": "cf",
                    "type": "currency",
                    "per_period": True,
                    "min": -500,
                    "max": 500,
                    "default": cfs,
                },
                {"name": "dt", "type": "date", "per_period": True, "default": dates},
            ],
            "formulas": [{"name": "r", "formula": "xirr(cf, dt)", "format": "percent"}],
            "outputs": ["r"],
        }
        return load(normalise(doc)[0]).run().values["r"]

    for cfs, dates in [
        ([-100, 100], ["2025-01-01", "2025-01-01"]),
        ([0, -100, 100], ["2025-01-01", "2026-01-01", "2026-01-01"]),
        ([-100, 100, 0], ["2025-01-01", "2025-01-01", "2026-01-01"]),
        ([-100, 100, 50, -50], ["2025-01-01", "2025-01-01", "2026-01-01", "2026-01-01"]),
        ([-100, 100, 50], ["2025-01-01", "2025-01-01", "2026-01-01"]),
        ([-100, 120], ["2025-01-01", "2025-01-01"]),
    ]:
        got = _run_xirr(cfs, dates)
        assert isinstance(got, grammar.Failure), (cfs, dates, got)

    assert math.isclose(
        _run_xirr([-100, 50, -50, 121], ["2025-01-01", "2025-06-01", "2025-06-01", "2026-01-01"]),
        0.21,
        rel_tol=1e-9,
    )
    assert math.isclose(
        _run_xirr([0, -100, 121], ["2025-01-01", "2026-01-01", "2027-01-01"]), 0.21, rel_tol=1e-9
    )
    assert math.isclose(_run_xirr([-100, 1], ["2025-01-01", "2026-01-01"]), -0.99, rel_tol=1e-9)
    assert math.isclose(finance.xirr([-100.0, 121.0], [45658.9, 46023.1]), 0.21, rel_tol=1e-9)


def test_solve_accepts_unique_root_at_grid_point():
    from session_svc.calculators.formula import finance

    for idx in (0, 100, 200, 300, len(finance._FACTORS) - 1):
        x0 = finance._FACTORS[idx]
        cfs = [-x0 * 1000.0, 1000.0, -x0 * 1000.0, 1000.0]
        val = 0.0
        for v in cfs[::-1]:
            val = val * x0 + v
        cfs[0] -= val
        expected_rate = 1.0 / x0 - 1.0
        got_rate = finance.irr(cfs)
        assert math.isclose(got_rate, expected_rate, rel_tol=1e-9), (idx, got_rate, expected_rate)

    u0 = finance._LOG_RATES[200]
    days = [45658.0, 46023.0, 46388.0, 46753.0]
    cfs_x = [-1000.0, 1000.0 * math.exp(u0), -1000.0, 1000.0 * math.exp(u0)]
    origin = 3.0 if u0 < 0 else 0.0
    val_x = sum(v * math.exp(-u0 * (k - origin)) for k, v in enumerate(cfs_x))
    cfs_x[0] -= val_x * math.exp(-u0 * origin)
    assert math.isclose(finance.xirr(cfs_x, days), math.exp(u0) - 1.0, rel_tol=1e-9)


def _grid(keys: list, key: str = "ltv", *, formulas: tuple[dict, ...] = (), **ltv) -> dict:
    return {
        "title": "Spread by LTV",
        "inputs": [
            {"name": "ltv", "type": "percent", "default": 60, "min": 0, "max": 100, **ltv},
            {"name": "move", "type": "bps", "default": 250, "min": 0, "max": 500},
            {"name": "debt", "default": 60},
            {"name": "value", "default": 100},
        ],
        "tables": [
            {
                "name": "spread",
                "type": "bps",
                "keys": keys,
                "values": [150 + 50 * k for k in range(len(keys))],
            }
        ],
        "formulas": [*formulas, {"name": "s", "formula": f"lookup(spread, {key})", "format": "bps"}],
        "outputs": ["s"],
    }


_LTV = {"name": "drawn", "formula": "debt / value", "format": "percent"}


@pytest.mark.parametrize(
    ("doc", "mentions"),
    [
        (_grid([0, 50, 75]), ["tables.spread.keys", "`ltv`", "75 means 7500%", "write 0.75 for 75%"]),
        (_grid([0, 1, 50]), ["write 0.5 for 50%"]),
        (_grid([0, 100, 250], "move"), ["`move`", "write 0.025 for 250 bps"]),
        (_grid([0, 50, 75], "min(ltv, 1)"), ["`ltv`"]),
        (_grid([0, 50, 75], "ltv + move"), ["`ltv`"]),
        (_grid([0, 50, 75], "drawn", formulas=(_LTV,)), ["`drawn`", "write 0.75 for 75%"]),
    ],
)
def test_table_keys_written_as_whole_percents_are_refused_with_the_fix(doc, mentions):
    said = _problems(doc)
    assert all(m in said for m in mentions), said


@pytest.mark.parametrize(
    ("doc", "answer"),
    [
        (_grid([0, 0.5, 0.75]), 0.02),
        (_grid([0, 0.5, 0.6, 1]), 0.025),
        (_grid([0, 0.01, 0.025], "move"), 0.025),
        (_grid([0, 50, 75], "ltv * 100"), 0.02),
        (_grid([1, 1.5, 1.75], "1 + ltv", max=10, default=5), 0.015),
        (_grid([0, 0.5, 0.75], "drawn", formulas=(_LTV,)), 0.02),
        (_grid([0, 50, 75], "drawn", formulas=({**_LTV, "formula": "100 * debt / value"},)), 0.02),
        (_grid([0, 50, 75], "debt"), 0.02),
    ],
)
def test_table_keys_written_the_way_formulas_see_them_are_kept_as_they_are(doc, answer):
    done, warnings = normalise(doc)
    assert not [w for w in warnings if w.startswith("tables.")]
    assert done["tables"][0]["keys"] == doc["tables"][0]["keys"]
    assert math.isclose(load(done).run().values["s"], answer)


@pytest.mark.parametrize(
    ("doc", "mentions"),
    [
        (_grid([0, 0.5, 0.9], max=80), "0.9 means 90%"),
        (_grid([0, 0.01, 0.05, 0.1], default=0.5, max=1), "0.1 means 10%"),
        (_grid([0, 0.5, 1], default=0.75, max=2), "write 0.01 for 1%"),
        (_grid([0, 2, 5]), "write 0.05 for 5%"),
    ],
)
def test_table_rows_that_could_be_right_are_kept_and_pointed_out(doc, mentions):
    done, warnings = normalise(doc)
    assert done["tables"][0]["keys"] == doc["tables"][0]["keys"]
    assert [w for w in warnings if mentions in w]


def test_a_saved_calculator_with_whole_percent_keys_still_opens_and_says_what_is_wrong():
    doc, warnings = normalise(_grid([0, 50, 75]), saved=True)
    assert doc["tables"][0]["keys"] == [0, 50, 75]
    assert [w for w in warnings if "write 0.75 for 75%" in w]
    assert math.isclose(load(doc).run().values["s"], 0.015)
