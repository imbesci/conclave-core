from __future__ import annotations

import math
import re
from typing import Any

from fastapi import HTTPException

from session_svc.calculators.formula import grammar, numbers
from session_svc.calculators.library.text_cleaning import MAX_TEST_CASES, clean_single_line
from session_svc.calculators.model import document, formats


def _refuse(message: str, *problems: str) -> HTTPException:
    return HTTPException(422, {"message": message, "problems": list(problems)})


class _CaseReader:
    """Reads the test cases that a person wrote for a calculator, and gathers everything that is wrong with them."""

    def __init__(self, model: document.Model) -> None:
        self.problems: list[str] = []
        self._model = model
        self._seen_names: set[str] = set()

    def read(self, raw_cases: list[Any]) -> list[dict[str, Any]]:
        cases = [self._read_case(index, raw) for index, raw in enumerate(raw_cases)]
        return [case for case in cases if case is not None]

    def _read_case(self, index: int, raw: Any) -> dict[str, Any] | None:
        if not isinstance(raw, dict):
            return self._problem(f"test_cases[{index}]: must be an object with name, inputs, and expect")
        name = clean_single_line(str(raw.get("name") or ""), 80)
        if not name:
            return self._problem(f"test_cases[{index}].name: is missing")
        if name.casefold() in self._seen_names:
            return self._problem(f"test_cases.{name}: duplicate test case name")
        self._seen_names.add(name.casefold())
        inputs = raw.get("inputs") or {}
        if not isinstance(inputs, dict):
            return self._problem(f"test_cases.{name}.inputs: must be an object")
        try:
            checked_inputs = self._model.read_values(inputs)
        except formats.ScenarioProblems as exc:
            return self._problem(*(f"test_cases.{name}.inputs: {problem}" for problem in exc.problems))
        expect = raw.get("expect")
        if not isinstance(expect, dict) or not expect:
            return self._problem(f"test_cases.{name}.expect: needs at least one expected output")
        expected = {
            output: self._read_expected(f"test_cases.{name}.expect.{output}", output, given)
            for output, given in expect.items()
        }
        return {"name": name, "inputs": checked_inputs, "expect": expected}

    def _problem(self, *problems: str) -> None:
        self.problems.extend(problems)

    def _read_expected(self, where: str, output: str, given: Any) -> dict[str, Any] | None:
        if output not in self._model.outputs:
            return self._problem(f"{where}: not one of the calculator's outputs")
        value, tolerance = given, None
        if isinstance(given, dict):
            value, tolerance = given.get("value"), given.get("tolerance")
        if self._model.outputs[output]["format"] == "yes_no":
            if not isinstance(value, bool):
                return self._problem(f"{where}: must be true or false")
            return {"value": value}
        if not _is_finite_number(value):
            return self._problem(f"{where}: expected value must be a finite number")
        expected = {"value": formats.tidy(float(value))}
        if tolerance is None:
            return expected
        if not _is_finite_number(tolerance) or float(tolerance) < 0:
            return self._problem(f"{where}.tolerance: must be a non-negative number")
        loosest = max(abs(float(value)) * 0.05, 1.0)
        if float(tolerance) > loosest:
            return self._problem(
                f"{where}.tolerance: {float(tolerance):g} is too loose (max {loosest:g}, i.e. 5% of expected value or 1.0)"
            )
        return {**expected, "tolerance": float(tolerance)}


def _is_finite_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(float(value))


def _is_close_enough(actual: float, expected: float, tolerance: float | None) -> bool:
    if tolerance is not None:
        return abs(actual - expected) <= float(tolerance) + 1e-12
    return numbers.same_number(actual, expected) or abs(actual - expected) <= 1e-6 * max(1.0, abs(expected))


def _check_output(model: document.Model, run, output: str, expected: dict[str, Any]) -> dict[str, Any]:
    definition = model.outputs[output]
    result = model.result(definition, run)
    calculated = run.values.get(output)
    actual: Any = None
    if isinstance(calculated, grammar.Failure) or calculated is None:
        passed = False
        detail = result.reason or "could not be calculated"
    elif definition["format"] == "yes_no":
        actual = bool(calculated)
        passed = actual is expected["value"]
        detail = f"expected {expected['value']}, got {actual}"
    else:
        actual = formats.shown_number(float(calculated), definition["format"])
        passed = _is_close_enough(actual, float(expected["value"]), expected.get("tolerance"))
        detail = f"expected {float(expected['value']):g}, got {actual:.6g}"
    return {
        "output": output,
        "label": definition["label"],
        "expected": expected["value"],
        **({"tolerance": expected["tolerance"]} if "tolerance" in expected else {}),
        "actual": actual,
        "actual_text": result.text,
        "passed": passed,
        **({} if passed else {"detail": detail}),
    }


def _run_case(model: document.Model, case: dict[str, Any]) -> dict[str, Any]:
    run = model.run(case["inputs"])
    checks = [_check_output(model, run, output, expected) for output, expected in case["expect"].items()]
    return {"name": case["name"], "passed": all(check["passed"] for check in checks), "checks": checks}


def validate_and_run_test_cases(
    model: document.Model,
    raw_cases: list[dict[str, Any]] | None,
    *,
    require_non_empty: bool = False,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Validate golden regression test cases against ``model`` and execute them deterministically."""
    if not raw_cases:
        if require_non_empty:
            raise _refuse(
                "At least one passing golden test case is required before promoting to group, division, or firm-wide scope.",
                "test_cases: add at least one golden test case before submitting for approval",
            )
        return [], {"total": 0, "passed": 0, "failed": 0, "all_passed": True, "cases": []}
    if not isinstance(raw_cases, list):
        raise _refuse("test_cases must be a list", "test_cases must be a list")
    if len(raw_cases) > MAX_TEST_CASES:
        raise _refuse(
            f"at most {MAX_TEST_CASES} test cases are allowed",
            f"test_cases has {len(raw_cases)} entries; the most is {MAX_TEST_CASES}",
        )

    reader = _CaseReader(model)
    cases = reader.read(raw_cases)
    if reader.problems:
        problems = reader.problems[:12]
        raise _refuse("; ".join(problems), *problems)

    results = [_run_case(model, case) for case in cases]
    passed = sum(result["passed"] for result in results)
    return cases, {
        "total": len(results),
        "passed": passed,
        "failed": len(results) - passed,
        "all_passed": passed == len(results),
        "cases": results,
    }


def figure_key(name: str) -> str:
    """One spelling for a figure's name: 'Net-IRR' and 'net  irr' are the same figure."""
    return " ".join(re.findall(r"[^\W_]+|%", name.casefold()))
