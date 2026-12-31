from __future__ import annotations

import math
import re
from typing import Any

from fastapi import HTTPException

from session_svc.calculators.formula import grammar, numbers
from session_svc.calculators.library.text_cleaning import MAX_TEST_CASES, clean_single_line
from session_svc.calculators.model import document, formats


def validate_and_run_test_cases(
    model: document.Model,
    raw_cases: list[dict[str, Any]] | None,
    *,
    require_non_empty: bool = False,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Validate golden regression test cases against ``model`` and execute them deterministically."""
    if not raw_cases:
        if require_non_empty:
            raise HTTPException(
                422,
                {
                    "message": "At least one passing golden test case is required before promoting to group, division, or firm-wide scope.",
                    "problems": [
                        "test_cases: add at least one golden test case before submitting for approval"
                    ],
                },
            )
        return [], {"total": 0, "passed": 0, "failed": 0, "all_passed": True, "cases": []}
    if not isinstance(raw_cases, list):
        raise HTTPException(
            422, {"message": "test_cases must be a list", "problems": ["test_cases must be a list"]}
        )
    if len(raw_cases) > MAX_TEST_CASES:
        raise HTTPException(
            422,
            {
                "message": f"at most {MAX_TEST_CASES} test cases are allowed",
                "problems": [f"test_cases has {len(raw_cases)} entries; the most is {MAX_TEST_CASES}"],
            },
        )

    problems: list[str] = []
    norm_cases: list[dict[str, Any]] = []
    seen_names: set[str] = set()
    results_list: list[dict[str, Any]] = []
    passed_count = 0

    for idx, raw in enumerate(raw_cases):
        if not isinstance(raw, dict):
            problems.append(f"test_cases[{idx}]: must be an object with name, inputs, and expect")
            continue
        name = clean_single_line(str(raw.get("name") or ""), 80)
        if not name:
            problems.append(f"test_cases[{idx}].name: is missing")
            continue
        if name.casefold() in seen_names:
            problems.append(f"test_cases.{name}: duplicate test case name")
            continue
        seen_names.add(name.casefold())

        raw_inputs = raw.get("inputs") or {}
        if not isinstance(raw_inputs, dict):
            problems.append(f"test_cases.{name}.inputs: must be an object")
            continue
        try:
            checked_inputs = model.read_values(raw_inputs)
        except formats.ScenarioProblems as exc:
            for p in exc.problems:
                problems.append(f"test_cases.{name}.inputs: {p}")
            continue

        raw_expect = raw.get("expect")
        if not isinstance(raw_expect, dict) or not raw_expect:
            problems.append(f"test_cases.{name}.expect: needs at least one expected output")
            continue

        norm_expect: dict[str, dict[str, Any]] = {}
        for out_name, spec in raw_expect.items():
            if out_name not in model.outputs:
                problems.append(f"test_cases.{name}.expect.{out_name}: not one of the calculator's outputs")
                continue
            out_def = model.outputs[out_name]
            is_bool = out_def["format"] == "yes_no"
            if isinstance(spec, dict):
                val = spec.get("value")
                tol = spec.get("tolerance")
            else:
                val = spec
                tol = None
            if is_bool:
                if not isinstance(val, bool):
                    problems.append(f"test_cases.{name}.expect.{out_name}: must be true or false")
                    continue
                norm_expect[out_name] = {"value": val}
            else:
                if (
                    isinstance(val, bool)
                    or not isinstance(val, (int, float))
                    or not math.isfinite(float(val))
                ):
                    problems.append(
                        f"test_cases.{name}.expect.{out_name}: expected value must be a finite number"
                    )
                    continue
                entry: dict[str, Any] = {"value": formats.tidy(float(val))}
                if tol is not None:
                    if (
                        isinstance(tol, bool)
                        or not isinstance(tol, (int, float))
                        or float(tol) < 0
                        or not math.isfinite(float(tol))
                    ):
                        problems.append(
                            f"test_cases.{name}.expect.{out_name}.tolerance: must be a non-negative number"
                        )
                        continue
                    max_tol = max(abs(float(val)) * 0.05, 1.0)
                    if float(tol) > max_tol:
                        problems.append(
                            f"test_cases.{name}.expect.{out_name}.tolerance: {float(tol):g} is too loose (max {max_tol:g}, i.e. 5% of expected value or 1.0)"
                        )
                        continue
                    entry["tolerance"] = float(tol)
                norm_expect[out_name] = entry

        if problems:
            continue

        norm_case = {"name": name, "inputs": checked_inputs, "expect": norm_expect}
        norm_cases.append(norm_case)

        run = model.run(checked_inputs)
        checks: list[dict[str, Any]] = []
        case_ok = True
        for out_name, exp in norm_expect.items():
            out_def = model.outputs[out_name]
            res = model.result(out_def, run)
            actual_raw = run.values.get(out_name)
            if isinstance(actual_raw, grammar.Failure) or actual_raw is None:
                ok = False
                actual_shown: Any = None
                detail = res.reason or "could not be calculated"
            elif out_def["format"] == "yes_no":
                actual_shown = bool(actual_raw)
                ok = actual_shown is exp["value"]
                detail = "" if ok else f"expected {exp['value']}, got {actual_shown}"
            else:
                actual_shown = formats.shown_number(float(actual_raw), out_def["format"])
                expected_num = float(exp["value"])
                tol_num = exp.get("tolerance")
                if tol_num is not None:
                    ok = abs(actual_shown - expected_num) <= float(tol_num) + 1e-12
                else:
                    ok = numbers.same_number(actual_shown, expected_num) or abs(
                        actual_shown - expected_num
                    ) <= 1e-6 * max(1.0, abs(expected_num))
                detail = "" if ok else f"expected {expected_num:g}, got {actual_shown:.6g}"
            if not ok:
                case_ok = False
            checks.append(
                {
                    "output": out_name,
                    "label": out_def["label"],
                    "expected": exp["value"],
                    **({"tolerance": exp["tolerance"]} if "tolerance" in exp else {}),
                    "actual": actual_shown,
                    "actual_text": res.text,
                    "passed": ok,
                    **({"detail": detail} if detail else {}),
                }
            )
        if case_ok:
            passed_count += 1
        results_list.append({"name": name, "passed": case_ok, "checks": checks})

    if problems:
        raise HTTPException(422, {"message": "; ".join(problems[:12]), "problems": problems[:12]})

    total = len(results_list)
    summary = {
        "total": total,
        "passed": passed_count,
        "failed": total - passed_count,
        "all_passed": passed_count == total,
        "cases": results_list,
    }
    return norm_cases, summary


def figure_key(name: str) -> str:
    """One spelling for a figure's name: 'Net-IRR' and 'net  irr' are the same figure."""
    return " ".join(re.findall(r"[^\W_]+|%", name.casefold()))
