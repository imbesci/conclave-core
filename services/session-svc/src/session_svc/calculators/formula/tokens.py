from __future__ import annotations

import difflib
import math
from collections.abc import Iterable
from typing import Any

from session_svc.calculators.formula.grammar import _SAME_OP, _TIDY, _TOKEN_RE, FormulaError


def _suggest(word: str, known: Iterable[str]) -> str:
    known = list(known)
    close = difflib.get_close_matches(word, known, n=1, cutoff=0.6)
    if not close:
        parts = set(word.split("_"))
        close = [k for k in known if len(parts & set(k.split("_"))) >= 2][:1]
    return f"; did you mean `{close[0]}`?" if close else ""


def _tokens(text: str) -> list[tuple[str, Any, str]]:
    src = text.translate(_TIDY).replace("\x01", "<=").replace("\x02", ">=").replace("\x03", "!=")
    out: list[tuple[str, Any, str]] = []
    pos, end = 0, len(src.rstrip())
    while pos < end:
        m = _TOKEN_RE.match(src, pos)
        if not m or m.end() == pos:
            bad = src[pos:].strip()[:1]
            hint = {
                "&": "; write `and`",
                "|": "; write `or`",
                "$": "; leave out currency signs",
                "[": "; use at(name, 3) for one period",
                ".": "; names have no dots",
                "%": "; a percent sign goes straight after a number",
                "?": "; write if(test, then, otherwise)",
                ";": "; separate arguments with commas",
            }.get(bad, "")
            raise FormulaError(f"can't read `{bad}`{hint}")
        raw = m[0].strip()
        if m["num"] is not None:
            digits = m["num"]
            if len(digits) > 1 and digits[0] == "0" and digits[1].isdigit():
                raise FormulaError(f"can't read `{digits}`; write large numbers without commas, like 1000000")
            if m.end() < len(src) and (src[m.end()].isalpha() or src[m.end()] == "_"):
                raise FormulaError(
                    f"can't read `{raw}{src[m.end()]}…`; names can't start with a digit, and units belong on the input"
                )
            unit = (m["unit"] or "").strip()
            value = float(digits)
            if not math.isfinite(value):
                raise FormulaError(f"`{digits}` is too large")
            out.append(
                (
                    "num",
                    value / 100 if unit == "%" else value / 10_000 if unit == "bps" else value,
                    digits + unit,
                )
            )
        elif m["name"] is not None:
            out.append(("name", m["name"].lower(), raw))
        elif m["op"]:
            op = _SAME_OP.get(m["op"], m["op"])
            out.append(("op", op, op))
        else:
            word = m["dq"] if m["dq"] is not None else m["sq"]
            out.append(("text", word, raw))
        pos = m.end()
    return out
