from __future__ import annotations

import datetime as dt
import difflib
import math
from typing import Any

from session_svc.calculators.formula import grammar, numbers
from session_svc.calculators.model.formats import _NAME_RE, BIGGEST, MAX_PROBLEMS, ScenarioProblems, tidy


class _Check:
    def __init__(self) -> None:
        self.problems: list[str] = []
        self.warnings: list[str] = []

    def no(self, where: str, why: str) -> None:
        self.problems.append(f"{where}: {why}" if where else why)

    def stop_if_wrong(self) -> None:
        if self.problems:
            more = len(self.problems) - MAX_PROBLEMS
            shown = self.problems[:MAX_PROBLEMS]
            raise ScenarioProblems([*shown, f"and {more} more"] if more > 0 else shown)

    def fields(self, raw: Any, where: str, allowed: tuple[str, ...]) -> dict[str, Any] | None:
        if not isinstance(raw, dict):
            self.no(where, f"must be an object with {', '.join(allowed[:4])}, …")
            return None
        for key in raw:
            if key not in allowed:
                close = difflib.get_close_matches(str(key), allowed, n=1, cutoff=0.6)
                self.no(
                    where,
                    f"there is no field `{str(key)[:40]}`"
                    + (f"; did you mean `{close[0]}`?" if close else ""),
                )
        return {k: v for k, v in raw.items() if k in allowed and v is not None}

    def text(self, raw: Any, where: str, limit: int, *, required: bool = False, lines: bool = False) -> str:
        if raw is None or raw == "":
            if required:
                self.no(where, "is missing")
            return ""
        if not isinstance(raw, str):
            self.no(where, "must be text")
            return ""
        out = raw.strip() if lines else " ".join(raw.split())
        if len(out) > limit:
            self.no(where, f"is longer than {limit} characters")
        elif any(
            ord(c) < 32 and c not in "\n\t" or 0x7F <= ord(c) < 0xA0 or 0xD800 <= ord(c) < 0xE000 for c in out
        ):
            self.no(where, "has characters that can't be shown")
        elif required and not out:
            self.no(where, "is missing")
        else:
            return out
        return ""

    def items(self, raw: Any, where: str, most: int) -> list[Any]:
        if raw is None:
            return []
        if not isinstance(raw, list):
            self.no(where, "must be a list")
            return []
        if len(raw) > most:
            self.no(where, f"has {len(raw)} entries; the most is {most}")
        return raw[:most]

    def one_of(self, raw: Any, where: str, options: tuple[str, ...], default: str) -> str:
        if raw is None:
            return default
        if raw in options:
            return raw
        close = difflib.get_close_matches(str(raw), options, n=1, cutoff=0.5)
        self.no(
            where,
            f"`{str(raw)[:40]}` is not one of {', '.join(options)}"
            + (f"; did you mean `{close[0]}`?" if close else ""),
        )
        return default

    def decimals(self, raw: Any, where: str) -> int | None:
        if raw is None:
            return None
        if isinstance(raw, bool) or not isinstance(raw, int) or not 0 <= raw <= 6:
            self.no(where, "must be a whole number from 0 to 6")
            return None
        return raw

    def name(self, raw: Any, where: str, taken: dict[str, str], what: str) -> str:
        if not isinstance(raw, str) or not _NAME_RE.fullmatch(raw):
            self.no(
                where,
                f"needs a `name` in lower case letters, digits and _, starting with a letter, not {str(raw)[:40]!r}",
            )
            return ""
        if raw in grammar.KEYWORDS:
            self.no(where, f"`{raw}` is a word formulas use; choose another name")
            return ""
        if raw in taken:
            self.no(where, f"the name `{raw}` is already used by {taken[raw]}")
            return ""
        taken[raw] = what
        return raw

    def number(self, raw: Any, where: str) -> float | int | None:
        try:
            return _number(raw)
        except ValueError as e:
            self.no(where, str(e))
            return None


def _number(raw: Any) -> float | int:
    if isinstance(raw, bool) or not isinstance(raw, (int, float)):
        hint = "; write 5 for 5%, 250 for 250 bps" if isinstance(raw, str) else ""
        raise ValueError(f"must be a number, not {str(raw)[:40]!r}{hint}")
    if abs(raw) >= BIGGEST or not math.isfinite(raw):
        raise ValueError("is too large")
    return tidy(float(raw))


def _iso_day(raw: Any) -> str:
    try:
        day = dt.date.fromisoformat(raw)
    except (TypeError, ValueError):
        raise ValueError(f"must be a date like 2026-12-31, not {str(raw)[:40]!r}") from None
    if not grammar.MIN_DAY <= numbers.to_day(day) <= grammar.MAX_DAY:
        raise ValueError("must be a date between 1900 and 2199")
    return day.isoformat()
