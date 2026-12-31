"""A calculator as a document: what one may contain, whether it holds together, and what it works out to.

The document is plain JSON that an agent wrote or a person changed. ``normalise`` is the only way in: it checks everything
and says what to fix in words the author can act on. ``Model`` runs a checked document.

Outside a formula every value is written the way a person would say it: 5 means 5%, 250 means 250 bps, a date is
"2026-12-31". Inside a formula a percent or bps input is a fraction, so ``debt * rate`` needs no dividing by 100. The
number keys of a table are compared inside formulas, so they are written that way too: 0.5 for 50%.
"""

from __future__ import annotations

import datetime as dt
import difflib
import math
import re
from dataclasses import dataclass
from itertools import pairwise
from typing import Any

from conclave_contracts import EvidenceRef
from pydantic import ValidationError

from session_svc.calculators import formula_language as lang
from session_svc.calculators.formula_language import Failure, Name, Run, Table

NUMBER_TYPES = ("number", "percent", "bps", "multiple", "currency")
INPUT_TYPES = (*NUMBER_TYPES, "date", "choice", "switch")
FORMATS = (*NUMBER_TYPES, "date", "yes_no")
SCALE = {"percent": 100.0, "bps": 10_000.0}
OPS = ("=", "!=", "<", "<=", ">", ">=")

MAX_INPUTS, MAX_FORMULAS, MAX_TABLES, MAX_ROWS = 40, 80, 8, 50
MAX_OUTPUTS, MAX_CHARTS, MAX_CASES, MAX_PERIODS, MAX_GRID = 16, 4, 20, 60, 9
MAX_PROBLEMS = 12
SWEEP_POINTS = 25
MAX_TOTAL_STEPS = 2_000_000
BIGGEST = 1e15

_NAME_RE = re.compile(r"[a-z][a-z0-9_]{0,39}")
_THRESHOLD_RE = re.compile(
    r"\s*(>=|<=|!=|<>|==|=|>|<|≥|≤)?\s*(-?\d+(?:\.\d+)?)\s*(?:%|x|bps)?\s*", re.IGNORECASE
)
_SYMBOL_RE = re.compile(r"([A-Z]{0,3}[$€£¥₹])\s*(.*)")


class ScenarioProblems(ValueError):
    """The document can't be accepted. ``problems`` are sentences for its author."""

    def __init__(self, problems: list[str]) -> None:
        super().__init__("; ".join(problems))
        self.problems = problems


def tidy(x: float) -> float | int:
    """5.0 is written 5, so that saving a document twice gives the same text."""
    return int(x) if isinstance(x, float) and x.is_integer() and abs(x) < BIGGEST else x


def to_inner(kind: str, value: Any) -> Any:
    """The value a formula sees for a value written in the document."""
    if kind == "date":
        return float(lang.to_day(dt.date.fromisoformat(value)))
    if kind == "switch":
        return bool(value)
    if kind == "choice":
        return str(value)
    return float(value) / SCALE.get(kind, 1.0)


def shown_number(value: float, fmt: str) -> float:
    return value * SCALE.get(fmt, 1.0)


def _places(x: float) -> int:
    """Decimals needed to write ``x`` out, up to six."""
    text = f"{float(f'{x:.9e}'):.10f}".rstrip("0")
    return min(6, len(text.partition(".")[2]))


def _with_unit(x: float, places: int, fmt: str, unit: str) -> str:
    x = lang.round_half_away(x, places)
    sign, body = ("-" if x < 0 else ""), f"{abs(x):,.{places}f}" if abs(x) < BIGGEST else f"{abs(x):.3e}"
    if fmt == "percent":
        return f"{sign}{body}%"
    if fmt == "bps":
        return f"{sign}{body} bps"
    if fmt == "multiple":
        return f"{sign}{body}x"
    symbol = _SYMBOL_RE.fullmatch(unit)
    if symbol:
        return f"{sign}{symbol[1]}{body}{symbol[2]}"
    return f"{sign}{body} {unit}" if unit else f"{sign}{body}"


def format_day(day: float) -> str:
    d = lang.from_day(day)
    return f"{d.day} {d:%b} {d.year}"


def format_value(value: Any, fmt: str, unit: str = "", decimals: int | None = None) -> str:
    """A result the way a person reads it: $412.0m, 3.42x, 5.5%, 31 Dec 2026, Yes."""
    if value is None or isinstance(value, Failure):
        return "Can't be calculated"
    if isinstance(value, bool):
        return "Yes" if value else "No"
    if fmt == "date":
        return format_day(value) if lang.MIN_DAY <= value < lang.MAX_DAY + 1 else "Can't be calculated"
    x = shown_number(value, fmt)
    if decimals is None:
        decimals = {"percent": 1, "bps": 0, "multiple": 2, "currency": 1}.get(
            fmt, min(2, _places(lang.round_half_away(x, 2)))
        )
    return _with_unit(x, decimals, fmt, unit)


def format_input(inp: dict[str, Any], value: Any) -> str:
    """An input's value as written in the document, with its unit."""
    if isinstance(value, list):
        return ", ".join(format_input(inp, v) for v in value)
    kind = inp["type"]
    if kind == "choice":
        return str(value)
    if kind == "switch":
        return "On" if value else "Off"
    if kind == "date":
        return format_day(to_inner(kind, value))
    return _with_unit(float(value), _places(float(value)), kind, inp.get("unit", ""))


def tone_of(output: dict[str, Any], value: Any) -> str:
    """ "good", "bad" or "" for a result, by the output's own thresholds. Bad wins when both apply."""
    if value is None or isinstance(value, Failure):
        return ""
    for tone in ("bad", "good"):
        rule = output.get(tone)
        if rule is None:
            continue
        want = rule["value"]
        if isinstance(value, bool) or isinstance(want, bool):
            hit = value is want
        else:
            x, op = shown_number(value, output["format"]), rule["op"]
            same = lang.same_number(x, float(want))
            hit = {
                "=": same,
                "!=": not same,
                "<": x < want and not same,
                "<=": x < want or same,
                ">": x > want and not same,
                ">=": x > want or same,
            }[op]
        if hit:
            return tone
    return ""


def _from_name(name: str) -> str:
    return name.replace("_", " ").strip().capitalize()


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
        if raw in lang.KEYWORDS:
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
    if not lang.MIN_DAY <= lang.to_day(day) <= lang.MAX_DAY:
        raise ValueError("must be a date between 1900 and 2199")
    return day.isoformat()


def read_value(inp: dict[str, Any], raw: Any, periods: int) -> Any:
    """A value someone wants to give an input, checked against its type and range. Raises ``ValueError`` with the reason."""
    if inp.get("per_period"):
        if not isinstance(raw, list):
            raw = [raw] * periods
        if len(raw) != periods:
            raise ValueError(f"needs {periods} values, one for each period, not {len(raw)}")
        one = {k: v for k, v in inp.items() if k != "per_period"}
        return [read_value(one, v, periods) for v in raw]
    if isinstance(raw, list):
        raise ValueError("takes one value, not a list; set `per_period` to true to give one for each period")
    kind = inp["type"]
    if kind == "switch":
        if not isinstance(raw, bool):
            raise ValueError("must be true or false")
        return raw
    if kind == "choice":
        options = inp.get("options", [])
        for o in options:
            if isinstance(raw, str) and o.casefold() == raw.strip().casefold():
                return o
        raise ValueError(f"must be one of {', '.join(options[:12])}")
    value = _iso_day(raw) if kind == "date" else _number(raw)
    low, high = inp.get("min"), inp.get("max")
    if low is not None and value < low:
        raise ValueError(
            f"{format_input(inp, value)} is below the smallest allowed value, {format_input(inp, low)}"
        )
    if high is not None and value > high:
        raise ValueError(
            f"{format_input(inp, value)} is above the largest allowed value, {format_input(inp, high)}"
        )
    return value


def _nice(x: float, *, up: bool) -> float:
    """The nearest 1, 2, 2.5 or 5 times a power of ten, at or above ``x`` (or at or below it)."""
    power = 10.0 ** math.floor(math.log10(x))
    steps = [1.0, 2.0, 2.5, 5.0, 10.0]
    lead = x / power
    picked = (
        min(s for s in steps if s >= lead * (1 - 1e-9))
        if up
        else max(s for s in steps if s <= lead * (1 + 1e-9))
    )
    return float(f"{picked * power:.12g}")


def _fill_range(inp: dict[str, Any], values: list[float]) -> None:
    """A slider's ends and step where the author gave none: from zero to about twice the starting value."""
    size = max(abs(v) for v in values) or {"percent": 5.0, "bps": 100.0, "multiple": 5.0}.get(
        inp["type"], 50.0
    )
    top = _nice(2 * size, up=True)
    if "min" not in inp:
        lowest = 0 if min(values) >= 0 else -top
        inp["min"] = tidy(min(lowest, inp["max"] - top) if "max" in inp and inp["max"] <= lowest else lowest)
    if "max" not in inp:
        inp["max"] = tidy(max(top, inp["min"] + top))
    low, high = inp["min"], inp["max"]
    if high > low:
        inp.setdefault("step", tidy(_nice((high - low) / 200, up=False)))


def suggested_ends(inp: dict[str, Any]) -> set[str]:
    """The ends of an input's range that are only the slider's, not a limit its author set.

    An end counts while it is still the one that was filled in. A document from before this was kept says nothing, and
    then every end is a limit.
    """
    filled = inp.get("suggested") or {}
    return {end for end in ("min", "max") if end in filled and inp.get(end) == filled[end]}


_INPUT_FIELDS = ("name", "label", "type", "default", "min", "max", "step", "unit", "options", "per_period", "group", "note",
                 "source", "set_by", "suggested")  # fmt: skip


def _source(c: _Check, raw: Any, where: str) -> dict[str, Any] | None:
    if raw is None:
        return None
    try:
        ref = EvidenceRef.model_validate(raw)
    except ValidationError as e:
        first = e.errors()[0]
        field = ".".join(str(p) for p in first["loc"])
        c.no(
            where,
            f"{field or 'source'}: {first['msg']}; copy server and object_ref from the tool result you read",
        )
        return None
    out = ref.model_dump(mode="json", exclude_none=True)
    for key, value in out.items():
        if isinstance(value, str):
            c.text(value, f"{where}.{key}", 1000, lines=True)
    return out


def _input(c: _Check, raw: Any, where: str, taken: dict[str, str], periods: int) -> dict[str, Any] | None:
    f = c.fields(raw, where, _INPUT_FIELDS)
    if f is None:
        return None
    name = c.name(f.get("name"), where, taken, "another input")
    if not name:
        return None
    where = f"inputs.{name}"
    before = len(c.problems)
    out: dict[str, Any] = {
        "name": name,
        "label": c.text(f.get("label"), f"{where}.label", 80) or _from_name(name),
    }
    kind = out["type"] = c.one_of(f.get("type"), f"{where}.type", INPUT_TYPES, "number")
    unit = c.text(f.get("unit"), f"{where}.unit", 16)
    if unit and kind in ("number", "currency"):
        out["unit"] = unit
    if f.get("per_period"):
        if not periods:
            c.no(where, "has a value for each period, so the calculator needs `periods`")
        elif kind not in (*NUMBER_TYPES, "date"):
            c.no(where, "only numbers and dates can have a value for each period")
        else:
            out["per_period"] = True
    if kind == "choice":
        options: list[str] = []
        for o in c.items(f.get("options"), f"{where}.options", 20):
            word = c.text(o, f"{where}.options", 60, required=True)
            if any(ch in '"*?~' for ch in word):
                c.no(f"{where}.options", "can't contain \" * ? or ~")
            elif word and word.casefold() in (x.casefold() for x in options):
                c.no(f"{where}.options", f"has `{word}` twice")
            elif word:
                options.append(word)
        if len(options) < 2 and len(c.problems) == before:
            c.no(where, "a choice needs at least two `options`")
        out["options"] = options
    elif f.get("options") is not None:
        c.no(where, "only a choice has `options`")
    if "default" not in f:
        c.no(where, "needs a `default`")
    elif len(c.problems) == before:
        try:
            values = read_value(out, f["default"], periods)
        except ValueError as e:
            c.no(f"{where}.default", str(e))
        else:
            for key in ("min", "max", "step"):
                if key in f and kind in (*NUMBER_TYPES, "date"):
                    try:
                        out[key] = _iso_day(f[key]) if kind == "date" and key != "step" else _number(f[key])
                    except ValueError as e:
                        c.no(f"{where}.{key}", str(e))
            if len(c.problems) == before:
                flat = values if isinstance(values, list) else [values]
                if kind in NUMBER_TYPES:
                    was = f["suggested"] if isinstance(f.get("suggested"), dict) else {}
                    kept = {e: out[e] for e in ("min", "max") if e in out and e in was and was[e] == out[e]}
                    if any(v < kept.get("min", v) or v > kept.get("max", v) for v in flat):
                        for e in kept:
                            del out[e]
                        kept = {}
                        out.pop("step", None)
                    given = {e for e in ("min", "max") if e in out and e not in kept}
                    _fill_range(out, flat)
                    if ends := {e: out[e] for e in ("min", "max") if e not in given}:
                        out["suggested"] = ends
                if out.get("step") is not None and out["step"] <= 0:
                    c.no(f"{where}.step", "must be above zero")
                if out.get("min") is not None and out.get("max") is not None and out["min"] >= out["max"]:
                    c.no(where, "`min` must be below `max`")
                else:
                    try:
                        out["default"] = read_value(out, values, periods)
                    except ValueError as e:
                        c.no(f"{where}.default", str(e))
                small = kind == "percent" and any(flat) and all(abs(v) < 1 for v in flat) and out["max"] <= 1
                if small:
                    c.warnings.append(
                        f"{where}: {format_input(out, flat[0])} is less than one percent; write 5 for 5%"
                    )
    for key, limit in (("group", 60), ("note", 400)):
        if text := c.text(f.get(key), f"{where}.{key}", limit):
            out[key] = text
    if source := _source(c, f.get("source"), f"{where}.source"):
        out["source"] = source
    if isinstance(f.get("set_by"), dict):
        out["set_by"] = {k: str(v)[:120] for k, v in f["set_by"].items() if k in ("id", "name")}
    return out


def _table(c: _Check, raw: Any, where: str, taken: dict[str, str]) -> dict[str, Any] | None:
    f = c.fields(
        raw, where, ("name", "label", "keys", "values", "type", "unit", "key_label", "note", "source")
    )
    if f is None:
        return None
    name = c.name(f.get("name"), where, taken, "another table")
    if not name:
        return None
    where = f"tables.{name}"
    out: dict[str, Any] = {
        "name": name,
        "label": c.text(f.get("label"), f"{where}.label", 80) or _from_name(name),
    }
    out["type"] = c.one_of(f.get("type"), f"{where}.type", NUMBER_TYPES, "number")
    keys, values = (
        c.items(f.get("keys"), f"{where}.keys", MAX_ROWS),
        c.items(f.get("values"), f"{where}.values", MAX_ROWS),
    )
    if not keys or len(keys) != len(values):
        c.no(where, "`keys` and `values` must be lists of the same length")
        return None
    out["values"] = [c.number(v, f"{where}.values") for v in values]
    if all(isinstance(k, str) for k in keys):
        out["keys"] = [c.text(k, f"{where}.keys", 60, required=True) for k in keys]
        if len({k.casefold() for k in out["keys"]}) != len(keys):
            c.no(f"{where}.keys", "has the same key twice")
        if any(ch in '"*?~' for k in out["keys"] for ch in k):
            c.no(f"{where}.keys", "can't contain \" * ? or ~")
    else:
        out["keys"] = [c.number(k, f"{where}.keys") for k in keys]
        numbers = [k for k in out["keys"] if k is not None]
        if len(numbers) == len(keys) and any(a >= b for a, b in pairwise(numbers)):
            c.no(
                f"{where}.keys", "must go up from row to row; a lookup uses the last row at or below the key"
            )
    for key, limit in (("unit", 16), ("key_label", 60), ("note", 400)):
        if text := c.text(f.get(key), f"{where}.{key}", limit):
            out[key] = text
    if source := _source(c, f.get("source"), f"{where}.source"):
        out["source"] = source
    return out


def _looks(
    c: _Check, f: dict[str, Any], where: str, out: dict[str, Any], base: dict[str, Any] | None = None
) -> None:
    """How a result is written: its format, unit, decimals and note."""
    base = base or {}
    out["format"] = c.one_of(f.get("format"), f"{where}.format", FORMATS, base.get("format", "number"))
    unit = c.text(f.get("unit"), f"{where}.unit", 16) or (
        base.get("unit", "") if out["format"] == base.get("format") else ""
    )
    if unit and out["format"] in ("number", "currency"):
        out["unit"] = unit
    decimals = c.decimals(f.get("decimals", base.get("decimals")), f"{where}.decimals")
    if decimals is not None:
        out["decimals"] = decimals
    if note := c.text(f.get("note"), f"{where}.note", 400):
        out["note"] = note


def _threshold(c: _Check, raw: Any, where: str, is_test: bool) -> dict[str, Any] | None:
    if raw is None:
        return None
    if isinstance(raw, dict) and set(raw) == {"op", "value"}:
        raw = raw["value"] if isinstance(raw["value"], bool) else f"{raw['op']} {raw['value']}"
    if is_test:
        if isinstance(raw, bool):
            return {"op": "=", "value": raw}
        c.no(where, "must be true or false, because this output is a yes/no test")
        return None
    m = _THRESHOLD_RE.fullmatch(raw) if isinstance(raw, str) else None
    if not m or not m[1]:
        c.no(where, 'must be a comparison like ">= 3", in the units the output is shown in')
        return None
    op = {"==": "=", "<>": "!=", "≥": ">=", "≤": "<="}.get(m[1], m[1])
    value = float(m[2])
    if not abs(value) < BIGGEST:
        c.no(where, "is too large")
        return None
    return {"op": op, "value": tidy(value)}


def _way(start: str, end: str, needs: dict[str, set[str]]) -> list[str]:
    """The shortest way from ``start`` to ``end`` along what each needs, both included. They may be the same name."""
    paths, seen = [[start]], set()
    while paths:
        path = paths.pop(0)
        for nxt in sorted(needs[path[-1]]):
            if nxt == end:
                return [*path, end]
            if nxt not in seen:
                seen.add(nxt)
                paths.append([*path, nxt])
    return []


def _groups(needs: dict[str, set[str]]) -> list[list[str]]:
    """Formulas that depend on each other, together, each group after everything it needs (Tarjan, without recursion)."""
    index: dict[str, int] = {}
    low: dict[str, int] = {}
    stack: list[str] = []
    out: list[list[str]] = []
    for root, direct in needs.items():
        if root in index:
            continue
        work = [(root, iter(sorted(direct)))]
        index[root] = low[root] = len(index)
        stack.append(root)
        while work:
            node, rest = work[-1]
            nxt = next(rest, None)
            if nxt is None:
                work.pop()
                if work:
                    low[work[-1][0]] = min(low[work[-1][0]], low[node])
                if low[node] == index[node]:
                    group = []
                    while not group or group[-1] != node:
                        group.append(stack.pop())
                    out.append(group)
            elif nxt not in index:
                index[nxt] = low[nxt] = len(index)
                stack.append(nxt)
                work.append((nxt, iter(sorted(needs[nxt]))))
            elif nxt in stack:
                low[node] = min(low[node], index[nxt])
    return out


@dataclass(frozen=True)
class Result:
    name: str
    label: str
    value: Any
    text: str
    tone: str
    reason: str = ""


class Model:
    """A checked document, ready to run."""

    def __init__(self, doc: dict[str, Any]) -> None:
        self.doc = doc
        self.periods: int = (doc.get("periods") or {}).get("count", 0)
        self.inputs = {i["name"]: i for i in doc["inputs"]}
        self.formulas = {f["name"]: f for f in doc["formulas"]}
        self.tables = {t["name"]: t for t in doc.get("tables", [])}
        self.outputs = {o["name"]: o for o in doc["outputs"]}
        self.trees = {n: lang.parse(f["formula"]) for n, f in self.formulas.items()}
        self.per_period = self._which_vary()
        self.names = self._names()
        self.uses: dict[str, lang.Uses] = {}
        self.order: list[list[str]] = []

    def _which_vary(self) -> set[str]:
        vary = {n for n, i in self.inputs.items() if i.get("per_period")}
        grew = True
        while grew:
            more = {
                n for n, tree in self.trees.items() if n not in vary and lang.varies(tree, vary.__contains__)
            }
            vary |= more
            grew = bool(more)
        return vary

    def _kind(self, tree: lang.Node, seen: frozenset[str] = frozenset()) -> str:
        if tree[0] == "bool" or (tree[0] == "op" and tree[1] in OPS):
            return "bool"
        if tree[0] == "call":
            return (
                "bool"
                if tree[1] in ("and", "or", "not")
                else self._kind(tree[2][1], seen)
                if tree[1] == "if"
                else "number"
            )
        if tree[0] == "name":
            n = tree[1]
            if n in self.inputs:
                return {"switch": "bool", "choice": "text"}.get(self.inputs[n]["type"], "number")
            if n in self.trees and n not in seen:
                return self._kind(self.trees[n], seen | {n})
        return "number"

    def _names(self) -> dict[str, Name]:
        out = {
            n: Name(self._kind(("name", n)), n in self.per_period, tuple(i.get("options", ())))
            for n, i in self.inputs.items()
        }
        out |= {
            n: Name("bool" if self._kind(t) == "bool" else "number", n in self.per_period)
            for n, t in self.trees.items()
        }
        for n, t in self.tables.items():
            out[n] = Name(
                "table", False, tuple(t["keys"]), "text" if isinstance(t["keys"][0], str) else "number"
            )
        return out

    def check(self) -> list[str]:
        """Problems with the formulas themselves. Also works out the order to run them in."""
        problems = []
        for n, tree in self.trees.items():
            try:
                _, self.uses[n] = lang.check(
                    tree, self.names, per_period=n in self.per_period, has_periods=self.periods > 0
                )
            except lang.FormulaError as e:
                problems.append(f"formulas.{n}: {e}")
        if problems:
            return problems
        mine = self.trees.keys()
        needs = {n: u.all & mine for n, u in self.uses.items()}
        now = {n: (u.same | u.whole) & mine for n, u in self.uses.items()}
        for group in _groups(needs):
            if len(group) == 1 and group[0] not in needs[group[0]]:
                self.order.append(group)
                continue
            inside = set(group)
            stuck = next(((n, w) for n in sorted(inside) for w in sorted(self.uses[n].whole & inside)), None)
            loop: list[str] = []
            if stuck:
                within = {n: needs[n] & inside for n in inside}
                loop = [stuck[0], *([stuck[1]] if stuck[1] == stuck[0] else _way(stuck[1], stuck[0], within))]
            else:
                todo = {n: now[n] & inside for n in inside}
                ordered: list[str] = []
                while todo:
                    ready = sorted(n for n, w in todo.items() if not w - set(ordered))
                    if not ready:
                        left = {n: w & todo.keys() for n, w in todo.items()}
                        loop = min((w for n in sorted(left) if (w := _way(n, n, left))), key=len)
                        break
                    ordered += ready
                    for n in ready:
                        del todo[n]
                if not loop:
                    self.order.append(ordered)
            if loop:
                steps = ", ".join(f"`{a}` needs `{b}`" for a, b in pairwise(loop))
                fix = (
                    f"read the period before with prev({loop[-1]}, start)"
                    if set(loop) <= self.per_period
                    else "remove one of these links"
                )
                problems.append(f"formulas.{loop[0]}: goes round in a circle ({steps}); {fix}")
        return problems

    def needed_for(self, names: set[str]) -> set[str]:
        out, todo = set(), list(names)
        while todo:
            n = todo.pop()
            if n not in out:
                out.add(n)
                todo += self.uses[n].all if n in self.uses else ()
        return out

    def moved_by(self, names: set[str]) -> set[str]:
        out = set(names)
        for group in self.order:
            if any(self.uses[n].all & out for n in group):
                out |= set(group)
        return out

    def starting(self) -> dict[str, Any]:
        return {n: i["default"] for n, i in self.inputs.items()}

    def read_values(self, raw: dict[str, Any]) -> dict[str, Any]:
        """Values someone gave for some inputs, checked. Raises ``ScenarioProblems``."""
        problems, out = [], {}
        for n, v in raw.items():
            if n not in self.inputs:
                close = difflib.get_close_matches(str(n), self.inputs, n=1, cutoff=0.6)
                problems.append(
                    f"there is no input `{str(n)[:40]}`" + (f"; did you mean `{close[0]}`?" if close else "")
                )
                continue
            try:
                out[n] = read_value(self.inputs[n], v, self.periods)
            except ValueError as e:
                problems.append(f"{self.inputs[n]['label']}: {e}")
        if problems:
            raise ScenarioProblems(problems[:MAX_PROBLEMS])
        return out

    def read_values_freely(self, raw: dict[str, Any]) -> tuple[dict[str, Any], list[str]]:
        """`read_values` for somebody who has the real figure: only a limit the author set stops it.

        Also returns what lies outside a slider's suggested range, because that can still be a slip.
        """
        strict, warnings = self.inputs, []
        ends = {n: suggested_ends(strict[n]) for n in raw if n in strict}
        self.inputs = {n: {k: v for k, v in i.items() if k not in ends.get(n, ())} for n, i in strict.items()}
        try:
            out = self.read_values(raw)
        finally:
            self.inputs = strict
        for n, value in out.items():
            inp = strict[n]
            for v in value if isinstance(value, list) else [value]:
                if ("min" in ends[n] and v < inp["min"]) or ("max" in ends[n] and v > inp["max"]):
                    warnings.append(
                        f"{inp['label']}: {format_input({**inp, 'per_period': False}, v)} is outside the usual range of this calculator, "
                        f"{format_input(inp, inp['min'])} to {format_input(inp, inp['max'])}. Check the figure and its unit."
                    )
                    break
        return out, warnings

    def run(
        self, values: dict[str, Any] | None = None, *, base: Run | None = None, only: set[str] | None = None
    ) -> Run:
        """Work everything out for the starting values changed by ``values``. With ``base`` and ``only``, redo just those."""
        tables = {
            n: Table(tuple(t["keys"]), tuple(to_inner(t["type"], v) for v in t["values"]))
            for n, t in self.tables.items()
        }
        run = Run(self.periods, tables)
        if base:
            run.values = dict(base.values)
        for n, v in ((values or {}) if base else {**self.starting(), **(values or {})}).items():
            kind = self.inputs[n]["type"]
            run.values[n] = [to_inner(kind, x) for x in v] if isinstance(v, list) else to_inner(kind, v)
        for group in self.order:
            group = [n for n in group if only is None or n in only]
            series = [n for n in group if n in self.per_period]
            for n in group:
                run.values[n] = [] if n in self.per_period else run.work_out(self.trees[n], None, n)
            for t in range(1, self.periods + 1) if series else ():
                for n in series:
                    run.values[n].append(run.work_out(self.trees[n], t, n))
        return run

    def label(self, name: str) -> str:
        for of in (self.inputs, self.formulas, self.tables):
            if name in of:
                return of[name]["label"]
        return name

    def why(self, name: str, failure: Failure) -> str:
        return failure.reason if failure.at in ("", name) else f"{self.label(failure.at)}: {failure.reason}"

    def result(self, out: dict[str, Any], run: Run) -> Result:
        v = run.values[out["name"]]
        if isinstance(v, Failure):
            return Result(
                out["name"],
                out["label"],
                None,
                format_value(None, out["format"]),
                "",
                self.why(out["name"], v),
            )
        text = format_value(v, out["format"], out.get("unit", ""), out.get("decimals"))
        return Result(out["name"], out["label"], v, text, tone_of(out, v))

    def results(self, run: Run) -> list[Result]:
        return [self.result(o, run) for o in self.doc["outputs"]]

    def grid(self, values: dict[str, Any] | None = None, base: Run | None = None) -> list[list[Any]]:
        """The sensitivity table: the output for each pair of row and column values. A failure stays a ``Failure``."""
        s = self.doc["sensitivity"]
        rows, columns, out = s["rows"], s["columns"], s["output"]
        base = base or self.run(values)
        only = (
            self.needed_for({out}) & self.moved_by({rows["input"], columns["input"]}) & self.formulas.keys()
        )
        return [
            [
                self.run({rows["input"]: r, columns["input"]: k}, base=base, only=only).values[out]
                for k in columns["values"]
            ]
            for r in rows["values"]
        ]


_TOP = (
    "format",
    "title",
    "description",
    "periods",
    "inputs",
    "tables",
    "formulas",
    "outputs",
    "sensitivity",
    "charts",
    "cases",
)


def _periods(c: _Check, raw: Any) -> dict[str, Any] | None:
    if raw is None:
        return None
    if isinstance(raw, int) and not isinstance(raw, bool):
        raw = {"count": raw}
    f = c.fields(raw, "periods", ("count", "labels"))
    if f is None:
        return None
    labels = [
        c.text(x if isinstance(x, str) else str(x), "periods.labels", 24, required=True)
        for x in c.items(f.get("labels"), "periods.labels", MAX_PERIODS)
    ]
    count = f.get("count", len(labels))
    if isinstance(count, bool) or not isinstance(count, int) or not 1 <= count <= MAX_PERIODS:
        c.no("periods.count", f"must be a whole number from 1 to {MAX_PERIODS}")
        return None
    if labels and len(labels) != count:
        c.no("periods.labels", f"needs {count} labels, not {len(labels)}")
    return {"count": count, "labels": labels or [f"Period {i + 1}" for i in range(count)]}


def _around(inp: dict[str, Any]) -> list[float]:
    """Five values around an input's starting value, inside its range."""
    middle, low, high = inp["default"], inp["min"], inp["max"]
    step = _nice((high - low) / 10, up=False)
    first = min(max(low, middle - 2 * step), max(low, high - 4 * step))
    return [
        tidy(float(f"{first + i * step:.12g}"))
        for i in range(5)
        if first + i * step <= high * (1 + 1e-12) + 1e-12
    ]


def _sensitivity(c: _Check, raw: Any, model: Model) -> dict[str, Any] | None:
    f = c.fields(raw, "sensitivity", ("output", "rows", "columns"))
    if f is None:
        return None
    out: dict[str, Any] = {"output": f.get("output")}
    if out["output"] not in model.outputs:
        c.no("sensitivity.output", f"must be one of the outputs: {', '.join(model.outputs)}")
    for side in ("rows", "columns"):
        g = c.fields(f.get(side), f"sensitivity.{side}", ("input", "values"))
        if g is None:
            continue
        inp = model.inputs.get(g.get("input", ""))
        if inp is None or inp.get("per_period"):
            c.no(
                f"sensitivity.{side}.input",
                f"must be an input with one value, not `{str(g.get('input'))[:40]}`",
            )
            continue
        values: list[Any] = []
        if "values" not in g:
            values = (
                inp["options"][:MAX_GRID]
                if inp["type"] == "choice"
                else [False, True]
                if inp["type"] == "switch"
                else (_around(inp) if inp["type"] in NUMBER_TYPES else [])
            )
        for v in c.items(g.get("values"), f"sensitivity.{side}.values", MAX_GRID):
            try:
                value = read_value(inp, v, 0)
            except ValueError as e:
                c.no(f"sensitivity.{side}.values", str(e))
                continue
            if value not in values or isinstance(value, bool) and not any(x is value for x in values):
                values.append(value)
        if len(values) < 2:
            c.no(f"sensitivity.{side}.values", "needs at least two different values")
        out[side] = {"input": inp["name"], "values": values}
    if out.get("rows") and out.get("columns") and out["rows"]["input"] == out["columns"]["input"]:
        c.no("sensitivity", "`rows` and `columns` must use different inputs")
    return out


def _chart(c: _Check, raw: Any, where: str, model: Model) -> dict[str, Any] | None:
    f = c.fields(raw, where, ("title", "type", "over", "show"))
    if f is None:
        return None
    out = {
        "title": c.text(f.get("title"), f"{where}.title", 100),
        "type": c.one_of(f.get("type"), f"{where}.type", ("line", "bar"), "line"),
    }
    over = f.get("over", "periods")
    show = [str(s)[:40] for s in c.items(f.get("show"), f"{where}.show", 6)]
    if not show:
        c.no(f"{where}.show", "needs at least one name")
    if over == "periods":
        if not model.periods:
            c.no(f"{where}.over", "the calculator has no periods; name an input to move along instead")
        for s in show:
            if s not in model.per_period or model.names[s].kind != "number":
                c.no(f"{where}.show", f"`{s}` has no value for each period")
    else:
        inp = model.inputs.get(over) if isinstance(over, str) else None
        if inp is None or inp.get("per_period") or inp["type"] not in NUMBER_TYPES:
            c.no(f"{where}.over", 'must be "periods" or a number input with one value')
        for s in show:
            if s not in model.outputs or model.names[s].kind != "number":
                c.no(f"{where}.show", f"`{s}` is not one of the outputs with a number")
    if not out["title"] and show:
        out["title"] = (
            f"{model.label(show[0])} by {'period' if over == 'periods' else model.label(str(over)).lower()}"
        )
    return {**out, "over": over, "show": show}


def _shares(node: lang.Node, model: Model) -> set[str]:
    """The percent and bps names whose value, a fraction, this part of a formula passes on: ``min(ltv, 1)`` but not ``ltv * 100``."""
    if node[0] == "name":
        of = model.inputs.get(node[1]) or model.formulas.get(node[1]) or {}
        return {node[1]} if of.get("type", of.get("format")) in SCALE else set()
    if node[0] == "neg":
        return _shares(node[1], model)
    if node[0] == "op" and node[1] in "+-":
        left, right = _shares(node[2], model), _shares(node[3], model)
        return left | right if left and right else set()
    if node[0] == "call" and node[1] in ("min", "max", "abs", "round", "prev", "at", "first", "last", "if"):
        args = node[2][1:] if node[1] == "if" else node[2] if node[1] in ("min", "max") else node[2][:1]
        return set().union(*(_shares(a, model) for a in args))
    return set()


def _lookups(node: Any) -> list[tuple[str, lang.Node]]:
    """Every table a formula reads, with the key it is read by."""
    if not isinstance(node, tuple):
        return []
    own = [(node[2][0][1], node[2][1])] if node[:2] == ("call", "lookup") else []
    return own + [found for part in node for found in _lookups(part)]


def _table_keys(c: _Check, model: Model, saved: bool) -> None:
    """Point out number keys written like 50 for 50%. The key they are compared with is 0.5, so only the first row is ever used."""
    values = model.run().values
    told = set()
    for table, key in (found for tree in model.trees.values() for found in _lookups(tree)):
        keys = model.tables[table]["keys"]
        names = () if isinstance(keys[0], str) or table in told else sorted(_shares(key, model))
        if not names:
            continue
        reach = {}
        for n in names:
            if n in model.inputs:
                i = model.inputs[n]
                reach[n] = max(abs(to_inner(i["type"], i[end])) for end in ("min", "max")), i["type"]
            else:
                fmt, now = model.formulas[n]["format"], values[n]
                usual = 1.0 if fmt == "percent" else 0.1
                size = max(
                    (abs(v) for v in (now if isinstance(now, list) else [now]) if not isinstance(v, Failure)),
                    default=0.0,
                )
                reach[n] = math.inf if size >= usual * math.sqrt(SCALE[fmt]) else max(usual, size), fmt
        name = max(names, key=lambda n: reach[n][0])
        (top, kind), row = reach[name], max(keys, key=abs)
        if abs(row) <= top * (1 + 1e-9):
            continue
        told.add(table)
        meant = f"{_plain(row)}{'%' if kind == 'percent' else ' bps'}"
        why = (
            f"{_plain(row)} means {_plain(shown_number(row, kind))}{'%' if kind == 'percent' else ' bps'}, more than `{name}` "
            f"is expected to be, because keys are written as fractions; write {_plain(to_inner(kind, row))} for {meant}"
        )
        if abs(row) > 1 and abs(row) >= top * math.sqrt(SCALE[kind]) and not saved:
            c.no(f"tables.{table}.keys", why)
        else:
            c.warnings.append(f"tables.{table}.keys: {why}")


def _plain(x: float) -> str:
    return f"{x:.10f}".rstrip("0").rstrip(".")


def normalise(raw: Any, *, saved: bool = False) -> tuple[dict[str, Any], list[str]]:
    """Check a document and fill in what it leaves out. Returns it with warnings, or raises ``ScenarioProblems``.

    Normalising a normalised document changes nothing. ``saved`` is for a stored calculator whose tables and formulas are
    used again as they are: table keys that look wrong are then a warning, so that it can still be used.
    """
    c = _Check()
    f = c.fields(raw, "", _TOP)
    if f is None:
        raise ScenarioProblems(["the calculator must be an object with title, inputs, formulas and outputs"])
    doc: dict[str, Any] = {"format": 1, "title": c.text(f.get("title"), "title", 160, required=True)}
    if description := c.text(f.get("description"), "description", 1000, lines=True):
        doc["description"] = description
    if periods := _periods(c, f.get("periods")):
        doc["periods"] = periods
    count = periods["count"] if periods else 0
    taken: dict[str, str] = {}
    doc["inputs"] = [
        i
        for k, x in enumerate(c.items(f.get("inputs"), "inputs", MAX_INPUTS))
        if (i := _input(c, x, f"inputs[{k}]", taken, count))
    ]
    if tables := [
        t
        for k, x in enumerate(c.items(f.get("tables"), "tables", MAX_TABLES))
        if (t := _table(c, x, f"tables[{k}]", taken))
    ]:
        doc["tables"] = tables
    doc["formulas"] = []
    for k, x in enumerate(c.items(f.get("formulas"), "formulas", MAX_FORMULAS)):
        g = c.fields(
            x,
            f"formulas[{k}]",
            ("name", "label", "formula", "format", "unit", "decimals", "note", "per_period"),
        )
        name = (
            c.name(g.get("name"), f"formulas[{k}]", taken, "another input or formula")
            if g is not None
            else ""
        )
        if not name:
            continue
        where = f"formulas.{name}"
        out: dict[str, Any] = {
            "name": name,
            "label": c.text(g.get("label"), f"{where}.label", 80) or _from_name(name),
        }
        out["formula"] = c.text(g.get("formula"), f"{where}.formula", lang.MAX_CHARS, required=True)
        if out["formula"]:
            try:
                lang.parse(out["formula"])
            except lang.FormulaError as e:
                c.no(where, str(e))
        _looks(c, g, where, out)
        doc["formulas"].append(out)
    if not doc["inputs"] and not c.problems:
        c.no("inputs", "a calculator needs at least one input")
    if not doc["formulas"] and not c.problems:
        c.no("formulas", "a calculator needs at least one formula")
    c.stop_if_wrong()

    doc["outputs"] = []
    model = Model(doc)
    c.problems += model.check()
    c.stop_if_wrong()
    for g in doc["formulas"]:
        if g["name"] in model.per_period:
            g["per_period"] = True
        if model.names[g["name"]].kind == "bool":
            g["format"] = "yes_no"
        elif g["format"] == "yes_no":
            c.no(f"formulas.{g['name']}", "is a number, so its format can't be yes_no")
    _outputs(c, f.get("outputs"), doc, model)
    c.stop_if_wrong()

    model.outputs = {o["name"]: o for o in doc["outputs"]}
    if f.get("sensitivity") is not None and (s := _sensitivity(c, f["sensitivity"], model)):
        doc["sensitivity"] = s
    if charts := [
        g
        for k, x in enumerate(c.items(f.get("charts"), "charts", MAX_CHARTS))
        if (g := _chart(c, x, f"charts[{k}]", model))
    ]:
        doc["charts"] = charts
    if cases := _cases(c, f.get("cases"), model):
        doc["cases"] = cases
    c.stop_if_wrong()
    _check_size(c, model)
    c.stop_if_wrong()
    _table_keys(c, model, saved)
    c.stop_if_wrong()
    read = {n for u in model.uses.values() for n in u.all | u.tables}
    c.warnings += [f"inputs.{n}: no formula uses it" for n in model.inputs if n not in read]
    c.warnings += [f"tables.{n}: no formula uses it" for n in model.tables if n not in read]
    return doc, c.warnings


def _outputs(c: _Check, raw: Any, doc: dict[str, Any], model: Model) -> None:
    seen: set[str] = set()
    for k, x in enumerate(c.items(raw, "outputs", MAX_OUTPUTS)):
        g = c.fields(
            {"name": x} if isinstance(x, str) else x,
            f"outputs[{k}]",
            ("name", "label", "format", "unit", "decimals", "good", "bad", "headline", "note"),
        )
        if g is None:
            continue
        name = str(g.get("name"))[:40]
        where = f"outputs.{name}"
        if name not in model.formulas:
            close = difflib.get_close_matches(name, model.formulas, n=1, cutoff=0.6)
            c.no(
                f"outputs[{k}]",
                f"`{name}` is not one of the formulas" + (f"; did you mean `{close[0]}`?" if close else ""),
            )
            continue
        if name in seen:
            c.no(where, "is listed twice")
            continue
        seen.add(name)
        if name in model.per_period:
            c.no(
                where,
                f"has a value for each period; add a formula such as last({name}) or min({name}) and show that",
            )
            continue
        formula, is_test = model.formulas[name], model.names[name].kind == "bool"
        out: dict[str, Any] = {
            "name": name,
            "label": c.text(g.get("label"), f"{where}.label", 80) or formula["label"],
        }
        _looks(c, g, where, out, formula)
        if is_test:
            out["format"] = "yes_no"
        elif out["format"] == "yes_no":
            c.no(f"{where}.format", "is a number, so its format can't be yes_no")
        for tone in ("good", "bad"):
            if rule := _threshold(c, g.get(tone), f"{where}.{tone}", is_test):
                out[tone] = rule
        if g.get("headline"):
            out["headline"] = True
        doc["outputs"].append(out)
    if not doc["outputs"] and not c.problems:
        c.no("outputs", "a calculator needs at least one output: the name of a formula")


def _cases(c: _Check, raw: Any, model: Model) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for k, x in enumerate(c.items(raw, "cases", MAX_CASES)):
        g = c.fields(x, f"cases[{k}]", ("name", "values", "note", "by"))
        if g is None:
            continue
        name = c.text(g.get("name"), f"cases[{k}].name", 60, required=True)
        if not name:
            continue
        where = f"cases.{name}"
        if name.casefold() in {o["name"].casefold() for o in out} | {"base case"}:
            c.no(where, "this name is already used; the starting values are the base case")
        case: dict[str, Any] = {"name": name, "values": {}}
        if not isinstance(g.get("values", {}), dict):
            c.no(where, "`values` must be an object of input names and values")
        else:
            try:
                case["values"] = model.read_values(g.get("values", {}))
            except ScenarioProblems as e:
                for p in e.problems:
                    c.no(where, p)
        if note := c.text(g.get("note"), f"{where}.note", 400):
            case["note"] = note
        if isinstance(g.get("by"), dict):
            case["by"] = {k: str(v)[:120] for k, v in g["by"].items() if k in ("id", "name")}
        out.append(case)
    return out


def _check_size(c: _Check, model: Model) -> None:
    """Refuse a calculator that would make a page slow: count the steps of one run, times the runs a page needs."""
    try:
        steps = model.run().steps
    except lang.TooLarge as e:
        c.no("", str(e))
        return
    runs = 1 + len(model.doc.get("cases", []))
    if s := model.doc.get("sensitivity"):
        runs += len(s["rows"]["values"]) * len(s["columns"]["values"])
    runs += SWEEP_POINTS * sum(1 for g in model.doc.get("charts", []) if g["over"] != "periods")
    if steps * runs > MAX_TOTAL_STEPS:
        c.no(
            "",
            "this calculator needs too many steps; use fewer periods, a smaller sensitivity table or fewer cases",
        )


def load(doc: dict[str, Any]) -> Model:
    """The model of a stored document."""
    model = Model(doc)
    if problems := model.check():
        raise ScenarioProblems(problems)
    return model
