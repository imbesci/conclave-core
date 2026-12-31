"""A calculator in plain words: each formula with the names people gave things, and the whole of it as text."""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any

from session_svc.calculators.formula import grammar
from session_svc.calculators.model.document import Model
from session_svc.calculators.model.formats import format_input, format_value

Part = str | dict[str, str]

_OPS = {
    "+": (5, " + "),
    "-": (5, " − "),
    "*": (6, " × "),
    "/": (6, " ÷ "),
    "^": (8, " to the power of "),
    "=": (4, " is "),
    "!=": (4, " is not "),
    "<": (4, " is below "),
    "<=": (4, " is at most "),
    ">": (4, " is above "),
    ">=": (4, " is at least "),
}
_LISTS = {"sum": "total of", "avg": "average of", "min": "lowest of", "max": "highest of", "abs": "size of",
          "floor": "rounded down", "ceil": "rounded up", "sqrt": "square root of", "exp": "e to the power of",
          "ln": "natural log of", "irr": "internal rate of return of", "date": "date from year, month, day",
          "year": "year of", "month": "month of", "day": "day of the month of"}  # fmt: skip
_LOANS = {
    "pmt": ("payment", ("rate", "payments", "borrowed", "left at the end")),
    "pv": ("present value", ("rate", "payments", "each payment", "final amount")),
    "fv": ("future value", ("rate", "payments", "each payment", "paid at the start")),
}


class _Words:
    def __init__(self) -> None:
        self.out: list[Part] = []

    def say(self, *parts: Any) -> None:
        for p in parts:
            if isinstance(p, tuple):
                self.walk(p, 0)
            elif isinstance(p, str) and self.out and isinstance(self.out[-1], str):
                self.out[-1] += p
            else:
                self.out.append(p)

    def listed(self, args: Iterable[grammar.Node]) -> None:
        self.say("(")
        for k, a in enumerate(args):
            self.say(", " if k else "", a)
        self.say(")")

    def walk(self, node: grammar.Node, outside: int) -> None:
        kind = node[0]
        if kind == "num":
            self.say(node[2])
        elif kind == "bool":
            self.say("yes" if node[1] else "no")
        elif kind == "text":
            self.say(f"“{node[1]}”")
        elif kind == "period":
            self.say("the period’s number")
        elif kind == "periods":
            self.say("the number of periods")
        elif kind == "name":
            self.say({"name": node[1]})
        elif kind == "neg":
            self.say("−")
            self.walk(node[1], 7)
        elif kind == "op":
            level, sign = _OPS[node[1]]
            wrap = level < outside
            self.say("(" if wrap else "")
            self.walk(node[2], level + (1 if level in (4, 8) else 0))
            self.say(sign)
            self.walk(node[3], level + (0 if node[1] in "+*" else 1))
            self.say(")" if wrap else "")
        else:
            self.call(node[1], node[2], outside)

    def call(self, fn: str, args: tuple[grammar.Node, ...], outside: int) -> None:
        if fn in ("and", "or"):
            level = 2 if fn == "and" else 1
            self.say("(" if level < outside else "")
            for k, a in enumerate(args):
                self.say(f" {fn} " if k else "")
                self.walk(a, level + 1)
            self.say(")" if level < outside else "")
        elif fn == "not":
            self.say("not ")
            self.walk(args[0], 9)
        elif fn == "if":
            self.say(
                "(" if outside else "",
                "if ",
                args[0],
                ", ",
                args[1],
                ", otherwise ",
                args[2],
                ")" if outside else "",
            )
        elif fn == "prev":
            self.say(args[0], " in the period before (starting from ", args[1], ")")
        elif fn == "at":
            self.walk(args[0], 9)
            self.say(" in period ")
            self.walk(args[1], 9)
        elif fn in ("first", "last"):
            self.walk(args[0], 9)
            self.say(f" in the {fn} period")
        elif fn == "lookup":
            self.say(args[0], " for ")
            self.walk(args[1], 9)
        elif fn == "round":
            self.say("(", args[0], ") rounded")
            if len(args) == 2:
                self.say(" to ", args[1], " decimals")
        elif fn == "pow":
            self.walk(("op", "^", *args), outside)
        elif fn == "npv":
            self.say("net present value at ")
            self.walk(args[0], 9)
            self.say(" of ")
            self.listed(args[1:])
        elif fn == "xirr":
            self.say("yearly return of (", args[0], ") received on (", args[1], ")")
        elif fn == "edate":
            self.walk(args[0], 9)
            self.say(" moved on by ", args[1], " months")
        elif fn == "yearfrac":
            self.say("years from ", args[0], " to ", args[1])
        elif fn in _LOANS:
            title, names = _LOANS[fn]
            self.say(f"{title} (")
            for k, (label, a) in enumerate(zip(names, args, strict=False)):
                self.say(", " if k else "", f"{label}: ", a)
            self.say(")")
        else:
            self.say(f"{_LISTS[fn]} ")
            self.listed(args)


def in_words(tree: grammar.Node) -> list[Part]:
    words = _Words()
    words.walk(tree, 0)
    return [p for p in words.out if p != ""]


def plain(parts: list[Part], model: Model) -> str:
    return "".join(p if isinstance(p, str) else model.label(p["name"]) for p in parts)


def _basis(inp: dict[str, Any]) -> str:
    if inp.get("set_by"):
        return f"Set by {inp['set_by'].get('name') or 'a person'}"
    if source := inp.get("source"):
        place = [str(source["object_ref"])] + [
            f"{word} {source[key]}"
            for key, word in (("page", "page"), ("sheet", "sheet"), ("cell", "cell"))
            if source.get(key)
        ]
        return f"Source: {', '.join(place)}"
    return "Assumption"


def describe(model: Model) -> str:
    """The calculator as text, for search, for comparing two versions, and for anything that can't run it."""
    doc, run = model.doc, model.run()
    lines = [doc["title"]]
    if doc.get("description"):
        lines += ["", doc["description"]]
    lines += ["", "Inputs"]
    for i in doc["inputs"]:
        lines.append(
            f"- {i['label']}: {format_input(i, i['default'])}. {_basis(i)}."
            + (f" {i['note']}" if i.get("note") else "")
        )
    for t in doc.get("tables", []):
        rows = "; ".join(f"{k}: {format_input(t, v)}" for k, v in zip(t["keys"], t["values"], strict=True))
        lines += ["", f"{t['label']}: {rows}. {_basis(t)}."]
    lines += ["", "Results at the starting values"]
    for r in model.results(run):
        lines.append(f"- {r.label}: {r.text}" + (f" ({r.reason})" if r.reason else ""))
    lines += ["", "How it is worked out"]
    for f in doc["formulas"]:
        each = " (each period)" if f.get("per_period") else ""
        lines.append(f"- {f['label']}{each} = {plain(in_words(model.trees[f['name']]), model)}")
    if doc.get("cases"):
        lines += ["", "Saved cases"]
        for case in doc["cases"]:
            changed = ", ".join(
                f"{model.label(n)} {format_input(model.inputs[n], v)}" for n, v in case["values"].items()
            )
            found = ", ".join(f"{r.label} {r.text}" for r in model.results(model.run(case["values"])))
            lines.append(
                f"- {case['name']}: {changed or 'starting values'}. {found}."
                + (f" {case['note']}" if case.get("note") else "")
            )
    return "\n".join(lines)


def headline(model: Model, most: int = 4) -> list[dict[str, str]]:
    """The few results shown wherever the calculator is mentioned, worked out for its starting values."""
    outputs = model.doc["outputs"]
    first = [o for o in outputs if o.get("headline")] or outputs[:3]
    run = model.run()
    return [
        {"label": r.label, "text": r.text, "tone": r.tone}
        for r in (model.result(o, run) for o in first[:most])
    ]


def period_rows(model: Model) -> list[dict[str, Any]]:
    """The per-period results as text, a row for each, for a reader that can't run the calculator."""
    run = model.run()
    return [
        {
            "name": n,
            "label": f["label"],
            "values": [
                format_value(v, f["format"], f.get("unit", ""), f.get("decimals")) for v in run.values[n]
            ],
        }
        for n, f in model.formulas.items()
        if f.get("per_period")
    ]
