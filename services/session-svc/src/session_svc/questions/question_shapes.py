from __future__ import annotations

from decimal import Decimal
from typing import Any

from session_svc.questions.answers import read_answer
from session_svc.questions.limits import (
    KINDS,
    LONG_TEXT,
    MAX_ASSUMPTIONS,
    MAX_DECIMALS,
    MAX_NUMBER,
    MAX_POINTS,
    MAX_PROBLEMS,
    MAX_TEXT,
    OPTION_LIMITS,
    QUESTIONNAIRE_LIMITS,
    SHORT_TEXT,
)
from session_svc.questions.parsing import BadAnswer, BadQuestion, _decimals, _number, _plain, clean


class _Reader:
    """Reads the fields of one question, noting everything that is wrong rather than stopping at the first."""

    def __init__(self, raw: dict[str, Any], where: str, problems: list[str]) -> None:
        self.raw, self.where, self.problems = raw, where, problems

    def wrong(self, what: str) -> None:
        if len(self.problems) < MAX_PROBLEMS:
            self.problems.append(f"{self.where}{what}")

    def text(self, key: str, limit: int, *, needed: bool = False, lines: bool = False, name: str = "") -> str:
        got = clean(self.raw.get(key), lines=lines)
        if needed and not got:
            self.wrong(f"{name or key} is missing")
        elif len(got) > limit:
            self.wrong(f"{name or key} has {len(got)} characters; at most {limit} are allowed")
        return got[:limit]

    def whole(self, key: str, low: int, high: int) -> int | None:
        if self.raw.get(key) is None or self.raw.get(key) == "":
            return None
        n = _number(self.raw[key])
        if n is None or n != n.to_integral_value() or not low <= n <= high:
            self.wrong(f"{key} must be a whole number from {low} to {high}")
            return None
        return int(n)

    def items(self, key: str, low: int, high: int) -> list[Any]:
        got = self.raw.get(key)
        got = got if isinstance(got, list) else []
        if not low <= len(got) <= high:
            self.wrong(f"{key} needs {low} to {high} entries, and has {len(got)}")
        return got[:high]


def _recommended(raw: Any) -> list[str]:
    values = raw if isinstance(raw, list) else [raw]
    out = []
    for v in values:
        if isinstance(v, bool):
            v = "yes" if v else "no"
        elif isinstance(v, dict):
            v = v.get("label")
        if text := clean(v, lines=True):
            out.append(text)
    return out


def _option_id(spec: dict[str, Any], label: str) -> str | None:
    want = label.casefold()
    for o in spec["options"]:
        if want in (o["label"].casefold(), o["id"]):
            return o["id"]
    return None


def _read_options(r: _Reader, spec: dict[str, Any]) -> None:
    kind = spec["kind"]
    points: list[str] = []
    if kind == "compare":
        points = [clean(p) for p in r.items("points", 1, MAX_POINTS)]
        if any(not p or len(p) > 80 for p in points):
            r.wrong("each of points needs a name of 1 to 80 characters")
        spec["points"] = [p[:80] for p in points]
    options, seen = [], set()
    for n, entry in enumerate(r.items("options", *OPTION_LIMITS[kind]), 1):
        given = entry if isinstance(entry, dict) else {"label": entry}
        o = _Reader(given, f"{r.where}option {n}: ", r.problems)
        label = o.text("label", 120, needed=True)
        if label and label.casefold() in seen:
            o.wrong(f"“{label}” is already an option")
        seen.add(label.casefold())
        option = {"id": f"o{n}", "label": label, "description": o.text("description", 400)}
        if kind == "compare":
            values = given.get("values")
            values = [clean(v) for v in values] if isinstance(values, list) else []
            if len(values) != len(points) or any(not v for v in values):
                o.wrong(f"values needs one entry for each of the {len(points)} points, in the same order")
            elif any(len(v) > 300 for v in values):
                o.wrong("each of values can have at most 300 characters")
            option["values"] = [v[:300] for v in values]
        options.append(option)
    if kind in ("pick_one", "pick_several", "compare") and seen & {"other", "you decide"}:
        r.wrong("leave out “Other” and “You decide”: the card always offers them")
    spec["options"] = options


def _read_picks(r: _Reader, spec: dict[str, Any]) -> None:
    count = max(1, len(spec["options"]))
    low = r.whole("min_picks", 0, count)
    high = r.whole("max_picks", 1, count)
    low, high = 1 if low is None else low, count if high is None else high
    if low > high:
        r.wrong("min_picks is more than max_picks")
    spec["min_picks"], spec["max_picks"] = low, high


def _read_number(r: _Reader, spec: dict[str, Any]) -> None:
    spec["unit"] = r.text("unit", 40)
    bounds: dict[str, Decimal | None] = {}
    for key in ("min", "max"):
        given = r.raw.get(key)
        n = None if given is None or given == "" else _number(given)
        if given not in (None, "") and (n is None or abs(n) > MAX_NUMBER or _decimals(n) > MAX_DECIMALS):
            r.wrong(f"{key} must be a plain number such as 12.5, without a unit")
            n = None
        bounds[key] = n
        spec[key] = None if n is None else _plain(n)
    if bounds["min"] is not None and bounds["max"] is not None and bounds["min"] > bounds["max"]:
        r.wrong("min is more than max")
    spec["decimals"] = r.whole("decimals", 0, MAX_DECIMALS)


def _read_assumptions(r: _Reader, spec: dict[str, Any]) -> None:
    items = []
    for n, entry in enumerate(r.items("assumptions", 1, MAX_ASSUMPTIONS), 1):
        a = _Reader(
            entry if isinstance(entry, dict) else {"text": entry}, f"{r.where}assumption {n}: ", r.problems
        )
        items.append(
            {
                "id": f"a{n}",
                "text": a.text("text", 300, needed=True),
                "value": a.text("value", 300, needed=True),
                "source": a.text("source", 300, needed=True),
            }
        )
    spec["assumptions"] = items


def _read_recommendation(r: _Reader, spec: dict[str, Any]) -> None:
    """The recommended answer, in the same form as a person's and held to the same rules."""
    kind = spec["kind"]
    spec["recommended"] = None
    spec["recommended_reason"] = r.text("recommended_reason", 600)
    if kind == "assumptions":
        spec["recommended"] = {"items": [{"id": a["id"], "keep": True} for a in spec["assumptions"]]}
        return
    if kind == "questionnaire":
        return
    given = _recommended(r.raw.get("recommended"))
    if not given:
        if kind == "compare":
            r.wrong("recommended is missing: name the option you would choose")
        return
    answer: dict[str, Any]
    if kind == "yes_no":
        word = given[0].casefold()
        yes, no = {"yes", "true", spec["yes_label"].casefold()}, {"no", "false", spec["no_label"].casefold()}
        if word not in yes | no:
            r.wrong("recommended must be yes or no")
            return
        answer = {"yes": word in yes}
    elif kind == "text":
        answer = {"text": given[0]}
    elif kind == "number":
        answer = {"number": given[0]}
    else:
        ids = [_option_id(spec, label) for label in given]
        if None in ids:
            r.wrong(
                f"recommended names “{given[ids.index(None)][:80]}”, which is not one of the options; use their labels"
            )
            return
        if kind == "rank":
            answer = {"order": ids}
        elif kind == "pick_several":
            answer = {"options": ids}
        else:
            if len(ids) > 1:
                r.wrong("recommended can name only one option")
                return
            answer = {"option": ids[0]}
    if r.problems:
        return
    try:
        spec["recommended"] = read_answer(spec, answer)
    except BadAnswer as exc:
        r.wrong(f"recommended doesn't fit the question: {exc.reason}")


def _read_one(raw: Any, where: str, problems: list[str], *, inside: bool) -> dict[str, Any]:
    r = _Reader(raw if isinstance(raw, dict) else {}, where, problems)
    kind = clean(r.raw.get("kind")).lower().replace("-", "_").replace(" ", "_")
    allowed = [k for k in KINDS if not (inside and k == "questionnaire")]
    if kind not in allowed:
        r.wrong(f"kind must be one of {', '.join(allowed)}")
        return {}
    spec: dict[str, Any] = {
        "kind": kind,
        "question": r.text("question", 500, needed=True),
        "why": r.text("why", 1000, needed=not inside),
    }
    if kind == "yes_no":
        spec["yes_label"] = r.text("yes_label", 60) or "Yes"
        spec["no_label"] = r.text("no_label", 60) or "No"
        if spec["yes_label"].casefold() == spec["no_label"].casefold():
            r.wrong("yes_label and no_label are the same")
    elif kind in OPTION_LIMITS:
        _read_options(r, spec)
        if kind == "pick_several":
            _read_picks(r, spec)
    elif kind == "text":
        long = r.raw.get("long")
        spec["long"] = long is True or clean(long).lower() == "true"
        spec["max_length"] = r.whole("max_length", 1, MAX_TEXT) or (LONG_TEXT if spec["long"] else SHORT_TEXT)
        spec["example"] = r.text("example", 500, lines=True)
    elif kind == "number":
        _read_number(r, spec)
    elif kind == "assumptions":
        _read_assumptions(r, spec)
    elif kind == "questionnaire":
        spec["questions"] = []
        for n, entry in enumerate(r.items("questions", *QUESTIONNAIRE_LIMITS), 1):
            sub = _read_one(entry, f"question {n}: ", problems, inside=True)
            required = entry.get("required") if isinstance(entry, dict) else None
            sub["id"] = f"q{n}"
            sub["required"] = not (required is False or clean(required).lower() == "false")
            spec["questions"].append(sub)
    _read_recommendation(r, spec)
    return spec


def read_question(raw: Any) -> dict[str, Any]:
    """The question as the card shows it, or BadQuestion with everything that is wrong with it."""
    problems: list[str] = []
    spec = _read_one(raw, "", problems, inside=False)
    if problems:
        raise BadQuestion(problems)
    return spec
