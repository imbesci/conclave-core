"""The nine kinds of question an agent can ask: what a good one looks like, what a good answer looks like, and both in
words. No database here.

An agent writes a question as one flat object, and smaller models write it loosely: numbers as text, one option where a
list is meant. ``read_question`` forgives what has only one meaning and refuses the rest with a list of problems the
model can put right by itself. What it returns is what the card shows, with ids for options so that an answer names
something that exists.

An answer is one of:
  yes_no        {"yes": true}
  pick_one      {"option": "o1"} or {"other": "…"}
  compare       the same as pick_one
  pick_several  {"options": ["o1", "o3"], "other": "…"}
  rank          {"order": ["o2", "o1"]}
  text          {"text": "…"}
  number        {"number": "12.5"}
  assumptions   {"items": [{"id": "a1", "keep": true}, {"id": "a2", "correction": "…"}]}
  questionnaire {"answers": {"q1": {…}, "q2": {…}}}
and for each of them {"you_decide": true}.
"""

from __future__ import annotations

import re
from decimal import Decimal, InvalidOperation
from typing import Any

KINDS = (
    "yes_no",
    "pick_one",
    "pick_several",
    "rank",
    "compare",
    "text",
    "number",
    "assumptions",
    "questionnaire",
)
OPTION_LIMITS = {"pick_one": (2, 8), "pick_several": (2, 12), "rank": (2, 8), "compare": (2, 4)}
MAX_POINTS = 8
MAX_ASSUMPTIONS = 10
QUESTIONNAIRE_LIMITS = (2, 8)
SHORT_TEXT, LONG_TEXT, MAX_TEXT = 200, 4000, 5000
MAX_OTHER = 1000
MAX_DECIMALS = 6
MAX_NUMBER = Decimal(10) ** 15
MAX_PROBLEMS = 8

_UNSEEN = re.compile(
    r"[\x00-\x08\x0b-\x1f\x7f-\x9f\u061c\u115f\u1160\u200b\u200e\u200f\u2028-\u202e\u2060-\u2069\u2800\u3164\ufeff\uffa0"
    r"\ud800-\udfff\U000e0000-\U000e007f]"
)
_NUMBER = re.compile(r"[+-]?(\d+(\.\d*)?|\.\d+)")


class BadQuestion(ValueError):
    """What is wrong with a question, worded for the agent that wrote it."""

    def __init__(self, problems: list[str]) -> None:
        super().__init__("; ".join(problems))
        self.problems = problems


class BadAnswer(ValueError):
    """Why an answer doesn't fit, worded for the person who gave it. ``question_id`` says where in a questionnaire."""

    def __init__(self, reason: str, question_id: str | None = None) -> None:
        super().__init__(reason)
        self.reason = reason
        self.question_id = question_id


def clean(value: Any, *, lines: bool = False) -> str:
    """Text as it may be shown. ``lines`` keeps line breaks."""
    if value is None or isinstance(value, (dict, list, bool)):
        return ""
    text = _UNSEEN.sub("", str(value).replace("\r\n", "\n").replace("\r", "\n"))
    if lines:
        return text.strip()
    return re.sub(r"\s+", " ", text).strip()


def _number(value: Any) -> Decimal | None:
    """A plain decimal number, or None. Never "12k", "1,000", "1e5" or a yes."""
    if isinstance(value, bool) or value is None:
        return None
    text = str(value).strip()
    if isinstance(value, float):
        try:
            text = format(Decimal(repr(value)), "f")
        except InvalidOperation:
            return None
    if not text.isascii() or len(text) > 40 or not _NUMBER.fullmatch(text):
        return None
    return Decimal(text)


def _plain(n: Decimal) -> str:
    """12.50 as "12.5", 100 as "100", never as "1E+2"."""
    text = format(n, "f")
    if "." in text:
        text = text.rstrip("0").rstrip(".")
    return "0" if text in ("-0", "") else text


def _decimals(n: Decimal) -> int:
    return len(_plain(n).partition(".")[2])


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


def _their_text(value: Any, limit: int, what: str) -> str:
    text = clean(value, lines=True) if isinstance(value, str) else ""
    if not text:
        raise BadAnswer(f"{what} is empty.")
    if len(text) > limit:
        raise BadAnswer(f"{what} has {len(text)} characters. At most {limit} are allowed.")
    return text


def _known(spec: dict[str, Any], ids: Any) -> list[str]:
    known = {o["id"] for o in spec["options"]}
    if not isinstance(ids, list) or any(not isinstance(i, str) or i not in known for i in ids):
        raise BadAnswer("That is not one of the options.")
    if len(set(ids)) != len(ids):
        raise BadAnswer("An option was chosen twice.")
    return ids


def _read_number_answer(spec: dict[str, Any], given: Any) -> dict[str, Any]:
    n = _number(given)
    if n is None:
        raise BadAnswer("Enter a plain number, with a point for decimals and no separators, such as 1250.5.")
    unit = f" {spec['unit']}" if spec["unit"] else ""
    if spec["min"] is not None and n < Decimal(spec["min"]):
        raise BadAnswer(f"The least is {spec['min']}{unit}.")
    if spec["max"] is not None and n > Decimal(spec["max"]):
        raise BadAnswer(f"The most is {spec['max']}{unit}.")
    if abs(n) > MAX_NUMBER:
        raise BadAnswer("That number is too large.")
    places = MAX_DECIMALS if spec["decimals"] is None else spec["decimals"]
    if _decimals(n) > places:
        raise BadAnswer("Enter a whole number." if places == 0 else f"At most {places} decimals are allowed.")
    return {"number": _plain(n)}


def _read_corrections(spec: dict[str, Any], given: Any) -> dict[str, Any]:
    given = given if isinstance(given, list) else []
    by_id = {i["id"]: i for i in given if isinstance(i, dict) and isinstance(i.get("id"), str)}
    items = []
    if set(by_id) - {a["id"] for a in spec["assumptions"]} or len(by_id) != len(given):
        raise BadAnswer("That is not one of the assumptions.")
    for a in spec["assumptions"]:
        item = by_id.get(a["id"]) or {}
        if item.get("keep") is True:
            items.append({"id": a["id"], "keep": True})
        elif "correction" in item:
            items.append(
                {
                    "id": a["id"],
                    "correction": _their_text(
                        item["correction"], MAX_OTHER, f"The correction of “{a['text']}”"
                    ),
                }
            )
        else:
            raise BadAnswer(f"Keep or correct “{a['text']}”.")
    return {"items": items}


def read_answer(spec: dict[str, Any], raw: Any) -> dict[str, Any]:
    """The answer in the form this kind defines, or BadAnswer with the reason."""
    if not isinstance(raw, dict):
        raise BadAnswer("The answer is missing.")
    if raw.get("you_decide") is True:
        return {"you_decide": True}
    kind = spec["kind"]
    if kind == "yes_no":
        if not isinstance(raw.get("yes"), bool):
            raise BadAnswer(f"Choose “{spec['yes_label']}” or “{spec['no_label']}”.")
        return {"yes": raw["yes"]}
    if kind in ("pick_one", "compare"):
        if raw.get("other") is not None:
            if raw.get("option") is not None:
                raise BadAnswer("Choose one option, or Other.")
            return {"other": _their_text(raw["other"], MAX_OTHER, "The text for Other")}
        if raw.get("option") is None:
            raise BadAnswer("Choose an option.")
        return {"option": _known(spec, [raw["option"]])[0]}
    if kind == "pick_several":
        ids = _known(spec, raw.get("options") or [])
        out: dict[str, Any] = {"options": [o["id"] for o in spec["options"] if o["id"] in ids]}
        if raw.get("other") is not None:
            out["other"] = _their_text(raw["other"], MAX_OTHER, "The text for Other")
        picked = len(ids) + ("other" in out)
        if picked < spec["min_picks"]:
            raise BadAnswer(f"Choose at least {spec['min_picks']}.")
        if picked > spec["max_picks"]:
            raise BadAnswer(f"Choose at most {spec['max_picks']}.")
        return out
    if kind == "rank":
        order = _known(spec, raw.get("order"))
        if len(order) != len(spec["options"]):
            raise BadAnswer("Put every item in order.")
        return {"order": order}
    if kind == "text":
        return {"text": _their_text(raw.get("text"), spec["max_length"], "The answer")}
    if kind == "number":
        return _read_number_answer(spec, raw.get("number"))
    if kind == "assumptions":
        return _read_corrections(spec, raw.get("items"))
    given = raw.get("answers")
    if not isinstance(given, dict) or set(given) - {q["id"] for q in spec["questions"]}:
        raise BadAnswer("The answers don't fit the questions.")
    answers = {}
    for q in spec["questions"]:
        if given.get(q["id"]) is None:
            if q["required"]:
                raise BadAnswer(f"“{q['question']}” needs an answer.", q["id"])
            continue
        try:
            answers[q["id"]] = read_answer(q, given[q["id"]])
        except BadAnswer as exc:
            raise BadAnswer(f"“{q['question']}”: {exc.reason}", q["id"]) from exc
    if not answers:
        raise BadAnswer("Answer at least one question.")
    return {"answers": answers}


def recommended_answer(spec: dict[str, Any]) -> dict[str, Any] | None:
    """What to go on with when nobody answers. A questionnaire has one if every required question has."""
    if spec["kind"] != "questionnaire":
        return spec["recommended"]
    found = {q["id"]: recommended_answer(q) for q in spec["questions"]}
    if any(q["required"] and found[q["id"]] is None for q in spec["questions"]):
        return None
    answers = {k: v for k, v in found.items() if v is not None}
    return {"answers": answers} if answers else None


def answer_words(spec: dict[str, Any], answer: dict[str, Any]) -> str:
    """An answer in words, for the record of the room and for the agent."""
    if answer.get("you_decide"):
        return "You decide"
    if "message" in answer:
        return answer["message"]
    kind = spec["kind"]
    if kind == "questionnaire":
        return "\n".join(
            f"{q['question']} — {answer_words(q, answer['answers'][q['id']]) if q['id'] in answer['answers'] else 'not answered'}"
            for q in spec["questions"]
        )
    if kind == "yes_no":
        return spec["yes_label"] if answer["yes"] else spec["no_label"]
    if kind == "text":
        return answer["text"]
    if kind == "number":
        return f"{answer['number']} {spec['unit']}".strip()
    if kind == "assumptions":
        given = {i["id"]: i for i in answer["items"]}
        if all(i.get("keep") for i in answer["items"]):
            return "All correct"
        return "; ".join(
            f"{a['text']}: {a['value']} is correct"
            if given[a["id"]].get("keep")
            else f"{a['text']}: not {a['value']}, but {given[a['id']]['correction']}"
            for a in spec["assumptions"]
        )
    labels = {o["id"]: o["label"] for o in spec["options"]}
    if kind == "rank":
        return ", ".join(f"{n}. {labels[i]}" for n, i in enumerate(answer["order"], 1))
    chosen = [
        labels[i]
        for i in (
            answer["options"] if kind == "pick_several" else [answer["option"]] if "option" in answer else []
        )
    ]
    if "other" in answer:
        chosen.append(f"Other: {answer['other']}")
    return ", ".join(chosen) or "None of them"


def question_turn(body: dict[str, Any]) -> str:
    """A settled card as one turn of the conversation, so that a later run doesn't ask again. '' while it is open."""
    if body.get("status") not in ("answered", "expired") or not body.get("answer_text"):
        return ""
    who = (
        f"{body.get('answered_by_name') or 'Someone'} answered"
        if body["status"] == "answered"
        else "Nobody answered, so I assumed"
    )
    return f"I asked: {(body.get('spec') or {}).get('question') or ''}\n{who}: {body['answer_text']}"
