from __future__ import annotations

from decimal import Decimal
from typing import Any

from session_svc.questions.limits import MAX_DECIMALS, MAX_NUMBER, MAX_OTHER
from session_svc.questions.parsing import BadAnswer, _decimals, _number, _plain, clean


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
