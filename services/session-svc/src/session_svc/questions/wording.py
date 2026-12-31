from __future__ import annotations

from typing import Any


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
