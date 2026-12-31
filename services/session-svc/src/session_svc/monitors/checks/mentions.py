from __future__ import annotations

import re

from session_svc.monitors.readings.subjects import names_subject
from session_svc.monitors.rules import comparing


def quote_naming(given: str | None, text: str, subject: str) -> str:
    """The run's quote if the text has it, else the first sentence that names the subject."""
    if given and comparing.normalize(given) in comparing.normalize(text):
        return given
    for sentence in re.split(r"(?<=[.!?])\s+|\n+", text):
        if names_subject(subject, sentence):
            return sentence.strip()[:400]
    return ""


def mentions(
    m: dict,
    s: dict,
    *,
    key: str,
    title: str,
    labels: list[int],
    evidence: dict | None,
    check_id: str | None = None,
    changed: bool = False,
) -> list[dict]:
    return [
        {
            "check_id": check_id,
            "subject": s["id"],
            "condition": c["id"],
            "label_ids": labels,
            "evidence": evidence,
            "summary": f"{'An updated' if changed else 'A new'} document mentions {s['name']}: {title[:200]}",
            "key": f"doc:{key}:{s['id']}",
        }
        for c in m["conditions"]
        if c["type"] == "new_document" and c.get("subject") in (None, s["id"])
    ][:1]
