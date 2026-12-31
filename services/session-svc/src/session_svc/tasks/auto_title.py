from __future__ import annotations

import re

from fastapi import HTTPException

_AUTO_TITLE_THINK_CLOSED_RE = re.compile(r"<think>[\s\S]*?</think>", re.IGNORECASE)


_AUTO_TITLE_THINK_UNCLOSED_RE = re.compile(r"<think>[\s\S]*$", re.IGNORECASE)


_AUTO_TITLE_CTRL_RE = re.compile(
    r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\u0085\u061c\u115f\u1160\u200b\u200e\u200f\u2028-\u202e\u2060-\u2069\u2800\u3164\ufeff\uffa0\U000e0000-\U000e007f]"
)


_AUTO_TITLE_MD_LEAD_RE = re.compile(r"^(?:#+\s+|[-*•]\s+)")


_AUTO_TITLE_PREFIX_RE = re.compile(r"^(?:(?:session\s+)?title|name)\s*:\s*", re.IGNORECASE)


_AUTO_TITLE_PREAMBLE_RE = re.compile(
    r"^(?:(?:sure|certainly|of course)[!,.]?\s+)?(?:here(?:'s|\s+is)\b.*|suggested\s+title\b.*|session\s+title\b.*)$",
    re.IGNORECASE,
)


_AUTO_TITLE_REFUSAL_RE = re.compile(
    r"^(?:i\s+(?:can(?:not|'t)|am\s+unable|apologize|sorry)|sorry,?\s+i\b|as\s+an\s+ai\b)",
    re.IGNORECASE,
)


_AUTO_TITLE_GENERIC = frozenset(
    {"new session", "new chat", "untitled", "untitled session", "session", "chat"}
)


_AUTO_TITLE_TRAIL_PERIOD_RE = re.compile(r"(?<![A-Za-z]\.[A-Za-z])\.+$")


_AUTO_TITLE_ALNUM_RE = re.compile(r"[^\W_]", re.UNICODE)


def _strip_auto_title_trailing(text: str) -> str:
    text = text.rstrip(" :;,-")
    text = _AUTO_TITLE_TRAIL_PERIOD_RE.sub("", text)
    return text.rstrip(" :;,-")


def _sanitize_auto_title(raw: str) -> str:
    if "\x00" in raw:
        raise HTTPException(400, "title can't contain NUL characters")
    without_think = _AUTO_TITLE_THINK_UNCLOSED_RE.sub(" ", _AUTO_TITLE_THINK_CLOSED_RE.sub(" ", raw))
    cleaned_lines = [
        ln for ln in (_AUTO_TITLE_CTRL_RE.sub(" ", line).strip() for line in without_think.splitlines()) if ln
    ]
    if not cleaned_lines:
        raise HTTPException(400, "title cannot be empty")
    first = cleaned_lines[0]
    if len(cleaned_lines) > 1 and (first.endswith(":") or _AUTO_TITLE_PREAMBLE_RE.match(first)):
        first = cleaned_lines[1]
    first = _AUTO_TITLE_MD_LEAD_RE.sub("", first)
    first = _AUTO_TITLE_PREFIX_RE.sub("", first).strip()
    for _ in range(3):
        prev = first
        if len(first) >= 4 and (
            (first.startswith("**") and first.endswith("**"))
            or (first.startswith("__") and first.endswith("__"))
        ):
            first = first[2:-2].strip()
        elif len(first) >= 2 and (
            (first[0] == first[-1] and first[0] in ('"', "'", "`", "*", "_"))
            or (first[0] == "\u201c" and first[-1] == "\u201d")
            or (first[0] == "\u2018" and first[-1] == "\u2019")
        ):
            first = first[1:-1].strip()
        if first == prev:
            break
    first = _strip_auto_title_trailing(re.sub(r"\s+", " ", first).strip())
    if len(first) > 80:
        cut = first[:80]
        if " " in cut and len(cut.rsplit(" ", 1)[0]) >= 24:
            cut = cut.rsplit(" ", 1)[0]
        first = _strip_auto_title_trailing(cut)
    if (
        len(first) < 2
        or not _AUTO_TITLE_ALNUM_RE.search(first)
        or first.lower() in _AUTO_TITLE_GENERIC
        or _AUTO_TITLE_PREAMBLE_RE.match(first)
        or _AUTO_TITLE_REFUSAL_RE.match(first)
    ):
        raise HTTPException(400, "title cannot be empty")
    return first
