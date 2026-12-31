from __future__ import annotations

from dataclasses import dataclass

from fastapi import HTTPException

from session_svc.memory.schemas import UserMemoryCreateIn
from session_svc.memory.text_safety import (
    assert_no_secrets,
    clean_keywords,
    clean_memory_body,
    clean_memory_title,
    normalize_subject_key,
)


@dataclass(frozen=True)
class Wording:
    """What a memory says, cleaned and free of secrets."""

    title: str
    body: str
    subject_key: str
    keywords: list[str]

    @property
    def texts(self) -> list[str]:
        return [self.title, self.body, *self.keywords]


def clean_wording(body: UserMemoryCreateIn) -> Wording:
    title = clean_memory_title(body.title)
    text = clean_memory_body(body.body)
    if not text:
        raise HTTPException(400, "memory body cannot be empty")
    if not title:
        title = clean_memory_title(text.splitlines()[0])[:90] or "Memory"
    wording = Wording(title, text, normalize_subject_key(body.subject_key), clean_keywords(body.keywords))
    assert_no_secrets(*wording.texts)
    return wording
