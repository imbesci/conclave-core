from __future__ import annotations

from datetime import timedelta
from typing import Any

from pydantic import BaseModel, Field

from session_svc.questions.limits import MAX_TEXT

FEATURE = "agent_questions"


MAX_CARDS = 3


WAIT = timedelta(days=3)


MAX_SPEC_BYTES = 60_000


OFF = "Agent questions are turned off, so the agent goes on without an answer."


class AskIn(BaseModel):
    call_id: str = Field(min_length=1, max_length=200)
    workflow_id: str = Field(default="", max_length=300)
    question: dict[str, Any]


class AnswerIn(BaseModel):
    principal_id: str
    answer: dict[str, Any]


class WrittenIn(BaseModel):
    author: str
    text: str = Field(min_length=1, max_length=MAX_TEXT)
