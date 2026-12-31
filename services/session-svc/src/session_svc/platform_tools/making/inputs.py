"""Tools with which an agent makes something in Conclave for a person: a new session, a copy of a calculator or diagram in
another of their rooms, a review grid, a post, or a draft of a skill or workflow.

A draft is theirs alone and turned off, so it needs no confirmation. Each of the others always needs the person's
confirmation of exactly that (``CONFIRM_TOOLS`` in ``approvals.confirmations``). Before they are
asked, ``propose`` works out the ``plan`` (which room, files or answer is meant) and the card. The plan is kept with the
approval and is what is carried out, so that a name that means something else by then changes nothing. The same checks run
both times, and what is made goes through the functions the web app uses.
"""

from __future__ import annotations

from typing import Annotated, Any, Literal

from pydantic import BaseModel, BeforeValidator, ConfigDict, Field, StringConstraints

from session_svc.grids.questions.rules import AnswerType
from session_svc.grids.reading import MAX_COLUMNS, MAX_ROWS
from session_svc.platform_tools.task_access import SERVER

START, COPY = f"{SERVER}.start_session", f"{SERVER}.copy_to_room"


GRID, POST = f"{SERVER}.create_grid", f"{SERVER}.post_to_room"


DRAFT = f"{SERVER}.save_draft"


MAX_EACH = 3


MAX_TITLE, MAX_BRIEF, MAX_POST, MAX_INSTRUCTIONS = 120, 8000, 8000, 16_000


MAX_START_FILES = 25


NAMES_SHOWN = 6


MAX_PATTERNS = 20


NO_ROOM = "none of this person's open rooms has that name or link"


NOT_THERE = "this includes information that this person can't take into a session of their own"


NOT_TO_KEEP = "this includes information that this person can't keep in a draft of their own"


NOT_FOR_ALL = "this includes information that not everyone in that room may see"


JOINED = "somebody joined that room after this was confirmed, so ask the person again"


def one_line(value: Any) -> Any:
    """Without line breaks, which could pass for another line of the card."""
    return " ".join(value.split()) if isinstance(value, str) else value


OneLine = Annotated[str, BeforeValidator(one_line), StringConstraints(min_length=1, max_length=MAX_TITLE)]


Named = Annotated[str, StringConstraints(strip_whitespace=True, max_length=300)]


class Input(BaseModel):
    model_config = ConfigDict(extra="ignore")


class StartIn(Input):
    title: OneLine
    brief: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=MAX_BRIEF)]
    files: list[Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=300)]] = (
        Field(default_factory=list, max_length=MAX_START_FILES)
    )


class CopyIn(Input):
    item: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=300)]
    room: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=300)]


class GridQuestion(Input):
    title: OneLine
    question: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=1000)]
    answer_type: AnswerType = "text"
    unit: Annotated[str, BeforeValidator(one_line), StringConstraints(max_length=20)] = ""
    options: list[OneLine] = Field(default_factory=list, max_length=20)
    guidance: Annotated[str, StringConstraints(strip_whitespace=True, max_length=600)] = ""


class GridIn(Input):
    title: OneLine
    questions: list[GridQuestion] = Field(min_length=1, max_length=MAX_COLUMNS)
    files: list[Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=300)]] = (
        Field(default_factory=list, max_length=MAX_ROWS)
    )
    room: Named = ""


class PostIn(Input):
    room: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=300)]
    text: Annotated[str, StringConstraints(strip_whitespace=True, max_length=MAX_POST)] = ""
    answer: Named = ""


class DraftInput(Input):
    name: Annotated[str, StringConstraints(strip_whitespace=True, pattern=r"^[a-zA-Z][a-zA-Z0-9_]{0,31}$")]
    label: Annotated[str, BeforeValidator(one_line), StringConstraints(max_length=80)] = ""
    required: bool = True


class DraftIn(Input):
    kind: Literal["skill", "workflow"]
    name: Annotated[str, BeforeValidator(one_line), StringConstraints(min_length=2, max_length=MAX_TITLE)]
    description: Annotated[str, BeforeValidator(one_line), StringConstraints(max_length=400)] = ""
    instructions: Annotated[
        str, StringConstraints(strip_whitespace=True, min_length=1, max_length=MAX_INSTRUCTIONS)
    ]
    inputs: list[DraftInput] = Field(default_factory=list, max_length=12)
    schedule: Annotated[str, BeforeValidator(one_line), StringConstraints(max_length=120)] = ""
    timezone: Annotated[str, StringConstraints(strip_whitespace=True, max_length=64)] = ""
