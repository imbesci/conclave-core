from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from fastapi import HTTPException

from session_svc.platform_tools.making.inputs import Input, one_line
from session_svc.search.sources.viewer import Viewer


@dataclass(frozen=True)
class Ask:
    """One call of one of these tools: whom it is for, where it was asked, and what the run has read."""

    tool: str
    task: dict
    space: dict
    who: Viewer
    args: Any
    labels: list[int]
    alone: bool


@dataclass(frozen=True)
class Proposal:
    """What the card shows, and the plan it stands for."""

    fields: list[tuple[str, str]]
    text: str
    plan: dict[str, Any]
    elsewhere: bool = True
    labels: list[int] = field(default_factory=list)
    rooms: tuple[str, ...] = ()
    link: tuple[str, str] | None = None

    def summary(self) -> dict[str, Any]:
        """What the approval keeps. ``KEPT`` in ``approval_engine`` names the same keys."""
        confirm = {"fields": [[name, one_line(value)] for name, value in self.fields], "text": self.text}
        if self.link:
            confirm["link"] = {"label": self.link[0], "href": self.link[1]}
        rooms = {*self.rooms, *([self.plan["space_id"]] if "space_id" in self.plan else [])}
        return {
            "confirm": confirm,
            "plan": self.plan,
            "elsewhere": self.elsewhere,
            "content_labels": sorted(self.labels),
            "content_rooms": sorted(rooms),
        }


@dataclass(frozen=True)
class Maker:
    """How one tool works. ``find`` turns names into a plan, ``card`` checks the plan and words it, ``make`` does it and
    returns ``(kind, id)`` or ``(kind, id, extra_dict)``."""

    args: type[Input]
    card: Callable[[Any, Ask, dict], Proposal]
    make: Callable[[Any, Ask, dict], tuple[str, str] | tuple[str, str, dict[str, Any]]]
    find: Callable[[Any, Ask], dict] = lambda _conn, _ask: {}


def reason_of(exc: HTTPException) -> str:
    """The reason in a refusal, whichever shape its endpoint gives it."""
    d = exc.detail
    return (
        str(d.get("reason") or d.get("message") or "this isn't possible") if isinstance(d, dict) else str(d)
    )
