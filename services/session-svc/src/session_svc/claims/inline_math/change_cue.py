from __future__ import annotations

from dataclasses import dataclass
from decimal import Decimal

from session_svc.claims.inline_math.operands import Target
from session_svc.claims.inline_math.vocabulary import _INLINE_DOWN, _INLINE_UP


@dataclass(frozen=True, slots=True)
class ChangeCue:
    """Which way the claim says a figure moved: by its written sign (1, -1 or 0) and by words such as "up"."""

    sign: int
    up: bool
    down: bool

    def expected(self, change: Decimal, target: Decimal) -> Decimal | None:
        """The value the claim should state for this change, or None if the change goes the other way."""
        if self.up:
            return change if change > 0 and self.sign >= 0 else None
        if self.down:
            if change >= 0 or self.sign > 0:
                return None
            if self.sign == 0:
                return -change if target > 0 else None
            return change
        return change if self.sign * change > 0 else None


def change_cue(target: Target) -> ChangeCue | None:
    words = target.subject.close_mine
    up, down = bool(words & _INLINE_UP), bool(words & _INLINE_DOWN)
    sign = _written_sign(target)
    if (up and down) or not (up or down or sign):
        return None
    return ChangeCue(sign, up, down)


def _written_sign(target: Target) -> int:
    raw = target.figure.raw.lstrip()
    if raw.startswith("+") or (target.start > 0 and target.text[target.start - 1] == "+"):
        return 1
    return -1 if raw.startswith(("-", "−", "(")) else 0
