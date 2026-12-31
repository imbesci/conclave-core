from __future__ import annotations

from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class Result:
    name: str
    label: str
    value: Any
    text: str
    tone: str
    reason: str = ""
