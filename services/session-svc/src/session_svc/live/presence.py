from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class _PresenceEntry:
    display_name: str
    clients: dict[str, float] = field(default_factory=dict)
