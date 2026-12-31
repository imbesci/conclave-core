from __future__ import annotations

import asyncio
from typing import Any


class _ChangesOnly(asyncio.Queue):
    def full(self) -> bool:
        return False

    def put_nowait(self, item: dict[str, Any]) -> None:
        if self.qsize() < self.maxsize:
            super().put_nowait(item)
