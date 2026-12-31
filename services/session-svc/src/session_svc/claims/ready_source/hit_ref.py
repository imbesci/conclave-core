from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING

from session_svc.claims.evidence.dates import DateMention
from session_svc.claims.evidence.figures import Figure
from session_svc.claims.evidence.headers import TableRowContext
from session_svc.claims.hits.positions import _HitSubject

if TYPE_CHECKING:
    from session_svc.claims.ready_source.source import ReadySource


@dataclass(frozen=True)
class _HitRef:
    """Lightweight reference to a matched figure hit; full `_HitMeta` is materialized lazily only for inline arithmetic."""

    src_idx: int = -1
    passage: ReadySource | None = None
    hit: Figure | None = None
    hit_info: _HitSubject | None = None
    cell_ctx: TableRowContext | None = None
    src_dates: tuple[DateMention, ...] = ()
