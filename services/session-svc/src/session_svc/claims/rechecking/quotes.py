from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass
from functools import cached_property
from typing import Any

from conclave_contracts import EvidenceRef

from session_svc.claims.evidence.figures import Figure, figures_in
from session_svc.claims.evidence.headers import TableRowContext
from session_svc.claims.evidence.table_cells import split_table_cells


@dataclass(frozen=True)
class Quote:
    """Words confirmed in a source, with the headers of the table row they come from, if they come from one."""

    ref: EvidenceRef
    row: TableRowContext | None

    @property
    def text(self) -> str:
        return self.ref.quote

    @cached_property
    def figures(self) -> list[tuple[Figure, str]]:
        """Each figure with its table column header (or ""), keeping the table's scale and currency."""
        return self._figures_by_column() or [
            (figure, "") for figure in figures_in(self.text, context=self.row.header if self.row else None)
        ]

    def _figures_by_column(self) -> list[tuple[Figure, str]]:
        if not (self.row and self.row.columns):
            return []
        cells = split_table_cells(self.text)
        if not cells or len(cells) < 2:
            return []
        columns = self.row.columns
        return [
            (figure, columns[i] if i < len(columns) else "")
            for i, cell in enumerate(cells)
            for figure in figures_in(cell, context=self.row.cell_header(i))
        ]


class QuoteFinder:
    """Confirms quotes with ``locate(server, object_ref, page, quote)``, which only knows sources really read."""

    def __init__(self, locate: Callable[..., EvidenceRef | None]) -> None:
        self._locate = locate
        self._row_of = getattr(locate, "context_for", None)

    def find(self, source: Mapping[str, Any]) -> Quote | None:
        ref = self._locate(
            source.get("server"), source.get("object_ref"), source.get("page"), source.get("quote")
        )
        if not ref:
            return None
        return Quote(ref, self._row_of(ref) if self._row_of else None)
