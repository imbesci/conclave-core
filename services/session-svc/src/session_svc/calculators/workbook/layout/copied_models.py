from __future__ import annotations

from session_svc.calculators.formula.runtime import Run
from session_svc.calculators.workbook.cells import MAX_COPY_CELLS, MAX_COPY_COLUMNS, Sheet, Spot
from session_svc.calculators.workbook.writer import Writer


class CopiedModels:
    def _copies(self, name: str, title: str, only: list[str], count: int) -> Sheet | None:
        """The sheet for repeated workings, or None when there would be too many of them."""
        probe = Writer(self.model, name, self.spots, self.run)
        columns = sum(max(1, self.n) if n in self.model.per_period else 1 for n in only)
        columns += sum(probe.length(h) for n in only for h in probe.wanted(self.model.trees[n]))
        if columns > MAX_COPY_COLUMNS or columns * count > MAX_COPY_CELLS:
            return None
        s = Sheet(name, [30, *[12] * (columns + 2)], "B4")
        s.put(1, 1, title, "title")
        return s

    def _copy(
        self, s: Sheet, row: int, first: int, only: list[str], spots: dict[str, Spot], run: Run
    ) -> dict[str, Spot]:
        """The formulas in ``only`` once more, on one row, for another set of inputs. Returns where everything now is."""
        spots = dict(spots)
        write = Writer(self.model, s.name, spots, run)
        col, places = first, {}
        for n in only:
            length = self.n if n in self.model.per_period else 0
            spots[n] = Spot(s.name, row, col, length)
            if row == 4:
                s.put(3, col, self.model.label(n), "head")
            col += max(1, length)
        for n in only:
            for h in write.wanted(self.model.trees[n]):
                if h not in places:
                    places[h] = Spot(s.name, row, col, write.length(h))
                    col += places[h].length
        write.helpers = dict(places)
        for n in only:
            tree, spot = self.model.trees[n], spots[n]
            for k, v in enumerate(run.values[n] if spot.length else [run.values[n]]):
                s.formula(
                    row,
                    spot.col + k,
                    write.write(tree, k + 1 if spot.length else None, v),
                    v,
                    "helper",
                    "#,##0.0000",
                )
        for h, spot in places.items():
            write.fill(s, h, spot, "helper")
        return spots
