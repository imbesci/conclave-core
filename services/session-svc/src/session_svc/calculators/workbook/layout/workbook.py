from __future__ import annotations

from typing import Any

from session_svc.calculators.model.document import Model
from session_svc.calculators.workbook.cells import Sheet, Spot
from session_svc.calculators.workbook.layout.copied_models import CopiedModels
from session_svc.calculators.workbook.layout.input_sheets import InputSheets
from session_svc.calculators.workbook.layout.what_if_sheets import WhatIfSheets
from session_svc.calculators.workbook.layout.working_sheets import WorkingSheets


class Workbook(InputSheets, WorkingSheets, CopiedModels, WhatIfSheets):
    def __init__(self, model: Model, values: dict[str, Any]) -> None:
        self.model, self.values = model, {**model.starting(), **values}
        self.changed = {n for n, v in values.items() if v != model.inputs[n]["default"]}
        self.run = model.run(values)
        self.n = model.periods
        self.labels = (model.doc.get("periods") or {}).get("labels", [])
        self.spots: dict[str, Spot] = {}
        self.sheets: list[Sheet] = []

    def sheet(self, name: str, widths: list[float], title: str, note: str = "", freeze: str = "") -> Sheet:
        s = Sheet(name, widths, freeze)
        s.put(1, 1, title, "title")
        s.put(2, 1, note, "note")
        self.sheets.append(s)
        return s

    def build(self) -> dict[str, Any]:
        summary = self.sheet(
            "Summary", [38, 18, 14, 14, 60], self.model.doc["title"], self.model.doc.get("description", "")
        )
        self._inputs()
        self._tables()
        self._workings()
        self._summary(summary)
        extra: list[Sheet] = []
        if self.model.doc.get("sensitivity"):
            extra += self._sensitivity()
        if self.model.doc.get("cases") or self.changed:
            extra += self._cases()
        self._sources()
        order = ["Summary", "Inputs", "Workings", "Sensitivity", "Cases", "Tables", "Sources"]
        self.sheets = [
            s for s in sorted(self.sheets, key=lambda s: order.index(s.name)) if len(s.cells) > 2
        ] + extra
        return {
            "title": self.model.doc["title"],
            "sheets": [
                {"name": s.name, "widths": s.widths, "freeze": s.freeze, "cells": s.cells, "lists": s.lists}
                for s in self.sheets
            ],
        }


def workbook(model: Model, values: dict[str, Any] | None = None) -> dict[str, Any]:
    """The cells of the workbook for ``values`` (starting values where it says nothing)."""
    return Workbook(model, values or {}).build()
