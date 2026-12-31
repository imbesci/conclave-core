from __future__ import annotations

from typing import Any

from session_svc.calculators.formula.grammar import Failure
from session_svc.calculators.model.formats import format_input
from session_svc.calculators.plain_words import in_words, plain
from session_svc.calculators.workbook.cells import Sheet, Spot, _number
from session_svc.calculators.workbook.layout.cells import number_format
from session_svc.calculators.workbook.writer import Writer


class WorkingSheets:
    def _workings(self) -> None:
        model = self.model
        s = self.sheet(
            "Workings",
            [38, 62, 10, 16, *[13] * max(self.n, 1)],
            "Workings",
            "Every step, in the calculator’s order.",
            "E5",
        )
        for c, head in enumerate(("Step", "How it is worked out", "Unit", "Value"), 1):
            s.put(4, c, head, "head")
        for k, label in enumerate(self.labels):
            s.put(3, 5 + k, k + 1, "note")
            s.put(4, 5 + k, label, "head")
        self.spots["period"] = Spot("Workings", 3, 5, self.n)
        write = Writer(model, "Workings", self.spots, self.run)
        row, places = 5, {}
        for f in model.doc["formulas"]:
            each = f["name"] in model.per_period
            self.spots[f["name"]] = Spot("Workings", row, 5 if each else 4, self.n if each else 0)
            wanted = [h for h in write.wanted(model.trees[f["name"]]) if h not in places]
            for k, h in enumerate(wanted, 1):
                places[h] = Spot("Workings", row + k, 5, write.length(h))
            row += 1 + len(wanted)
        write.helpers = dict(places)
        for f in model.doc["formulas"]:
            name, tree = f["name"], model.trees[f["name"]]
            spot, fmt = self.spots[name], "percent" if f["format"] == "bps" else f["format"]
            s.put(spot.row, 1, f["label"], "label")
            s.put(spot.row, 2, plain(in_words(tree), model), "note")
            s.put(spot.row, 3, f.get("unit"), "note")
            values = self.run.values[name] if spot.length else [self.run.values[name]]
            for k, v in enumerate(values):
                decimals = 2 if f["format"] == "bps" else f.get("decimals")
                text = write.write(tree, k + 1 if spot.length else None, v)
                s.formula(spot.row, spot.col + k, text, v, "value", number_format(fmt, v, decimals))
        for h, spot in places.items():
            nodes = [h[1]] if h[0] == "each" else h[1]
            what = (
                "Money in order, for the return above"
                if h[0] == "flows"
                else "Each period, for the step above"
            )
            s.put(spot.row, 1, what, "helper")
            s.put(spot.row, 2, ", then ".join(plain(in_words(a), model) for a in nodes), "note")
            write.fill(s, h, spot, "helper")

    def _out(self, write: Writer, out: dict[str, Any], value: Any) -> tuple[str, Any, str]:
        """An output's cell on a sheet people read: the workings cell, in the units it is shown in."""
        text = write.cell(write.spots[out["name"]])
        if out["format"] == "bps":
            text, value = f"{text}*10000", value * 10_000 if isinstance(value, float) else value
        return text, value, number_format(out["format"], value, out.get("decimals"))

    def _summary(self, s: Sheet) -> None:
        for c, head in enumerate(("Result", "Value", "Unit", "Reading", "What it means"), 1):
            s.put(4, c, head, "head")
        write = Writer(self.model, "Summary", self.spots, self.run)
        row = 5
        for o in self.model.doc["outputs"]:
            r = self.model.result(o, self.run)
            text, value, fmt = self._out(write, o, self.run.values[o["name"]])
            s.put(row, 1, o["label"], "label")
            s.formula(row, 2, text, value, "result", fmt)
            s.put(row, 3, o.get("unit"), "note")
            said, means = '""', [o["note"]] if o.get("note") else []
            for tone, word in (("good", "Good"), ("bad", "Poor")):
                if rule := o.get(tone):
                    want = rule["value"]
                    limit = (
                        ("TRUE" if want else "FALSE")
                        if isinstance(want, bool)
                        else _number(want / (100 if o["format"] == "percent" else 1))
                    )
                    said = f'IF($B{row}{"<>" if rule["op"] == "!=" else rule["op"]}{limit},"{word}",{said})'
                    shown = (
                        "Yes"
                        if want is True
                        else "No"
                        if want is False
                        else format_input({"type": o["format"], "unit": o.get("unit", "")}, want)
                    )
                    means.append(f"{word} when {_RULE[rule['op']]} {shown}.")
            if said != '""':
                s.formula(
                    row,
                    4,
                    said,
                    {"good": "Good", "bad": "Poor", "": ""}[r.tone] if r.value is not None else Failure(""),
                    "value",
                )
            s.put(row, 5, " ".join(means), "text")
            row += 1
        s.put(row + 1, 1, "Change the blue cells on the Inputs sheet and these results follow.", "note")


_RULE = {
    "=": "it is",
    "!=": "it is not",
    "<": "below",
    "<=": "at or below",
    ">": "above",
    ">=": "at or above",
}
