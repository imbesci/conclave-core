from __future__ import annotations

from session_svc.calculators.model.formats import _places, format_input
from session_svc.calculators.plain_words import _basis
from session_svc.calculators.workbook.cells import Spot
from session_svc.calculators.workbook.layout.cells import _input_format, _raw, number_format


class InputSheets:
    def _inputs(self) -> None:
        s = self.sheet(
            "Inputs",
            [38, 18, 12, 14, 14, 58, 50],
            "Inputs",
            "Change the blue cells. Every other sheet recalculates.",
            "B5",
        )
        for c, head in enumerate(
            ("Input", "Value", "Unit", "Lowest", "Highest", "Where it comes from", "Note"), 1
        ):
            s.put(4, c, head, "head")
        row = 5
        group = None
        for i in (i for i in self.model.doc["inputs"] if not i.get("per_period")):
            if i.get("group") != group:
                group = i.get("group")
                if group:
                    s.put(row, 1, group, "group")
                    row += 1
            kind, value = i["type"], self.values[i["name"]]
            s.put(row, 1, i["label"], "label")
            s.put(row, 2, _raw(kind, value), "input", _input_format(i, value))
            s.put(row, 3, i.get("unit"), "note")
            if i.get("min") is not None and i.get("max") is not None:
                for c, key in ((4, "min"), (5, "max")):
                    s.put(row, c, _raw(kind, i[key]), "note", _input_format(i, i[key]))
            basis = _basis(i)
            if i["name"] in self.changed:
                basis = f"Changed for this file from {format_input(i, i['default'])}. {basis}"
            s.put(row, 6, basis, "text")
            s.put(row, 7, i.get("note"), "text")
            self.spots[i["name"]] = Spot("Inputs", row, 2, 0, 10_000 if kind == "bps" else 1)
            if kind == "choice":
                s.lists.append([row, 2, i["name"]])
            elif kind == "switch":
                s.lists.append([row, 2, "TRUE,FALSE"])
            row += 1
        by_period = [i for i in self.model.doc["inputs"] if i.get("per_period")]
        if not by_period:
            return
        row += 1
        s.put(row, 1, "Inputs for each period", "head")
        for k, label in enumerate(self.labels):
            s.put(row, 2 + k, label, "head")
        s.put(row, 2 + self.n, "Unit", "head")
        s.put(row, 3 + self.n, "Where it comes from", "head")
        for i in by_period:
            row += 1
            s.put(row, 1, i["label"], "label")
            for k, v in enumerate(self.values[i["name"]]):
                s.put(row, 2 + k, _raw(i["type"], v), "input", _input_format(i, v))
            s.put(row, 2 + self.n, i.get("unit"), "note")
            s.put(row, 3 + self.n, _basis(i), "note")
            self.spots[i["name"]] = Spot("Inputs", row, 2, self.n, 10_000 if i["type"] == "bps" else 1)

    def _tables(self) -> None:
        choices = [i for i in self.model.doc["inputs"] if i["type"] == "choice"]
        s = self.sheet(
            "Tables",
            [32, 18, 40],
            "Tables",
            "Rows the formulas look values up in, and the choices of the inputs.",
        )
        row = 4
        for t in self.model.doc.get("tables", []):
            s.put(row, 1, t.get("key_label") or t["label"], "head")
            s.put(row, 2, t["label"], "head")
            s.put(row, 3, _basis(t), "note")
            self.spots[t["name"]] = Spot("Tables", row + 1, 1)
            for key, value in zip(t["keys"], t["values"], strict=True):
                row += 1
                s.put(row, 1, key, "label", "@" if isinstance(key, str) else "")
                s.put(
                    row,
                    2,
                    _raw(t["type"], value),
                    "input",
                    number_format(t["type"], value, _places(float(value))),
                )
            row += 2
        ranges = {}
        for i in choices:
            s.put(row, 1, f"Choices for {i['label']}", "head")
            ranges[i["name"]] = f"Tables!$A${row + 1}:$A${row + len(i['options'])}"
            for option in i["options"]:
                row += 1
                s.put(row, 1, option, "label", "@")
            row += 2
        for item in self.sheets[1].lists:
            item[2] = ranges.get(item[2], item[2])

    def _sources(self) -> None:
        s = self.sheet(
            "Sources",
            [38, 24, 60, 24, 80],
            "Sources",
            "Where each starting value was found. The rest are assumptions.",
        )
        for c, head in enumerate(("Value", "Starting value", "Found in", "Place", "What it says there"), 1):
            s.put(4, c, head, "head")
        row = 5
        for i in [*self.model.doc["inputs"], *self.model.doc.get("tables", [])]:
            if ref := i.get("source"):
                place = ", ".join(
                    f"{w} {ref[k]}"
                    for k, w in (("page", "page"), ("sheet", "sheet"), ("cell", "cell"))
                    if ref.get(k)
                )
                value = format_input(i, i["default"]) if "default" in i else "Table"
                for c, text in enumerate(
                    (i["label"], value, ref["object_ref"], place, ref.get("quote", "")), 1
                ):
                    s.put(row, c, text, "label" if c == 1 else "text")
                row += 1
        if row == 5:
            self.sheets.remove(s)
