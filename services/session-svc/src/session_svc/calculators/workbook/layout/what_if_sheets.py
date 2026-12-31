from __future__ import annotations

from session_svc.calculators.formula.grammar import Failure
from session_svc.calculators.model.formats import format_input, format_value
from session_svc.calculators.workbook.cells import Sheet, Spot
from session_svc.calculators.workbook.layout.cells import _input_format, _raw, number_format
from session_svc.calculators.workbook.writer import Writer


class WhatIfSheets:
    def _sensitivity(self) -> list[Sheet]:
        model, d = self.model, self.model.doc["sensitivity"]
        rows, columns, out = d["rows"], d["columns"], model.outputs[d["output"]]
        side, top = model.inputs[rows["input"]], model.inputs[columns["input"]]
        s = self.sheet(
            "Sensitivity",
            [26, *[14] * len(columns["values"])],
            f"{out['label']} as two inputs change",
            "",
            "B6",
        )
        s.put(
            3,
            1,
            f"Down: {side['label']}. Across: {top['label']}. The other inputs are as on the Inputs sheet.",
            "note",
        )
        for c, v in enumerate(columns["values"], 2):
            s.put(5, c, _raw(top["type"], v), "input", _input_format(top, v))
        for r, v in enumerate(rows["values"], 6):
            s.put(r, 1, _raw(side["type"], v), "input", _input_format(side, v))
        moved = model.needed_for({out["name"]}) & model.moved_by({side["name"], top["name"]})
        only = [f["name"] for f in model.doc["formulas"] if f["name"] in moved]
        copies = self._copies(
            "Sensitivity workings",
            "One row for each cell of the sensitivity table",
            only,
            len(rows["values"]) * len(columns["values"]),
        )
        grid = None if copies else model.grid(base=self.run)
        if not copies:
            s.put(
                2, 1, "These results are fixed: this calculator is too long to repeat for every cell.", "note"
            )
        k = 4
        for r, rv in enumerate(rows["values"]):
            for c, cv in enumerate(columns["values"]):
                spots = {
                    **self.spots,
                    side["name"]: Spot("Sensitivity", 6 + r, 1, 0, self.spots[side["name"]].over),
                    top["name"]: Spot("Sensitivity", 5, 2 + c, 0, self.spots[top["name"]].over),
                }
                if copies:
                    run = model.run({side["name"]: rv, top["name"]: cv}, base=self.run, only=set(only))
                    copies.put(k, 1, f"{format_input(side, rv)}, {format_input(top, cv)}", "helper")
                    write = Writer(model, "Sensitivity", self._copy(copies, k, 2, only, spots, run), run)
                    text, value, fmt = self._out(write, out, run.values[out["name"]])
                    s.formula(6 + r, 2 + c, text, value, "value", fmt)
                elif grid and not isinstance(v := grid[r][c], Failure):
                    s.put(
                        6 + r,
                        2 + c,
                        v * 10_000 if out["format"] == "bps" else v,
                        "value",
                        number_format(out["format"], v, out.get("decimals")),
                    )
                elif grid:
                    s.put(6 + r, 2 + c, format_value(None, "number"), "note")
                k += 1
        return [copies] if copies else []

    def _cases(self) -> list[Sheet]:
        model = self.model
        cases = [{"name": "Starting values", "values": {}}] if self.changed else []
        cases += model.doc.get("cases", [])
        s = self.sheet("Cases", [38, *[18] * (len(cases) + 1)], "Saved cases, side by side", "", "B5")
        s.put(4, 1, "Inputs", "head")
        s.put(4, 2, "This file", "head")
        varied = {n for c in cases for n in c["values"]} | self.changed
        moved = model.needed_for(set(model.outputs)) & model.moved_by(varied)
        only = [f["name"] for f in model.doc["formulas"] if f["name"] in moved]
        series = [i["name"] for i in model.doc["inputs"] if i.get("per_period")]
        copies = self._copies("Case workings", "One row for each case", only, len(cases))
        if not copies:
            s.put(
                2,
                1,
                "The saved cases are fixed: this calculator is too long to repeat for each of them.",
                "note",
            )
        scalars = [i for i in model.doc["inputs"] if not i.get("per_period")]
        outputs_at = 5 + len(scalars) + len(series) + 1
        s.put(outputs_at, 1, "Results", "head")
        here = Writer(model, "Cases", self.spots, self.run)
        for r, i in enumerate([*scalars, *(model.inputs[n] for n in series)], 5):
            s.put(r, 1, i["label"], "label")
            v = self.values[i["name"]]
            if i.get("per_period"):
                s.put(r, 2, "By period", "note")
            else:
                s.formula(
                    r, 2, here.cell(self.spots[i["name"]]), _raw(i["type"], v), "value", _input_format(i, v)
                )
        for r, o in enumerate(model.doc["outputs"], outputs_at + 1):
            s.put(r, 1, o["label"], "label")
            text, value, fmt = self._out(here, o, self.run.values[o["name"]])
            s.formula(r, 2, text, value, "result", fmt)
        for c, case in enumerate(cases, 3):
            s.put(4, c, case["name"], "head")
            values = {**model.starting(), **case["values"]}
            run = model.run(values)
            spots = dict(self.spots)
            for r, i in enumerate(scalars, 5):
                v, spot = values[i["name"]], self.spots[i["name"]]
                if i["name"] in case["values"] or i["name"] in self.changed:
                    s.put(r, c, _raw(i["type"], v), "input", _input_format(i, v))
                else:
                    s.formula(r, c, here.cell(spot), _raw(i["type"], v), "value", _input_format(i, v))
                spots[i["name"]] = Spot("Cases", r, c, 0, spot.over)
            col = 2
            for r, n in enumerate(series, 5 + len(scalars)):
                own = n in case["values"] or n in self.changed
                s.put(r, c, "Its own, by period" if own else "By period", "note")
                if copies:
                    i, spot = model.inputs[n], self.spots[n]
                    for k, v in enumerate(values[n]):
                        if own:
                            copies.put(c + 1, col + k, _raw(i["type"], v), "input", _input_format(i, v))
                        else:
                            copies.formula(
                                c + 1,
                                col + k,
                                here.cell(spot, k + 1),
                                _raw(i["type"], v),
                                "helper",
                                _input_format(i, v),
                            )
                    if c == 3:
                        copies.put(3, col, i["label"], "head")
                    spots[n] = Spot(copies.name, c + 1, col, self.n, spot.over)
                    col += self.n
            if copies:
                copies.put(c + 1, 1, case["name"], "helper")
                write = Writer(model, "Cases", self._copy(copies, c + 1, col, only, spots, run), run)
            for r, o in enumerate(model.doc["outputs"], outputs_at + 1):
                if copies:
                    text, value, fmt = self._out(write, o, run.values[o["name"]])
                    s.formula(r, c, text, value, "result", fmt)
                else:
                    s.put(r, c, model.result(o, run).text, "result")
        return [copies] if copies else []
