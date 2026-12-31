from __future__ import annotations

from datetime import date

from session_svc.widgets.spec import FIELDS, KINDS, WidgetQuery

MAX_DRAFTS = 12


MOST_BARS = 12


NUMBERS = {f["field"] for f in FIELDS if f["type"] == "number"}


NAMES = {f["field"]: f["label"] for f in FIELDS}


KIND_NAMES = {k["kind"]: k["label"] for k in KINDS}


OPS = {
    "sum": "",
    "avg": "Average",
    "weighted_avg": "Weighted average",
    "min": "Lowest",
    "max": "Highest",
    "median": "Median",
    "count_distinct": "Different",
}


class CantKeep(ValueError):
    """Why a question can't be a widget, in words for a person or an agent."""


def check_fields(q: WidgetQuery) -> None:
    """The same rules the warehouse has, so a widget that can never load is refused with a reason when it is made."""

    def known(field: str | None, what: str, *, number: bool = False) -> None:
        if field not in NAMES or (number and field not in NUMBERS):
            fields = sorted(NUMBERS if number else NAMES)
            raise CantKeep(f"{what} can't use the field {field!r}. Choose from {', '.join(fields)}.")

    names: set[str] = set()
    for m in q.measures:
        if m.op == "count_distinct" or (m.op == "count" and m.field):
            known(m.field, m.name)
        elif m.op != "count":
            known(m.field, m.name, number=True)
        if m.op == "weighted_avg":
            known(m.weight_field, m.name, number=True)
        names.add(m.name)
    for group in q.group_by:
        known(group, "group_by")
        if group in NUMBERS:
            raise CantKeep(f"Results can't be grouped by {group!r}, as it is a figure.")
    for f in q.filters:
        known(f.field, "A filter")
    for r in q.ratios:
        if {r.numerator, r.denominator} - names:
            raise CantKeep(
                f"The ratio {r.name!r} has to be of two of the measures: {', '.join(sorted(names))}."
            )
    if set(q.share_of_total) - names:
        raise CantKeep(f"share_of_total has to name measures: {', '.join(sorted(names))}.")
    figures = names | {r.name for r in q.ratios} | {f"{s}_share" for s in q.share_of_total}
    if len(figures) != len(q.measures) + len(q.ratios) + len(q.share_of_total) or figures & {
        *q.group_by,
        "period",
        "row_count",
    }:
        raise CantKeep("Each column needs a name of its own.")
    if q.compare_days:
        figures |= {
            f"{m}_{end}"
            for m in names | {r.name for r in q.ratios}
            for end in ("prior", "change", "pct_change")
        }
    if wrong := {h.measure for h in q.having} - figures:
        raise CantKeep(f"having names no such figure: {', '.join(sorted(wrong))}.")
    if (
        wrong := {s.field for s in q.sort_by}
        - figures
        - set(q.group_by)
        - ({"period"} if q.series_by else set())
    ):
        raise CantKeep(f"sort_by names no such column: {', '.join(sorted(wrong))}.")


def label_of(q: WidgetQuery, column: str) -> str:
    """A column in words: "Exposure", "Average limit", "Records", "Limit used"."""
    m = next((m for m in q.measures if m.name == column), None)
    if not m:
        return column.replace("_", " ").capitalize()[:60]
    if m.op == "count":
        return "Records"
    name = NAMES.get(m.field or "", m.field or "")
    return f"{OPS[m.op]} {name if name == 'P&L' else name.lower()}" if OPS[m.op] else name


def _date(text: str) -> date:
    return date.fromisoformat(text.strip())
