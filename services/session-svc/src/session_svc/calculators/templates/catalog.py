"""Built-in starter calculators that anyone can open in a room without asking an agent first."""

from __future__ import annotations

from copy import deepcopy
from functools import cache
from typing import Any

from session_svc.calculators.model.normalising import load, normalise
from session_svc.calculators.plain_words import headline
from session_svc.calculators.templates.bond_price_duration import BOND_PRICE_DURATION
from session_svc.calculators.templates.buyout_irr import BUYOUT_IRR
from session_svc.calculators.templates.covenant_headroom import COVENANT_HEADROOM
from session_svc.calculators.templates.rate_shock import RATE_SHOCK

_RAW_TEMPLATES: list[dict[str, Any]] = [RATE_SHOCK, BUYOUT_IRR, COVENANT_HEADROOM, BOND_PRICE_DURATION]


@cache
def _compiled() -> tuple[dict[str, Any], ...]:
    out = []
    for raw in _RAW_TEMPLATES:
        doc, _warnings = normalise(raw["document"])
        model = load(doc)
        out.append(
            {
                "template_id": raw["template_id"],
                "title": doc["title"],
                "description": doc.get("description", ""),
                "category": raw["category"],
                "summary": raw["summary"],
                "headline": headline(model),
                "inputs_count": len(doc["inputs"]),
                "outputs_count": len(doc["outputs"]),
                "has_periods": bool(doc.get("periods")),
                "has_sensitivity": bool(doc.get("sensitivity")),
                "document": doc,
            }
        )
    return tuple(out)


def list_templates() -> list[dict[str, Any]]:
    return [deepcopy(t) for t in _compiled()]


def get_template(template_id: str) -> dict[str, Any] | None:
    for t in _compiled():
        if t["template_id"] == template_id:
            return deepcopy(t)
    return None
