"""Splitting an answer into claims, checking them by rule, and re-checking what an agent proposes. No database."""

from __future__ import annotations

from session_svc.claims.calculator_identities import identities_from_calculator
from session_svc.claims.evidence.sources import Source
from session_svc.claims.ready_source.preparing import ready
from session_svc.claims.rule_check import check_by_rule
from session_svc.claims.splitting import split_claims

_CREDIT_CALC = {
    "title": "Credit Ratios",
    "inputs": [
        {"name": "total_debt", "label": "Total debt", "type": "currency"},
        {"name": "cash", "label": "Cash", "type": "currency"},
        {"name": "ebitda", "label": "Annual EBITDA", "type": "currency", "note": "LTM annual EBITDA"},
        {"name": "revenue", "label": "Revenue", "type": "currency"},
        {"name": "interest_expense", "label": "Annual interest expense", "type": "currency"},
    ],
    "formulas": [
        {"name": "net_debt", "label": "Net debt", "formula": "total_debt - cash", "format": "currency"},
        {
            "name": "total_leverage",
            "label": "Total leverage",
            "formula": "total_debt / ebitda",
            "format": "multiple",
        },
        {
            "name": "ebitda_margin",
            "label": "EBITDA margin",
            "formula": "ebitda / revenue",
            "format": "percent",
        },
        {
            "name": "interest_coverage",
            "label": "Interest coverage",
            "formula": "ebitda / interest_expense",
            "format": "multiple",
        },
    ],
}


_CREDIT_IDENTITIES = tuple(identities_from_calculator(_CREDIT_CALC, calc_id="credit-ratios"))


REVIEW = """Northwind Logistics completed the Q3 acquisition, taking net leverage to 4.1x. Management targets 3.5x by the end of 2027.
Covenant headroom is 18% on the senior leverage test. EBITDA was $344 million in Q4 2026, up 9.4%.
The committee approved a 50m revolver increase, subject to leverage staying below 4.5x."""


def src(text=REVIEW, server="docs", ref="doc-review#0", doc=None, title="Review", **kw):
    return Source(
        server=server,
        object_ref=ref,
        task_id="t_1",
        title=title,
        text=text,
        label_id=1,
        doc=doc or f"{server}:{ref.split('#')[0]}",
        **kw,
    )


def verdicts(answer: str, *sources: Source, identities=()):
    known = ready(sources or (src(),))
    ids = {s.source.doc.split(":", 1)[1] for s in known}
    return [(c, check_by_rule(c, known, identities=identities)) for c in split_claims(answer, ids)]


def verdict(answer: str, *sources: Source, idx: int = 0):
    return verdicts(answer, *sources)[idx][1]


def said(verdict_val, quotes=(), calculations=(), reason="", ref="doc-review"):
    return {
        "n": 1,
        "verdict": verdict_val,
        "reason": reason,
        "calculations": list(calculations),
        "sources": [{"server": "docs", "object_ref": ref, "quote": q} for q in quotes],
    }


def calc(expression, *, ref="doc-review", key="expression", **inputs):
    return {
        key: expression,
        "inputs": [
            {"name": k, "value": v, "server": "docs", "object_ref": ref, "quote": q}
            for k, (v, q) in inputs.items()
        ],
    }
