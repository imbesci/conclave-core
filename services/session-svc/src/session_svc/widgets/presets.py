from __future__ import annotations

from typing import Any

from session_svc.widgets.spec import _measure

EXPOSURE = _measure("total_exposure", "sum", "exposure")


LIMIT = _measure("total_limit", "sum", "limit")


NOTIONAL = _measure("total_notional", "sum", "notional")


PNL = _measure("total_pnl", "sum", "pnl")


USED = {"name": "used", "numerator": "total_exposure", "denominator": "total_limit"}


WORDS = {
    "total_exposure": "Exposure",
    "total_limit": "Limit",
    "total_notional": "Notional",
    "total_pnl": "P&L",
    "used": "Limit used",
    "records": "Records",
}


def _data(
    block: str,
    kind: str,
    measures: list[dict],
    *,
    value: str | None = None,
    percent: list[str] | None = None,
    **query,
):
    names = [m["name"] for m in measures] + [r["name"] for r in query.get("ratios", [])]
    return {
        "type": "data",
        "block": block,
        "query": {"kind": kind, "measures": measures, **query},
        "value": value or names[0],
        "labels": {n: WORDS[n] for n in names if n in WORDS},
        "percent": percent or [],
    }


PRESETS: list[dict[str, Any]] = [
    {
        "key": "inbox",
        "title": "For you",
        "description": "What waits for you to decide or answer, then your unread notifications.",
        "size": "m",
        "default": True,
        "spec": {"type": "inbox"},
    },
    {
        "key": "recent",
        "title": "Recent chats",
        "description": "The chats you were in last.",
        "size": "m",
        "default": True,
        "spec": {"type": "recent"},
    },
    {
        "key": "exposure_total",
        "title": "Total exposure",
        "description": "All the exposure you can see, in one number.",
        "size": "s",
        "default": True,
        "spec": _data("number", "exposure", [EXPOSURE]),
    },
    {
        "key": "limit_used",
        "title": "Limit used",
        "description": "Exposure as a share of the limits set for it.",
        "size": "s",
        "default": True,
        "spec": _data("number", "exposure", [EXPOSURE, LIMIT], ratios=[USED], value="used", percent=["used"]),
    },
    {
        "key": "pnl_total",
        "title": "P&L",
        "description": "Profit and loss across the positions you can see.",
        "size": "s",
        "default": True,
        "spec": _data("number", "position", [PNL]),
    },
    {
        "key": "notional_total",
        "title": "Notional",
        "description": "The size of the positions you can see.",
        "size": "s",
        "default": True,
        "spec": _data("number", "position", [NOTIONAL]),
    },
    {
        "key": "exposure_sector",
        "title": "Exposure by sector",
        "description": "Where the exposure sits.",
        "size": "m",
        "default": True,
        "spec": _data(
            "bar", "exposure", [EXPOSURE], group_by=["sector"], sort_by=[{"field": "total_exposure"}]
        ),
    },
    {
        "key": "limits_issuer",
        "title": "Closest to their limit",
        "description": "Issuers by how much of their limit is used.",
        "size": "m",
        "default": True,
        "spec": _data(
            "table",
            "exposure",
            [EXPOSURE, LIMIT],
            ratios=[USED],
            group_by=["issuer"],
            value="used",
            percent=["used"],
            sort_by=[{"field": "used"}],
        ),
    },
    {
        "key": "pnl_book",
        "title": "P&L by book",
        "description": "Which books make and lose money.",
        "size": "m",
        "default": False,
        "spec": _data("bar", "position", [PNL], group_by=["book"], sort_by=[{"field": "total_pnl"}]),
    },
    {
        "key": "rating_mix",
        "title": "Exposure by rating",
        "description": "How the exposure splits across ratings.",
        "size": "m",
        "default": False,
        "spec": _data(
            "donut",
            "exposure",
            [EXPOSURE],
            group_by=["rating"],
            sort_by=[{"field": "total_exposure"}],
            limit=8,
        ),
    },
    {
        "key": "positions_issuer",
        "title": "Largest positions",
        "description": "Notional and P&L for each issuer.",
        "size": "m",
        "default": False,
        "spec": _data(
            "table", "position", [NOTIONAL, PNL], group_by=["issuer"], sort_by=[{"field": "total_notional"}]
        ),
    },
    {
        "key": "exposure_time",
        "title": "Exposure over time",
        "description": "Total exposure for each month of the last year.",
        "size": "l",
        "default": False,
        "spec": _data("line", "exposure", [EXPOSURE], series_by="month", last_days=365, limit=100),
    },
]
