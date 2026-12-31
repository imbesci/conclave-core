"""Comprehensive tests for the governed Calculator Library, 3-flag hierarchy, zero-god-mode privacy,
Layer 2 opt-in agent discovery, Scope x Room isolation, scenarios.list / scenarios.run, and Layer 3
Temporal promotion approvals (immutable snapshots, golden test cases, DLP, and Separation of Duties)."""

from __future__ import annotations

P = "cl_"


def _fund_doc(title: str = "Fund IV Net Return", carry: float = 20.0, fee: float = 1.5) -> dict:
    return {
        "title": title,
        "description": "Group-specific net LP return waterfall",
        "inputs": [
            {
                "name": "gross_return",
                "label": "Gross return",
                "type": "percent",
                "default": 15.0,
                "min": -20,
                "max": 50,
            },
            {
                "name": "mgmt_fee",
                "label": "Management fee",
                "type": "percent",
                "default": fee,
                "min": 0,
                "max": 5,
            },
            {"name": "hurdle", "label": "Hurdle", "type": "percent", "default": 8.0, "min": 0, "max": 15},
            {
                "name": "carry_rate",
                "label": "Carry rate",
                "type": "percent",
                "default": carry,
                "min": 0,
                "max": 30,
            },
        ],
        "formulas": [
            {
                "name": "after_fee",
                "label": "After fee",
                "formula": "gross_return - mgmt_fee",
                "format": "percent",
                "decimals": 2,
            },
            {
                "name": "carry_drag",
                "label": "Carry drag",
                "formula": "max(after_fee - hurdle, 0) * carry_rate",
                "format": "percent",
                "decimals": 2,
            },
            {
                "name": "net_return",
                "label": "Net LP return",
                "formula": "after_fee - carry_drag",
                "format": "percent",
                "decimals": 2,
            },
        ],
        "outputs": [
            {
                "name": "net_return",
                "label": "Net LP return",
                "format": "percent",
                "decimals": 2,
                "good": ">= 10",
                "bad": "< 6",
                "headline": True,
            },
            {"name": "carry_drag", "label": "Carry drag", "format": "percent", "decimals": 2},
        ],
    }


def _golden(expected: float = 12.4, name: str = "Base 15%", tolerance: float = 0.01) -> list[dict]:
    return [
        {
            "name": name,
            "inputs": {"gross_return": 15.0},
            "expect": {"net_return": {"value": expected, "tolerance": tolerance}},
        }
    ]


def _create_calc(s, actor: str, slug: str, doc: dict | None = None, **kw):
    return s.post(
        "/v1/calculators", json={"actor": P + actor, "slug": slug, "document": doc or _fund_doc(), **kw}
    )


def _promote(s, cid: str, actor: str, scope: str, slug: str, **kw):
    return s.post(
        f"/v1/calculators/{cid}/promotions",
        json={"actor": P + actor, "target_scope": scope, "target_slug": slug, **kw},
    )


def _decide(s, req_id: str, who: str, allow: bool = True, **kw):
    return s.post(
        f"/v1/calculator-promotions/{req_id}/decide", json={"principal_id": P + who, "allow": allow, **kw}
    )


def _new_task(env: dict, space_id: str, requester: str) -> str:
    return env["f"].task(space_id, requester, role="cl_lead")["task_id"]


def _task_slugs(s, tid: str) -> set[str | None]:
    return {c.get("slug") for c in s.get(f"/v1/tasks/{tid}/calculators").json()}
