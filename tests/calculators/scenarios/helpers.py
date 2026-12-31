"""Core integration tests for scenario models: templates, agent CRUD, human versions, Excel plans, and governance."""

from __future__ import annotations

from contextlib import contextmanager

from tests.conftest import ok


def _simple_doc(title: str = "Northwind Rate Shock", source: dict | None = None) -> dict:
    return {
        "title": title,
        "description": "Tests interest coverage under benchmark rate moves.",
        "inputs": [
            {
                "name": "ebitda",
                "label": "Annual EBITDA",
                "type": "currency",
                "unit": "$m",
                "default": 80,
                "min": 20,
                "max": 200,
                **({"source": source} if source else {}),
            },
            {
                "name": "debt",
                "label": "Floating debt",
                "type": "currency",
                "unit": "$m",
                "default": 300,
                "min": 50,
                "max": 600,
            },
            {"name": "rate", "label": "All-in rate", "type": "percent", "default": 7.5, "min": 2, "max": 15},
            {"name": "shock", "label": "Rate shock", "type": "bps", "default": 0, "min": -200, "max": 400},
        ],
        "formulas": [
            {
                "name": "interest",
                "label": "Annual interest",
                "formula": "debt * (rate + shock)",
                "format": "currency",
                "unit": "$m",
            },
            {
                "name": "cover",
                "label": "Interest cover",
                "formula": "ebitda / interest",
                "format": "multiple",
                "decimals": 2,
            },
        ],
        "outputs": [
            {
                "name": "cover",
                "label": "Interest cover",
                "format": "multiple",
                "decimals": 2,
                "good": ">= 3",
                "bad": "< 2",
                "headline": True,
            },
            {
                "name": "interest",
                "label": "Annual interest",
                "format": "currency",
                "unit": "$m",
                "headline": True,
            },
        ],
        "sensitivity": {
            "output": "cover",
            "rows": {"input": "shock", "values": [-100, 0, 100, 200]},
            "columns": {"input": "ebitda", "values": [60, 80, 100]},
        },
        "cases": [
            {"name": "Downside", "values": {"shock": 200, "ebitda": 70}, "note": "+200 bps and lower EBITDA"}
        ],
    }


def _read(s, tid: str, ref: str, label_id: int, evidence: dict | None = None, server: str = "store1") -> None:
    ok(
        s.post(
            f"/v1/tasks/{tid}/reads",
            json={
                "server": server,
                "items": [{"label_id": label_id, "object_ref": ref, "evidence": evidence or {}}],
            },
        )
    )


def _save(s, sc_id: str, who: str, **kw):
    return s.post(f"/v1/scenarios/{sc_id}/versions", json={"saved_by": who, **kw})


def _get(s, sc_id: str, viewer: str) -> dict:
    return ok(s.get(f"/v1/scenarios/{sc_id}", params={"viewer": viewer}), 200)


def _add_member(s, space_id: str, pid: str, by: str) -> None:
    ok(s.post(f"/v1/spaces/{space_id}/members", json={"principal_id": pid, "added_by": by}))


def _by_name(items: list[dict], name: str) -> dict:
    return next(x for x in items if x["name"] == name)


@contextmanager
def _revoked(s, pid: str, gid: str):
    ok(s.post("/v1/entitlements/events", json={"principal_id": pid, "group_id": gid, "op": "remove"}))
    try:
        yield
    finally:
        ok(s.post("/v1/entitlements/events", json={"principal_id": pid, "group_id": gid, "op": "add"}))
