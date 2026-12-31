from __future__ import annotations

from fastapi import HTTPException

from session_svc.agents.tool_catalog import unknown_tools


def _shown(division: dict) -> dict:
    """A division as these endpoints give it. Its spending cap is for whoever may see spend (``/v1/spend``), not for
    everybody who can list divisions."""
    return {k: v for k, v in division.items() if k != "monthly_spend_cap_usd"}


def _clean(values: list[str]) -> list[str]:
    return list(dict.fromkeys(v.strip() for v in values if v.strip()))


def _checked_tools(conn, tools: list[str], had: list[str]) -> list[str]:
    """The tool list to save. Each new entry must be a real tool or server; one saved before stays, known or not."""
    tools = _clean(tools)
    unknown = unknown_tools(conn, [t for t in tools if t not in had])
    if unknown:
        raise HTTPException(400, f"no such tool: {', '.join(unknown)}")
    return tools


def _checked_groups(conn, groups: list[str], had: list[str]) -> list[str]:
    """The group list to save. A new group must be one the firm's directory has."""
    groups = _clean(groups)
    added = [g for g in groups if g not in had]
    known = {
        r["group_id"]
        for r in conn.execute("select group_id from acg_group where group_id = any(%s)", (added,)).fetchall()
    }
    unknown = [g for g in added if g not in known]
    if unknown:
        raise HTTPException(400, f"no such group in the directory: {', '.join(unknown)}")
    return groups


def _rooms_by_group(conn, division_id: str) -> dict[str, list[str]]:
    """For each group, the division's open spaces whose admission rule names it."""
    out: dict[str, list[str]] = {}
    for sp in conn.execute(
        "select name, admission from space where division_id = %s and closed_by is null order by name",
        (division_id,),
    ).fetchall():
        for g in sorted({g for alternative in sp["admission"] or [] for g in alternative}):
            out.setdefault(g, []).append(sp["name"])
    return out
