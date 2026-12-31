from __future__ import annotations

from typing import Any


def _batch_scope_label_maps(conn, rows: list[dict[str, Any]]) -> dict[str, dict[str, str]]:
    """M10: Pre-fetch division, group, and space display names in 3 tiny queries instead of N+1."""
    div_ids = sorted(
        {
            str(r.get("division_id") or r.get("target_division_id"))
            for r in rows
            if r.get("division_id") or r.get("target_division_id")
        }
    )
    grp_ids = sorted(
        {
            str(r.get("group_id") or r.get("target_group_id"))
            for r in rows
            if r.get("group_id") or r.get("target_group_id")
        }
    )
    sp_ids = sorted(
        {
            str(r.get("space_id") or r.get("target_space_id"))
            for r in rows
            if r.get("space_id") or r.get("target_space_id")
        }
    )
    divs = (
        {
            r["division_id"]: r["display_name"]
            for r in conn.execute(
                "select division_id, display_name from division where division_id = any(%s::text[])",
                (div_ids,),
            ).fetchall()
        }
        if div_ids
        else {}
    )
    grps = (
        {
            r["group_id"]: r["display_name"]
            for r in conn.execute(
                "select group_id, display_name from acg_group where group_id = any(%s::text[])", (grp_ids,)
            ).fetchall()
        }
        if grp_ids
        else {}
    )
    sps = (
        {
            r["space_id"]: r["name"]
            for r in conn.execute(
                "select space_id, name from space where space_id = any(%s::text[])", (sp_ids,)
            ).fetchall()
        }
        if sp_ids
        else {}
    )
    return {"divisions": divs, "groups": grps, "spaces": sps}


def _scope_label(conn, row: dict[str, Any], label_maps: dict[str, dict[str, str]] | None = None) -> str:
    scope = row.get("scope") or row.get("target_scope") or ""
    if scope == "personal":
        return "Personal (only you)"
    if scope == "global":
        return "Firm-wide"
    div_id = row.get("division_id") or row.get("target_division_id")
    if scope == "division" and div_id:
        if label_maps is not None:
            name = label_maps["divisions"].get(div_id)
            return f"Division: {name}" if name else f"Division: {div_id}"
        d = conn.execute("select display_name from division where division_id = %s", (div_id,)).fetchone()
        return f"Division: {d['display_name']}" if d else f"Division: {div_id}"
    grp_id = row.get("group_id") or row.get("target_group_id")
    if scope == "group" and grp_id:
        if label_maps is not None:
            name = label_maps["groups"].get(grp_id)
            return f"Group: {name}" if name else f"Group: {grp_id}"
        g = conn.execute("select display_name from acg_group where group_id = %s", (grp_id,)).fetchone()
        return f"Group: {g['display_name']}" if g else f"Group: {grp_id}"
    sp_id = row.get("space_id") or row.get("target_space_id")
    if scope == "space" and sp_id:
        if label_maps is not None:
            name = label_maps["spaces"].get(sp_id)
            return f"Space: {name}" if name else f"Space: {sp_id}"
        s = conn.execute("select name from space where space_id = %s", (sp_id,)).fetchone()
        return f"Space: {s['name']}" if s else f"Space: {sp_id}"
    return scope
