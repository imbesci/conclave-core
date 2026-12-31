from __future__ import annotations

from typing import Any

from session_svc.diagrams.model.arrows import _route_arrow_geometry
from session_svc.diagrams.model.sanitizing import _remove_binding_ref
from session_svc.diagrams.model.styling import _stable_int


def _bump_version(el: dict[str, Any]) -> None:
    el["version"] = int(el.get("version", 1)) + 1
    el["versionNonce"] = _stable_int(
        el["id"], f"bump-{el['version']}-{el.get('x')}-{el.get('y')}-{el.get('text', '')}"
    )


def _recompute_bound_arrows(elements: list[dict[str, Any]], moved_ids: set[str]) -> None:
    """Re-route arrows magnetically bound to any node whose geometry changed."""
    by_id = {e["id"]: e for e in elements if not e.get("isDeleted")}
    for el in elements:
        if el.get("isDeleted") or el.get("type") != "arrow":
            continue
        sb = el.get("startBinding")
        eb = el.get("endBinding")
        sid = sb.get("elementId") if isinstance(sb, dict) and isinstance(sb.get("elementId"), str) else None
        eid = eb.get("elementId") if isinstance(eb, dict) and isinstance(eb.get("elementId"), str) else None
        if not ((sid and sid in moved_ids) or (eid and eid in moved_ids)):
            continue
        src = by_id.get(sid) if sid else None
        dst = by_id.get(eid) if eid else None
        if not src or not dst:
            continue
        sx, sy, aw, ah, pts = _route_arrow_geometry(src, dst)
        el["x"], el["y"], el["width"], el["height"], el["points"] = sx, sy, aw, ah, pts
        _bump_version(el)
        for b in el.get("boundElements") or []:
            if isinstance(b, dict) and b.get("type") == "text":
                t = by_id.get(str(b.get("id") or ""))
                if t:
                    t["x"] = round(sx + pts[-1][0] / 2.0 - float(t.get("width", 40.0)) / 2.0, 2)
                    t["y"] = round(sy + pts[-1][1] / 2.0 - float(t.get("height", 20.0)) / 2.0, 2)
                    _bump_version(t)


def _remove_elements(
    remove_ids: list[str] | None, elements: list[dict[str, Any]], by_id: dict[str, dict[str, Any]]
) -> None:
    if remove_ids:
        to_remove: set[str] = set()
        for rid in remove_ids:
            key = str(rid or "").strip()
            if not key or key not in by_id:
                continue
            to_remove.add(key)
            target = by_id[key]
            for b in target.get("boundElements") or []:
                if isinstance(b, dict) and isinstance(b.get("id"), str) and b.get("type") == "text":
                    to_remove.add(b["id"])
        for el in elements:
            if el.get("isDeleted") or el.get("type") != "arrow":
                continue
            sb = el.get("startBinding")
            eb = el.get("endBinding")
            s_eid = (
                sb.get("elementId") if isinstance(sb, dict) and isinstance(sb.get("elementId"), str) else None
            )
            e_eid = (
                eb.get("elementId") if isinstance(eb, dict) and isinstance(eb.get("elementId"), str) else None
            )
            if (s_eid and s_eid in to_remove) or (e_eid and e_eid in to_remove):
                to_remove.add(el["id"])
                for b in el.get("boundElements") or []:
                    if isinstance(b, dict) and isinstance(b.get("id"), str) and b.get("type") == "text":
                        to_remove.add(b["id"])
        for el in elements:
            if el["id"] in to_remove:
                el["isDeleted"] = True
                _bump_version(el)
            else:
                for rid in to_remove:
                    _remove_binding_ref(el, rid)
