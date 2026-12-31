from __future__ import annotations

import json
from typing import Any

from conclave_labels import Label
from conclave_policy import intern_label

from session_svc.documents.slide_packs.access import _can_manage_scope
from session_svc.documents.slide_packs.schemas import ScopeKind
from session_svc.documents.slide_packs.validation import _clean_line, _safe_int
from session_svc.files.uploads.known_files import _division_upload_labels


def _derive_pack_labels(
    conn,
    scope: ScopeKind,
    *,
    division_id: str | None = None,
    group_id: str | None = None,
    space: dict[str, Any] | None = None,
) -> list[int]:
    """Derive authoritative IFC label_ids server-side from scope."""
    if scope == "global":
        return []
    if scope == "division" and division_id:
        drow = conn.execute(
            "select group_ids from division where division_id = %s", (division_id,)
        ).fetchone()
        gids = sorted({str(g) for g in (drow["group_ids"] or []) if g}) if drow else []
        if gids:
            return [intern_label(conn, Label(any_of=frozenset(gids)))]
        return []
    if scope == "group" and group_id:
        return [intern_label(conn, Label(all_of=frozenset([group_id])))]
    if scope == "space" and space is not None:
        return _division_upload_labels(conn, space)
    return []


def _batch_scope_labels(conn, rows: list[dict[str, Any]]) -> dict[str, dict[str, str]]:
    div_ids = sorted({r["division_id"] for r in rows if r.get("division_id")})
    grp_ids = sorted({r["group_id"] for r in rows if r.get("group_id")})
    sp_ids = sorted({r["space_id"] for r in rows if r.get("space_id")})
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
                "select group_id, display_name from acg_group where group_id = any(%s::text[])",
                (grp_ids,),
            ).fetchall()
        }
        if grp_ids
        else {}
    )
    sps = (
        {
            r["space_id"]: r["name"]
            for r in conn.execute(
                "select space_id, name from space where space_id = any(%s::text[])",
                (sp_ids,),
            ).fetchall()
        }
        if sp_ids
        else {}
    )
    return {"division": divs, "group": grps, "space": sps}


def _scope_label(row: dict[str, Any], maps: dict[str, dict[str, str]]) -> str:
    sc = row["scope"]
    if sc == "global":
        return "Firm"
    if sc == "division":
        did = row.get("division_id") or ""
        return f"Division: {maps['division'].get(did, did)}"
    if sc == "group":
        gid = row.get("group_id") or ""
        return f"Group: {maps['group'].get(gid, gid)}"
    sid = row.get("space_id") or ""
    return f"Space: {maps['space'].get(sid, sid)}"


def _catalog_stats(catalog: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(catalog, dict):
        catalog = {}
    icons = catalog.get("icons") if isinstance(catalog.get("icons"), list) else []
    layouts = catalog.get("layouts") if isinstance(catalog.get("layouts"), list) else []
    samples = catalog.get("sample_slides") if isinstance(catalog.get("sample_slides"), list) else []
    icon_cats = list(
        dict.fromkeys(
            _clean_line(ic.get("category"), 48) for ic in icons if isinstance(ic, dict) and ic.get("category")
        )
    )[:12]
    sample_icon_labels = [
        _clean_line(ic.get("label") or ic.get("id"), 48)
        for ic in icons[:24]
        if isinstance(ic, dict) and (ic.get("label") or ic.get("id"))
    ]
    theme = catalog.get("theme") if isinstance(catalog.get("theme"), dict) else {}
    h_font = _clean_line(theme.get("heading_font") or theme.get("major_font"), 64)
    b_font = _clean_line(theme.get("body_font") or theme.get("minor_font"), 64)
    return {
        "layout_count": _safe_int(catalog.get("layout_count"), len(layouts)),
        "sample_slide_count": _safe_int(catalog.get("sample_slide_count"), len(samples)),
        "icon_count": _safe_int(catalog.get("icon_count"), len(icons)),
        "icon_categories": icon_cats,
        "sample_icon_labels": sample_icon_labels,
        "styling_mode": _clean_line(catalog.get("styling_mode"), 32) or "theme_master",
        "slide_size": catalog.get("slide_size") if isinstance(catalog.get("slide_size"), dict) else {},
        "theme_summary": {
            "heading_font": h_font,
            "body_font": b_font,
            "colors": {
                k: _clean_line(str(v), 12)
                for k, v in (theme.get("colors") or {}).items()
                if k in ("dk1", "lt1", "dk2", "lt2", "accent1", "accent2", "accent3", "accent4")
            }
            if isinstance(theme.get("colors"), dict)
            else {},
        },
    }


def _pack_all_uris(row: dict[str, Any]) -> list[str]:
    uris: list[str] = []
    for col in ("template_uri", "logo_light_uri", "logo_dark_uri"):
        u = row.get(col)
        if u:
            uris.append(str(u))
    fonts = row["fonts"] if isinstance(row.get("fonts"), list) else json.loads(row.get("fonts") or "[]")
    for f in fonts:
        if isinstance(f, dict) and f.get("uri"):
            uris.append(str(f["uri"]))
    return list(dict.fromkeys(uris))


def _serialize_pack_core(
    row: dict[str, Any],
    *,
    maps: dict[str, dict[str, str]],
    include_catalog: bool = False,
    include_uris: bool = False,
    effective_default_id: str | None = None,
    epoch_restricted: bool = False,
) -> dict[str, Any]:
    cat = row["catalog"] if isinstance(row.get("catalog"), dict) else json.loads(row.get("catalog") or "{}")
    fonts = row["fonts"] if isinstance(row.get("fonts"), list) else json.loads(row.get("fonts") or "[]")
    stats = _catalog_stats(cat)
    out: dict[str, Any] = {
        "pack_id": row["pack_id"],
        "slug": row["slug"],
        "scope": row["scope"],
        "scope_label": _scope_label(row, maps),
        "division_id": row.get("division_id"),
        "group_id": row.get("group_id"),
        "space_id": row.get("space_id"),
        "name": row["name"],
        "description": row.get("description") or "",
        "when_to_use": row.get("when_to_use") or "",
        "tags": list(row.get("tags") or []),
        "is_default": bool(row.get("is_default")),
        "is_effective_default": bool(effective_default_id and row["pack_id"] == effective_default_id),
        **({"epoch_restricted": True} if epoch_restricted else {}),
        "enabled": bool(row.get("enabled", True)),
        "label_ids": list(row.get("label_ids") or []),
        "template_filename": row["template_filename"],
        "template_sha256": row["template_sha256"],
        "template_size_bytes": int(row["template_size_bytes"]),
        "has_logo_light": bool(row.get("logo_light_uri")),
        "has_logo_dark": bool(row.get("logo_dark_uri")),
        "logo_light_filename": row.get("logo_light_filename"),
        "logo_dark_filename": row.get("logo_dark_filename"),
        "logo_position": row.get("logo_position") or "top_right",
        "logo_width_in": row.get("logo_width_in"),
        "brand_name": row.get("brand_name") or "",
        "footer_text": row.get("footer_text") or "",
        "font_filenames": [str(f.get("filename") or "") for f in fonts if isinstance(f, dict)],
        "font_count": len(fonts),
        "version": int(row.get("version") or 1),
        "created_by": row["created_by"],
        "updated_by": row["updated_by"],
        "created_at": row["created_at"].isoformat()
        if hasattr(row.get("created_at"), "isoformat")
        else row.get("created_at"),
        "updated_at": row["updated_at"].isoformat()
        if hasattr(row.get("updated_at"), "isoformat")
        else row.get("updated_at"),
        **stats,
    }
    if include_catalog:
        out["catalog"] = cat
    if include_uris:
        out["template_uri"] = row["template_uri"]
        out["logo_light_uri"] = row.get("logo_light_uri")
        out["logo_light_sha256"] = row.get("logo_light_sha256")
        out["logo_dark_uri"] = row.get("logo_dark_uri")
        out["logo_dark_sha256"] = row.get("logo_dark_sha256")
        out["fonts"] = fonts
    return out


def _serialize_pack(
    conn,
    row: dict[str, Any],
    *,
    maps: dict[str, dict[str, str]],
    viewer: str | None = None,
    include_catalog: bool = False,
    include_uris: bool = False,
    effective_default_id: str | None = None,
    epoch_restricted: bool = False,
) -> dict[str, Any]:
    out = _serialize_pack_core(
        row,
        maps=maps,
        include_catalog=include_catalog,
        include_uris=include_uris,
        effective_default_id=effective_default_id,
        epoch_restricted=epoch_restricted,
    )
    if viewer is not None:
        out["can_edit"] = _can_manage_scope(
            conn,
            viewer,
            row["scope"],
            division_id=row.get("division_id"),
            group_id=row.get("group_id"),
            space_id=row.get("space_id"),
        )
    return out
