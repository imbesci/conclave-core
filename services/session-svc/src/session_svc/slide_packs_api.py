"""Scoped Corporate PowerPoint Slide Pack Registry (global / division / group / space).

Organizations can register 1..N corporate `.pptx`/`.potx` slide packs with optional brand logos, custom fonts,
usage guidance (`when_to_use`), and pre-indexed OOXML catalogs (theme colors, fonts, masters, layouts, sample slides,
and accessibility-labeled corporate icons), and set a default pack globally or for any division, group, or space.

Security & IFC invariants:
* Every stored asset URI (`template_uri`, `logo_*_uri`, `fonts[*].uri`) is validated to lie strictly inside
  `CONCLAVE_ARTIFACT_BASE` (`file://` with empty netloc, or `s3://` matching bucket/prefix).
* Labels (`label_ids`) are derived strictly server-side from scope (`division` admission groups, `group` id, or
  `space` upload labels); callers never supply labels.
* Visibility enforces strict Scope x Room zero-leakage (matching `calculator_library.visible_library_for_task`):
  - `global`: visible everywhere when enabled.
  - `division`: visible to barrier-valid division members; in private rooms ONLY when ALL active non-service members
    hold barrier-valid access to that division.
  - `group`: visible to group members; in division/private rooms ONLY when ALL active non-service members belong to
    that group (and within division groups for division spaces).
  - `space`: visible only in that space, respecting private-room `joined_epoch` (`created_epoch >= min_ep`).
* `GET /v1/tasks/{task_id}/slide-packs?for_prompt=true` omits non-public-label packs (matching `skills.py`) so
  labelled metadata never enters the model system prompt unlogged; `office_slide_packs` (`for_prompt=false`) and
  `office_create` (`/resolve`) return/apply labelled packs with full IFC read-log & taint tracking.
* Every mutation records transaction-local `conclave.actor` for the `trg_audit_slide_pack` WORM trigger.
"""

from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Any, Literal
from urllib.parse import urlparse

from conclave_db import Database
from conclave_labels import Label, label_set_readable
from conclave_policy import (
    authorize_join,
    barriers_of,
    groups_of,
    intern_label,
    meets_admission,
    space_member_barriers,
    viewer_permitted,
)
from conclave_service import EdgeOrCoreCaller, new_id, require_caller_roles
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from .compliance import expire_wall_crossings, has_active_wall_crossing
from .config_api import check_tool_policy_allowed
from .config_common import barrier_conflicts
from .features import is_feature_enabled
from .permissions import can, permission_scopes, require_permission
from .room_files import active_task
from .uploads import _division_upload_labels, _room_file_min_epoch
from .viewer_access import require_active_principal, room_scope

SandboxOrAgentsOrCoreCaller = require_caller_roles(
    "sandbox:conclave-sandbox-mcp",
    "agents:conclave-agents-worker",
    "agents:conclave-agents-api",
    "core:conclave-core",
)

_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9-]{1,47}$")
_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_CONTROL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_WS_RUN_RE = re.compile(r"[\r\n\t]+")

# Aligned with sandbox-mcp's MAX_PPTX_AUX_ASSETS_BYTES (9.5 MB) so uploaded packs always fit runtime budget (H4).
MAX_TEMPLATE_BYTES = 9_500_000
MAX_FONT_BYTES = 4_000_000
MAX_FONTS_PER_PACK = 4
MAX_PACKS_IN_CONTEXT = 20
MAX_CATALOG_JSON_BYTES = 250_000

ScopeKind = Literal["global", "division", "group", "space"]
LogoPosKind = Literal["top_right", "top_left", "bottom_right", "bottom_left", "none"]
_SCOPE_RANK = {"space": 0, "group": 1, "division": 2, "global": 3}


def _clean_line(val: str | None, max_len: int) -> str:
    if not val:
        return ""
    s = _CONTROL_RE.sub("", str(val))
    s = _WS_RUN_RE.sub(" ", s)
    s = re.sub(r" {2,}", " ", s).strip()
    return s[:max_len]


def _safe_int(val: Any, default: int = 0) -> int:
    if isinstance(val, bool) or val is None:
        return default
    try:
        return max(0, int(val))
    except (TypeError, ValueError):
        return default


def _validate_slug(raw: str) -> str:
    slug = (raw or "").strip().lower()
    if not _SLUG_RE.fullmatch(slug):
        raise HTTPException(400, "slug must be 2-48 lowercase letters, digits, or hyphens (starting with a letter/digit)")
    if slug in ("none", "default", "null", "off", "false"):
        raise HTTPException(400, f"slug {slug!r} is reserved")
    return slug


def _validate_sha256(raw: str | None, field: str, *, required: bool = False) -> str | None:
    if not raw:
        if required:
            raise HTTPException(400, f"{field} must be a 64-character hex sha256")
        return None
    val = str(raw).strip().lower().removeprefix("sha256:")
    if not _SHA256_RE.fullmatch(val):
        raise HTTPException(400, f"{field} must be a 64-character hex sha256")
    return val


def _validate_storage_uri(uri: str | None, field: str, *, required: bool = False) -> str | None:
    if not uri:
        if required:
            raise HTTPException(400, f"{field} is required")
        return None
    u = str(uri).strip()
    if len(u) > 1024:
        raise HTTPException(400, f"{field} is too long")
    parsed = urlparse(u)
    base = urlparse(os.environ.get("CONCLAVE_ARTIFACT_BASE", "file:///tmp/conclave-artifacts").rstrip("/"))
    if parsed.scheme == base.scheme == "file":
        if parsed.netloc not in ("", base.netloc):
            raise HTTPException(400, f"{field} must reside inside Conclave artifact storage")
        try:
            resolved = Path(parsed.path).resolve()
            base_resolved = Path(base.path).resolve()
            if resolved.is_relative_to(base_resolved) and resolved != base_resolved:
                return u
        except (OSError, ValueError) as exc:
            raise HTTPException(400, f"{field} must reside inside Conclave artifact storage") from exc
    elif parsed.scheme == base.scheme == "s3" and parsed.netloc == base.netloc:
        base_prefix = base.path.rstrip("/")
        if parsed.path.startswith(f"{base_prefix}/") and ".." not in parsed.path.split("/"):
            return u
    raise HTTPException(400, f"{field} must reside inside Conclave artifact storage")


def _validate_catalog(raw: dict[str, Any] | None) -> dict[str, Any]:
    if not isinstance(raw, dict):
        return {}
    encoded = json.dumps(raw, separators=(",", ":"), default=str).encode("utf-8")
    if len(encoded) > MAX_CATALOG_JSON_BYTES:
        raise HTTPException(400, f"catalog exceeds maximum size ({MAX_CATALOG_JSON_BYTES} bytes)")
    return json.loads(encoded.decode("utf-8"))


def _validate_fonts(fonts: list[FontAssetIn] | None) -> list[dict[str, Any]]:
    if not fonts:
        return []
    if len(fonts) > MAX_FONTS_PER_PACK:
        raise HTTPException(400, f"at most {MAX_FONTS_PER_PACK} font files are allowed per slide pack")
    out: list[dict[str, Any]] = []
    seen_sha: set[str] = set()
    for i, f in enumerate(fonts):
        uri = _validate_storage_uri(f.uri, f"fonts[{i}].uri", required=True)
        sha = _validate_sha256(f.sha256, f"fonts[{i}].sha256", required=True)
        if sha in seen_sha:
            continue
        seen_sha.add(sha)
        fname = _clean_line(f.filename, 140)
        if not fname.lower().endswith((".ttf", ".otf")):
            raise HTTPException(400, f"fonts[{i}].filename must end with .ttf or .otf")
        out.append(
            {
                "uri": uri,
                "filename": fname,
                "sha256": sha,
                "size_bytes": int(f.size_bytes),
            }
        )
    return out


def _require_active_human(conn, principal_id: str) -> dict:
    try:
        p = require_active_principal(conn, principal_id)
    except HTTPException as exc:
        if exc.status_code == 404:
            raise HTTPException(403, "account is inactive or unauthorized") from exc
        raise
    if p.get("is_service"):
        raise HTTPException(403, "account is inactive or unauthorized")
    return p


def _member_divisions(conn, viewer: str, person: dict | None = None) -> set[str]:
    """Divisions a principal holds barrier-valid membership or admission to (pure membership, no admin bypass).

    Mirrors `calculator_library.viewer_divisions` barrier evaluation using `barriers_of`,
    `space_member_barriers`, `barrier_conflicts`, and `authorize_join(...).allowed` (C3).
    """
    expire_wall_crossings(conn, principal_id=viewer)
    if person is None:
        person = conn.execute("select * from principal where principal_id = %s", (viewer,)).fetchone()
    if not person or not person.get("active", True):
        return set()
    divs: set[str] = set()
    for r in conn.execute(
        """
        select distinct s.division_id
        from space_member sm
        join space s on s.space_id = sm.space_id
        where sm.principal_id = %s and s.kind = 'division' and s.division_id is not null
        """,
        (viewer,),
    ).fetchall():
        divs.add(r["division_id"])

    g = groups_of(conn, viewer)
    conflicts = barrier_conflicts(conn)
    person_b = {**dict(person), "barriers": barriers_of(conn, viewer)}
    div_spaces = conn.execute(
        "select * from space where kind = 'division' and division_id is not null"
    ).fetchall()
    spaces_by_div: dict[str, list[dict[str, Any]]] = {}
    for sp in div_spaces:
        spaces_by_div.setdefault(sp["division_id"], []).append(dict(sp))

    def _barrier_ok(sp: dict[str, Any], qualifies: bool) -> bool:
        barriers = space_member_barriers(conn, sp["space_id"])
        crossed = has_active_wall_crossing(conn, viewer, sp["space_id"])
        return authorize_join(
            person_b, sp, barriers, qualifies, has_wall_crossing=crossed, conflict_pairs=conflicts
        ).allowed

    for d in conn.execute("select division_id, group_ids from division").fetchall():
        did = d["division_id"]
        if did in divs:
            continue
        if set(d["group_ids"] or []) & g:
            cand_spaces = spaces_by_div.get(did) or []
            if not cand_spaces or any(_barrier_ok(sp, True) for sp in cand_spaces):
                divs.add(did)

    for sp in div_spaces:
        if sp["division_id"] in divs:
            continue
        qualifies = meets_admission(g, sp["admission"] or [])
        if not qualifies:
            continue
        if _barrier_ok(dict(sp), qualifies):
            divs.add(sp["division_id"])
    return divs


def _viewer_divisions(conn, viewer: str, person: dict | None = None) -> set[str]:
    """Divisions a human viewer may browse in the catalog (membership/admission plus managed admin scopes)."""
    divs = _member_divisions(conn, viewer, person)
    managed = permission_scopes(conn, viewer, "slide_packs.manage")
    if "*" in managed:
        return {r["division_id"] for r in conn.execute("select division_id from division").fetchall()}
    return divs | managed


def _viewer_space_memberships(conn, viewer: str) -> dict[str, tuple[str, int]]:
    rows = conn.execute(
        """
        select s.space_id, s.kind, coalesce(sm.joined_epoch, 0) as joined_epoch
        from space_member sm
        join space s on s.space_id = sm.space_id
        where sm.principal_id = %s and s.archived_at is null
        """,
        (viewer,),
    ).fetchall()
    return {r["space_id"]: (str(r["kind"]), int(r["joined_epoch"] or 0)) for r in rows}


def _can_manage_scope(
    conn,
    actor: str,
    scope: ScopeKind,
    *,
    division_id: str | None = None,
    group_id: str | None = None,
    space_id: str | None = None,
) -> bool:
    """Authorization matching `calculator_library.can_manage_calculator` (M1, M2):
    - `global` & `group`: firm-wide `slide_packs.manage` (prevents division admin overriding shared group across divisions).
    - `division`: `slide_packs.manage` for that division (or firm-wide).
    - `space`:
      * `personal`: the personal space's owner (only member).
      * `division`: `slide_packs.manage` for that space's division.
      * `private`: firm-wide `slide_packs.manage` AND active membership in the private room (zero-god-mode + prevents
        arbitrary room members from hijacking other members' decks).
    """
    if scope == "global":
        return can(conn, actor, "slide_packs.manage")
    if scope == "division":
        return bool(division_id) and can(conn, actor, "slide_packs.manage", division_id)
    if scope == "group":
        return bool(group_id) and can(conn, actor, "slide_packs.manage")
    if scope == "space":
        if not space_id:
            return False
        sp = conn.execute("select * from space where space_id = %s and archived_at is null", (space_id,)).fetchone()
        if not sp:
            return False
        if sp["kind"] == "division":
            return bool(sp.get("division_id")) and can(conn, actor, "slide_packs.manage", sp["division_id"])
        mem = conn.execute(
            "select 1 from space_member where space_id = %s and principal_id = %s",
            (space_id, actor),
        ).fetchone()
        if mem is None:
            return False
        if sp["kind"] == "personal":
            return True
        # Private room: require slide_packs.manage (firm-wide) in addition to room membership (M2)
        return can(conn, actor, "slide_packs.manage")
    return False


def _visible_pack_for_viewer(
    conn,
    pack_id: str,
    viewer: str,
    person: dict[str, Any],
    *,
    for_update: bool = False,
) -> dict[str, Any]:
    """Fetch a non-archived pack only if visible to `viewer` under scope, private-room epoch, and label rules (H2).

    Missing and invisible packs both raise 404 to prevent existence oracles.
    """
    lock = " for update" if for_update else ""
    row = conn.execute(
        f"select * from slide_pack where pack_id = %s and archived_at is null{lock}",
        (pack_id,),
    ).fetchone()
    if not row:
        raise HTTPException(404, "slide pack not found")
    rd = dict(row)
    sc = rd["scope"]
    if sc == "division":
        if rd["division_id"] not in _viewer_divisions(conn, viewer, person):
            raise HTTPException(404, "slide pack not found")
    elif sc == "group":
        if rd["group_id"] not in set(groups_of(conn, viewer)) and not can(conn, viewer, "slide_packs.manage"):
            raise HTTPException(404, "slide pack not found")
    elif sc == "space":
        mems = _viewer_space_memberships(conn, viewer)
        info = mems.get(rd["space_id"])
        if not info:
            raise HTTPException(404, "slide pack not found")
        sp_kind, joined_ep = info
        if sp_kind == "private" and int(rd.get("created_epoch") or 0) < joined_ep:
            raise HTTPException(404, "slide pack not found")
    if rd.get("label_ids") and not label_set_readable(rd["label_ids"], viewer_permitted(conn, viewer)):
        raise HTTPException(404, "slide pack not found")
    return rd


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
        drow = conn.execute("select group_ids from division where division_id = %s", (division_id,)).fetchone()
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
            _clean_line(ic.get("category"), 48)
            for ic in icons
            if isinstance(ic, dict) and ic.get("category")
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


def _visible_packs_for_task(
    conn,
    task: dict[str, Any],
    space: dict[str, Any],
    *,
    min_ep: int,
    permitted: set[int],
) -> list[dict[str, Any]]:
    """Enabled, non-archived slide packs visible to an agent task under strict Scope x Room zero-leakage rules."""
    requester = task["requested_by"]
    sp_kind = space["kind"]
    sp_id = space["space_id"]

    allowed_divs: set[str] = set()
    allowed_groups: set[str] = set()

    if sp_kind == "personal":
        allowed_divs = _member_divisions(conn, requester)
        allowed_groups = set(groups_of(conn, requester))
    elif sp_kind == "division":
        div_id = space.get("division_id")
        if div_id:
            allowed_divs = {div_id}
            d_row = conn.execute("select group_ids from division where division_id = %s", (div_id,)).fetchone()
            div_groups = set(d_row["group_ids"] or []) if d_row else set()
            if div_groups:
                members = conn.execute(
                    """
                    select sm.principal_id
                    from space_member sm
                    join principal p on p.principal_id = sm.principal_id
                    where sm.space_id = %s and p.active and not p.is_service
                    """,
                    (sp_id,),
                ).fetchall()
                member_ids = [m["principal_id"] for m in members] or [requester]
                grp_sets = [set(groups_of(conn, mid)) for mid in member_ids]
                allowed_groups = div_groups & (set.intersection(*grp_sets) if grp_sets else set())
    else:
        members = conn.execute(
            """
            select sm.principal_id
            from space_member sm
            join principal p on p.principal_id = sm.principal_id
            where sm.space_id = %s and p.active and not p.is_service
            """,
            (sp_id,),
        ).fetchall()
        member_ids = [m["principal_id"] for m in members] or [requester]
        div_sets = [_member_divisions(conn, mid) for mid in member_ids]
        grp_sets = [set(groups_of(conn, mid)) for mid in member_ids]
        allowed_divs = set.intersection(*div_sets) if div_sets else set()
        allowed_groups = set.intersection(*grp_sets) if grp_sets else set()

    rows = conn.execute(
        """
        select *
        from slide_pack
        where archived_at is null
          and enabled = true
          and (
            scope = 'global'
            or (scope = 'space' and space_id = %(sp_id)s)
            or (scope = 'division' and division_id = any(%(divs)s::text[]))
            or (scope = 'group' and group_id = any(%(groups)s::text[]))
          )
        order by
          case scope when 'space' then 0 when 'group' then 1 when 'division' then 2 else 3 end,
          is_default desc,
          updated_at desc,
          pack_id asc
        limit 100
        """,
        {
            "sp_id": sp_id,
            "divs": sorted(allowed_divs),
            "groups": sorted(allowed_groups),
        },
    ).fetchall()

    out: list[dict[str, Any]] = []
    for r in rows:
        rd = dict(r)
        if rd["scope"] == "space" and sp_kind == "private" and int(rd.get("created_epoch") or 0) < min_ep:
            continue
        if not label_set_readable(rd.get("label_ids") or [], permitted):
            continue
        out.append(rd)
    return out


def _effective_default_pack_id(packs: list[dict[str, Any]]) -> str | None:
    """Highest-priority default pack: space > group > division > global (tie-broken by updated_at desc, pack_id asc)."""
    defaults = [p for p in packs if p.get("is_default") and p.get("enabled", True)]
    if not defaults:
        return None
    defaults.sort(
        key=lambda p: (
            _SCOPE_RANK.get(str(p.get("scope")), 9),
            -(p["updated_at"].timestamp() if hasattr(p.get("updated_at"), "timestamp") else 0.0),
            str(p.get("pack_id") or ""),
        )
    )
    return str(defaults[0]["pack_id"])


def _clear_scope_defaults(
    conn,
    scope: ScopeKind,
    *,
    division_id: str | None = None,
    group_id: str | None = None,
    space_id: str | None = None,
    exclude_pack_id: str | None = None,
) -> None:
    excl = "and pack_id <> %(excl)s" if exclude_pack_id else ""
    params: dict[str, Any] = {"excl": exclude_pack_id}
    if scope == "global":
        conn.execute(
            f"update slide_pack set is_default = false, updated_at = now() where scope = 'global' and is_default and archived_at is null {excl}",
            params,
        )
    elif scope == "division":
        params["did"] = division_id
        conn.execute(
            f"update slide_pack set is_default = false, updated_at = now() where scope = 'division' and division_id = %(did)s and is_default and archived_at is null {excl}",
            params,
        )
    elif scope == "group":
        params["gid"] = group_id
        conn.execute(
            f"update slide_pack set is_default = false, updated_at = now() where scope = 'group' and group_id = %(gid)s and is_default and archived_at is null {excl}",
            params,
        )
    elif scope == "space":
        params["sid"] = space_id
        conn.execute(
            f"update slide_pack set is_default = false, updated_at = now() where scope = 'space' and space_id = %(sid)s and is_default and archived_at is null {excl}",
            params,
        )


def _unique_conflict_detail(exc: Exception, slug: str | None = None) -> str:
    diag = getattr(exc, "diag", None)
    cname = (getattr(diag, "constraint_name", "") or str(exc)).lower()
    if "default_uq" in cname:
        return "another slide pack was set as default concurrently; please retry"
    if slug:
        return f"a slide pack with slug {slug!r} already exists in this scope"
    return "a slide pack with that slug already exists in this scope"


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
        "created_at": row["created_at"].isoformat() if hasattr(row.get("created_at"), "isoformat") else row.get("created_at"),
        "updated_at": row["updated_at"].isoformat() if hasattr(row.get("updated_at"), "isoformat") else row.get("updated_at"),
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


# ---------------------------------------------------------------- Request Models


class FontAssetIn(BaseModel):
    uri: str = Field(min_length=1, max_length=1024)
    filename: str = Field(min_length=1, max_length=140)
    sha256: str = Field(min_length=64, max_length=71)
    size_bytes: int = Field(gt=0, le=MAX_FONT_BYTES)


class SlidePackCreateIn(BaseModel):
    actor: str = Field(min_length=1, max_length=120)
    slug: str = Field(min_length=2, max_length=48)
    scope: ScopeKind = "global"
    division_id: str | None = Field(default=None, max_length=120)
    group_id: str | None = Field(default=None, max_length=120)
    space_id: str | None = Field(default=None, max_length=120)
    name: str = Field(min_length=1, max_length=120)
    description: str = Field(default="", max_length=500)
    when_to_use: str = Field(default="", max_length=500)
    tags: list[str] = Field(default_factory=list, max_length=16)
    is_default: bool = False
    enabled: bool = True
    template_uri: str = Field(min_length=1, max_length=1024)
    template_filename: str = Field(min_length=1, max_length=200)
    template_sha256: str = Field(min_length=64, max_length=71)
    template_size_bytes: int = Field(gt=0, le=MAX_TEMPLATE_BYTES)
    logo_light_uri: str | None = Field(default=None, max_length=1024)
    logo_light_filename: str | None = Field(default=None, max_length=200)
    logo_light_sha256: str | None = Field(default=None, max_length=71)
    logo_dark_uri: str | None = Field(default=None, max_length=1024)
    logo_dark_filename: str | None = Field(default=None, max_length=200)
    logo_dark_sha256: str | None = Field(default=None, max_length=71)
    logo_position: LogoPosKind = "top_right"
    logo_width_in: float | None = Field(default=None, ge=0.4, le=4.0)
    brand_name: str = Field(default="", max_length=80)
    footer_text: str = Field(default="", max_length=140)
    fonts: list[FontAssetIn] = Field(default_factory=list, max_length=MAX_FONTS_PER_PACK)
    catalog: dict[str, Any] = Field(default_factory=dict)


class SlidePackPatchIn(BaseModel):
    actor: str = Field(min_length=1, max_length=120)
    slug: str | None = Field(default=None, min_length=2, max_length=48)
    name: str | None = Field(default=None, min_length=1, max_length=120)
    description: str | None = Field(default=None, max_length=500)
    when_to_use: str | None = Field(default=None, max_length=500)
    tags: list[str] | None = Field(default=None, max_length=16)
    is_default: bool | None = None
    enabled: bool | None = None
    logo_position: LogoPosKind | None = None
    logo_width_in: float | None = Field(default=None, ge=0.4, le=4.0)
    clear_logo_width: bool = False
    brand_name: str | None = Field(default=None, max_length=80)
    footer_text: str | None = Field(default=None, max_length=140)
    template_uri: str | None = Field(default=None, max_length=1024)
    template_filename: str | None = Field(default=None, max_length=200)
    template_sha256: str | None = Field(default=None, max_length=71)
    template_size_bytes: int | None = Field(default=None, gt=0, le=MAX_TEMPLATE_BYTES)
    catalog: dict[str, Any] | None = None
    logo_light_uri: str | None = Field(default=None, max_length=1024)
    logo_light_filename: str | None = Field(default=None, max_length=200)
    logo_light_sha256: str | None = Field(default=None, max_length=71)
    clear_logo_light: bool = False
    logo_dark_uri: str | None = Field(default=None, max_length=1024)
    logo_dark_filename: str | None = Field(default=None, max_length=200)
    logo_dark_sha256: str | None = Field(default=None, max_length=71)
    clear_logo_dark: bool = False
    fonts: list[FontAssetIn] | None = Field(default=None, max_length=MAX_FONTS_PER_PACK)


# ---------------------------------------------------------------- Router


def build_slide_packs_router(db: Database) -> APIRouter:
    router = APIRouter()

    # ------------------------------------------------------------ Pre-upload authorization check (M10)

    @router.get("/v1/slide-packs/authorize")
    def authorize_slide_pack_write(
        actor: str,
        pack_id: str | None = None,
        scope: ScopeKind | None = None,
        division_id: str | None = None,
        group_id: str | None = None,
        space_id: str | None = None,
        _=EdgeOrCoreCaller,
    ) -> dict[str, Any]:
        """Lightweight pre-upload permission check so edge rejects unauthorized uploads before storing or indexing."""
        with db.tx() as conn:
            person = _require_active_human(conn, actor)
            if not is_feature_enabled(conn, "office_deliverables", actor, space_id=space_id):
                raise HTTPException(403, "Office deliverables & brand kits are disabled by feature flag policy.")
            if pack_id:
                rd = _visible_pack_for_viewer(conn, pack_id, actor, person)
                if not _can_manage_scope(
                    conn,
                    actor,
                    rd["scope"],
                    division_id=rd.get("division_id"),
                    group_id=rd.get("group_id"),
                    space_id=rd.get("space_id"),
                ):
                    raise HTTPException(403, "you do not have permission to edit this slide pack")
                return {"allowed": True, "pack_id": pack_id}

            if scope is not None:
                target_space: dict[str, Any] | None = None
                div_id = division_id if scope == "division" else None
                grp_id = group_id if scope == "group" else None
                sp_id = space_id if scope == "space" else None
                if scope == "division":
                    if not div_id:
                        raise HTTPException(400, "division_id is required for division scope")
                    if not conn.execute("select 1 from division where division_id = %s", (div_id,)).fetchone():
                        raise HTTPException(404, "division not found")
                elif scope == "group":
                    if not grp_id:
                        raise HTTPException(400, "group_id is required for group scope")
                    if not conn.execute("select 1 from acg_group where group_id = %s", (grp_id,)).fetchone():
                        raise HTTPException(404, "group not found")
                elif scope == "space":
                    if not sp_id:
                        raise HTTPException(400, "space_id is required for space scope")
                    target_space, _, _ = room_scope(conn, sp_id, actor)
                if not _can_manage_scope(
                    conn,
                    actor,
                    scope,
                    division_id=div_id,
                    group_id=grp_id,
                    space_id=sp_id,
                ):
                    raise HTTPException(403, "you do not have permission to create slide packs in this scope")
                labels = _derive_pack_labels(
                    conn, scope, division_id=div_id, group_id=grp_id, space=target_space
                )
                if labels and not label_set_readable(labels, viewer_permitted(conn, actor)):
                    raise HTTPException(403, "you do not hold label access required for this scope")
                return {"allowed": True}

            # Generic create pre-check (when multipart scope hasn't been parsed yet): must hold slide_packs.manage
            # anywhere OR own an active personal space.
            if permission_scopes(conn, actor, "slide_packs.manage"):
                return {"allowed": True}
            has_personal = conn.execute(
                """
                select 1 from space_member sm
                join space s on s.space_id = sm.space_id
                where sm.principal_id = %s and s.kind = 'personal' and s.archived_at is null
                limit 1
                """,
                (actor,),
            ).fetchone()
            if has_personal:
                return {"allowed": True}
            raise HTTPException(403, "you do not have permission to manage slide packs")

    # ------------------------------------------------------------ Human / Admin CRUD

    @router.get("/v1/slide-packs")
    def list_slide_packs(
        viewer: str,
        scope: str | None = None,
        space_id: str | None = None,
        q: str | None = None,
        _=EdgeOrCoreCaller,
    ) -> dict[str, Any]:
        with db.tx() as conn:
            person = _require_active_human(conn, viewer)
            if not is_feature_enabled(conn, "office_deliverables", viewer, space_id=space_id):
                raise HTTPException(403, "Office deliverables & brand kits are disabled by feature flag policy.")
            v_divs = _viewer_divisions(conn, viewer, person)
            v_groups = set(groups_of(conn, viewer))
            v_space_mems = _viewer_space_memberships(conn, viewer)
            v_spaces = set(v_space_mems.keys())
            manage_scopes = permission_scopes(conn, viewer, "slide_packs.manage")
            can_manage_global = "*" in manage_scopes

            target_space: dict[str, Any] | None = None
            target_allowed_divs: set[str] | None = None
            target_allowed_groups: set[str] | None = None
            target_min_ep: int | None = None
            if space_id:
                target_space, _, _ = room_scope(conn, space_id, viewer)
                if target_space["kind"] == "division":
                    did = target_space.get("division_id")
                    target_allowed_divs = {did} if did else set()
                    d_row = conn.execute("select group_ids from division where division_id = %s", (did,)).fetchone() if did else None
                    div_groups = set(d_row["group_ids"] or []) if d_row else set()
                    mems = conn.execute(
                        "select sm.principal_id from space_member sm join principal p on p.principal_id = sm.principal_id "
                        "where sm.space_id = %s and p.active and not p.is_service",
                        (target_space["space_id"],),
                    ).fetchall()
                    mids = [m["principal_id"] for m in mems] or [viewer]
                    common_g = set.intersection(*(set(groups_of(conn, mid)) for mid in mids)) if mids else set()
                    target_allowed_groups = div_groups & common_g
                elif target_space["kind"] == "private":
                    target_min_ep = _room_file_min_epoch(conn, target_space)
                    mems = conn.execute(
                        "select sm.principal_id from space_member sm join principal p on p.principal_id = sm.principal_id "
                        "where sm.space_id = %s and p.active and not p.is_service",
                        (target_space["space_id"],),
                    ).fetchall()
                    mids = [m["principal_id"] for m in mems] or [viewer]
                    target_allowed_divs = set.intersection(*(_member_divisions(conn, mid) for mid in mids)) if mids else set()
                    target_allowed_groups = set.intersection(*(set(groups_of(conn, mid)) for mid in mids)) if mids else set()

            rows = conn.execute(
                """
                select *
                from slide_pack
                where archived_at is null
                  and (
                    scope = 'global'
                    or (scope = 'division' and division_id = any(%(divs)s::text[]))
                    or (scope = 'group' and (group_id = any(%(groups)s::text[]) or %(manage_global)s))
                    or (scope = 'space' and space_id = any(%(spaces)s::text[]))
                  )
                order by
                  case scope when 'space' then 0 when 'group' then 1 when 'division' then 2 else 3 end,
                  is_default desc,
                  updated_at desc,
                  pack_id asc
                limit 200
                """,
                {
                    "divs": sorted(v_divs),
                    "groups": sorted(v_groups),
                    "manage_global": can_manage_global,
                    "spaces": sorted(v_spaces),
                },
            ).fetchall()

            v_permitted = viewer_permitted(conn, viewer)
            filtered: list[dict[str, Any]] = []
            epoch_restricted_ids: set[str] = set()
            priv_min_ep_cache: dict[str, int] = {}
            if target_space is not None and target_space["kind"] == "private" and target_min_ep is not None:
                priv_min_ep_cache[target_space["space_id"]] = target_min_ep
            needle = (q or "").strip().casefold()
            for r in rows:
                rd = dict(r)
                if rd["scope"] == "space":
                    info = v_space_mems.get(rd["space_id"])
                    if not info:
                        continue
                    sp_kind, joined_ep = info
                    if sp_kind == "private" and int(rd.get("created_epoch") or 0) < joined_ep:
                        continue
                    if sp_kind == "private":
                        sid_k = str(rd["space_id"])
                        if sid_k not in priv_min_ep_cache:
                            sp_row = conn.execute(
                                "select space_id, kind, current_epoch from space where space_id = %s",
                                (sid_k,),
                            ).fetchone()
                            priv_min_ep_cache[sid_k] = _room_file_min_epoch(conn, dict(sp_row)) if sp_row else 0
                        if int(rd.get("created_epoch") or 0) < priv_min_ep_cache[sid_k]:
                            epoch_restricted_ids.add(rd["pack_id"])
                if rd.get("label_ids") and not label_set_readable(rd["label_ids"], v_permitted):
                    continue
                if scope and scope != "all" and rd["scope"] != scope:
                    continue
                if target_space is not None:
                    if rd["scope"] == "space" and rd["space_id"] != target_space["space_id"]:
                        continue
                    if rd["scope"] == "division" and target_allowed_divs is not None and rd["division_id"] not in target_allowed_divs:
                        continue
                    if rd["scope"] == "group" and target_allowed_groups is not None and rd["group_id"] not in target_allowed_groups:
                        continue
                if needle:
                    hay = f"{rd['name']} {rd['slug']} {rd['description']} {rd['when_to_use']} {' '.join(rd['tags'] or [])}".casefold()
                    if needle not in hay:
                        continue
                filtered.append(rd)

            maps = _batch_scope_labels(conn, filtered)
            # M3: Exclude epoch-restricted private-room packs when computing effective default so UI matches task resolution!
            eff_candidates = [p for p in filtered if p["pack_id"] not in epoch_restricted_ids]
            eff_def = _effective_default_pack_id(eff_candidates) if target_space is not None else None
            items = [
                _serialize_pack(
                    conn,
                    rd,
                    maps=maps,
                    viewer=viewer,
                    include_catalog=False,
                    effective_default_id=eff_def,
                    epoch_restricted=(rd["pack_id"] in epoch_restricted_ids),
                )
                for rd in filtered
            ]

            # Manageable target metadata for Admin UI (filtered to scopes whose labels the viewer holds!)
            if can_manage_global:
                raw_divs = conn.execute("select division_id, display_name as name, group_ids from division order by display_name").fetchall()
                raw_grps = conn.execute("select group_id, display_name from acg_group order by display_name").fetchall()
            else:
                managed_divs = sorted(d for d in manage_scopes if d != "*")
                raw_divs = (
                    conn.execute(
                        "select division_id, display_name as name, group_ids from division where division_id = any(%s::text[]) order by display_name",
                        (managed_divs,),
                    ).fetchall()
                    if managed_divs
                    else []
                )
                # M1: Group scope requires firm-wide slide_packs.manage
                raw_grps = []

            divisions: list[dict[str, Any]] = []
            for d in raw_divs:
                gids = sorted({str(g) for g in (d.get("group_ids") or []) if g})
                if not gids or (set(gids) & v_groups):
                    divisions.append({"division_id": d["division_id"], "name": d["name"]})

            groups = [
                {"group_id": g["group_id"], "display_name": g["display_name"]}
                for g in raw_grps
                if g["group_id"] in v_groups
            ]

            return {
                "slide_packs": items,
                "can_manage_global": can_manage_global,
                "manageable_divisions": divisions,
                "manageable_groups": groups,
            }

    @router.get("/v1/slide-packs/{pack_id}")
    def get_slide_pack(pack_id: str, viewer: str, include_uris: bool = False, _=EdgeOrCoreCaller) -> dict[str, Any]:
        with db.tx() as conn:
            person = _require_active_human(conn, viewer)
            if not is_feature_enabled(conn, "office_deliverables", viewer):
                raise HTTPException(403, "Office deliverables & brand kits are disabled by feature flag policy.")
            rd = _visible_pack_for_viewer(conn, pack_id, viewer, person)
            maps = _batch_scope_labels(conn, [rd])
            return _serialize_pack(
                conn,
                rd,
                maps=maps,
                viewer=viewer,
                include_catalog=True,
                include_uris=include_uris,
            )

    @router.post("/v1/slide-packs", status_code=201)
    def create_slide_pack(body: SlidePackCreateIn, _=EdgeOrCoreCaller) -> dict[str, Any]:
        with db.tx() as conn:
            _require_active_human(conn, body.actor)
            if not is_feature_enabled(conn, "office_deliverables", body.actor, space_id=body.space_id if body.scope == "space" else None):
                raise HTTPException(403, "Office deliverables & brand kits are disabled by feature flag policy.")
            slug = _validate_slug(body.slug)
            name = _clean_line(body.name, 120)
            if not name:
                raise HTTPException(400, "name is required")
            tpl_uri = _validate_storage_uri(body.template_uri, "template_uri", required=True)
            tpl_sha = _validate_sha256(body.template_sha256, "template_sha256", required=True)
            tpl_fname = _clean_line(body.template_filename, 200)
            if not tpl_fname.lower().endswith((".pptx", ".potx")):
                raise HTTPException(400, "template_filename must end with .pptx or .potx")

            logo_l_uri = _validate_storage_uri(body.logo_light_uri, "logo_light_uri")
            logo_l_sha = _validate_sha256(body.logo_light_sha256, "logo_light_sha256", required=bool(logo_l_uri))
            logo_d_uri = _validate_storage_uri(body.logo_dark_uri, "logo_dark_uri")
            logo_d_sha = _validate_sha256(body.logo_dark_sha256, "logo_dark_sha256", required=bool(logo_d_uri))
            fonts = _validate_fonts(body.fonts)
            catalog = _validate_catalog(body.catalog)

            target_space: dict[str, Any] | None = None
            div_id = body.division_id if body.scope == "division" else None
            grp_id = body.group_id if body.scope == "group" else None
            sp_id = body.space_id if body.scope == "space" else None
            created_epoch = 0

            if body.scope == "global":
                require_permission(conn, body.actor, "slide_packs.manage")
            elif body.scope == "division":
                if not div_id:
                    raise HTTPException(400, "division_id is required for division scope")
                if not conn.execute("select 1 from division where division_id = %s", (div_id,)).fetchone():
                    raise HTTPException(404, "division not found")
                require_permission(conn, body.actor, "slide_packs.manage", division_id=div_id)
            elif body.scope == "group":
                if not grp_id:
                    raise HTTPException(400, "group_id is required for group scope")
                if not conn.execute("select 1 from acg_group where group_id = %s", (grp_id,)).fetchone():
                    raise HTTPException(404, "group not found")
                require_permission(conn, body.actor, "slide_packs.manage")
            elif body.scope == "space":
                if not sp_id:
                    raise HTTPException(400, "space_id is required for space scope")
                target_space, _, _ = room_scope(conn, sp_id, body.actor)
                if not _can_manage_scope(conn, body.actor, "space", space_id=sp_id):
                    raise HTTPException(403, "you do not have permission to manage slide packs for this space")
                created_epoch = int(target_space.get("current_epoch") or 0)

            labels = _derive_pack_labels(
                conn, body.scope, division_id=div_id, group_id=grp_id, space=target_space
            )
            if labels and not label_set_readable(labels, viewer_permitted(conn, body.actor)):
                raise HTTPException(403, "you do not hold label access required for this scope")

            tags = list(dict.fromkeys(_clean_line(t, 32).lower() for t in body.tags if _clean_line(t, 32)))[:16]
            is_default = bool(body.is_default and body.enabled)

            conn.execute("select set_config('conclave.actor', %s, true)", (body.actor,))
            if is_default:
                _clear_scope_defaults(conn, body.scope, division_id=div_id, group_id=grp_id, space_id=sp_id)

            pack_id = new_id("spk")
            try:
                row = conn.execute(
                    """
                    insert into slide_pack (
                      pack_id, slug, scope, division_id, group_id, space_id, created_epoch,
                      name, description, when_to_use, tags, is_default, enabled, label_ids,
                      template_uri, template_filename, template_sha256, template_size_bytes,
                      logo_light_uri, logo_light_filename, logo_light_sha256,
                      logo_dark_uri, logo_dark_filename, logo_dark_sha256,
                      logo_position, logo_width_in, brand_name, footer_text,
                      fonts, catalog, version, created_by, updated_by
                    ) values (
                      %s, %s, %s, %s, %s, %s, %s,
                      %s, %s, %s, %s, %s, %s, %s,
                      %s, %s, %s, %s,
                      %s, %s, %s,
                      %s, %s, %s,
                      %s, %s, %s, %s,
                      %s::jsonb, %s::jsonb, 1, %s, %s
                    )
                    returning *
                    """,
                    (
                        pack_id,
                        slug,
                        body.scope,
                        div_id,
                        grp_id,
                        sp_id,
                        created_epoch,
                        name,
                        _clean_line(body.description, 500),
                        _clean_line(body.when_to_use, 500),
                        tags,
                        is_default,
                        bool(body.enabled),
                        labels,
                        tpl_uri,
                        tpl_fname,
                        tpl_sha,
                        int(body.template_size_bytes),
                        logo_l_uri,
                        _clean_line(body.logo_light_filename, 200) if logo_l_uri else None,
                        logo_l_sha,
                        logo_d_uri,
                        _clean_line(body.logo_dark_filename, 200) if logo_d_uri else None,
                        logo_d_sha,
                        body.logo_position,
                        body.logo_width_in,
                        _clean_line(body.brand_name, 80),
                        _clean_line(body.footer_text, 140),
                        json.dumps(fonts),
                        json.dumps(catalog),
                        body.actor,
                        body.actor,
                    ),
                ).fetchone()
            except Exception as exc:
                if "unique" in str(exc).lower() or getattr(exc, "sqlstate", "") == "23505":
                    raise HTTPException(409, _unique_conflict_detail(exc, slug=slug)) from exc
                raise

            rd = dict(row)
            maps = _batch_scope_labels(conn, [rd])
            return _serialize_pack(conn, rd, maps=maps, viewer=body.actor, include_catalog=True)

    @router.patch("/v1/slide-packs/{pack_id}")
    def patch_slide_pack(pack_id: str, body: SlidePackPatchIn, _=EdgeOrCoreCaller) -> dict[str, Any]:
        with db.tx() as conn:
            person = _require_active_human(conn, body.actor)
            if not is_feature_enabled(conn, "office_deliverables", body.actor):
                raise HTTPException(403, "Office deliverables & brand kits are disabled by feature flag policy.")
            # H2: Enforce visibility (scope, private-room joined_epoch, labels) BEFORE manage check (404 if invisible!)
            rd = _visible_pack_for_viewer(conn, pack_id, body.actor, person, for_update=True)
            if not _can_manage_scope(
                conn,
                body.actor,
                rd["scope"],
                division_id=rd.get("division_id"),
                group_id=rd.get("group_id"),
                space_id=rd.get("space_id"),
            ):
                raise HTTPException(403, "you do not have permission to edit this slide pack")

            old_uris = set(_pack_all_uris(rd))
            updates: dict[str, Any] = {"updated_by": body.actor}
            bump_version = False

            if body.slug is not None:
                updates["slug"] = _validate_slug(body.slug)
            if body.name is not None:
                nm = _clean_line(body.name, 120)
                if not nm:
                    raise HTTPException(400, "name cannot be empty")
                updates["name"] = nm
            if body.description is not None:
                updates["description"] = _clean_line(body.description, 500)
            if body.when_to_use is not None:
                updates["when_to_use"] = _clean_line(body.when_to_use, 500)
            if body.tags is not None:
                updates["tags"] = list(dict.fromkeys(_clean_line(t, 32).lower() for t in body.tags if _clean_line(t, 32)))[:16]
            if body.logo_position is not None:
                updates["logo_position"] = body.logo_position
            if body.clear_logo_width:
                updates["logo_width_in"] = None
            elif body.logo_width_in is not None:
                updates["logo_width_in"] = body.logo_width_in
            if body.brand_name is not None:
                updates["brand_name"] = _clean_line(body.brand_name, 80)
            if body.footer_text is not None:
                updates["footer_text"] = _clean_line(body.footer_text, 140)

            if body.template_uri is not None:
                tpl_uri = _validate_storage_uri(body.template_uri, "template_uri", required=True)
                tpl_sha = _validate_sha256(body.template_sha256, "template_sha256", required=True)
                tpl_fname = _clean_line(body.template_filename, 200)
                if not tpl_fname.lower().endswith((".pptx", ".potx")):
                    raise HTTPException(400, "template_filename must end with .pptx or .potx")
                if not body.template_size_bytes:
                    raise HTTPException(400, "template_size_bytes is required when replacing template")
                updates["template_uri"] = tpl_uri
                updates["template_filename"] = tpl_fname
                updates["template_sha256"] = tpl_sha
                updates["template_size_bytes"] = int(body.template_size_bytes)
                bump_version = True
            if body.catalog is not None:
                updates["catalog"] = json.dumps(_validate_catalog(body.catalog))

            if body.clear_logo_light:
                updates["logo_light_uri"] = None
                updates["logo_light_filename"] = None
                updates["logo_light_sha256"] = None
                bump_version = True
            elif body.logo_light_uri is not None:
                lu = _validate_storage_uri(body.logo_light_uri, "logo_light_uri", required=True)
                ls = _validate_sha256(body.logo_light_sha256, "logo_light_sha256", required=True)
                updates["logo_light_uri"] = lu
                updates["logo_light_filename"] = _clean_line(body.logo_light_filename, 200) or "logo.png"
                updates["logo_light_sha256"] = ls
                bump_version = True

            if body.clear_logo_dark:
                updates["logo_dark_uri"] = None
                updates["logo_dark_filename"] = None
                updates["logo_dark_sha256"] = None
                bump_version = True
            elif body.logo_dark_uri is not None:
                du = _validate_storage_uri(body.logo_dark_uri, "logo_dark_uri", required=True)
                ds = _validate_sha256(body.logo_dark_sha256, "logo_dark_sha256", required=True)
                updates["logo_dark_uri"] = du
                updates["logo_dark_filename"] = _clean_line(body.logo_dark_filename, 200) or "logo-dark.png"
                updates["logo_dark_sha256"] = ds
                bump_version = True

            if body.fonts is not None:
                updates["fonts"] = json.dumps(_validate_fonts(body.fonts))
                bump_version = True

            new_enabled = bool(rd["enabled"]) if body.enabled is None else bool(body.enabled)
            new_default = bool(rd["is_default"]) if body.is_default is None else bool(body.is_default)
            if not new_enabled:
                new_default = False
            updates["enabled"] = new_enabled
            updates["is_default"] = new_default
            if bump_version:
                updates["version"] = int(rd.get("version") or 1) + 1

            # M3 / Low 3: When a manager replaces the template or explicitly re-confirms an ENABLED default on a
            # private-room pack, advance created_epoch to current_epoch (never advance when disabling the pack!).
            if (
                rd["scope"] == "space"
                and rd.get("space_id")
                and (body.template_uri is not None or (body.is_default is True and new_enabled))
            ):
                sp_row = conn.execute(
                    "select kind, current_epoch from space where space_id = %s",
                    (rd["space_id"],),
                ).fetchone()
                if sp_row and sp_row["kind"] == "private":
                    updates["created_epoch"] = int(sp_row["current_epoch"] or 0)

            conn.execute("select set_config('conclave.actor', %s, true)", (body.actor,))
            if new_default:
                _clear_scope_defaults(
                    conn,
                    rd["scope"],
                    division_id=rd.get("division_id"),
                    group_id=rd.get("group_id"),
                    space_id=rd.get("space_id"),
                    exclude_pack_id=pack_id,
                )

            set_parts = []
            vals: list[Any] = []
            for col, val in updates.items():
                cast = "::jsonb" if col in ("fonts", "catalog") else ""
                set_parts.append(f"{col} = %s{cast}")
                vals.append(val)
            set_parts.append("updated_at = now()")
            vals.append(pack_id)

            try:
                updated = conn.execute(
                    f"update slide_pack set {', '.join(set_parts)} where pack_id = %s returning *",
                    vals,
                ).fetchone()
            except Exception as exc:
                if "unique" in str(exc).lower() or getattr(exc, "sqlstate", "") == "23505":
                    raise HTTPException(409, _unique_conflict_detail(exc, slug=updates.get("slug"))) from exc
                raise

            urd = dict(updated)
            new_uris = set(_pack_all_uris(urd))
            replaced_uris = sorted(old_uris - new_uris)
            maps = _batch_scope_labels(conn, [urd])
            res = _serialize_pack(conn, urd, maps=maps, viewer=body.actor, include_catalog=True)
            if replaced_uris:
                res["replaced_uris"] = replaced_uris
            return res

    @router.delete("/v1/slide-packs/{pack_id}")
    def archive_slide_pack(pack_id: str, actor: str, _=EdgeOrCoreCaller) -> dict[str, Any]:
        with db.tx() as conn:
            person = _require_active_human(conn, actor)
            if not is_feature_enabled(conn, "office_deliverables", actor):
                raise HTTPException(403, "Office deliverables & brand kits are disabled by feature flag policy.")
            # H2: Enforce visibility (scope, private-room joined_epoch, labels) BEFORE manage check (404 if invisible!)
            rd = _visible_pack_for_viewer(conn, pack_id, actor, person, for_update=True)
            if not _can_manage_scope(
                conn,
                actor,
                rd["scope"],
                division_id=rd.get("division_id"),
                group_id=rd.get("group_id"),
                space_id=rd.get("space_id"),
            ):
                raise HTTPException(403, "you do not have permission to archive this slide pack")
            archived_uris = _pack_all_uris(rd)
            conn.execute("select set_config('conclave.actor', %s, true)", (actor,))
            conn.execute(
                """
                update slide_pack
                set archived_at = now(), is_default = false, enabled = false, updated_by = %s, updated_at = now()
                where pack_id = %s
                """,
                (actor, pack_id),
            )
            return {"archived": True, "pack_id": pack_id, "archived_uris": archived_uris}

    # ------------------------------------------------------------ Agent & Sandbox Discovery

    @router.get("/v1/tasks/{task_id}/slide-packs")
    def list_task_slide_packs(
        task_id: str,
        for_prompt: bool = False,
        _=SandboxOrAgentsOrCoreCaller,
    ) -> list[dict[str, Any]]:
        """Compact catalog of visible, permitted corporate slide packs for an active task.

        When `for_prompt=True` (harness system prompt injection), only packs with public/unrestricted labels
        are returned (matching `skills.py`), so labelled metadata never enters the model context unlogged (H3).
        """
        with db.tx() as conn:
            task, space, min_ep, permitted = active_task(conn, task_id)
            if all(
                check_tool_policy_allowed(conn, task, space, tname) is not None
                for tname in ("sandbox.office_create", "sandbox.office_slide_packs", "sandbox.office_slide_pack_inspect")
            ):
                return []
            packs = _visible_packs_for_task(conn, task, space, min_ep=min_ep, permitted=permitted)
            if not packs:
                return []
            # Compute true effective default BEFORE filtering for_prompt so a lower-precedence public pack is
            # never falsely flagged as `is_effective_default: true` when a higher-precedence labelled pack wins (M1).
            eff_def = _effective_default_pack_id(packs)
            if for_prompt:
                anybody = {
                    r["label_id"]
                    for r in conn.execute(
                        "select label_id from label where any_of = '{}' and all_of = '{}' and none_of = '{}'"
                    ).fetchall()
                }
                packs = [p for p in packs if set(p.get("label_ids") or []) <= anybody]
                if not packs:
                    return []
            packs.sort(
                key=lambda p: (
                    0 if p["pack_id"] == eff_def else 1,
                    _SCOPE_RANK.get(str(p.get("scope")), 9),
                    0 if p.get("is_default") else 1,
                    -(p["updated_at"].timestamp() if hasattr(p.get("updated_at"), "timestamp") else 0.0),
                    str(p.get("pack_id") or ""),
                )
            )
            chosen = packs[:MAX_PACKS_IN_CONTEXT]
            maps = _batch_scope_labels(conn, chosen)
            return [
                _serialize_pack_core(p, maps=maps, include_catalog=False, effective_default_id=eff_def)
                for p in chosen
            ]

    @router.get("/v1/tasks/{task_id}/slide-packs/resolve")
    def resolve_task_slide_pack(
        task_id: str,
        ref: str | None = None,
        _=SandboxOrAgentsOrCoreCaller,
    ) -> dict[str, Any]:
        """Resolve a specific slide pack (by `pack_id` or `slug`) or the task's effective default (`ref=None`)."""
        with db.tx() as conn:
            task, space, min_ep, permitted = active_task(conn, task_id)
            # M8: Enforce office deliverables feature/tool policy on /resolve as well as list
            if all(
                check_tool_policy_allowed(conn, task, space, tname) is not None
                for tname in ("sandbox.office_create", "sandbox.office_mutate", "sandbox.office_slide_pack_inspect")
            ):
                raise HTTPException(404, "no matching slide pack available")
            packs = _visible_packs_for_task(conn, task, space, min_ep=min_ep, permitted=permitted)
            if not packs:
                raise HTTPException(404, "no matching slide pack available")
            eff_def = _effective_default_pack_id(packs)
            chosen: dict[str, Any] | None = None
            clean_ref = (ref or "").strip()
            if not clean_ref:
                if eff_def:
                    chosen = next((p for p in packs if p["pack_id"] == eff_def), None)
            else:
                chosen = next((p for p in packs if p["pack_id"] == clean_ref), None)
                if chosen is None:
                    ref_low = clean_ref.lower()
                    chosen = next((p for p in packs if p["slug"].lower() == ref_low), None)
                if chosen is None:
                    ref_low = clean_ref.lower()
                    chosen = next((p for p in packs if p["name"].strip().lower() == ref_low), None)
            if chosen is None:
                raise HTTPException(404, "no matching slide pack available")
            maps = _batch_scope_labels(conn, [chosen])
            return _serialize_pack_core(
                chosen,
                maps=maps,
                include_catalog=True,
                include_uris=True,
                effective_default_id=eff_def,
            )

    return router
