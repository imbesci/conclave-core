from __future__ import annotations

import json
from typing import Any

from conclave_db import Database
from conclave_labels import label_set_readable
from conclave_policy import viewer_permitted
from conclave_service import EdgeOrCoreCaller, new_id
from fastapi import APIRouter, HTTPException

from session_svc.access.permissions import require_permission
from session_svc.access.viewer_access.rooms import room_scope
from session_svc.documents.slide_packs.access import (
    _can_manage_scope,
    _require_active_human,
    _visible_pack_for_viewer,
)
from session_svc.documents.slide_packs.schemas import SlidePackCreateIn, SlidePackPatchIn
from session_svc.documents.slide_packs.serializing import (
    _batch_scope_labels,
    _derive_pack_labels,
    _pack_all_uris,
    _serialize_pack,
)
from session_svc.documents.slide_packs.task_packs import _clear_scope_defaults, _unique_conflict_detail
from session_svc.documents.slide_packs.validation import (
    _clean_line,
    _validate_catalog,
    _validate_fonts,
    _validate_sha256,
    _validate_slug,
    _validate_storage_uri,
)
from session_svc.features.evaluation import is_feature_enabled


def add_editing_routes(router: APIRouter, db: Database) -> None:
    @router.post("/v1/slide-packs", status_code=201)
    def create_slide_pack(body: SlidePackCreateIn, _=EdgeOrCoreCaller) -> dict[str, Any]:
        with db.tx() as conn:
            _require_active_human(conn, body.actor)
            if not is_feature_enabled(
                conn,
                "office_deliverables",
                body.actor,
                space_id=body.space_id if body.scope == "space" else None,
            ):
                raise HTTPException(
                    403, "Office deliverables & brand kits are disabled by feature flag policy."
                )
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
            logo_l_sha = _validate_sha256(
                body.logo_light_sha256, "logo_light_sha256", required=bool(logo_l_uri)
            )
            logo_d_uri = _validate_storage_uri(body.logo_dark_uri, "logo_dark_uri")
            logo_d_sha = _validate_sha256(
                body.logo_dark_sha256, "logo_dark_sha256", required=bool(logo_d_uri)
            )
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
                    raise HTTPException(
                        403, "you do not have permission to manage slide packs for this space"
                    )
                created_epoch = int(target_space.get("current_epoch") or 0)

            labels = _derive_pack_labels(
                conn, body.scope, division_id=div_id, group_id=grp_id, space=target_space
            )
            if labels and not label_set_readable(labels, viewer_permitted(conn, body.actor)):
                raise HTTPException(403, "you do not hold label access required for this scope")

            tags = list(dict.fromkeys(_clean_line(t, 32).lower() for t in body.tags if _clean_line(t, 32)))[
                :16
            ]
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
                raise HTTPException(
                    403, "Office deliverables & brand kits are disabled by feature flag policy."
                )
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
                updates["tags"] = list(
                    dict.fromkeys(_clean_line(t, 32).lower() for t in body.tags if _clean_line(t, 32))
                )[:16]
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
                raise HTTPException(
                    403, "Office deliverables & brand kits are disabled by feature flag policy."
                )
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
