from __future__ import annotations

import json

from conclave_labels import label_set_readable
from conclave_policy import viewer_permitted
from conclave_service import EdgeOrCoreCaller
from fastapi import APIRouter, HTTPException

from session_svc.access.permissions import can, permission_scopes
from session_svc.agents.skills.access import (
    _can_manage_skill,
    _can_read_skill,
    _require_active,
    _skill_allowed_in_space,
    _viewer_divisions,
    may_read_draft,
)
from session_svc.agents.skills.definitions import (
    _clean_tags,
    _render_instructions,
    _validate_params,
    make_skill,
)
from session_svc.agents.skills.schemas import SkillCreateIn, SkillPatchIn, SkillRenderIn, SkillResolveIn
from session_svc.agents.skills.text_cleaning import _CONTROL_RE, _clean_single_line
from session_svc.governance.content_guard.checking import (
    check_text_dlp_global,
    classify_text_to_label_ids,
    match_group_dlp_patterns,
)
from session_svc.governance.content_guard.normalizing import extract_text_values
from session_svc.spaces.membership.acting_for import made_for_whom


def add_managing_routes(router: APIRouter, db) -> None:
    @router.get("/v1/skills")
    def list_skills(
        viewer: str,
        space_id: str | None = None,
        include_disabled: bool = False,
        _=EdgeOrCoreCaller,
    ) -> list[dict]:
        with db.tx() as conn:
            person = _require_active(conn, viewer)
            viewer_divs = _viewer_divisions(conn, viewer, person)
            is_plat = can(conn, viewer, "skills.manage")
            div_admin_scopes = permission_scopes(conn, viewer, "skills.manage")

            if space_id:
                from session_svc.access.viewer_access.rooms import room_scope

                sp, _min_ep, _mine = room_scope(conn, space_id, viewer)
                div_id = sp.get("division_id") if sp["kind"] == "division" else None
                enabled_clause = "" if include_disabled else "and enabled = true"
                rows = conn.execute(
                    f"""
                    select * from skill
                    where (
                      scope = 'global'
                      or (scope = 'division' and %s::text is not null and division_id = %s::text)
                      or (scope = 'personal' and %s::text = 'personal' and owner_id = %s::text)
                    )
                    {enabled_clause}
                    order by
                      case scope when 'personal' then 0 when 'division' then 1 else 2 end,
                      name asc
                    """,
                    (div_id, div_id, sp["kind"], viewer),
                ).fetchall()
            else:
                enabled_clause = "" if include_disabled else "and enabled = true"
                div_list = sorted(viewer_divs)
                rows = conn.execute(
                    f"""
                    select * from skill
                    where (
                      scope = 'global'
                      or (scope = 'personal' and owner_id = %s::text)
                      or (scope = 'division' and division_id = any(%s::text[]))
                    )
                    {enabled_clause}
                    order by
                      case scope when 'personal' then 0 when 'division' then 1 else 2 end,
                      name asc
                    """,
                    (viewer, div_list),
                ).fetchall()

            rows = [r for r in rows if may_read_draft(conn, r, viewer)]
            by_agent = made_for_whom(conn, "skill", [r["skill_id"] for r in rows])
            out: list[dict] = []
            for r in rows:
                item = {**r, "agent_made_for": by_agent.get(r["skill_id"])}
                item["can_manage"] = _can_manage_skill(
                    conn,
                    r,
                    viewer,
                    is_platform_admin=is_plat,
                    div_admin_scopes=div_admin_scopes,
                    viewer_divs=viewer_divs,
                )
                out.append(item)
            return out

    @router.post("/v1/spaces/{space_id}/skills/resolve")
    def resolve_space_skill(space_id: str, body: SkillResolveIn, _=EdgeOrCoreCaller) -> dict:
        """Canonical slug resolution for a room (matches agent task priority: personal > division > global)."""
        slug = body.slug.strip().lower().lstrip("/")
        if not slug:
            raise HTTPException(400, "slug is required")
        with db.tx() as conn:
            from session_svc.access.viewer_access.rooms import room_scope

            sp, _min_ep, _mine = room_scope(conn, space_id, body.viewer)
            div_id = sp.get("division_id") if sp["kind"] == "division" else None
            row = conn.execute(
                """
                select * from skill
                where enabled = true and slug = %s
                  and (
                    scope = 'global'
                    or (scope = 'division' and %s::text is not null and division_id = %s::text)
                    or (scope = 'personal' and %s::text = 'personal' and owner_id = %s::text)
                  )
                order by case scope when 'personal' then 0 when 'division' then 1 else 2 end
                limit 1
                """,
                (slug, div_id, div_id, sp["kind"], body.viewer),
            ).fetchone()
            if not row or not may_read_draft(conn, row, body.viewer):
                raise HTTPException(404, f"unknown skill '/{slug}' in this room")
            return dict(row)

    @router.post("/v1/skills", status_code=201)
    def create_skill(body: SkillCreateIn, _=EdgeOrCoreCaller) -> dict:
        with db.tx() as conn:
            return make_skill(conn, body)

    @router.patch("/v1/skills/{skill_id}")
    def update_skill(skill_id: str, body: SkillPatchIn, _=EdgeOrCoreCaller) -> dict:
        with db.tx() as conn:
            person = _require_active(conn, body.actor)
            vdivs = _viewer_divisions(conn, body.actor, person)
            sk = conn.execute("select * from skill where skill_id = %s", (skill_id,)).fetchone()
            if not sk or not _can_read_skill(conn, sk, body.actor, vdivs):
                raise HTTPException(404, "unknown skill")
            if not _can_manage_skill(conn, sk, body.actor, viewer_divs=vdivs):
                raise HTTPException(403, "not authorized to modify this skill")
            from session_svc.features.evaluation import is_feature_enabled

            if not is_feature_enabled(conn, "skills", body.actor):
                raise HTTPException(403, "Slash-command skills are disabled by feature flag policy.")
            if body.name is not None:
                name = _clean_single_line(body.name, 120)
                if not name:
                    raise HTTPException(400, "skill name cannot be blank")
            else:
                name = sk["name"]
            desc = (
                _clean_single_line(body.description, 400)
                if body.description is not None
                else sk["description"]
            )
            if body.instructions is not None:
                instr = _CONTROL_RE.sub("", body.instructions).strip()
                if not instr:
                    raise HTTPException(400, "skill instructions cannot be blank")
            else:
                instr = sk["instructions"]
            params_obj = (
                _validate_params(body.parameters) if body.parameters is not None else (sk["parameters"] or [])
            )
            params = json.dumps(params_obj)
            role = body.preferred_role if body.preferred_role is not None else sk["preferred_role"]
            kind = body.kind if body.kind is not None else sk["kind"]
            tags = _clean_tags(body.tags) if body.tags is not None else list(sk["tags"] or [])
            enabled = body.enabled if body.enabled is not None else bool(sk["enabled"])
            skill_texts = [name, desc, instr, *tags, *extract_text_values(params_obj)]
            extra_lids: list[int] = []
            if sk["scope"] == "global":
                check_text_dlp_global(conn, texts=skill_texts, actor=body.actor)
            elif sk["scope"] == "division":
                div = conn.execute(
                    "select group_ids from division where division_id = %s", (sk["division_id"],)
                ).fetchone()
                div_groups = set((div or {}).get("group_ids") or [])
                dlp_lids = classify_text_to_label_ids(conn, skill_texts)
                if dlp_lids:
                    if not label_set_readable(dlp_lids, viewer_permitted(conn, body.actor)):
                        raise HTTPException(403, "This content is restricted and cannot be saved here.")
                    matched = match_group_dlp_patterns(conn, skill_texts)
                    if not (len(div_groups) == 1 and matched <= div_groups):
                        raise HTTPException(
                            403, "This content is restricted and cannot be saved in this division."
                        )
                    extra_lids = dlp_lids
            else:
                dlp_lids = classify_text_to_label_ids(conn, skill_texts)
                if dlp_lids:
                    if not label_set_readable(dlp_lids, viewer_permitted(conn, body.actor)):
                        raise HTTPException(403, "This content is restricted and cannot be saved here.")
                    extra_lids = dlp_lids
            conn.execute("select set_config('conclave.actor', %s, true)", (body.actor,))
            row = conn.execute(
                """
                update skill
                set name = %s, description = %s, instructions = %s, parameters = %s,
                    preferred_role = %s, kind = %s, tags = %s, enabled = %s, updated_by = %s, updated_at = now(),
                    label_ids = (select coalesce(array_agg(distinct x order by x), '{}'::int[])
                                 from unnest(skill.label_ids || %s::int[]) as x)
                where skill_id = %s
                returning *
                """,
                (name, desc, instr, params, role, kind, tags, enabled, body.actor, extra_lids, skill_id),
            ).fetchone()
            out = dict(row)
            out["can_manage"] = True
            return out

    @router.delete("/v1/skills/{skill_id}")
    def delete_skill(skill_id: str, actor: str, _=EdgeOrCoreCaller) -> dict:
        with db.tx() as conn:
            person = _require_active(conn, actor)
            vdivs = _viewer_divisions(conn, actor, person)
            sk = conn.execute("select * from skill where skill_id = %s", (skill_id,)).fetchone()
            if not sk or not _can_read_skill(conn, sk, actor, vdivs):
                raise HTTPException(404, "unknown skill")
            if not _can_manage_skill(conn, sk, actor, viewer_divs=vdivs):
                raise HTTPException(403, "not authorized to delete this skill")
            from session_svc.features.evaluation import is_feature_enabled

            if not is_feature_enabled(conn, "skills", actor):
                raise HTTPException(403, "Slash-command skills are disabled by feature flag policy.")
            conn.execute("select set_config('conclave.actor', %s, true)", (actor,))
            conn.execute("delete from skill where skill_id = %s", (skill_id,))
            return {"deleted": True, "skill_id": skill_id}

    @router.post("/v1/skills/{skill_id}/render")
    def render_skill(skill_id: str, body: SkillRenderIn, _=EdgeOrCoreCaller) -> dict:
        with db.tx() as conn:
            person = _require_active(conn, body.viewer)
            from session_svc.features.evaluation import is_feature_enabled

            if not is_feature_enabled(conn, "skills", body.viewer, space_id=body.space_id):
                raise HTTPException(403, "Slash-command skills are disabled by feature flag policy.")
            vdivs = _viewer_divisions(conn, body.viewer, person)
            sk = conn.execute("select * from skill where skill_id = %s", (skill_id,)).fetchone()
            if not sk or not sk.get("enabled") or not _can_read_skill(conn, sk, body.viewer, vdivs):
                raise HTTPException(404, "unknown skill")
            if body.space_id:
                from session_svc.access.viewer_access.rooms import room_scope

                sp, _min_ep, _mine = room_scope(conn, body.space_id, body.viewer)
                if not _skill_allowed_in_space(sk, sp, body.viewer):
                    raise HTTPException(
                        403,
                        f"{sk['scope']} skill '/{sk['slug']}' cannot be run in this space",
                    )
            rendered = _render_instructions(sk, body.values, body.extra_note)
            return {
                "skill_id": sk["skill_id"],
                "slug": sk["slug"],
                "scope": sk["scope"],
                "name": sk["name"],
                "kind": sk["kind"],
                "preferred_role": sk["preferred_role"],
                "rendered_prompt": rendered,
                "label_ids": sk["label_ids"],
            }
