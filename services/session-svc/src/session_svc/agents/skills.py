"""Reusable Prompt Templates & Agent Skills (SKILL.md procedures) with tiered zero-god-mode governance.

Visibility & write rules:
* `global` skills: visible to every active human and agent task; created/edited/deleted ONLY by `platform_admin`.
* `division` skills: visible to active users who hold barrier-valid access to that division and to tasks running
  in a space of that division; created by any active member of that division (overriding an existing global slug
  requires `division_admin` for that division or `platform_admin`); edited/deleted by creator, `division_admin`
  for that division, or `platform_admin`.
* `personal` skills: strictly private to `owner_id` (zero-god-mode: no admin can read, list, edit, or delete
  another user's personal skills!). Exposed to agent tasks and space runs ONLY in the owner's `personal` space.
"""

from __future__ import annotations

import json
import math
import re
from typing import Any, Literal

from conclave_labels import label_set_readable
from conclave_policy import authorize_join, groups_of, meets_admission, viewer_permitted
from conclave_service import EdgeOrCoreCaller, new_id, require_caller_roles
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from session_svc.access.permissions import can, permission_scopes, require_permission
from session_svc.config.common import barrier_conflicts
from session_svc.config.config_api import check_tool_policy_allowed
from session_svc.files.room_files import active_task, log_reads
from session_svc.governance.compliance import expire_wall_crossings, has_active_wall_crossing
from session_svc.governance.content_guard import (
    check_text_dlp_global,
    classify_text_to_label_ids,
    extract_text_values,
    match_group_dlp_patterns,
)
from session_svc.spaces.membership import act_as, made_for_whom

AgentsOrCoreCaller = require_caller_roles(
    "agents:conclave-agents-worker", "agents:conclave-agents-api", "core:conclave-core"
)

_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9-]{1,47}$")
_PARAM_NAME_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9_]{0,31}$")
_PLACEHOLDER_RE = re.compile(r"\{\{\s*([a-zA-Z][a-zA-Z0-9_]{0,31})\s*\}\}")
_CONTROL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_WS_RUN_RE = re.compile(r"[\r\n\t]+")

MAX_PARAM_VALUES = 20
MAX_PARAM_VALUE_CHARS = 500
MAX_RENDERED_PROMPT_CHARS = 16_000


def _clean_single_line(val: str, max_len: int) -> str:
    """Collapse newlines/tabs and strip control chars so skill metadata cannot inject prompt paragraphs."""
    cleaned = _CONTROL_RE.sub("", val)
    cleaned = _WS_RUN_RE.sub(" ", cleaned)
    cleaned = re.sub(r" {2,}", " ", cleaned).strip()
    return cleaned[:max_len]


def _require_active(conn, principal_id: str) -> dict:
    from session_svc.access.viewer_access import require_active_principal

    try:
        p = require_active_principal(conn, principal_id)
    except HTTPException as exc:
        if exc.status_code == 404:
            raise HTTPException(403, "account is inactive or unauthorized") from exc
        raise
    if p.get("is_service"):
        raise HTTPException(403, "account is inactive or unauthorized")
    return p


def _viewer_divisions(conn, viewer: str, person: dict | None = None) -> set[str]:
    """Divisions a viewer holds barrier-valid access to (membership, barrier-checked admission, or admin role)."""
    expire_wall_crossings(conn, principal_id=viewer)
    if person is None:
        person = conn.execute("select * from principal where principal_id = %s", (viewer,)).fetchone()
    if not person or not person.get("active", True):
        return set()
    managed = permission_scopes(conn, viewer, "skills.manage")
    if "*" in managed:
        rows = conn.execute("select division_id from division").fetchall()
        return {r["division_id"] for r in rows}
    divs: set[str] = set(managed)
    for r in conn.execute(
        """
        select distinct s.division_id
        from space_member sm
        join space s on s.space_id = sm.space_id
        where sm.principal_id = %s and s.division_id is not null
        """,
        (viewer,),
    ).fetchall():
        divs.add(r["division_id"])
    g = groups_of(conn, viewer)
    for sp in conn.execute(
        "select * from space where kind = 'division' and division_id is not null"
    ).fetchall():
        if sp["division_id"] in divs:
            continue
        qualifies = meets_admission(g, sp["admission"] or [])
        if not qualifies:
            continue
        from conclave_policy import barriers_of, space_member_barriers

        barriers = space_member_barriers(conn, sp["space_id"])
        crossed = has_active_wall_crossing(conn, viewer, sp["space_id"])
        person_b = {**dict(person), "barriers": barriers_of(conn, viewer)}
        if authorize_join(
            person_b,
            sp,
            barriers,
            qualifies,
            has_wall_crossing=crossed,
            conflict_pairs=barrier_conflicts(conn),
        ).allowed:
            divs.add(sp["division_id"])
    return divs


def may_read_draft(conn, item: dict, viewer: str) -> bool:
    """Whether somebody may still read what an agent wrote this skill or workflow from. Always so for what a person wrote."""
    labels = item.get("label_ids")
    return not labels or label_set_readable(labels, viewer_permitted(conn, viewer))


def log_skill(conn, task: dict, sk: dict) -> None:
    """Note that a run works from this skill, and so has read what it was written from."""
    ev = {
        "kind": "skill",
        "skill_id": sk["skill_id"],
        "slug": sk["slug"],
        "scope": sk["scope"],
        "title": sk["name"],
    }
    log_reads(conn, task, "skills", [(sk["skill_id"], sk["label_ids"], ev)])


def _can_read_skill(conn, sk: dict, viewer: str, viewer_divs: set[str] | None = None) -> bool:
    scope = sk["scope"]
    if scope == "global":
        return True
    if scope == "personal":
        return sk["owner_id"] == viewer and may_read_draft(conn, sk, viewer)
    if scope == "division":
        divs = viewer_divs if viewer_divs is not None else _viewer_divisions(conn, viewer)
        return sk["division_id"] in divs
    return False


def _can_manage_skill(
    conn,
    sk: dict,
    actor: str,
    *,
    is_platform_admin: bool | None = None,
    div_admin_scopes: set[str] | None = None,
    viewer_divs: set[str] | None = None,
) -> bool:
    scope = sk["scope"]
    is_plat = can(conn, actor, "skills.manage") if is_platform_admin is None else is_platform_admin
    if scope == "global":
        return is_plat
    if scope == "personal":
        return sk["owner_id"] == actor
    if scope == "division":
        div_id = sk["division_id"]
        if is_plat:
            return True
        if div_admin_scopes is not None:
            if "*" in div_admin_scopes or (div_id and div_id in div_admin_scopes):
                return True
        elif can(conn, actor, "skills.manage", div_id):
            return True
        divs = viewer_divs if viewer_divs is not None else _viewer_divisions(conn, actor)
        return sk["created_by"] == actor and div_id in divs
    return False


def _skill_allowed_in_space(sk: dict, space: dict, actor: str) -> bool:
    """Apply the exact same space visibility rule as agent tasks."""
    scope = sk["scope"]
    if scope == "global":
        return True
    if scope == "division":
        return (
            space["kind"] == "division"
            and bool(space.get("division_id"))
            and sk["division_id"] == space["division_id"]
        )
    if scope == "personal":
        return space["kind"] == "personal" and sk["owner_id"] == actor
    return False


class SkillParamDef(BaseModel):
    name: str = Field(min_length=1, max_length=32)
    label: str = Field(min_length=1, max_length=80)
    type: Literal["text", "number", "select"] = "text"
    required: bool = False
    placeholder: str = Field(default="", max_length=120)
    default: str = Field(default="", max_length=240)
    options: list[str] = Field(default_factory=list, max_length=20)


class SkillCreateIn(BaseModel):
    actor: str = Field(min_length=1, max_length=120)
    slug: str = Field(min_length=2, max_length=48)
    scope: Literal["global", "division", "personal"] = "personal"
    division_id: str | None = Field(default=None, max_length=80)
    kind: Literal["skill", "template"] = "skill"
    name: str = Field(min_length=1, max_length=120)
    description: str = Field(default="", max_length=400)
    instructions: str = Field(min_length=1, max_length=16_000)
    parameters: list[SkillParamDef] = Field(default_factory=list, max_length=12)
    preferred_role: Literal["lead", "analyst", "researcher", "reviewer"] = "lead"
    tags: list[str] = Field(default_factory=list, max_length=12)
    enabled: bool = True


class SkillPatchIn(BaseModel):
    actor: str = Field(min_length=1, max_length=120)
    name: str | None = Field(default=None, min_length=1, max_length=120)
    description: str | None = Field(default=None, max_length=400)
    instructions: str | None = Field(default=None, min_length=1, max_length=16_000)
    parameters: list[SkillParamDef] | None = Field(default=None, max_length=12)
    preferred_role: Literal["lead", "analyst", "researcher", "reviewer"] | None = None
    kind: Literal["skill", "template"] | None = None
    tags: list[str] | None = Field(default=None, max_length=12)
    enabled: bool | None = None


class SkillRenderIn(BaseModel):
    viewer: str = Field(min_length=1, max_length=120)
    space_id: str | None = Field(default=None, max_length=120)
    values: dict[str, str] = Field(default_factory=dict)
    extra_note: str = Field(default="", max_length=4000)


class SkillResolveIn(BaseModel):
    viewer: str = Field(min_length=1, max_length=120)
    slug: str = Field(min_length=1, max_length=64)


class TaskSkillLoadIn(BaseModel):
    slug: str | None = Field(default=None, max_length=48)
    skill_id: str | None = Field(default=None, max_length=120)


def _validate_params(params: list[SkillParamDef]) -> list[dict[str, Any]]:
    seen: set[str] = set()
    out: list[dict[str, Any]] = []
    for p in params:
        if not _PARAM_NAME_RE.match(p.name):
            raise HTTPException(400, f"invalid parameter name '{p.name}'")
        if p.name in seen:
            raise HTTPException(400, f"duplicate parameter name '{p.name}'")
        seen.add(p.name)
        d = p.model_dump()
        d["label"] = _clean_single_line(d["label"], 80) or p.name
        d["placeholder"] = _clean_single_line(d.get("placeholder") or "", 120)
        d["default"] = _clean_single_line(d.get("default") or "", 240)
        d["options"] = [_clean_single_line(opt, 80) for opt in (d.get("options") or []) if opt.strip()][:20]
        out.append(d)
    return out


def _clean_tags(tags: list[str]) -> list[str]:
    out: list[str] = []
    for t in tags:
        c = re.sub(r"[^a-z0-9_-]+", "", t.strip().lower())[:24]
        if c and c not in out:
            out.append(c)
    return out[:12]


def _render_instructions(sk: dict, values: dict[str, str], extra_note: str = "") -> str:
    if len(values) > MAX_PARAM_VALUES:
        raise HTTPException(400, f"at most {MAX_PARAM_VALUES} parameter values are allowed")
    for k, v in values.items():
        if len(str(v)) > MAX_PARAM_VALUE_CHARS:
            raise HTTPException(
                400, f"parameter '{k}' exceeds maximum length of {MAX_PARAM_VALUE_CHARS} characters"
            )

    params = sk.get("parameters") or []
    resolved: dict[str, str] = {}
    for p in params:
        pname = p.get("name", "")
        raw_val = values.get(pname)
        val = (raw_val if raw_val is not None else str(p.get("default") or "")).strip()
        val = _CONTROL_RE.sub("", val)
        if len(val) > MAX_PARAM_VALUE_CHARS:
            raise HTTPException(
                400, f"parameter '{pname}' exceeds maximum length of {MAX_PARAM_VALUE_CHARS} characters"
            )
        if p.get("required") and not val:
            raise HTTPException(400, f"missing required parameter '{p.get('label') or pname}'")
        if val:
            ptype = p.get("type") or "text"
            if ptype == "number":
                try:
                    num = float(val.replace(",", ""))
                except ValueError as exc:
                    raise HTTPException(
                        400, f"parameter '{p.get('label') or pname}' must be a valid number"
                    ) from exc
                if not math.isfinite(num):
                    raise HTTPException(400, f"parameter '{p.get('label') or pname}' must be a finite number")
            elif ptype == "select":
                opts = [str(o) for o in (p.get("options") or []) if str(o).strip()]
                if opts and val not in opts:
                    raise HTTPException(
                        400, f"parameter '{p.get('label') or pname}' must be one of: {', '.join(opts)}"
                    )
        resolved[pname] = val

    def _sub(match: re.Match[str]) -> str:
        key = match.group(1)
        if key in resolved:
            return resolved[key]
        raw = values.get(key)
        return _CONTROL_RE.sub("", str(raw).strip())[:MAX_PARAM_VALUE_CHARS] if raw is not None else ""

    rendered = _PLACEHOLDER_RE.sub(_sub, sk["instructions"]).strip()
    note = _CONTROL_RE.sub("", extra_note.strip())[:4000]
    if note:
        rendered = f"{rendered}\n\nAdditional context: {note}"
    if len(rendered) > MAX_RENDERED_PROMPT_CHARS:
        raise HTTPException(
            400, f"rendered prompt exceeds maximum length of {MAX_RENDERED_PROMPT_CHARS} characters"
        )
    return rendered


def make_skill(conn, body: SkillCreateIn, *, label_ids: list[int] | None = None) -> dict:
    """Save a new skill, where ``body.actor`` may. ``label_ids`` are those of what it was written from."""
    slug = body.slug.strip().lower()
    if not _SLUG_RE.match(slug):
        raise HTTPException(400, "slug must be 2-48 lowercase alphanumeric characters or hyphens")
    clean_name = _clean_single_line(body.name, 120)
    if not clean_name:
        raise HTTPException(400, "skill name cannot be blank")
    clean_desc = _clean_single_line(body.description, 400)
    clean_instr = _CONTROL_RE.sub("", body.instructions).strip()
    if not clean_instr:
        raise HTTPException(400, "skill instructions cannot be blank")
    params_json = _validate_params(body.parameters)
    tags = _clean_tags(body.tags)
    person = _require_active(conn, body.actor)
    owner_id: str | None = None
    div_id: str | None = None
    skill_texts = [clean_name, clean_desc, clean_instr, *tags, *extract_text_values(params_json)]
    skill_lids = list(label_ids or [])
    if body.scope == "global":
        require_permission(conn, body.actor, "skills.manage")
        check_text_dlp_global(conn, texts=skill_texts, actor=body.actor)
    elif body.scope == "division":
        if not body.division_id:
            raise HTTPException(400, "division_id is required for division skills")
        div = conn.execute(
            "select division_id, group_ids from division where division_id = %s", (body.division_id,)
        ).fetchone()
        if not div:
            raise HTTPException(404, "unknown division")
        if body.division_id not in _viewer_divisions(conn, body.actor, person):
            raise HTTPException(403, "not authorized to create skills in this division")
        global_exists = conn.execute(
            "select 1 from skill where scope = 'global' and slug = %s", (slug,)
        ).fetchone()
        if global_exists and not can(conn, body.actor, "skills.manage", body.division_id):
            raise HTTPException(
                403,
                f"slug '/{slug}' is reserved by a global skill; division_admin or platform_admin approval is required to override it",
            )
        div_groups = set(div.get("group_ids") or [])
        dlp_lids = classify_text_to_label_ids(conn, skill_texts)
        if dlp_lids:
            if not label_set_readable(dlp_lids, viewer_permitted(conn, body.actor)):
                raise HTTPException(403, "This content is restricted and cannot be saved here.")
            matched = match_group_dlp_patterns(conn, skill_texts)
            if not (len(div_groups) == 1 and matched <= div_groups):
                raise HTTPException(403, "This content is restricted and cannot be saved in this division.")
            skill_lids = sorted(set(skill_lids) | set(dlp_lids))
        div_id = body.division_id
    else:
        owner_id = body.actor
        dlp_lids = classify_text_to_label_ids(conn, skill_texts)
        if dlp_lids:
            if not label_set_readable(dlp_lids, viewer_permitted(conn, body.actor)):
                raise HTTPException(403, "This content is restricted and cannot be saved here.")
            skill_lids = sorted(set(skill_lids) | set(dlp_lids))

    act_as(conn, body.actor)
    try:
        row = conn.execute(
            """
            insert into skill
              (skill_id, slug, scope, division_id, owner_id, kind, name, description,
               instructions, parameters, preferred_role, tags, enabled, created_by, updated_by, label_ids)
            values (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
            returning *
            """,
            (
                new_id("skl"),
                slug,
                body.scope,
                div_id,
                owner_id,
                body.kind,
                clean_name,
                clean_desc,
                clean_instr,
                json.dumps(params_json),
                body.preferred_role,
                tags,
                body.enabled,
                body.actor,
                body.actor,
                skill_lids,
            ),
        ).fetchone()
    except Exception as exc:
        if "unique" in str(exc).lower() or "duplicate" in str(exc).lower():
            raise HTTPException(409, f"a skill with slug '/{slug}' already exists in this scope") from exc
        raise
    return {**row, "can_manage": True}


def free_slug(conn, name: str, owner: str) -> str:
    """A slug for a personal skill that neither another of ``owner``'s nor a company-wide one has, which it would replace."""
    base = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")[:42].strip("-")
    base = base if len(base) >= 2 else f"skill-{base}".strip("-")
    taken = {
        r["slug"]
        for r in conn.execute(
            "select slug from skill where (scope = 'global' or owner_id = %s) and starts_with(slug, %s)",
            (owner, base),
        ).fetchall()
    }
    return next(s for s in (base, *(f"{base}-{n}" for n in range(2, len(taken) + 3))) if s not in taken)


def build_skills_router(db, _space_fn) -> APIRouter:
    router = APIRouter()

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
                from session_svc.access.viewer_access import room_scope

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
            from session_svc.access.viewer_access import room_scope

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
            from session_svc.features.features import is_feature_enabled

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
            from session_svc.features.features import is_feature_enabled

            if not is_feature_enabled(conn, "skills", actor):
                raise HTTPException(403, "Slash-command skills are disabled by feature flag policy.")
            conn.execute("select set_config('conclave.actor', %s, true)", (actor,))
            conn.execute("delete from skill where skill_id = %s", (skill_id,))
            return {"deleted": True, "skill_id": skill_id}

    @router.post("/v1/skills/{skill_id}/render")
    def render_skill(skill_id: str, body: SkillRenderIn, _=EdgeOrCoreCaller) -> dict:
        with db.tx() as conn:
            person = _require_active(conn, body.viewer)
            from session_svc.features.features import is_feature_enabled

            if not is_feature_enabled(conn, "skills", body.viewer, space_id=body.space_id):
                raise HTTPException(403, "Slash-command skills are disabled by feature flag policy.")
            vdivs = _viewer_divisions(conn, body.viewer, person)
            sk = conn.execute("select * from skill where skill_id = %s", (skill_id,)).fetchone()
            if not sk or not sk.get("enabled") or not _can_read_skill(conn, sk, body.viewer, vdivs):
                raise HTTPException(404, "unknown skill")
            if body.space_id:
                from session_svc.access.viewer_access import room_scope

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

    def _task_visible_skills(
        conn, task: dict, space: dict, permitted: set[int], *, scope_filter: str = "all"
    ) -> list[dict]:
        """Skills visible to an agent task: global + space's division (if division space) + personal (ONLY in personal space)."""
        div_id = space.get("division_id") if space["kind"] == "division" else None
        rows = conn.execute(
            """
            select * from skill
            where enabled = true
              and (%s = 'all' or scope = %s)
              and (
                scope = 'global'
                or (scope = 'division' and %s::text is not null and division_id = %s::text)
                or (scope = 'personal' and %s::text = 'personal' and owner_id = %s::text)
              )
            order by
              case scope when 'personal' then 0 when 'division' then 1 else 2 end,
              name asc
            """,
            (scope_filter, scope_filter, div_id, div_id, space["kind"], task["requested_by"]),
        ).fetchall()
        seen: set[str] = set()
        out: list[dict] = []
        for r in rows:
            if r["slug"] not in seen and label_set_readable(r["label_ids"], permitted):
                seen.add(r["slug"])
                out.append(r)
        return out

    @router.get("/v1/tasks/{task_id}/skills")
    def list_task_skills(task_id: str, _=AgentsOrCoreCaller) -> list[dict]:
        with db.tx() as conn:
            task, space, _min_ep, permitted = active_task(conn, task_id)
            if (
                check_tool_policy_allowed(conn, task, space, "skills.load", enforce_promoted_approval=False)
                is not None
            ):
                return []
            anybody = {
                r["label_id"]
                for r in conn.execute(
                    "select label_id from label where any_of = '{}' and all_of = '{}' and none_of = '{}'"
                ).fetchall()
            }
            skills = [
                s
                for s in _task_visible_skills(conn, task, space, permitted)
                if set(s["label_ids"]) <= anybody
            ]
            return [
                {
                    "skill_id": s["skill_id"],
                    "slug": s["slug"],
                    "scope": s["scope"],
                    "kind": s["kind"],
                    "name": s["name"],
                    "description": s["description"],
                    "preferred_role": s["preferred_role"],
                    "tags": list(s.get("tags") or []),
                }
                for s in skills[:30]
            ]

    @router.get("/v1/tasks/{task_id}/skills/list")
    def list_task_skills_tool(
        task_id: str,
        q: str = "",
        scope: Literal["all", "personal", "division", "global"] = "all",
        include_disabled: bool = False,
        _=AgentsOrCoreCaller,
    ) -> dict[str, Any]:
        """`skills.list`: parameterized skill catalog visible to this task (including disabled personal drafts in private sessions)."""
        with db.tx() as conn:
            task, space, _min_ep, permitted = active_task(conn, task_id)
            blocked = check_tool_policy_allowed(conn, task, space, "skills.list")
            if blocked is not None:
                raise HTTPException(403, blocked)
            skills = list(_task_visible_skills(conn, task, space, permitted, scope_filter=scope))
            if include_disabled and scope in ("all", "personal") and space["kind"] == "personal":
                member_cnt = conn.execute(
                    "select count(*) as n from space_member where space_id = %s", (space["space_id"],)
                ).fetchone()["n"]
                if member_cnt == 1:
                    drafts = conn.execute(
                        """select * from skill
                           where scope = 'personal' and owner_id = %s and enabled = false
                           order by updated_at desc, name asc""",
                        (task["requested_by"],),
                    ).fetchall()
                    seen_ids = {s["skill_id"] for s in skills}
                    for d in drafts:
                        if d["skill_id"] not in seen_ids and label_set_readable(d["label_ids"], permitted):
                            skills.append(d)
            needle = q.strip().casefold()
            filtered: list[dict[str, Any]] = []
            reads: list[tuple[str, list[int], dict[str, Any]]] = []
            for s in skills:
                if scope != "all" and s["scope"] != scope:
                    continue
                if (
                    needle
                    and needle not in s["name"].casefold()
                    and needle not in s["slug"].casefold()
                    and needle not in (s.get("description") or "").casefold()
                ):
                    continue
                filtered.append(
                    {
                        "skill_id": s["skill_id"],
                        "slug": s["slug"],
                        "scope": s["scope"],
                        "kind": s["kind"],
                        "name": s["name"],
                        "description": s["description"],
                        "enabled": bool(s.get("enabled", True)),
                        "parameters": s.get("parameters") or [],
                        "preferred_role": s["preferred_role"],
                        "tags": list(s.get("tags") or []),
                    }
                )
                if s.get("label_ids"):
                    reads.append(
                        (
                            s["skill_id"],
                            list(s["label_ids"]),
                            {
                                "kind": "skill",
                                "skill_id": s["skill_id"],
                                "slug": s["slug"],
                                "title": s["name"],
                            },
                        )
                    )
                if len(filtered) >= 50:
                    break
            if reads:
                log_reads(conn, task, "skills", reads)
            return {"skills": filtered, "count": len(filtered)}

    @router.post("/v1/tasks/{task_id}/skills/load")
    def load_task_skill(task_id: str, body: TaskSkillLoadIn, _=AgentsOrCoreCaller) -> dict:
        with db.tx() as conn:
            task, space, _min_ep, permitted = active_task(conn, task_id)
            blocked = check_tool_policy_allowed(conn, task, space, "skills.load")
            if blocked is not None:
                raise HTTPException(403, blocked)
            if not body.slug and not body.skill_id:
                raise HTTPException(400, "provide slug or skill_id")
            skills = _task_visible_skills(conn, task, space, permitted)
            slug_norm = (body.slug or "").strip().lower().lstrip("/")
            match = next(
                (
                    s
                    for s in skills
                    if (body.skill_id and s["skill_id"] == body.skill_id)
                    or (slug_norm and s["slug"] == slug_norm)
                ),
                None,
            )
            if not match:
                raise HTTPException(404, "skill not available in this space")
            log_skill(conn, task, match)
            return {
                "skill_id": match["skill_id"],
                "slug": match["slug"],
                "scope": match["scope"],
                "kind": match["kind"],
                "name": match["name"],
                "description": match["description"],
                "instructions": match["instructions"],
                "parameters": match.get("parameters") or [],
                "preferred_role": match["preferred_role"],
                "tags": list(match.get("tags") or []),
            }

    return router
