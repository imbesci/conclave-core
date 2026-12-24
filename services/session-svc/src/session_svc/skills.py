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

from conclave_labels import Label
from conclave_policy import authorize_join, groups_of, intern_label, meets_admission
from conclave_service import EdgeOrCoreCaller, new_id, require_caller_roles
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from .compliance import expire_wall_crossings, has_active_wall_crossing
from .config_api import check_tool_policy_allowed, has_role
from .config_common import barrier_conflicts
from .epochs import epoch_info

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
    p = conn.execute("select * from principal where principal_id = %s", (principal_id,)).fetchone()
    if not p or not p.get("active", True) or p.get("is_service"):
        raise HTTPException(403, "account is inactive or unauthorized")
    return p


def _viewer_divisions(conn, viewer: str, person: dict | None = None) -> set[str]:
    """Divisions a viewer holds barrier-valid access to (membership, barrier-checked admission, or admin role)."""
    expire_wall_crossings(conn, principal_id=viewer)
    if person is None:
        person = conn.execute("select * from principal where principal_id = %s", (viewer,)).fetchone()
    if not person or not person.get("active", True):
        return set()
    if has_role(conn, viewer, "platform_admin"):
        rows = conn.execute("select division_id from division").fetchall()
        return {r["division_id"] for r in rows}
    divs: set[str] = set()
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
    for r in conn.execute(
        "select scope_id from principal_role where principal_id = %s and role = 'division_admin'",
        (viewer,),
    ).fetchall():
        if r["scope_id"] == "*":
            for d in conn.execute("select division_id from division").fetchall():
                divs.add(d["division_id"])
        else:
            divs.add(r["scope_id"])
    g = groups_of(conn, viewer)
    for sp in conn.execute(
        "select * from space where kind = 'division' and division_id is not null"
    ).fetchall():
        if sp["division_id"] in divs:
            continue
        qualifies = meets_admission(g, sp["admission"] or [])
        if not qualifies:
            continue
        barriers = [
            r["barrier"]
            for r in conn.execute(
                "select p.barrier from space_member m join principal p using (principal_id) where m.space_id = %s",
                (sp["space_id"],),
            ).fetchall()
            if r["barrier"]
        ]
        crossed = has_active_wall_crossing(conn, viewer, sp["space_id"])
        if authorize_join(
            person, sp, barriers, qualifies, has_wall_crossing=crossed, conflict_pairs=barrier_conflicts(conn)
        ).allowed:
            divs.add(sp["division_id"])
    return divs


def _can_read_skill(conn, sk: dict, viewer: str, viewer_divs: set[str] | None = None) -> bool:
    scope = sk["scope"]
    if scope == "global":
        return True
    if scope == "personal":
        return sk["owner_id"] == viewer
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
    is_plat = has_role(conn, actor, "platform_admin") if is_platform_admin is None else is_platform_admin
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
        elif has_role(conn, actor, "division_admin", div_id):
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
        return space["kind"] == "division" and bool(space.get("division_id")) and sk["division_id"] == space["division_id"]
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
            raise HTTPException(400, f"parameter '{k}' exceeds maximum length of {MAX_PARAM_VALUE_CHARS} characters")

    params = sk.get("parameters") or []
    resolved: dict[str, str] = {}
    for p in params:
        pname = p.get("name", "")
        raw_val = values.get(pname)
        val = (raw_val if raw_val is not None else str(p.get("default") or "")).strip()
        val = _CONTROL_RE.sub("", val)
        if len(val) > MAX_PARAM_VALUE_CHARS:
            raise HTTPException(400, f"parameter '{pname}' exceeds maximum length of {MAX_PARAM_VALUE_CHARS} characters")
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
            is_plat = has_role(conn, viewer, "platform_admin")
            div_admin_scopes = {
                r["scope_id"]
                for r in conn.execute(
                    "select scope_id from principal_role where principal_id = %s and role = 'division_admin'",
                    (viewer,),
                ).fetchall()
            }

            if space_id:
                sp = _space_fn(conn, space_id, for_update=False)
                mem = conn.execute(
                    "select 1 from space_member where space_id = %s and principal_id = %s",
                    (space_id, viewer),
                ).fetchone()
                if not mem:
                    raise HTTPException(404, "unknown space")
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

            out: list[dict] = []
            for r in rows:
                item = dict(r)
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
            _require_active(conn, body.viewer)
            sp = _space_fn(conn, space_id, for_update=False)
            mem = conn.execute(
                "select 1 from space_member where space_id = %s and principal_id = %s",
                (space_id, body.viewer),
            ).fetchone()
            if not mem:
                raise HTTPException(404, "unknown space")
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
            if not row:
                raise HTTPException(404, f"unknown skill '/{slug}' in this room")
            return dict(row)

    @router.post("/v1/skills", status_code=201)
    def create_skill(body: SkillCreateIn, _=EdgeOrCoreCaller) -> dict:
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
        with db.tx() as conn:
            person = _require_active(conn, body.actor)
            owner_id: str | None = None
            div_id: str | None = None
            if body.scope == "global":
                if not has_role(conn, body.actor, "platform_admin"):
                    raise HTTPException(403, "platform_admin role required to create global skills")
            elif body.scope == "division":
                if not body.division_id:
                    raise HTTPException(400, "division_id is required for division skills")
                div = conn.execute(
                    "select division_id from division where division_id = %s", (body.division_id,)
                ).fetchone()
                if not div:
                    raise HTTPException(404, "unknown division")
                if body.division_id not in _viewer_divisions(conn, body.actor, person):
                    raise HTTPException(403, "not authorized to create skills in this division")
                # Prevent ordinary division members from silently shadowing vetted global slugs (H5).
                global_exists = conn.execute(
                    "select 1 from skill where scope = 'global' and slug = %s", (slug,)
                ).fetchone()
                if global_exists and not (
                    has_role(conn, body.actor, "division_admin", body.division_id)
                    or has_role(conn, body.actor, "platform_admin")
                ):
                    raise HTTPException(
                        403,
                        f"slug '/{slug}' is reserved by a global skill; division_admin or platform_admin approval is required to override it",
                    )
                div_id = body.division_id
            else:
                owner_id = body.actor

            skill_id = new_id("skl")
            conn.execute("select set_config('conclave.actor', %s, true)", (body.actor,))
            try:
                row = conn.execute(
                    """
                    insert into skill
                      (skill_id, slug, scope, division_id, owner_id, kind, name, description,
                       instructions, parameters, preferred_role, tags, enabled, created_by, updated_by)
                    values (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                    returning *
                    """,
                    (
                        skill_id,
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
                    ),
                ).fetchone()
            except Exception as exc:
                if "unique" in str(exc).lower() or "duplicate" in str(exc).lower():
                    raise HTTPException(409, f"a skill with slug '/{slug}' already exists in this scope") from exc
                raise
            out = dict(row)
            out["can_manage"] = True
            return out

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
            if body.name is not None:
                name = _clean_single_line(body.name, 120)
                if not name:
                    raise HTTPException(400, "skill name cannot be blank")
            else:
                name = sk["name"]
            desc = _clean_single_line(body.description, 400) if body.description is not None else sk["description"]
            if body.instructions is not None:
                instr = _CONTROL_RE.sub("", body.instructions).strip()
                if not instr:
                    raise HTTPException(400, "skill instructions cannot be blank")
            else:
                instr = sk["instructions"]
            params = (
                json.dumps(_validate_params(body.parameters))
                if body.parameters is not None
                else json.dumps(sk["parameters"] or [])
            )
            role = body.preferred_role if body.preferred_role is not None else sk["preferred_role"]
            kind = body.kind if body.kind is not None else sk["kind"]
            tags = _clean_tags(body.tags) if body.tags is not None else list(sk["tags"] or [])
            enabled = body.enabled if body.enabled is not None else bool(sk["enabled"])
            conn.execute("select set_config('conclave.actor', %s, true)", (body.actor,))
            row = conn.execute(
                """
                update skill
                set name = %s, description = %s, instructions = %s, parameters = %s,
                    preferred_role = %s, kind = %s, tags = %s, enabled = %s, updated_by = %s, updated_at = now()
                where skill_id = %s
                returning *
                """,
                (name, desc, instr, params, role, kind, tags, enabled, body.actor, skill_id),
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
            conn.execute("select set_config('conclave.actor', %s, true)", (actor,))
            conn.execute("delete from skill where skill_id = %s", (skill_id,))
            return {"deleted": True, "skill_id": skill_id}

    @router.post("/v1/skills/{skill_id}/render")
    def render_skill(skill_id: str, body: SkillRenderIn, _=EdgeOrCoreCaller) -> dict:
        with db.tx() as conn:
            person = _require_active(conn, body.viewer)
            vdivs = _viewer_divisions(conn, body.viewer, person)
            sk = conn.execute("select * from skill where skill_id = %s", (skill_id,)).fetchone()
            if not sk or not sk.get("enabled") or not _can_read_skill(conn, sk, body.viewer, vdivs):
                raise HTTPException(404, "unknown skill")
            if body.space_id:
                sp = _space_fn(conn, body.space_id, for_update=False)
                mem = conn.execute(
                    "select 1 from space_member where space_id = %s and principal_id = %s",
                    (body.space_id, body.viewer),
                ).fetchone()
                if not mem:
                    raise HTTPException(404, "unknown space")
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
            }

    def _active_task_and_space(conn, task_id: str) -> tuple[dict, dict]:
        task = conn.execute("select * from task where task_id = %s", (task_id,)).fetchone()
        if not task:
            raise HTTPException(404, "unknown task")
        space = _space_fn(conn, task["space_id"], for_update=False)
        info = epoch_info(conn, space["space_id"], task["epoch"])
        if (
            task["status"] != "running"
            or task["epoch"] != space["current_epoch"]
            or (info and info["end_reason"] == "revocation")
        ):
            raise HTTPException(409, "task is no longer active in the current epoch")
        return task, space

    def _task_visible_skills(conn, task: dict, space: dict) -> list[dict]:
        """Skills visible to an agent task: global + space's division (if division space) + personal (ONLY in personal space)."""
        div_id = space.get("division_id") if space["kind"] == "division" else None
        rows = conn.execute(
            """
            select * from skill
            where enabled = true
              and (
                scope = 'global'
                or (scope = 'division' and %s::text is not null and division_id = %s::text)
                or (scope = 'personal' and %s::text = 'personal' and owner_id = %s::text)
              )
            order by
              case scope when 'personal' then 0 when 'division' then 1 else 2 end,
              name asc
            """,
            (div_id, div_id, space["kind"], task["requested_by"]),
        ).fetchall()
        # Deduplicate by slug in priority order (personal > division > global).
        seen: set[str] = set()
        out: list[dict] = []
        for r in rows:
            if r["slug"] not in seen:
                seen.add(r["slug"])
                out.append(r)
        return out

    @router.get("/v1/tasks/{task_id}/skills")
    def list_task_skills(task_id: str, _=AgentsOrCoreCaller) -> list[dict]:
        with db.tx() as conn:
            task, space = _active_task_and_space(conn, task_id)
            if check_tool_policy_allowed(conn, task, space, "skills.load") is not None:
                return []
            skills = _task_visible_skills(conn, task, space)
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

    @router.post("/v1/tasks/{task_id}/skills/load")
    def load_task_skill(task_id: str, body: TaskSkillLoadIn, _=AgentsOrCoreCaller) -> dict:
        with db.tx() as conn:
            task, space = _active_task_and_space(conn, task_id)
            blocked = check_tool_policy_allowed(conn, task, space, "skills.load")
            if blocked is not None:
                raise HTTPException(403, blocked)
            if not body.slug and not body.skill_id:
                raise HTTPException(400, "provide slug or skill_id")
            skills = _task_visible_skills(conn, task, space)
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
            # Record skill load in read_log (marks task as having loaded procedural context & preserves audit trail — H5).
            empty_lid = int(intern_label(conn, Label.of([], [])))
            exists = conn.execute(
                """
                select 1 from read_log
                where task_id = %s and label_id = %s and server = 'skills' and object_ref = %s
                limit 1
                """,
                (task["task_id"], empty_lid, match["skill_id"]),
            ).fetchone()
            if not exists:
                ev = {
                    "kind": "skill",
                    "skill_id": match["skill_id"],
                    "slug": match["slug"],
                    "scope": match["scope"],
                    "title": match["name"],
                }
                conn.execute(
                    """
                    insert into read_log (task_id, root_task_id, label_id, server, object_ref, evidence)
                    values (%s, %s, %s, 'skills', %s, %s)
                    """,
                    (task["task_id"], task["root_task_id"], empty_lid, match["skill_id"], json.dumps(ev)),
                )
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
