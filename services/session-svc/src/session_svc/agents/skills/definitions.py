from __future__ import annotations

import json
import math
import re
from typing import Any

from conclave_labels import label_set_readable
from conclave_policy import viewer_permitted
from conclave_service import new_id
from fastapi import HTTPException

from session_svc.access.permissions import can, require_permission
from session_svc.agents.skills.access import (
    MAX_PARAM_VALUE_CHARS,
    MAX_PARAM_VALUES,
    MAX_RENDERED_PROMPT_CHARS,
    _require_active,
    _viewer_divisions,
)
from session_svc.agents.skills.schemas import SkillCreateIn, SkillParamDef
from session_svc.agents.skills.text_cleaning import (
    _CONTROL_RE,
    _PARAM_NAME_RE,
    _PLACEHOLDER_RE,
    _SLUG_RE,
    _clean_single_line,
)
from session_svc.governance.content_guard.checking import (
    check_text_dlp_global,
    classify_text_to_label_ids,
    match_group_dlp_patterns,
)
from session_svc.governance.content_guard.normalizing import extract_text_values
from session_svc.spaces.membership.acting_for import act_as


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
