"""Scoped Calculator Library, golden test-case evaluation, visibility rules, and promotion approval engine.

Three-layer control model:
1. Personal-only by default (zero-god-mode: no admin can read, list, run, edit, or delete another user's personal
   calculators). Only an immutable snapshot explicitly submitted in a promotion request is visible to approvers.
2. Per-calculator `agent_discoverable` toggle (default false) gated by BOTH `calculators` AND `calculators.agents`
   feature flags. Personal calculators with `agent_discoverable = true` are discoverable ONLY in the owner's own
   personal spaces (never in shared division or private rooms).
3. Promotion to broader scopes (`space`, `group`, `division`, `global`) goes through a durable Temporal multi-stage
   approval workflow with configurable stages, separation of duties (SoD), immutable `document_sha256` snapshots,
   DLP scanning, room-provenance stripping, and golden test-case verification.
"""

from __future__ import annotations

import hashlib
import json
import logging
import math
import re
from copy import deepcopy
from datetime import UTC, datetime
from typing import Any

import psycopg
from conclave_policy import authorize_join, barrier_conflicts, groups_of, meets_admission
from conclave_service import new_id
from fastapi import HTTPException

from . import scenario_lang as lang
from . import scenario_model as sm
from . import scenario_templates as starter_templates
from . import scenario_words as words
from .compliance import expire_wall_crossings, has_active_wall_crossing
from .features import is_feature_enabled
from .jobs import periodic
from .notify import notify
from .permissions import BY_ID as PERMISSION_BY_ID
from .permissions import can, permission_scopes

log = logging.getLogger(__name__)

_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9-]{1,47}$")
_CONTROL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_WS_RUN_RE = re.compile(r"[\r\n\t]+")

VALID_SCOPES = ("personal", "space", "group", "division", "global")
PROMOTION_SCOPES = ("space", "group", "division", "global")
VALID_STAGE_KINDS = ("role", "permission", "group", "user", "room_peer")
MAX_TEST_CASES = 20
MAX_LIBRARY_IN_CONTEXT = 20
MAX_ROOM_IN_CONTEXT = 10
MAX_CALCULATORS_IN_CONTEXT = MAX_LIBRARY_IN_CONTEXT + MAX_ROOM_IN_CONTEXT
MAX_BATCH_RUNS = 50


def clean_single_line(val: str | None, max_len: int) -> str:
    """Collapse newlines/tabs and strip control chars so metadata cannot inject prompt lines."""
    if not val:
        return ""
    cleaned = _CONTROL_RE.sub("", val)
    cleaned = _WS_RUN_RE.sub(" ", cleaned)
    cleaned = re.sub(r" {2,}", " ", cleaned).strip()
    return cleaned[:max_len]


def clean_tags(tags: list[str] | None) -> list[str]:
    out: list[str] = []
    for t in tags or []:
        if not isinstance(t, str):
            continue
        c = re.sub(r"[^a-z0-9_-]+", "", t.strip().lower())[:24]
        if c and c not in out:
            out.append(c)
    return out[:12]


def normalize_slug(raw: str) -> str:
    slug = (raw or "").strip().lower()
    if not _SLUG_RE.match(slug):
        raise HTTPException(
            400,
            "slug must be 2-48 lowercase letters, digits, or hyphens starting with a letter or digit",
        )
    return slug


def slugify_title(title: str) -> str:
    base = re.sub(r"[^a-z0-9]+", "-", (title or "").strip().lower()).strip("-")
    base = re.sub(r"-{2,}", "-", base)[:44]
    if len(base) < 2 or not base[0].isalnum():
        base = f"calc-{base}" if base else "custom-calculator"
    return base[:48]


def strip_room_provenance(doc: dict[str, Any]) -> dict[str, Any]:
    """Remove deal/room-specific EvidenceRef sources and personal attribution stamps from a methodology document."""
    cleaned = deepcopy(doc)
    for inp in cleaned.get("inputs") or []:
        if isinstance(inp, dict):
            inp.pop("source", None)
            inp.pop("set_by", None)
    for tbl in cleaned.get("tables") or []:
        if isinstance(tbl, dict):
            tbl.pop("source", None)
    for case in cleaned.get("cases") or []:
        if isinstance(case, dict):
            case.pop("by", None)
    return cleaned


def document_digest(doc: dict[str, Any]) -> tuple[str, str]:
    raw_json = json.dumps(doc, ensure_ascii=False, separators=(",", ":"), sort_keys=True)
    sha = hashlib.sha256(raw_json.encode("utf-8")).hexdigest()
    return raw_json, sha


# ---------------------------------------------------------------- built-in starter seeding


def ensure_builtin_library_calculators(conn) -> None:
    """Idempotently seed the 4 built-in starter calculators as global library definitions (agent_discoverable=false)."""
    existing = {
        r["calc_id"]
        for r in conn.execute("select calc_id from calculator_def where is_builtin = true").fetchall()
    }
    missing = [tpl for tpl in starter_templates.list_templates() if f"clc_builtin_{tpl['template_id']}" not in existing]
    if not missing:
        return
    prev_actor_row = conn.execute("select current_setting('conclave.actor', true) as a").fetchone()
    prev_actor = (prev_actor_row or {}).get("a") or ""
    try:
        for tpl in missing:
            cid = f"clc_builtin_{tpl['template_id']}"
            doc = strip_room_provenance(tpl["document"])
            norm_doc, _warnings = sm.normalise(doc)
            model = sm.load(norm_doc)
            _raw, sha = document_digest(norm_doc)
            hl = words.headline(model)
            slug = tpl["template_id"]
            # Skip if an admin already created an active global calculator with the same slug.
            clash = conn.execute(
                "select 1 from calculator_def where scope = 'global' and slug = %s and status <> 'archived'",
                (slug,),
            ).fetchone()
            if clash:
                continue
            conn.execute("select set_config('conclave.actor', 'system', true)")
            conn.execute(
                """
                insert into calculator_def (
                  calc_id, slug, scope, title, description, when_to_use, category, tags,
                  agent_discoverable, status, active_version, is_builtin, created_by, updated_by
                )
                values (%s, %s, 'global', %s, %s, %s, %s, %s, false, 'active', 1, true, 'system', 'system')
                on conflict (calc_id) do nothing
                """,
                (
                    cid,
                    slug,
                    norm_doc["title"],
                    norm_doc.get("description", ""),
                    tpl["summary"],
                    tpl["category"],
                    clean_tags([tpl["category"], slug]),
                ),
            )
            conn.execute(
                """
                insert into calculator_def_version (
                  calc_version_id, calc_id, version, document, document_sha256,
                  test_cases, headline, change_note, created_by
                )
                values (%s, %s, 1, %s::jsonb, %s, '[]'::jsonb, %s::jsonb, 'Built-in starter model', 'system')
                on conflict (calc_id, version) do nothing
                """,
                (f"clv_builtin_{slug}_v1", cid, json.dumps(norm_doc), sha, json.dumps(hl)),
            )
    finally:
        conn.execute("select set_config('conclave.actor', %s, true)", (prev_actor,))


# ---------------------------------------------------------------- principal access & visibility


def require_active_human(conn, principal_id: str) -> dict[str, Any]:
    from .viewer_access import require_active_principal

    try:
        person = require_active_principal(conn, principal_id)
    except HTTPException as exc:
        if exc.status_code == 404:
            raise HTTPException(403, "account is inactive or unauthorized") from exc
        raise
    if person.get("is_service"):
        raise HTTPException(403, "account is inactive or unauthorized")
    return person


def viewer_divisions(conn, viewer: str, person: dict[str, Any] | None = None) -> set[str]:
    """Divisions a viewer holds barrier-valid access to (membership, barrier-checked admission, or admin role)."""
    expire_wall_crossings(conn, principal_id=viewer)
    if person is None:
        person = conn.execute("select * from principal where principal_id = %s", (viewer,)).fetchone()
    if not person or not person.get("active", True):
        return set()
    managed = permission_scopes(conn, viewer, "calculators.manage") | permission_scopes(
        conn, viewer, "calculators.approve"
    )
    if "*" in managed:
        rows = conn.execute("select division_id from division").fetchall()
        return {r["division_id"] for r in rows}
    divs: set[str] = set(managed)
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
    g = set(groups_of(conn, viewer))
    conflicts = barrier_conflicts(conn)
    div_spaces = conn.execute(
        "select * from space where kind = 'division' and division_id is not null"
    ).fetchall()
    spaces_by_div: dict[str, list[dict[str, Any]]] = {}
    for sp in div_spaces:
        spaces_by_div.setdefault(sp["division_id"], []).append(dict(sp))

    def _barrier_ok_for_space(sp: dict[str, Any], qualifies: bool) -> bool:
        barriers = [
            r["barrier"]
            for r in conn.execute(
                "select p.barrier from space_member m join principal p using (principal_id) where m.space_id = %s",
                (sp["space_id"],),
            ).fetchall()
            if r["barrier"]
        ]
        crossed = has_active_wall_crossing(conn, viewer, sp["space_id"])
        return authorize_join(
            person, sp, barriers, qualifies, has_wall_crossing=crossed, conflict_pairs=conflicts
        ).allowed

    for d in conn.execute("select division_id, group_ids from division").fetchall():
        did = d["division_id"]
        if did in divs:
            continue
        if set(d["group_ids"] or []) & g:
            cand_spaces = spaces_by_div.get(did) or []
            if not cand_spaces or any(_barrier_ok_for_space(sp, True) for sp in cand_spaces):
                divs.add(did)
    for sp in div_spaces:
        if sp["division_id"] in divs:
            continue
        qualifies = meets_admission(g, sp["admission"] or [])
        if not qualifies:
            continue
        if _barrier_ok_for_space(dict(sp), qualifies):
            divs.add(sp["division_id"])
    return divs


def viewer_spaces(conn, viewer: str) -> set[str]:
    return {
        r["space_id"]
        for r in conn.execute(
            "select space_id from space_member where principal_id = %s", (viewer,)
        ).fetchall()
    }


def viewer_space_memberships(conn, viewer: str) -> dict[str, tuple[str, int]]:
    """Map space_id -> (space_kind, joined_epoch) for all spaces ``viewer`` belongs to."""
    return {
        r["space_id"]: (r["kind"], int(r["joined_epoch"]))
        for r in conn.execute(
            """
            select sm.space_id, sm.joined_epoch, s.kind
            from space_member sm
            join space s on s.space_id = sm.space_id
            where sm.principal_id = %s
            """,
            (viewer,),
        ).fetchall()
    }


def can_read_calculator(
    conn,
    calc: dict[str, Any],
    viewer: str,
    *,
    v_divs: set[str] | None = None,
    v_groups: set[str] | None = None,
    v_spaces: set[str] | None = None,
    v_space_memberships: dict[str, tuple[str, int]] | None = None,
) -> bool:
    scope = calc["scope"]
    # Zero-god-mode: personal calculators are strictly private to owner_id.
    if scope == "personal":
        return calc["owner_id"] == viewer
    if scope == "global":
        return True
    if scope == "space":
        if v_space_memberships is not None:
            info = v_space_memberships.get(calc["space_id"])
            if not info:
                return False
            sp_kind, joined_ep = info
            return not (sp_kind == "private" and int(calc.get("created_epoch") or 0) < joined_ep)
        if v_spaces is not None and calc["space_id"] not in v_spaces:
            return False
        mem = conn.execute(
            """
            select sm.joined_epoch, s.kind
            from space_member sm
            join space s on s.space_id = sm.space_id
            where sm.space_id = %s and sm.principal_id = %s
            """,
            (calc["space_id"], viewer),
        ).fetchone()
        if not mem:
            return False
        return not (mem["kind"] == "private" and int(calc.get("created_epoch") or 0) < int(mem["joined_epoch"]))
    if scope == "group":
        groups = set(v_groups) if v_groups is not None else set(groups_of(conn, viewer))
        if calc["group_id"] in groups:
            return True
        return can(conn, viewer, "calculators.manage")
    if scope == "division":
        divs = v_divs if v_divs is not None else viewer_divisions(conn, viewer)
        return calc["division_id"] in divs
    return False


def can_manage_calculator(conn, calc: dict[str, Any], actor: str) -> bool:
    """Whether ``actor`` can edit metadata / disable discovery / archive ``calc``.

    Note: for shared calculators (`space`, `group`, `division`, `global`), publishing new formula versions or
    turning `agent_discoverable` ON still routes through the Temporal promotion workflow.
    """
    scope = calc["scope"]
    if scope == "personal":
        return calc["owner_id"] == actor
    if scope == "global":
        return can(conn, actor, "calculators.manage")
    if scope == "division":
        return can(conn, actor, "calculators.manage", division_id=calc["division_id"])
    if scope == "group":
        return can(conn, actor, "calculators.manage")
    if scope == "space":
        sp = conn.execute("select division_id, kind from space where space_id = %s", (calc["space_id"],)).fetchone()
        if not sp:
            return False
        if sp["kind"] == "division" and sp.get("division_id"):
            return can(conn, actor, "calculators.manage", division_id=sp["division_id"])
        # Drop `created_by` bypass (M1): shared space calculators require calculators.manage authority.
        return can(conn, actor, "calculators.manage")
    return False


def visible_library_for_task(
    conn,
    task: dict[str, Any],
    space: dict[str, Any],
    *,
    only_discoverable: bool = True,
    min_ep: int = 0,
    permitted: set[int] | None = None,
) -> list[dict[str, Any]]:
    """Library calculators visible to an agent task under strict Scope x Room zero-leakage rules.

    - Personal calculators: ONLY in the owner's `personal` space (`space.kind == 'personal'`), and only while
      `calculators.user_authoring` is enabled for the owner.
    - Space calculators: matching `space_id` (and `created_epoch >= min_ep` in private rooms).
    - Division calculators:
      * Personal space: divisions the requester has barrier-valid access to.
      * Division space: that space's `division_id`.
      * Private room: divisions ALL active non-service members hold barrier-valid access to (intersection-safe).
    - Group calculators:
      * Personal space: groups the requester belongs to.
      * Division space: division groups held by EVERY active non-service member of that space (intersection-safe).
      * Private room: groups ALL active non-service room members belong to.
    - Global calculators: always visible when active (and discoverable if `only_discoverable=True`).
    """
    ensure_builtin_library_calculators(conn)
    requester = task["requested_by"]
    sp_kind = space["kind"]
    sp_id = space["space_id"]
    disc_clause = "and c.agent_discoverable = true" if only_discoverable else ""

    allowed_divs: set[str] = set()
    allowed_groups: set[str] = set()
    allow_personal = False

    if sp_kind == "personal":
        # M2: Personal unapproved calculators are excluded when user authoring is disabled.
        allow_personal = is_feature_enabled(conn, "calculators.user_authoring", requester, space_id=sp_id)
        allowed_divs = set(viewer_divisions(conn, requester))
        allowed_groups = set(groups_of(conn, requester))
    elif sp_kind == "division":
        div_id = space.get("division_id")
        if div_id:
            allowed_divs = {div_id}
            d_row = conn.execute("select group_ids from division where division_id = %s", (div_id,)).fetchone()
            div_groups = set(d_row["group_ids"] or []) if d_row else set()
            if div_groups:
                # H4: Intersect division groups across EVERY active non-service member of this space so no
                # subgroup calculator leaks to members who only belong to the broader division admission group.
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
                common_groups = set.intersection(*grp_sets) if grp_sets else set()
                allowed_groups = div_groups & common_groups
    else:
        # Private room: strict intersection across all active non-service room members so no private-room
        # agent task can leak division/group-restricted methodologies to an outsider in the room.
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
        div_sets = [set(viewer_divisions(conn, mid)) for mid in member_ids]
        grp_sets = [set(groups_of(conn, mid)) for mid in member_ids]
        allowed_divs = set.intersection(*div_sets) if div_sets else set()
        allowed_groups = set.intersection(*grp_sets) if grp_sets else set()

    space_epoch_clause = "and c.created_epoch >= %(min_ep)s" if sp_kind == "private" else ""
    label_clause = "and c.label_ids <@ %(permitted)s::int[]" if permitted is not None else ""

    rows = conn.execute(
        f"""
        select c.*, v.document, v.document_sha256, v.test_cases, v.headline, v.change_note,
               v.created_at as version_created_at
        from calculator_def c
        join calculator_def_version v
          on v.calc_id = c.calc_id and v.version = c.active_version
        where c.status = 'active'
          {disc_clause}
          {label_clause}
          and (
            c.scope = 'global'
            or (c.scope = 'space' and c.space_id = %(sp_id)s {space_epoch_clause})
            or (c.scope = 'division' and c.division_id = any(%(divs)s::text[]))
            or (c.scope = 'group' and c.group_id = any(%(groups)s::text[]))
            or (c.scope = 'personal' and %(allow_personal)s and c.owner_id = %(requester)s)
          )
        order by
          case c.scope
            when 'personal' then 0
            when 'space' then 1
            when 'group' then 2
            when 'division' then 3
            else 4
          end,
          c.title asc
        """,
        {
            "sp_id": sp_id,
            "min_ep": min_ep,
            "permitted": sorted(permitted) if permitted is not None else [],
            "divs": sorted(allowed_divs),
            "groups": sorted(allowed_groups),
            "allow_personal": allow_personal,
            "requester": requester,
        },
    ).fetchall()

    # Deduplicate by slug in scope priority order (personal > space > group > division > global).
    seen_slugs: set[str] = set()
    out: list[dict[str, Any]] = []
    for r in rows:
        if r["slug"] not in seen_slugs:
            seen_slugs.add(r["slug"])
            out.append(dict(r))
    return out


# ---------------------------------------------------------------- golden test cases & semantic diffs


def validate_and_run_test_cases(
    model: sm.Model,
    raw_cases: list[dict[str, Any]] | None,
    *,
    require_non_empty: bool = False,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Validate golden regression test cases against ``model`` and execute them deterministically."""
    if not raw_cases:
        if require_non_empty:
            raise HTTPException(
                422,
                {
                    "message": "At least one passing golden test case is required before promoting to group, division, or firm-wide scope.",
                    "problems": ["test_cases: add at least one golden test case before submitting for approval"],
                },
            )
        return [], {"total": 0, "passed": 0, "failed": 0, "all_passed": True, "cases": []}
    if not isinstance(raw_cases, list):
        raise HTTPException(422, {"message": "test_cases must be a list", "problems": ["test_cases must be a list"]})
    if len(raw_cases) > MAX_TEST_CASES:
        raise HTTPException(
            422,
            {
                "message": f"at most {MAX_TEST_CASES} test cases are allowed",
                "problems": [f"test_cases has {len(raw_cases)} entries; the most is {MAX_TEST_CASES}"],
            },
        )

    problems: list[str] = []
    norm_cases: list[dict[str, Any]] = []
    seen_names: set[str] = set()
    results_list: list[dict[str, Any]] = []
    passed_count = 0

    for idx, raw in enumerate(raw_cases):
        if not isinstance(raw, dict):
            problems.append(f"test_cases[{idx}]: must be an object with name, inputs, and expect")
            continue
        name = clean_single_line(str(raw.get("name") or ""), 80)
        if not name:
            problems.append(f"test_cases[{idx}].name: is missing")
            continue
        if name.casefold() in seen_names:
            problems.append(f"test_cases.{name}: duplicate test case name")
            continue
        seen_names.add(name.casefold())

        raw_inputs = raw.get("inputs") or {}
        if not isinstance(raw_inputs, dict):
            problems.append(f"test_cases.{name}.inputs: must be an object")
            continue
        try:
            checked_inputs = model.read_values(raw_inputs)
        except sm.ScenarioProblems as exc:
            for p in exc.problems:
                problems.append(f"test_cases.{name}.inputs: {p}")
            continue

        raw_expect = raw.get("expect")
        if not isinstance(raw_expect, dict) or not raw_expect:
            problems.append(f"test_cases.{name}.expect: needs at least one expected output")
            continue

        norm_expect: dict[str, dict[str, Any]] = {}
        for out_name, spec in raw_expect.items():
            if out_name not in model.outputs:
                problems.append(f"test_cases.{name}.expect.{out_name}: not one of the calculator's outputs")
                continue
            out_def = model.outputs[out_name]
            is_bool = out_def["format"] == "yes_no"
            if isinstance(spec, dict):
                val = spec.get("value")
                tol = spec.get("tolerance")
            else:
                val = spec
                tol = None
            if is_bool:
                if not isinstance(val, bool):
                    problems.append(f"test_cases.{name}.expect.{out_name}: must be true or false")
                    continue
                norm_expect[out_name] = {"value": val}
            else:
                if isinstance(val, bool) or not isinstance(val, (int, float)) or not math.isfinite(float(val)):
                    problems.append(f"test_cases.{name}.expect.{out_name}: expected value must be a finite number")
                    continue
                entry: dict[str, Any] = {"value": sm.tidy(float(val))}
                if tol is not None:
                    if isinstance(tol, bool) or not isinstance(tol, (int, float)) or float(tol) < 0 or not math.isfinite(float(tol)):
                        problems.append(f"test_cases.{name}.expect.{out_name}.tolerance: must be a non-negative number")
                        continue
                    max_tol = max(abs(float(val)) * 0.05, 1.0)
                    if float(tol) > max_tol:
                        problems.append(
                            f"test_cases.{name}.expect.{out_name}.tolerance: {float(tol):g} is too loose (max {max_tol:g}, i.e. 5% of expected value or 1.0)"
                        )
                        continue
                    entry["tolerance"] = float(tol)
                norm_expect[out_name] = entry

        if problems:
            continue

        norm_case = {"name": name, "inputs": checked_inputs, "expect": norm_expect}
        norm_cases.append(norm_case)

        run = model.run(checked_inputs)
        checks: list[dict[str, Any]] = []
        case_ok = True
        for out_name, exp in norm_expect.items():
            out_def = model.outputs[out_name]
            res = model.result(out_def, run)
            actual_raw = run.values.get(out_name)
            if isinstance(actual_raw, lang.Failure) or actual_raw is None:
                ok = False
                actual_shown: Any = None
                detail = res.reason or "could not be calculated"
            elif out_def["format"] == "yes_no":
                actual_shown = bool(actual_raw)
                ok = actual_shown is exp["value"]
                detail = "" if ok else f"expected {exp['value']}, got {actual_shown}"
            else:
                actual_shown = sm.shown_number(float(actual_raw), out_def["format"])
                expected_num = float(exp["value"])
                tol_num = exp.get("tolerance")
                if tol_num is not None:
                    ok = abs(actual_shown - expected_num) <= float(tol_num) + 1e-12
                else:
                    # Default tolerance: 1e-6 absolute or relative (handles rounding of displayed outputs).
                    ok = lang.same_number(actual_shown, expected_num) or abs(actual_shown - expected_num) <= 1e-6 * max(1.0, abs(expected_num))
                detail = "" if ok else f"expected {expected_num:g}, got {actual_shown:.6g}"
            if not ok:
                case_ok = False
            checks.append(
                {
                    "output": out_name,
                    "label": out_def["label"],
                    "expected": exp["value"],
                    **({"tolerance": exp["tolerance"]} if "tolerance" in exp else {}),
                    "actual": actual_shown,
                    "actual_text": res.text,
                    "passed": ok,
                    **({"detail": detail} if detail else {}),
                }
            )
        if case_ok:
            passed_count += 1
        results_list.append({"name": name, "passed": case_ok, "checks": checks})

    if problems:
        raise HTTPException(422, {"message": "; ".join(problems[:12]), "problems": problems[:12]})

    total = len(results_list)
    summary = {
        "total": total,
        "passed": passed_count,
        "failed": total - passed_count,
        "all_passed": passed_count == total,
        "cases": results_list,
    }
    return norm_cases, summary


def summarize_calculator_diff(
    old_doc: dict[str, Any] | None,
    new_doc: dict[str, Any],
    *,
    old_meta: dict[str, Any] | None = None,
    new_meta: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Structured semantic diff between two normalized calculator documents & metadata (for promotion review)."""
    meta_changed: list[dict[str, Any]] = []
    if old_meta is not None and new_meta is not None:
        for field in ("title", "description", "when_to_use", "category", "tags", "agent_discoverable"):
            if old_meta.get(field) != new_meta.get(field):
                meta_changed.append({"field": field, "before": old_meta.get(field), "after": new_meta.get(field)})

    if not old_doc:
        return {
            "is_new": True,
            "inputs_added": [i["name"] for i in new_doc.get("inputs") or []],
            "inputs_removed": [],
            "inputs_changed": [],
            "inputs_changed_detail": [],
            "formulas_added": [{"name": f["name"], "formula": f["formula"]} for f in new_doc.get("formulas") or []],
            "formulas_removed": [],
            "formulas_changed": [],
            "outputs_added": [o["name"] for o in new_doc.get("outputs") or []],
            "outputs_removed": [],
            "outputs_changed": [],
            "tables_added": [t["name"] for t in new_doc.get("tables") or []],
            "tables_removed": [],
            "tables_changed": [t["name"] for t in new_doc.get("tables") or []],
            "tables_changed_detail": [],
            "cases_changed": [c["name"] for c in new_doc.get("cases") or [] if isinstance(c, dict) and c.get("name")],
            "periods_changed": bool(new_doc.get("periods")),
            "periods_before": None,
            "periods_after": new_doc.get("periods"),
            "metadata_changed": meta_changed,
        }

    old_in = {i["name"]: i for i in old_doc.get("inputs") or []}
    new_in = {i["name"]: i for i in new_doc.get("inputs") or []}
    old_f = {f["name"]: f for f in old_doc.get("formulas") or []}
    new_f = {f["name"]: f for f in new_doc.get("formulas") or []}
    old_o = {o["name"]: o for o in old_doc.get("outputs") or []}
    new_o = {o["name"]: o for o in new_doc.get("outputs") or []}
    old_t = {t["name"]: t for t in old_doc.get("tables") or []}
    new_t = {t["name"]: t for t in new_doc.get("tables") or []}
    old_c = {c["name"]: c for c in old_doc.get("cases") or [] if isinstance(c, dict) and c.get("name")}
    new_c = {c["name"]: c for c in new_doc.get("cases") or [] if isinstance(c, dict) and c.get("name")}

    inputs_changed_detail = [
        {"name": n, "before": old_in[n], "after": new_in[n]}
        for n in new_in
        if n in old_in and new_in[n] != old_in[n]
    ]
    outputs_changed_detail = [
        {"name": n, "before": old_o[n], "after": new_o[n]}
        for n in new_o
        if n in old_o and new_o[n] != old_o[n]
    ]
    tables_changed_detail = [
        {"name": n, "before": old_t.get(n), "after": new_t.get(n)}
        for n in sorted(set(new_t) | set(old_t))
        if old_t.get(n) != new_t.get(n)
    ]
    cases_changed = sorted(
        {n for n in new_c if n not in old_c or new_c[n] != old_c[n]} | {n for n in old_c if n not in new_c}
    )

    return {
        "is_new": False,
        "inputs_added": [n for n in new_in if n not in old_in],
        "inputs_removed": [n for n in old_in if n not in new_in],
        "inputs_changed": [d["name"] for d in inputs_changed_detail],
        "inputs_changed_detail": inputs_changed_detail,
        "formulas_added": [{"name": n, "formula": new_f[n]["formula"]} for n in new_f if n not in old_f],
        "formulas_removed": [{"name": n, "formula": old_f[n]["formula"]} for n in old_f if n not in new_f],
        "formulas_changed": [
            {"name": n, "before": old_f[n]["formula"], "after": new_f[n]["formula"]}
            for n in new_f
            if n in old_f and new_f[n]["formula"] != old_f[n]["formula"]
        ],
        "outputs_added": [n for n in new_o if n not in old_o],
        "outputs_removed": [n for n in old_o if n not in new_o],
        "outputs_changed": outputs_changed_detail,
        "tables_added": [n for n in new_t if n not in old_t],
        "tables_removed": [n for n in old_t if n not in new_t],
        "tables_changed": [d["name"] for d in tables_changed_detail],
        "tables_changed_detail": tables_changed_detail,
        "cases_changed": cases_changed,
        "periods_changed": (old_doc.get("periods") != new_doc.get("periods")),
        "periods_before": old_doc.get("periods"),
        "periods_after": new_doc.get("periods"),
        "metadata_changed": meta_changed,
    }


# ---------------------------------------------------------------- approval policy & promotion workflow


def validate_promotion_stages(conn, stages: list[dict[str, Any]]) -> list[dict[str, str]]:
    if not isinstance(stages, list) or len(stages) < 1 or len(stages) > 4:
        raise ValueError("stages must be a list of 1 to 4 approval stages")
    out: list[dict[str, str]] = []
    for raw in stages:
        if not isinstance(raw, dict):
            raise TypeError("each stage must be an object")
        kind = str(raw.get("kind") or "").strip().lower()
        if kind not in VALID_STAGE_KINDS:
            raise ValueError(f"invalid stage kind {kind!r} (expected one of {', '.join(VALID_STAGE_KINDS)})")
        tid = str(raw.get("id") or "").strip()
        label = clean_single_line(str(raw.get("label") or ""), 80)
        if kind != "room_peer" and not tid:
            raise ValueError(f"stage kind {kind!r} requires a non-empty id")
        if kind == "permission" and tid not in PERMISSION_BY_ID:
            raise ValueError(f"unknown permission {tid!r}")
        if kind == "role" and not conn.execute("select 1 from access_role where role_id = %s", (tid,)).fetchone():
            raise ValueError(f"unknown role {tid!r}")
        if kind == "group" and not conn.execute("select 1 from acg_group where group_id = %s", (tid,)).fetchone():
            raise ValueError(f"unknown group {tid!r}")
        if kind == "user" and not conn.execute(
            "select 1 from principal where principal_id = %s and not is_service", (tid,)
        ).fetchone():
            raise ValueError(f"unknown user {tid!r}")
        item: dict[str, str] = {"kind": kind}
        if tid:
            item["id"] = tid
        if label:
            item["label"] = label
        out.append(item)
    return out


def resolve_approval_policy(conn, target_scope: str, target_division_id: str | None = None) -> dict[str, Any]:
    """Fetch the effective approval policy for ``target_scope`` (division override first, then firm default)."""
    if target_scope == "division" and target_division_id:
        div_row = conn.execute(
            "select * from calculator_approval_policy where target_scope = 'division' and division_id = %s",
            (target_division_id,),
        ).fetchone()
        if div_row:
            return dict(div_row)
    row = conn.execute(
        "select * from calculator_approval_policy where target_scope = %s and division_id is null",
        (target_scope,),
    ).fetchone()
    if row:
        return dict(row)
    # Safe fallback if table wasn't seeded yet.
    default_stages = (
        [
            {"kind": "role", "id": "platform_admin", "label": "Platform admin"},
            {"kind": "permission", "id": "approvals.compliance", "label": "Compliance"},
        ]
        if target_scope == "global"
        else [{"kind": "permission", "id": "calculators.approve", "label": "Calculator approver"}]
    )
    return {
        "policy_id": f"cap_fallback_{target_scope}",
        "target_scope": target_scope,
        "division_id": None,
        "stages": default_stages,
        "allow_self_approve": False,
        "reminder_hours": 24,
        "ttl_hours": 168,
    }


def _stage_division_context(conn, req_row: dict[str, Any]) -> str | None:
    if req_row.get("target_division_id"):
        return str(req_row["target_division_id"])
    if req_row.get("target_space_id"):
        sp = conn.execute("select division_id from space where space_id = %s", (req_row["target_space_id"],)).fetchone()
        if sp and sp.get("division_id"):
            return str(sp["division_id"])
    return None


def principal_matches_promotion_stage(
    conn,
    principal_id: str,
    stage: dict[str, Any],
    req_row: dict[str, Any],
) -> bool:
    kind = stage.get("kind")
    tid = str(stage.get("id") or "")
    div_ctx = _stage_division_context(conn, req_row)
    if kind == "user":
        return principal_id == tid
    if kind == "group":
        return (
            conn.execute(
                "select 1 from principal_group where principal_id = %s and group_id = %s",
                (principal_id, tid),
            ).fetchone()
            is not None
        )
    if kind == "permission":
        if tid not in PERMISSION_BY_ID:
            return False
        return bool(can(conn, principal_id, tid, division_id=div_ctx))
    if kind == "role":
        scope_ids = ["*"] + ([div_ctx] if div_ctx else [])
        return (
            conn.execute(
                """
                select 1 from principal_permission
                where principal_id = %s and role_id = %s and scope_id = any(%s::text[])
                limit 1
                """,
                (principal_id, tid, scope_ids),
            ).fetchone()
            is not None
        )
    if kind == "room_peer":
        sp_id = req_row.get("target_space_id")
        if not sp_id:
            return False
        return (
            conn.execute(
                "select 1 from space_member where space_id = %s and principal_id = %s",
                (sp_id, principal_id),
            ).fetchone()
            is not None
        )
    return False


def resolve_promotion_stage_principals(
    conn,
    stage: dict[str, Any],
    req_row: dict[str, Any],
) -> list[str]:
    kind = stage.get("kind")
    tid = str(stage.get("id") or "")
    div_ctx = _stage_division_context(conn, req_row)
    scope_ids = ["*"] + ([div_ctx] if div_ctx else [])
    if kind == "user":
        row = conn.execute(
            "select principal_id from principal where principal_id = %s and active and not is_service", (tid,)
        ).fetchone()
        return [row["principal_id"]] if row else []
    if kind == "group":
        rows = conn.execute(
            """
            select pg.principal_id from principal_group pg
            join principal p on p.principal_id = pg.principal_id
            where pg.group_id = %s and p.active and not p.is_service
            """,
            (tid,),
        ).fetchall()
        return sorted({r["principal_id"] for r in rows})
    if kind == "permission":
        rows = conn.execute(
            """
            select distinct pp.principal_id
            from principal_permission pp
            join principal p on p.principal_id = pp.principal_id
            where pp.permission = %s and pp.scope_id = any(%s::text[])
              and p.active and not p.is_service
            """,
            (tid, scope_ids),
        ).fetchall()
        return sorted({r["principal_id"] for r in rows})
    if kind == "role":
        rows = conn.execute(
            """
            select distinct pp.principal_id
            from principal_permission pp
            join principal p on p.principal_id = pp.principal_id
            where pp.role_id = %s and pp.scope_id = any(%s::text[])
              and p.active and not p.is_service
            """,
            (tid, scope_ids),
        ).fetchall()
        return sorted({r["principal_id"] for r in rows})
    if kind == "room_peer":
        sp_id = req_row.get("target_space_id")
        if not sp_id:
            return []
        rows = conn.execute(
            """
            select sm.principal_id from space_member sm
            join principal p on p.principal_id = sm.principal_id
            where sm.space_id = %s and p.active and not p.is_service
            """,
            (sp_id,),
        ).fetchall()
        return sorted({r["principal_id"] for r in rows})
    return []


def can_decide_promotion_stage(
    conn,
    req_row: dict[str, Any],
    principal_id: str,
) -> tuple[bool, str | None]:
    person = conn.execute(
        "select active, is_service from principal where principal_id = %s",
        (principal_id,),
    ).fetchone()
    if not person or not person.get("active", True) or person.get("is_service"):
        return False, "account is inactive"
    if req_row.get("status") != "pending":
        return False, f"request is already {req_row.get('status')}"
    stages = req_row.get("stages") or []
    idx = int(req_row.get("current_stage") or 0)
    if idx >= len(stages):
        return False, "request has no pending stage"

    stage = stages[idx]
    prior_deciders = {s.get("decided_by") for s in stages[:idx] if s.get("decided_by")}
    if principal_id in prior_deciders:
        return False, "separation of duties: you already decided an earlier stage"

    # M6: Read snapshotted allow_self_approve from the request row itself (never mutable live policy).
    allow_self = bool(req_row.get("allow_self_approve", False))
    if principal_id == req_row.get("requested_by") and not (allow_self and idx == 0 and len(stages) == 1):
        return False, "separation of duties: requester cannot approve their own calculator promotion"

    if not principal_matches_promotion_stage(conn, principal_id, stage, req_row):
        label = stage.get("label") or stage.get("id") or stage.get("kind") or "approver"
        return False, f"stage requires {label} authority"
    return True, None


def notify_promotion_stage_in_tx(
    conn,
    req_row: dict[str, Any],
    *,
    reminder: bool = False,
) -> list[str]:
    stages = req_row.get("stages") or []
    idx = int(req_row.get("current_stage") or 0)
    if req_row.get("status") != "pending" or idx >= len(stages):
        return []
    stage = stages[idx]
    candidates = resolve_promotion_stage_principals(conn, stage, req_row)
    eligible = [pid for pid in candidates if can_decide_promotion_stage(conn, req_row, pid)[0]]
    if not eligible:
        return []
    prefix = "Reminder: " if reminder else ""
    scope_desc = req_row["target_scope"]
    if req_row.get("target_division_id"):
        scope_desc = f"division {req_row['target_division_id']}"
    elif req_row.get("target_group_id"):
        scope_desc = f"group {req_row['target_group_id']}"
    title = f"{prefix}Calculator approval needed: {req_row['title']}"
    disc_note = " (agent-discoverable)" if req_row.get("desired_agent_discoverable") else ""
    body = f"{req_row['requested_by']} requested to {req_row['request_kind']} '{req_row['title']}' to {scope_desc}{disc_note}."
    if req_row.get("rationale"):
        body += f" Rationale: {req_row['rationale']}"
    dedupe = (
        f"calc_promo_rem:{req_row['request_id']}:s{idx}:{datetime.now(UTC).strftime('%Y%m%d%H')}"
        if reminder
        else f"calc_promo:{req_row['request_id']}:s{idx}"
    )
    return notify(
        conn,
        eligible,
        kind="calculator.approval_requested",
        severity="action",
        title=title,
        safe_title=title,
        body=body,
        link="/inbox",
        dedupe_key=dedupe,
        source={
            "calculator_promotion_id": req_row["request_id"],
            "target_scope": req_row["target_scope"],
            "slug": req_row["target_slug"],
            "stage": idx + 1,
        },
    )


def apply_calculator_promotion_in_tx(
    conn,
    req_row: dict[str, Any],
    *,
    actor: str = "system",
) -> dict[str, Any]:
    """Atomically and idempotently publish an approved promotion snapshot into `calculator_def`."""
    cur = conn.execute(
        "select * from calculator_promotion_request where request_id = %s for update",
        (req_row["request_id"],),
    ).fetchone()
    if not cur:
        raise ValueError("unknown promotion request")
    if cur["status"] == "applied":
        return dict(cur)
    # C1: Apply ONLY from `approved`, never from `pending`, and assert every stage is approved.
    if cur["status"] != "approved":
        raise ValueError(f"cannot apply promotion request in status {cur['status']!r}; must be 'approved'")
    stages = list(cur.get("stages") or [])
    if not stages or int(cur.get("current_stage") or 0) != len(stages) or any(s.get("status") != "approved" for s in stages):
        raise ValueError("cannot apply promotion request: not all approval stages are approved")

    if cur.get("document_snapshot") is None:
        raise ValueError("promotion snapshot is missing or redacted")
    doc = deepcopy(cur["document_snapshot"])
    model = sm.load(doc)
    _raw, sha = document_digest(doc)
    if sha != cur["document_sha256"]:
        raise ValueError("promotion snapshot integrity check failed (SHA-256 mismatch)")
    hl = words.headline(model)
    test_cases = list(cur.get("test_cases_snapshot") or [])

    conn.execute("select set_config('conclave.actor', %s, true)", (actor,))

    # Locate existing target calculator and enforce H1 (exact scope+scope_id match) and M7 (non-archived).
    target: dict[str, Any] | None = None
    if cur.get("target_calc_id"):
        target = conn.execute(
            "select * from calculator_def where calc_id = %s for update",
            (cur["target_calc_id"],),
        ).fetchone()
        if not target:
            raise ValueError("target calculator no longer exists")
        if target["status"] == "archived":
            raise ValueError("target calculator has been archived and cannot be updated")
        if (
            target["scope"] != cur["target_scope"]
            or target.get("space_id") != cur.get("target_space_id")
            or target.get("group_id") != cur.get("target_group_id")
            or target.get("division_id") != cur.get("target_division_id")
        ):
            raise ValueError("target_calc_id does not belong to the requested target scope")
    else:
        scope = cur["target_scope"]
        if scope == "global":
            existing_at_slug = conn.execute(
                "select * from calculator_def where scope = 'global' and slug = %s and status <> 'archived' for update",
                (cur["target_slug"],),
            ).fetchone()
        elif scope == "division":
            existing_at_slug = conn.execute(
                "select * from calculator_def where scope = 'division' and division_id = %s and slug = %s and status <> 'archived' for update",
                (cur["target_division_id"], cur["target_slug"]),
            ).fetchone()
        elif scope == "group":
            existing_at_slug = conn.execute(
                "select * from calculator_def where scope = 'group' and group_id = %s and slug = %s and status <> 'archived' for update",
                (cur["target_group_id"], cur["target_slug"]),
            ).fetchone()
        elif scope == "space":
            existing_at_slug = conn.execute(
                "select * from calculator_def where scope = 'space' and space_id = %s and slug = %s and status <> 'archived' for update",
                (cur["target_space_id"], cur["target_slug"]),
            ).fetchone()
        else:
            existing_at_slug = None
        # M4: Never let a 'publish' silently overwrite a calculator that appeared while pending!
        if existing_at_slug is not None:
            if cur["request_kind"] == "publish":
                raise ValueError(
                    f"a calculator with slug '{cur['target_slug']}' already exists in this scope; submit an update request instead"
                )
            target = existing_at_slug

    space_epoch = 0
    if cur["target_scope"] == "space" and cur.get("target_space_id"):
        sp_row = conn.execute(
            "select current_epoch from space where space_id = %s", (cur["target_space_id"],)
        ).fetchone()
        if not sp_row:
            raise ValueError("target space no longer exists")
        space_epoch = int(sp_row["current_epoch"])

    try:
        if cur["request_kind"] == "enable_discovery":
            if target is None:
                raise ValueError("target calculator for enable_discovery not found")
            applied_calc_id = target["calc_id"]
            applied_version = int(target["active_version"])
            conn.execute(
                """
                update calculator_def
                set agent_discoverable = %s,
                    when_to_use = case when %s <> '' then %s else when_to_use end,
                    updated_by = %s,
                    updated_at = now()
                where calc_id = %s
                """,
                (
                    bool(cur["desired_agent_discoverable"]),
                    cur.get("when_to_use") or "",
                    cur.get("when_to_use") or "",
                    actor,
                    applied_calc_id,
                ),
            )
        elif target is not None:
            applied_calc_id = target["calc_id"]
            top = conn.execute(
                "select coalesce(max(version), 0) as v from calculator_def_version where calc_id = %s",
                (applied_calc_id,),
            ).fetchone()
            applied_version = int(top["v"] or 0) + 1
            conn.execute(
                """
                insert into calculator_def_version (
                  calc_version_id, calc_id, version, document, document_sha256,
                  test_cases, headline, change_note, approved_request_id, created_by
                )
                values (%s, %s, %s, %s::jsonb, %s, %s::jsonb, %s::jsonb, %s, %s, %s)
                """,
                (
                    new_id("clv"),
                    applied_calc_id,
                    applied_version,
                    json.dumps(doc),
                    sha,
                    json.dumps(test_cases),
                    json.dumps(hl),
                    cur.get("rationale") or f"Approved promotion {cur['request_id']}",
                    cur["request_id"],
                    cur["requested_by"],
                ),
            )
            conn.execute(
                """
                update calculator_def
                set title = %s,
                    description = %s,
                    when_to_use = %s,
                    category = %s,
                    tags = %s,
                    agent_discoverable = %s,
                    active_version = %s,
                    created_epoch = case when scope = 'space' then greatest(created_epoch, %s) else created_epoch end,
                    updated_by = %s,
                    updated_at = now()
                where calc_id = %s
                """,
                (
                    cur["title"],
                    cur.get("description") or "",
                    cur.get("when_to_use") or "",
                    cur.get("category") or "Custom",
                    list(cur.get("tags") or []),
                    bool(cur["desired_agent_discoverable"]),
                    applied_version,
                    space_epoch,
                    actor,
                    applied_calc_id,
                ),
            )
        else:
            applied_calc_id = new_id("clc")
            applied_version = 1
            conn.execute(
                """
                insert into calculator_def (
                  calc_id, slug, scope, space_id, group_id, division_id, created_epoch,
                  title, description, when_to_use, category, tags,
                  agent_discoverable, status, active_version, origin_calc_id,
                  is_builtin, created_by, updated_by
                )
                values (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, 'active', 1, %s, false, %s, %s)
                """,
                (
                    applied_calc_id,
                    cur["target_slug"],
                    cur["target_scope"],
                    cur.get("target_space_id"),
                    cur.get("target_group_id"),
                    cur.get("target_division_id"),
                    space_epoch,
                    cur["title"],
                    cur.get("description") or "",
                    cur.get("when_to_use") or "",
                    cur.get("category") or "Custom",
                    list(cur.get("tags") or []),
                    bool(cur["desired_agent_discoverable"]),
                    cur["source_calc_id"],
                    cur["requested_by"],
                    actor,
                ),
            )
            conn.execute(
                """
                insert into calculator_def_version (
                  calc_version_id, calc_id, version, document, document_sha256,
                  test_cases, headline, change_note, approved_request_id, created_by
                )
                values (%s, %s, 1, %s::jsonb, %s, %s::jsonb, %s::jsonb, %s, %s, %s)
                """,
                (
                    new_id("clv"),
                    applied_calc_id,
                    json.dumps(doc),
                    sha,
                    json.dumps(test_cases),
                    json.dumps(hl),
                    cur.get("rationale") or f"Approved promotion {cur['request_id']}",
                    cur["request_id"],
                    cur["requested_by"],
                ),
            )
    except psycopg.errors.UniqueViolation as exc:
        raise ValueError(f"slug '{cur['target_slug']}' is already in use in this scope") from exc

    updated = conn.execute(
        """
        update calculator_promotion_request
        set status = 'applied',
            applied_calc_id = %s,
            applied_version = %s,
            applied_at = now(),
            updated_at = now()
        where request_id = %s
        returning *
        """,
        (applied_calc_id, applied_version, cur["request_id"]),
    ).fetchone()
    return dict(updated)


def require_calculators_enabled(conn, principal_id: str, space_id: str | None = None) -> None:
    if not is_feature_enabled(conn, "calculators", principal_id, space_id=space_id):
        raise HTTPException(403, "Calculators are disabled by feature flag policy.")


def require_user_authoring_enabled(conn, principal_id: str, space_id: str | None = None) -> None:
    if not is_feature_enabled(conn, "calculators.user_authoring", principal_id, space_id=space_id):
        raise HTTPException(403, "User-created calculators are disabled by feature flag policy.")


@periodic("calculator-promotions-sweep", seconds=15)
def sweep_calculator_promotions(conn) -> dict[str, int]:
    """Core backstop for overdue pending promotions and approved-but-not-yet-applied promotions."""
    expired = 0
    applied = 0

    # M10 + H2: Filter overdue pending rows directly in SQL (no snapshot loading) and redact snapshots on expiry.
    overdue_rows = conn.execute(
        """
        select request_id, requested_by, title
        from calculator_promotion_request
        where status = 'pending'
          and created_at + make_interval(hours => greatest(coalesce(ttl_hours, 168), 1)) <= now()
        for update skip locked
        limit 200
        """
    ).fetchall()
    for req in overdue_rows:
        try:
            with conn.transaction():
                conn.execute(
                    """
                    update calculator_promotion_request
                    set status = 'expired',
                        document_snapshot = null,
                        test_cases_snapshot = null,
                        decision_reason = 'Approval window expired',
                        updated_at = now()
                    where request_id = %s and status = 'pending'
                    """,
                    (req["request_id"],),
                )
                notify(
                    conn,
                    [req["requested_by"]],
                    kind="approval.decided",
                    severity="info",
                    title=f"Calculator promotion expired: {req['title']}",
                    body="The approval window expired before all stages were decided.",
                    link="/scenarios",
                    dedupe_key=f"calc_promo_dec:{req['request_id']}:expired",
                    source={"calculator_promotion_id": req["request_id"]},
                )
                expired += 1
        except Exception:
            log.warning("calculator promotion expiry sweep failed for %s", req["request_id"], exc_info=True)

    approved_rows = conn.execute(
        """
        select request_id, requested_by, stages
        from calculator_promotion_request
        where status = 'approved'
        for update skip locked
        limit 50
        """
    ).fetchall()
    for req in approved_rows:
        stages = req.get("stages") or []
        actor = (stages[-1].get("decided_by") if stages else None) or req["requested_by"]
        try:
            with conn.transaction():
                apply_calculator_promotion_in_tx(conn, dict(req), actor=actor)
                applied += 1
        except Exception as exc:  # noqa: BLE001
            log.warning("calculator promotion apply sweep failed for %s: %s", req["request_id"], exc)
            try:
                with conn.transaction():
                    conn.execute(
                        """
                        update calculator_promotion_request
                        set status = 'cancelled',
                            document_snapshot = null,
                            test_cases_snapshot = null,
                            decision_reason = %s,
                            updated_at = now()
                        where request_id = %s and status = 'approved'
                        """,
                        (str(exc)[:500], req["request_id"]),
                    )
            except Exception:
                log.warning("failed to cancel poison promotion row %s", req["request_id"], exc_info=True)

    return {"expired": expired, "applied": applied}
