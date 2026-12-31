from __future__ import annotations

from typing import Any

from conclave_policy import groups_of

from session_svc.calculators.library.access import viewer_divisions
from session_svc.calculators.library.builtin_sync import ensure_builtin_library_calculators
from session_svc.calculators.library.text_cleaning import VALID_SCOPES
from session_svc.features.evaluation import is_feature_enabled


def _division_and_group_reach(
    conn, space: dict[str, Any], requester, sp_kind, sp_id, allowed_divs: set[str], allowed_groups: set[str]
):
    if sp_kind == "division":
        div_id = space.get("division_id")
        if div_id:
            allowed_divs = {div_id}
            d_row = conn.execute(
                "select group_ids from division where division_id = %s", (div_id,)
            ).fetchone()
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
                common_groups = set.intersection(*grp_sets) if grp_sets else set()
                allowed_groups = div_groups & common_groups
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
        div_sets = [set(viewer_divisions(conn, mid)) for mid in member_ids]
        grp_sets = [set(groups_of(conn, mid)) for mid in member_ids]
        allowed_divs = set.intersection(*div_sets) if div_sets else set()
        allowed_groups = set.intersection(*grp_sets) if grp_sets else set()
    return allowed_divs, allowed_groups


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
        allow_personal = is_feature_enabled(conn, "calculators", requester, space_id=sp_id)
        allowed_divs = set(viewer_divisions(conn, requester))
        allowed_groups = set(groups_of(conn, requester))
    else:
        allowed_divs, allowed_groups = _division_and_group_reach(
            conn, space, requester, sp_kind, sp_id, allowed_divs, allowed_groups
        )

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

    seen_slugs: set[str] = set()
    out: list[dict[str, Any]] = []
    for r in sorted(
        rows,
        key=lambda r: -VALID_SCOPES.index(r["scope"]) if r["required_for"] and r["agent_discoverable"] else 1,
    ):
        if r["slug"] not in seen_slugs:
            seen_slugs.add(r["slug"])
            out.append(dict(r))
    return out
