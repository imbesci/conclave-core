from __future__ import annotations

from typing import Any

from conclave_labels import label_set_readable
from conclave_policy import groups_of

from session_svc.documents.slide_packs.access import _member_divisions
from session_svc.documents.slide_packs.schemas import ScopeKind
from session_svc.documents.slide_packs.validation import _SCOPE_RANK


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
