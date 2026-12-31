from __future__ import annotations

import json
from typing import Any

from session_svc.features.catalog import CATALOG_BY_KEY, DEFAULT_APPROVAL_POLICY, FEATURE_CATALOG, SCOPE_RANK


def ensure_feature_catalog(conn) -> None:
    """Idempotently ensure every catalogued feature exists in ``feature_flag`` (called when they are listed or changed)."""
    existing = {r["feature_key"] for r in conn.execute("select feature_key from feature_flag").fetchall()}
    missing = [spec for spec in FEATURE_CATALOG if spec.key not in existing]
    if not missing:
        return
    parents = [s for s in missing if s.parent_key is None]
    children = [s for s in missing if s.parent_key is not None]
    for spec in (*parents, *children):
        conn.execute(
            """
            insert into feature_flag (
              feature_key, parent_key, category, display_name, description,
              default_enabled, owners, approval_policy
            )
            values (%s, %s, %s, %s, %s, %s, %s::jsonb, %s::jsonb)
            on conflict (feature_key) do nothing
            """,
            (
                spec.key,
                spec.parent_key,
                spec.category,
                spec.display_name,
                spec.description,
                spec.default_enabled,
                json.dumps(list(spec.default_owners)),
                json.dumps(DEFAULT_APPROVAL_POLICY),
            ),
        )


def get_feature_settings(conn, *, who: bool = False) -> dict[str, Any]:
    """The firm-wide feature settings, in the shape the API has always given them.

    There is one, the private-room policy, and it is a column of ``platform_config``: changing it writes the next
    version of the platform settings. ``who`` also finds out who gave it its present value and when, which is the
    first version since it last had another one.
    """
    row = conn.execute(
        "select version, feature_private_room_policy as policy from platform_config order by version desc limit 1"
    ).fetchone()
    out = {
        "only_row": True,
        "private_room_policy": row["policy"] if row else "acting_user",
        "updated_by": "system",
        "updated_at": None,
    }
    if row and who:
        since = conn.execute(
            """select p.changed_by, p.created_at from platform_config p
               where p.version > coalesce((select max(d.version) from platform_config d
                                           where d.feature_private_room_policy <> %s), 0)
               order by p.version limit 1""",
            (row["policy"],),
        ).fetchone()
        if since and since["changed_by"] != "system":
            out |= {"updated_by": since["changed_by"], "updated_at": since["created_at"]}
        elif since:
            out["updated_at"] = since["created_at"]
    return out


def _principal_context(conn, principal_id: str) -> tuple[set[str], set[str]]:
    """Return ``(groups, division_ids)`` for ``principal_id``."""
    groups = {
        r["group_id"]
        for r in conn.execute(
            "select group_id from principal_group where principal_id = %s", (principal_id,)
        ).fetchall()
    }
    divisions: set[str] = set()
    if groups:
        for d in conn.execute("select division_id, group_ids from division").fetchall():
            if set(d["group_ids"] or []) & groups:
                divisions.add(d["division_id"])
    return groups, divisions


def _eval_single_flag_for_actor(
    flag: dict[str, Any],
    rules: list[dict[str, Any]],
    *,
    principal_id: str,
    groups: set[str],
    divisions: set[str],
    space_id: str | None = None,
    space_division_id: str | None = None,
) -> bool:
    if flag.get("kill_switched"):
        return False

    best_rank = -1
    best_effects: list[str] = []

    eff_divisions = {space_division_id} if space_division_id else divisions
    for r in rules:
        sk = r["scope_kind"]
        sid = r["scope_id"]
        matched = (
            (sk == "global" and sid == "*")
            or (sk == "division" and sid in eff_divisions)
            or (sk == "group" and sid in groups)
            or (sk == "space" and space_id is not None and sid == space_id)
            or (sk == "user" and sid == principal_id)
        )
        if not matched:
            continue
        rank = SCOPE_RANK.get(sk, -1)
        if rank > best_rank:
            best_rank = rank
            best_effects = [r["effect"]]
        elif rank == best_rank:
            best_effects.append(r["effect"])

    if best_rank >= 0:
        return "deny" not in best_effects and "allow" in best_effects

    return bool(flag.get("default_enabled", True))


def _apply_parent_cascade(flags_by_key: dict[str, dict[str, Any]], raw: dict[str, bool]) -> dict[str, bool]:
    out = dict(raw)
    for key, flag in flags_by_key.items():
        cur_parent = flag.get("parent_key")
        while cur_parent:
            if not out.get(cur_parent, True):
                out[key] = False
                break
            parent_row = flags_by_key.get(cur_parent)
            cur_parent = parent_row.get("parent_key") if parent_row else None
    return out


def _apply_rules_to_features(
    conn, principal_id: str, space_id: str | None, flags, flags_by_key
) -> dict[str, bool]:
    active_rules = conn.execute(
        """
        select feature_key, scope_kind, scope_id, effect
        from feature_flag_rule
        where expires_at is null or expires_at > now()
        """
    ).fetchall()

    if not active_rules:
        firm = {f["feature_key"]: bool(f["default_enabled"] and not f["kill_switched"]) for f in flags}
        return _apply_parent_cascade(flags_by_key, firm)

    settings = get_feature_settings(conn)
    rules_by_key: dict[str, list[dict[str, Any]]] = {}
    for r in active_rules:
        rules_by_key.setdefault(r["feature_key"], []).append(r)

    space = (
        conn.execute(
            "select space_id, kind, division_id from space where space_id = %s", (space_id,)
        ).fetchone()
        if space_id
        else None
    )
    space_div = space.get("division_id") if (space and space.get("kind") == "division") else None

    groups, divisions = _principal_context(conn, principal_id)
    acting_raw = {
        key: _eval_single_flag_for_actor(
            flag,
            rules_by_key.get(key, ()),
            principal_id=principal_id,
            groups=groups,
            divisions=divisions,
            space_id=space["space_id"] if space else None,
            space_division_id=space_div,
        )
        for key, flag in flags_by_key.items()
    }
    acting_resolved = _apply_parent_cascade(flags_by_key, acting_raw)

    if not space or space.get("kind") != "private":
        return acting_resolved

    firm_policy = settings.get("private_room_policy") or "acting_user"
    intersection_keys = [
        key
        for key, flag in flags_by_key.items()
        if (flag.get("private_room_policy") or firm_policy) == "intersection"
        and acting_resolved.get(key, False)
    ]
    if not intersection_keys:
        return acting_resolved

    member_rows = conn.execute(
        """
        select sm.principal_id
        from space_member sm
        join principal p on p.principal_id = sm.principal_id
        where sm.space_id = %s and p.active and not p.is_service and sm.principal_id <> %s
        """,
        (space["space_id"], principal_id),
    ).fetchall()
    if not member_rows:
        return acting_resolved

    result = dict(acting_resolved)
    for m in member_rows:
        mid = m["principal_id"]
        m_groups, m_divs = _principal_context(conn, mid)
        m_raw = {
            key: _eval_single_flag_for_actor(
                flag,
                rules_by_key.get(key, ()),
                principal_id=mid,
                groups=m_groups,
                divisions=m_divs,
                space_id=space["space_id"],
            )
            for key, flag in flags_by_key.items()
        }
        m_resolved = _apply_parent_cascade(flags_by_key, m_raw)
        for key in intersection_keys:
            if not m_resolved.get(key, False):
                result[key] = False
    return _apply_parent_cascade(flags_by_key, result)


def evaluate_features(
    conn,
    principal_id: str,
    *,
    space_id: str | None = None,
) -> dict[str, bool]:
    """Resolve the effective boolean flag map for ``principal_id`` (optionally scoped to ``space_id``).

    Pure read-only query path; fast-paths when no rule is active, as the answer is then the same for everybody.
    """
    flags = conn.execute(
        "select feature_key, parent_key, default_enabled, kill_switched, private_room_policy from feature_flag"
    ).fetchall()
    if not flags:
        return {spec.key: spec.default_enabled for spec in FEATURE_CATALOG}
    flags_by_key = {f["feature_key"]: f for f in flags}

    return _apply_rules_to_features(conn, principal_id, space_id, flags, flags_by_key)


def is_feature_enabled(
    conn,
    feature_key: str,
    principal_id: str,
    *,
    space_id: str | None = None,
) -> bool:
    eff = evaluate_features(conn, principal_id, space_id=space_id)
    spec = CATALOG_BY_KEY.get(feature_key)
    return bool(eff.get(feature_key, spec.default_enabled if spec else True))


def is_firm_feature_enabled(conn, feature_key: str) -> bool:
    """Fast firm-wide check for background workers/schedulers (respects kill switch, parent cascade, global rules)."""
    rows = conn.execute(
        "select feature_key, parent_key, default_enabled, kill_switched from feature_flag"
    ).fetchall()
    if not rows:
        return True
    by_key = {r["feature_key"]: r for r in rows}
    cur: str | None = feature_key
    while cur:
        row = by_key.get(cur)
        if not row:
            break
        if row["kill_switched"]:
            return False
        g_rule = conn.execute(
            """
            select effect from feature_flag_rule
            where feature_key = %s and scope_kind = 'global' and scope_id = '*'
              and (expires_at is null or expires_at > now())
            limit 1
            """,
            (cur,),
        ).fetchone()
        if g_rule:
            if g_rule["effect"] == "deny":
                has_allow = conn.execute(
                    """
                    select 1 from feature_flag_rule
                    where feature_key = %s and scope_kind <> 'global' and effect = 'allow'
                      and (expires_at is null or expires_at > now())
                    limit 1
                    """,
                    (cur,),
                ).fetchone()
                if not has_allow:
                    return False
        elif not row["default_enabled"]:
            has_allow = conn.execute(
                """
                select 1 from feature_flag_rule
                where feature_key = %s and effect = 'allow' and (expires_at is null or expires_at > now())
                limit 1
                """,
                (cur,),
            ).fetchone()
            if not has_allow:
                return False
        cur = row.get("parent_key")
    return True


def globally_disabled_feature_tools(conn) -> list[str]:
    """Tool patterns disabled firm-wide (kill-switched or default_enabled=false with no allow overrides)."""
    flags = {f["feature_key"]: f for f in conn.execute("select * from feature_flag").fetchall()}
    if not flags:
        return []
    allow_rules = {
        r["feature_key"]
        for r in conn.execute(
            """
            select distinct feature_key
            from feature_flag_rule
            where effect = 'allow' and (expires_at is null or expires_at > now())
            """
        ).fetchall()
    }
    global_denies = {
        r["feature_key"]
        for r in conn.execute(
            """
            select distinct feature_key
            from feature_flag_rule
            where scope_kind = 'global' and scope_id = '*' and effect = 'deny'
              and (expires_at is null or expires_at > now())
            """
        ).fetchall()
    }

    def _is_globally_off(key: str) -> bool:
        f = flags.get(key)
        p = flags.get(f.get("parent_key")) if (f and f.get("parent_key")) else None
        killed = bool((f and f.get("kill_switched")) or (p and p.get("kill_switched")))
        off_everywhere = bool(
            f and (not f.get("default_enabled", True) or key in global_denies) and key not in allow_rules
        ) or bool(
            p
            and (not p.get("default_enabled", True) or f.get("parent_key") in global_denies)
            and f.get("parent_key") not in allow_rules
        )
        return killed or off_everywhere

    patterns: set[str] = set()
    for spec in FEATURE_CATALOG:
        if not spec.tool_patterns:
            continue
        if _is_globally_off(spec.key):
            patterns.update(spec.tool_patterns)
    if _is_globally_off("sandbox_python") and _is_globally_off("office_deliverables"):
        patterns.add("sandbox.*")
    return sorted(patterns)


def disabled_tools_for_task(conn, task: dict[str, Any], space: dict[str, Any] | None) -> list[str]:
    """Tool patterns blocked for ``task`` because their owning feature flag is disabled for this requester/space."""
    requester = task.get("requested_by") or ""
    space_id = space.get("space_id") if space else task.get("space_id")
    eff = evaluate_features(conn, requester, space_id=space_id)
    disabled: list[str] = []
    for spec in FEATURE_CATALOG:
        if spec.tool_patterns and not eff.get(spec.key, True):
            disabled.extend(spec.tool_patterns)
    if not eff.get("sandbox_python", True) and not eff.get("office_deliverables", True):
        disabled.append("sandbox.*")
    return sorted(set(disabled))
