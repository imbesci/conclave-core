from __future__ import annotations

_SCOPE_RANK = {"global": 0, "division": 1, "group": 2, "space": 3, "user": 4}


_SANDBOX_PYTHON_TOOLS = frozenset({"sandbox.python", "sandbox.exec", "sandbox.job_status"})


_OFFICE_TOOLS = frozenset(
    {
        "sandbox.office_create",
        "sandbox.office_mutate",
        "sandbox.render_deliverable",
        "sandbox.office_inspect",
        "sandbox.office_preview_slides",
        "sandbox.office_export_html",
        "sandbox.office_slide_packs",
        "sandbox.office_slide_pack_inspect",
    }
)


def _broker_feature_enabled(conn, feature_key: str, principal_id: str, space_row: dict | None) -> bool:
    flag = conn.execute(
        "select feature_key, default_enabled, kill_switched, private_room_policy from feature_flag where feature_key = %s",
        (feature_key,),
    ).fetchone()
    if not flag:
        return True
    if flag["kill_switched"]:
        return False
    rules = conn.execute(
        """select scope_kind, scope_id, effect from feature_flag_rule
           where feature_key = %s and (expires_at is null or expires_at > now())""",
        (feature_key,),
    ).fetchall()
    if not rules:
        return bool(flag["default_enabled"])

    space_id = space_row["space_id"] if space_row else None
    space_div = space_row.get("division_id") if (space_row and space_row.get("kind") == "division") else None

    def _eval_actor(pid: str) -> bool:
        groups = {
            r["group_id"]
            for r in conn.execute(
                "select group_id from principal_group where principal_id = %s", (pid,)
            ).fetchall()
        }
        divs = set()
        if groups:
            for d in conn.execute("select division_id, group_ids from division").fetchall():
                if set(d["group_ids"] or []) & groups:
                    divs.add(d["division_id"])
        eff_divs = {space_div} if space_div else divs
        best_rank = -1
        best_effects: list[str] = []
        for r in rules:
            sk, sid = r["scope_kind"], r["scope_id"]
            if (
                (sk == "global" and sid == "*")
                or (sk == "division" and sid in eff_divs)
                or (sk == "group" and sid in groups)
                or (sk == "space" and space_id is not None and sid == space_id)
                or (sk == "user" and sid == pid)
            ):
                rank = _SCOPE_RANK.get(sk, -1)
                if rank > best_rank:
                    best_rank = rank
                    best_effects = [r["effect"]]
                elif rank == best_rank:
                    best_effects.append(r["effect"])
        if best_rank >= 0:
            return "deny" not in best_effects and "allow" in best_effects
        return bool(flag["default_enabled"])

    if not _eval_actor(principal_id):
        return False
    if space_row and space_row.get("kind") == "private":
        prp = flag.get("private_room_policy")
        if not prp:
            pc_row = conn.execute(
                "select feature_private_room_policy from platform_config order by version desc limit 1"
            ).fetchone()
            prp = (pc_row.get("feature_private_room_policy") if pc_row else None) or "acting_user"
        if prp == "intersection":
            others = conn.execute(
                """select sm.principal_id from space_member sm join principal p on p.principal_id = sm.principal_id
                   where sm.space_id = %s and p.active and not p.is_service and sm.principal_id <> %s""",
                (space_id, principal_id),
            ).fetchall()
            for m in others:
                if not _eval_actor(m["principal_id"]):
                    return False
    return True


def _broker_feature_denial(
    conn, task: dict, space_row: dict | None, server: str, eff_tools: list[str]
) -> str | None:
    pid = task["requested_by"]
    if server == "actions":
        if not _broker_feature_enabled(conn, "outbound_actions", pid, space_row):
            return f"{eff_tools[0]} is disabled by feature flag policy"
        if "actions.teams_send" in eff_tools and not _broker_feature_enabled(
            conn, "microsoft_teams", pid, space_row
        ):
            return "actions.teams_send is disabled by feature flag policy"
    elif server == "sandbox":
        py_on = _broker_feature_enabled(conn, "sandbox_python", pid, space_row)
        off_on = _broker_feature_enabled(conn, "office_deliverables", pid, space_row)
        if not py_on and not off_on:
            return f"{eff_tools[0]} is disabled by feature flag policy"
        if any(t in _SANDBOX_PYTHON_TOOLS for t in eff_tools) and not py_on:
            return f"{eff_tools[0]} is disabled by feature flag policy"
        if any(t in _OFFICE_TOOLS for t in eff_tools) and not off_on:
            return f"{eff_tools[0]} is disabled by feature flag policy"
    elif server not in ("store1", "docs", "crm") and not _broker_feature_enabled(
        conn, "custom_connectors", pid, space_row
    ):
        return f"custom connector {server} is disabled by feature flag policy"
    return None
