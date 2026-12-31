from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from conclave_labels import label_set_readable
from conclave_policy import viewer_permitted

from session_svc.files.uploads.room_files import _room_file_min_epoch
from session_svc.memory.reading_rights import _personal_min_non_revoked_epoch
from session_svc.memory.sharing_barriers import (
    _is_bridged_space,
    _private_room_allowed_divisions,
    member_divisions,
    share_barriers_compatible,
)


def _add_session_and_room_memories(
    conn,
    acting_user: str,
    epoch_num: int,
    thread_root_id: str | None,
    sp_id,
    sp_kind,
    eff_permitted,
    agent_min_epoch,
    personal_min_epoch,
    now,
    eligible: list[dict[str, Any]],
    seen_ids: set[str],
    _add_exclusion,
) -> None:
    sess_rows = conn.execute(
        """
        select m.*, coalesce(p.display_name, m.created_by) as created_by_name,
               coalesce(u.hit_count, 0) as hit_count, u.last_used_at
        from memory m
        left join principal p on p.principal_id = m.created_by
        left join memory_usage u on u.memory_id = m.memory_id
        where m.scope = 'session'
          and m.space_id = %s
          and m.owner_id = %s
          and m.status in ('active', 'candidate')
        order by m.created_at asc
        """,
        (sp_id, acting_user),
    ).fetchall()
    for r in sess_rows:
        rd = dict(r)
        if rd["status"] != "active":
            _add_exclusion(rd, "Unconfirmed candidate (not active)")
            continue
        if rd.get("valid_until") and rd["valid_until"] <= now:
            _add_exclusion(rd, "Expired")
            continue
        if thread_root_id:
            if rd.get("thread_root_id") not in (None, thread_root_id):
                _add_exclusion(rd, "Scoped to a different thread")
                continue
        elif rd.get("thread_root_id") is not None:
            _add_exclusion(rd, "Scoped to a sub-thread")
            continue
        ep = int(rd.get("epoch") or 1)
        if sp_kind == "personal":
            if ep < personal_min_epoch or ep > epoch_num:
                _add_exclusion(rd, "Predates a revocation boundary")
                continue
        elif ep < agent_min_epoch or ep > epoch_num:
            _add_exclusion(rd, "Pre-join room epoch")
            continue
        if not label_set_readable(rd.get("label_ids") or [], eff_permitted):
            _add_exclusion(rd, "Labels exceed current room/viewer entitlements")
            continue
        rd["effective_scope"] = "session"
        eligible.append(rd)
        seen_ids.add(rd["memory_id"])

    space_rows = conn.execute(
        """
        select m.*, coalesce(p.display_name, m.created_by) as created_by_name,
               coalesce(u.hit_count, 0) as hit_count, u.last_used_at
        from memory m
        left join principal p on p.principal_id = m.created_by
        left join memory_usage u on u.memory_id = m.memory_id
        where m.scope = 'space'
          and m.space_id = %s
          and m.status in ('active', 'candidate')
        order by m.created_at desc
        limit 200
        """,
        (sp_id,),
    ).fetchall()
    for r in space_rows:
        rd = dict(r)
        if rd["status"] != "active":
            _add_exclusion(rd, "Unconfirmed candidate (not active)")
            continue
        if rd.get("valid_until") and rd["valid_until"] <= now:
            _add_exclusion(rd, "Expired")
            continue
        ep = int(rd.get("epoch") or 0)
        if sp_kind == "private" and (ep < agent_min_epoch or ep > epoch_num):
            _add_exclusion(rd, "Pre-join room epoch (hidden from agents)")
            continue
        if ep > epoch_num:
            continue
        if not label_set_readable(rd.get("label_ids") or [], eff_permitted):
            _add_exclusion(rd, "Labels exceed current room/viewer entitlements")
            continue
        rd["effective_scope"] = "space"
        eligible.append(rd)
        seen_ids.add(rd["memory_id"])


def _add_personal_and_shared_memories(
    conn,
    acting_user: str,
    sp_kind,
    eff_permitted,
    has_bridge,
    now,
    eligible: list[dict[str, Any]],
    seen_ids: set[str],
    _add_exclusion,
) -> None:
    pers_rows = conn.execute(
        """
        select m.*, coalesce(p.display_name, m.created_by) as created_by_name,
               coalesce(u.hit_count, 0) as hit_count, u.last_used_at
        from memory m
        left join principal p on p.principal_id = m.created_by
        left join memory_usage u on u.memory_id = m.memory_id
        where m.scope = 'personal'
          and m.owner_id = %s
          and m.status in ('active', 'candidate')
        order by m.updated_at desc
        limit 400
        """,
        (acting_user,),
    ).fetchall()
    for r in pers_rows:
        rd = dict(r)
        if rd["status"] != "active":
            _add_exclusion(rd, "Learning candidate (not yet confirmed)")
            continue
        if rd.get("valid_until") and rd["valid_until"] <= now:
            _add_exclusion(rd, "Expired")
            continue
        if sp_kind != "personal":
            if has_bridge:
                _add_exclusion(rd, "Suppressed in bridged rooms")
                continue
            if not rd.get("shared_room_opt_in"):
                _add_exclusion(rd, "Personal memory (not opted in for shared rooms)")
                continue
            if rd.get("authority") != "directive" or rd.get("label_ids") or rd.get("untrusted"):
                _add_exclusion(rd, "Only unlabelled style directives may opt into shared rooms")
                continue
        if not label_set_readable(rd.get("label_ids") or [], eff_permitted):
            _add_exclusion(rd, "Labels exceed current room/viewer entitlements")
            continue
        rd["effective_scope"] = "personal"
        eligible.append(rd)
        seen_ids.add(rd["memory_id"])

    share_rows = conn.execute(
        """
        select m.*, sh.share_id, sh.owner_id as share_owner_id, sh.accepted_version, sh.accepted_sha256,
               sh.accepted_title, sh.accepted_body, sh.accepted_authority,
               coalesce(p.display_name, sh.owner_id) as created_by_name,
               coalesce(u.hit_count, 0) as hit_count, u.last_used_at
        from memory_share sh
        join memory m on m.memory_id = sh.memory_id
        join principal p on p.principal_id = sh.owner_id
        left join memory_usage u on u.memory_id = m.memory_id
        where sh.recipient_id = %s
          and sh.status = 'accepted'
          and p.active
          and not p.is_service
          and m.status = 'active'
        order by sh.updated_at desc
        limit 200
        """,
        (acting_user,),
    ).fetchall()
    for r in share_rows:
        rd = dict(r)
        if rd["memory_id"] in seen_ids:
            continue
        if rd.get("valid_until") and rd["valid_until"] <= now:
            continue
        if sp_kind != "personal":
            continue
        if not label_set_readable(rd.get("label_ids") or [], eff_permitted):
            continue
        if not share_barriers_compatible(conn, rd["share_owner_id"], acting_user):
            continue
        if rd.get("accepted_version") is not None and int(rd["version"]) > int(rd["accepted_version"]):
            if rd.get("accepted_body"):
                rd["title"] = rd.get("accepted_title") or rd["title"]
                rd["body"] = rd["accepted_body"]
                rd["authority"] = rd.get("accepted_authority") or rd["authority"]
                rd["needs_reacceptance"] = True
            else:
                rd["authority"] = "data"
                rd["needs_reacceptance"] = True
        else:
            rd["needs_reacceptance"] = False
        rd["effective_scope"] = "shared"
        eligible.append(rd)
        seen_ids.add(rd["memory_id"])


def _add_division_memories(
    conn, eff_permitted, now, allowed_divs: set[str], eligible: list[dict[str, Any]], seen_ids: set[str]
) -> None:
    if allowed_divs:
        div_rows = conn.execute(
            """
            select m.*, d.display_name as division_name,
                   coalesce(p.display_name, m.created_by) as created_by_name,
                   coalesce(u.hit_count, 0) as hit_count, u.last_used_at
            from memory m
            left join division d on d.division_id = m.division_id
            left join principal p on p.principal_id = m.created_by
            left join memory_usage u on u.memory_id = m.memory_id
            where m.scope = 'division'
              and m.division_id = any(%s)
              and m.status = 'active'
            order by m.updated_at desc
            limit 300
            """,
            (sorted(allowed_divs),),
        ).fetchall()
        for r in div_rows:
            rd = dict(r)
            if rd["memory_id"] in seen_ids:
                continue
            if rd.get("valid_until") and rd["valid_until"] <= now:
                continue
            if not label_set_readable(rd.get("label_ids") or [], eff_permitted):
                continue
            rd["effective_scope"] = "division"
            eligible.append(rd)
            seen_ids.add(rd["memory_id"])


def eligible_memories_for_context(
    conn,
    *,
    space: dict[str, Any],
    acting_user: str,
    epoch_num: int,
    permitted_label_ids: set[int],
    thread_root_id: str | None = None,
    include_exclusions_for_viewer: str | None = None,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Single deterministic eligibility query shared by runtime recall AND the pre-flight inspector.

    Returns ``(eligible_memories, owner_exclusions)``.
    - Strictly enforces Scope x Room x IFC Labels x Epoch x Barriers x Teams-bridge rules.
    - Writes ZERO ``read_log`` rows (callers log reads only for memories actually surfaced to a task).
    - ``owner_exclusions`` ONLY reports memories owned/created by ``include_exclusions_for_viewer``
      (never leaks existence or counts of other members' personal or restricted memories).
    """
    sp_id = space["space_id"]
    sp_kind = space["kind"]
    user_permitted = set(viewer_permitted(conn, acting_user))
    eff_permitted = set(permitted_label_ids) & user_permitted
    has_bridge = _is_bridged_space(conn, sp_id)
    agent_min_epoch = _room_file_min_epoch(conn, space)
    personal_min_epoch = (
        _personal_min_non_revoked_epoch(conn, sp_id, epoch_num) if sp_kind == "personal" else agent_min_epoch
    )
    now = datetime.now(UTC)

    allowed_divs: set[str] = set()
    if sp_kind == "personal":
        allowed_divs = member_divisions(conn, acting_user)
    elif sp_kind == "division":
        if space.get("division_id"):
            allowed_divs = {str(space["division_id"])}
    else:
        if not has_bridge:
            allowed_divs = _private_room_allowed_divisions(conn, sp_id, acting_user)

    eligible: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    exclusions: list[dict[str, Any]] = []

    def _add_exclusion(row: dict[str, Any], reason: str) -> None:
        if not include_exclusions_for_viewer:
            return
        if (
            row.get("owner_id") != include_exclusions_for_viewer
            and row.get("created_by") != include_exclusions_for_viewer
        ):
            return
        exclusions.append(
            {
                "memory_id": row["memory_id"],
                "scope": row["scope"],
                "title": row["title"] or row["body"][:80],
                "kind": row["kind"],
                "authority": row["authority"],
                "status": row["status"],
                "reason": reason,
            }
        )

    _add_session_and_room_memories(
        conn,
        acting_user,
        epoch_num,
        thread_root_id,
        sp_id,
        sp_kind,
        eff_permitted,
        agent_min_epoch,
        personal_min_epoch,
        now,
        eligible,
        seen_ids,
        _add_exclusion,
    )

    _add_personal_and_shared_memories(
        conn, acting_user, sp_kind, eff_permitted, has_bridge, now, eligible, seen_ids, _add_exclusion
    )

    _add_division_memories(conn, eff_permitted, now, allowed_divs, eligible, seen_ids)

    return eligible, exclusions
