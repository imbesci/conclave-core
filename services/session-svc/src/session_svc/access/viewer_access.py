"""Single source of truth for whether one person may see one room, message, thread, task, or file.

Every check here enforces:
1. Active account (`principal.active = true`).
2. Real-time expiry of overdue wall-crossings (`expire_wall_crossings`).
3. Current room membership (`space_member`) and private-room `joined_epoch` floor.
4. Live label entitlements (`viewer_permitted` + `label_set_readable`).
5. Thread-root visibility: a reply or task under `thread_root_id` is hidden whenever its root message is
   pre-join or carries labels the viewer cannot read.

Anything a person may not see looks like it doesn't exist (404), except an inactive account (403) or
endpoints that explicitly preserve 403 for non-members.
"""

from __future__ import annotations

from collections.abc import Iterable

from conclave_labels import label_set_readable
from conclave_policy import viewer_permitted
from fastapi import HTTPException

from session_svc.access.permissions import can
from session_svc.governance.compliance import expire_wall_crossings


def check_calculators_readable(conn, check_id: str, viewer: str) -> bool:
    """M-6 / High 4: Verify ``viewer`` still holds scope access (`group`, `division`, `space`, `personal`) to
    every Library Calculator that certified a calculation in ``check_id``; centralized in `viewer_access`."""
    import json

    from session_svc.calculators.library import can_read_calculator

    rows = conn.execute(
        "select calculations from content_claim where check_id = %s and calculations <> '[]'::jsonb",
        (check_id,),
    ).fetchall()
    calc_db_ids: set[str] = set()
    for row in rows:
        calcs = row.get("calculations")
        if isinstance(calcs, str):
            try:
                calcs = json.loads(calcs)
            except (ValueError, TypeError):
                continue
        if not isinstance(calcs, list):
            continue
        for item in calcs:
            if isinstance(item, dict) and item.get("calculator_id"):
                calc_db_ids.add(str(item["calculator_id"]))
    if not calc_db_ids:
        return True
    calc_rows = conn.execute(
        "select * from calculator_def where calc_id = any(%s)",
        (sorted(calc_db_ids),),
    ).fetchall()
    if len(calc_rows) != len(calc_db_ids):
        return False
    return all(can_read_calculator(conn, dict(cr), viewer) for cr in calc_rows)


def series_origin_creators(
    conn, space_id: str, series_ids: Iterable[str], *, kind: str = "scenario"
) -> dict[str, str | None]:
    """Canonical creator for each artifact series, taken from the lowest version of the full series
    (including pre-join or soft-deleted rows) so later edits or epoch boundaries can never reassign ownership."""
    ids = sorted({str(s) for s in series_ids if s})
    if not ids:
        return {}
    rows = conn.execute(
        """
        select distinct on (series_id)
               series_id,
               coalesce(nullif(uploaded_by, ''), meta->>'saved_by') as origin_creator
        from artifact
        where space_id = %s and series_id = any(%s) and kind = %s
        order by series_id, version asc, created_at asc
        """,
        (space_id, ids, kind),
    ).fetchall()
    return {r["series_id"]: r["origin_creator"] for r in rows}


def can_remove_room_calculator(conn, space: dict, origin_creator: str | None, actor: str | None) -> bool:
    """Whether ``actor`` (already verified as a reader in ``space`` via ``viewer_access``) may remove a room
    calculator. Personal rooms: sole owner; private rooms: creator or room owner; division rooms: creator or
    division content moderator / calculator manager."""
    if not actor or space.get("archived_at") is not None:
        return False
    kind = space.get("kind")
    if kind == "personal":
        return True
    if kind == "private":
        return actor == origin_creator or actor == space.get("created_by")
    if kind == "division":
        if actor == origin_creator:
            return True
        div_id = space.get("division_id")
        return bool(
            can(conn, actor, "content.moderate", div_id) or can(conn, actor, "calculators.manage", div_id)
        )
    return False


def require_active_principal(conn, principal_id: str, *, allow_service: bool = False) -> dict:
    """Return the principal row if it exists and is active; otherwise 404 (missing) or 403 (inactive)."""
    person = conn.execute(
        "select * from principal where principal_id = %s",
        (principal_id,),
    ).fetchone()
    if not person:
        raise HTTPException(404, "unknown principal")
    if not person.get("active", True) or (person.get("is_service") and not allow_service):
        raise HTTPException(403, "account is inactive")
    if person.get("entry_denied"):
        raise HTTPException(403, "missing required site access group")
    return person


def room_scope(
    conn,
    space_id: str,
    viewer: str,
    *,
    not_member_status: int = 404,
    not_member_detail: str = "unknown space",
    with_labels: bool = True,
    expire_all_in_space: bool = False,
) -> tuple[dict, int, set[int]]:
    """The room, the first epoch ``viewer`` may see in it, and the labels they can read."""
    row = conn.execute(
        """
        select s.*,
               p.principal_id as _p_id,
               p.active as _p_active,
               p.entry_denied as _p_entry_denied,
               sm.joined_epoch as _joined_epoch,
               exists (
                 select 1 from wall_crossing wc
                 where wc.space_id = %s and wc.status = 'approved' and wc.expires_at <= now()
                   and (%s or wc.principal_id = %s)
               ) as _has_overdue_wc
        from (select 1) _d
        left join principal p on p.principal_id = %s
        left join space s on s.space_id = %s
        left join space_member sm on sm.space_id = %s and sm.principal_id = %s
        """,
        (space_id, expire_all_in_space, viewer, viewer, space_id, space_id, viewer),
    ).fetchone()
    if not row or row["_p_id"] is None:
        raise HTTPException(404, "unknown space")
    if row["_p_active"] is False:
        raise HTTPException(403, "account is inactive")
    if row["_p_entry_denied"]:
        raise HTTPException(403, "missing required site access group")
    if row.get("space_id") is None:
        raise HTTPException(404, "unknown space")
    has_overdue_wc = bool(row.pop("_has_overdue_wc"))
    joined_epoch = row.pop("_joined_epoch")
    row.pop("_p_id")
    row.pop("_p_active")
    row.pop("_p_entry_denied")
    space = row
    if has_overdue_wc:
        if expire_all_in_space:
            expire_wall_crossings(conn, space_id=space_id)
        else:
            expire_wall_crossings(conn, space_id=space_id, principal_id=viewer)
        member = conn.execute(
            "select joined_epoch from space_member where space_id = %s and principal_id = %s",
            (space_id, viewer),
        ).fetchone()
        joined_epoch = member["joined_epoch"] if member else None
    if joined_epoch is None:
        raise HTTPException(not_member_status, not_member_detail)
    min_epoch = int(joined_epoch) if space["kind"] == "private" else 0
    mine = set(viewer_permitted(conn, viewer)) if with_labels else set()
    return space, min_epoch, mine


def own_rooms_scope(conn, viewer: str) -> set[int]:
    """For a list across all rooms ``viewer`` is in: the labels they can read, once overdue access is gone from every
    room. The query itself keeps to their ``space_member`` rows, with ``joined_epoch`` in private rooms."""
    require_active_principal(conn, viewer)
    expire_wall_crossings(conn, principal_id=viewer)
    return set(viewer_permitted(conn, viewer))


def thread_root_visible(
    conn,
    space: dict,
    min_epoch: int,
    mine: set[int],
    thread_root_id: str | None,
) -> bool:
    """True when ``thread_root_id`` is None or names a top-level root message visible in ``(space, min_epoch, mine)``."""
    if not thread_root_id:
        return True
    root = conn.execute(
        """select epoch, label_ids, thread_root_id from message
           where message_id = %s and space_id = %s""",
        (thread_root_id, space["space_id"]),
    ).fetchone()
    if not root or root["thread_root_id"] is not None:
        return False
    if root["epoch"] < min_epoch:
        return False
    return label_set_readable(root["label_ids"], mine)


def hidden_thread_roots(
    conn,
    space: dict,
    min_epoch: int,
    mine: set[int],
    root_ids: Iterable[str | None],
) -> set[str]:
    """Batch version of ``thread_root_visible``: returns the subset of ``root_ids`` this viewer may NOT see."""
    wanted = {rid for rid in root_ids if rid}
    if not wanted:
        return set()
    rows = conn.execute(
        """select message_id, epoch, label_ids, thread_root_id from message
           where space_id = %s and message_id = any(%s)""",
        (space["space_id"], sorted(wanted)),
    ).fetchall()
    visible: set[str] = set()
    for r in rows:
        if (
            r["thread_root_id"] is None
            and r["epoch"] >= min_epoch
            and label_set_readable(r["label_ids"], mine)
        ):
            visible.add(r["message_id"])
    return wanted - visible


def live_thread_visibility(
    conn,
    space_id: str,
    thread_root_id: str | None,
    *,
    prefetched: bool = False,
    root_epoch: int | None = None,
    root_label_ids: list[int] | None = None,
    root_parent_id: str | None = None,
) -> tuple[int | None, list[int]]:
    """Return ``(root_epoch, root_label_ids)`` for live-stream filtering. Missing roots return ``(-1, [])``."""
    if not thread_root_id:
        return None, []
    if prefetched:
        if root_epoch is None or root_parent_id is not None:
            return -1, []
        return int(root_epoch), list(root_label_ids or [])
    root = conn.execute(
        """select epoch, label_ids, thread_root_id from message
           where message_id = %s and space_id = %s""",
        (thread_root_id, space_id),
    ).fetchone()
    if not root or root["thread_root_id"] is not None:
        return -1, []
    return int(root["epoch"]), list(root["label_ids"] or [])


def pending_approval_candidates(conn, principal_id: str) -> list[dict]:
    """Return pending approval rows whose current stage could be decided by ``principal_id`` (narrowed in SQL).

    Callers still enforce ``can_decide_approval_stage`` and ``viewer_may_read_approval`` on every row.
    """
    from session_svc.access.permissions import can, permission_scopes

    div_admin_scopes = sorted(permission_scopes(conn, principal_id, "approvals.division"))
    return conn.execute(
        """
        select a.*, t.space_id, t.status as task_status,
               case when sm.principal_id is not null then s.name end as space_name
        from approval a
        join task t using (task_id)
        join space s using (space_id)
        left join space_member sm on sm.space_id = t.space_id and sm.principal_id = %(me)s
        cross join lateral (
          select coalesce(a.stages -> a.current_stage ->> 'role', 'requester') as role,
                 a.stages -> a.current_stage ->> 'role_id' as role_id,
                 coalesce(nullif(a.stages -> a.current_stage ->> 'division_id', ''), '*') as division_id
        ) st
        where a.status = 'pending' and t.status = 'running'
          and (
            (a.approver = %(me)s and st.role = 'requester')
            or (st.role in ('peer', 'space_member') and sm.principal_id is not null)
            or (st.role = 'compliance' and %(compliance)s)
            or (st.role = 'division_admin' and (st.division_id = any(%(divisions)s) or '*' = any(%(divisions)s)))
            or (st.role = 'access_role' and exists (
              select 1 from role_holder h where h.principal_id = %(me)s and h.role_id = st.role_id
                and h.scope_id in ('*', st.division_id)
            ))
          )
        order by a.created_at
        """,
        {
            "me": principal_id,
            "compliance": can(conn, principal_id, "approvals.compliance"),
            "divisions": div_admin_scopes,
        },
    ).fetchall()


def effective_thread_visibility(
    conn,
    space: dict,
    *,
    epoch: int,
    label_ids: Iterable[int] = (),
    thread_root_id: str | None = None,
    task: dict | None = None,
    source_message: dict | None = None,
) -> tuple[int, list[int], str | None]:
    """Single rule for anything produced inside a thread or copied from a message.

    Anything produced inside a thread (or copied from a threaded message) is AT MOST as visible as the
    thread's first message:
    - In ``private`` rooms, ``epoch`` is clamped to ``min(epoch, root.epoch)`` (and ``source_message.epoch``
      when given).
    - ``label_ids`` always includes the union of ``root.label_ids`` (and ``source_message.label_ids`` when
      given).
    - Returns ``(effective_epoch, effective_label_ids, thread_root_id)``.
    """
    eff_epoch = int(epoch)
    eff_labels = {int(x) for x in label_ids}
    root_id = thread_root_id
    if source_message is not None:
        if space["kind"] == "private" and source_message.get("epoch") is not None:
            eff_epoch = min(eff_epoch, int(source_message["epoch"]))
        eff_labels |= {int(x) for x in (source_message.get("label_ids") or [])}
        if not root_id:
            root_id = source_message.get("thread_root_id")
    if task is not None and not root_id:
        root_id = task.get("thread_root_id")
        if not root_id and task.get("root_task_id") and task["root_task_id"] != task.get("task_id"):
            rt = conn.execute(
                "select thread_root_id from task where task_id = %s",
                (task["root_task_id"],),
            ).fetchone()
            if rt:
                root_id = rt.get("thread_root_id")
    if root_id:
        root = conn.execute(
            "select epoch, label_ids, thread_root_id from message where message_id = %s and space_id = %s",
            (root_id, space["space_id"]),
        ).fetchone()
        if root and root["thread_root_id"] is None:
            if space["kind"] == "private":
                eff_epoch = min(eff_epoch, int(root["epoch"]))
            eff_labels |= {int(x) for x in (root["label_ids"] or [])}
        elif space["kind"] == "private":
            eff_epoch = 0
    return eff_epoch, sorted(eff_labels), root_id


def visible_thread(
    conn,
    space_id: str,
    thread_root_id: str,
    viewer: str,
    *,
    not_member_status: int = 404,
) -> tuple[dict, dict, int, set[int]]:
    """Return ``(root_message, space, min_epoch, mine)`` if ``viewer`` may see the thread; otherwise 404/403."""
    try:
        space, min_epoch, mine = room_scope(
            conn, space_id, viewer, not_member_status=not_member_status, not_member_detail="unknown thread"
        )
    except HTTPException as exc:
        raise HTTPException(404, "unknown thread") if exc.status_code == 404 else exc from None
    root = conn.execute(
        """select message_id, epoch, author, kind, label_ids, thread_root_id from message
           where message_id = %s and space_id = %s""",
        (thread_root_id, space_id),
    ).fetchone()
    if (
        not root
        or root["thread_root_id"] is not None
        or root["epoch"] < min_epoch
        or not label_set_readable(root["label_ids"], mine)
    ):
        raise HTTPException(404, "unknown thread")
    return root, space, min_epoch, mine


def message_visible_in_scope(
    conn,
    space: dict,
    min_epoch: int,
    mine: set[int],
    msg: dict | None,
) -> bool:
    """True when ``msg`` (and its thread root, if any) is readable in ``(space, min_epoch, mine)``."""
    if not msg or msg["space_id"] != space["space_id"]:
        return False
    if msg["epoch"] < min_epoch or not label_set_readable(msg["label_ids"], mine):
        return False
    return thread_root_visible(conn, space, min_epoch, mine, msg.get("thread_root_id"))


def visible_message(
    conn,
    message_id: str,
    viewer: str,
    *,
    space_id: str | None = None,
    not_member_status: int = 404,
) -> tuple[dict, dict, set[int]]:
    """Return ``(msg, space, mine)`` when ``viewer`` may see ``message_id`` (including its thread root)."""
    msg = conn.execute("select * from message where message_id = %s", (message_id,)).fetchone()
    if not msg or (space_id is not None and msg["space_id"] != space_id):
        raise HTTPException(404, "unknown message")
    try:
        space, min_epoch, mine = room_scope(
            conn,
            msg["space_id"],
            viewer,
            not_member_status=not_member_status,
            not_member_detail="not a member" if not_member_status == 403 else "unknown message",
        )
    except HTTPException as exc:
        raise HTTPException(404, "unknown message") if exc.status_code == 404 else exc from None
    if not message_visible_in_scope(conn, space, min_epoch, mine, msg):
        raise HTTPException(404, "unknown message")
    return msg, space, mine


def visible_task(
    conn,
    task_id: str,
    viewer: str,
    *,
    not_member_status: int = 404,
) -> tuple[dict, dict, int, set[int]]:
    """Return ``(task, space, min_epoch, mine)`` when ``viewer`` may see ``task_id`` (including its thread root)."""
    task = conn.execute("select * from task where task_id = %s", (task_id,)).fetchone()
    if not task:
        raise HTTPException(404, "unknown task")
    try:
        space, min_epoch, mine = room_scope(
            conn,
            task["space_id"],
            viewer,
            not_member_status=not_member_status,
            not_member_detail="not a member" if not_member_status == 403 else "unknown task",
        )
    except HTTPException as exc:
        raise HTTPException(404, "unknown task") if exc.status_code == 404 else exc from None
    if task["epoch"] < min_epoch or not thread_root_visible(
        conn, space, min_epoch, mine, task.get("thread_root_id")
    ):
        raise HTTPException(404, "unknown task")
    return task, space, min_epoch, mine


def visible_artifact_scope(
    conn,
    artifact_id: str,
    viewer: str,
    *,
    space_id: str | None = None,
    not_member_status: int = 404,
) -> tuple[dict, dict, int, set[int]]:
    """Return ``(art, space, min_epoch, mine)`` when ``viewer`` may see ``artifact_id``."""
    art = conn.execute(
        "select * from artifact where artifact_id = %s and deleted_at is null", (artifact_id,)
    ).fetchone()
    if not art or (space_id is not None and art["space_id"] != space_id):
        raise HTTPException(404, "unknown artifact")
    try:
        space, min_epoch, mine = room_scope(
            conn,
            art["space_id"],
            viewer,
            not_member_status=not_member_status,
            not_member_detail="not a member" if not_member_status == 403 else "unknown artifact",
        )
    except HTTPException as exc:
        raise HTTPException(404, "unknown artifact") if exc.status_code == 404 else exc from None
    if art["epoch"] < min_epoch or not label_set_readable(art["label_ids"], mine):
        raise HTTPException(404, "unknown artifact")
    if (art.get("classification_state") or "ready") != "ready" and art.get("uploaded_by") != viewer:
        raise HTTPException(404, "unknown artifact")
    return art, space, min_epoch, mine


def visible_artifact(
    conn,
    artifact_id: str,
    viewer: str,
    *,
    space_id: str | None = None,
    not_member_status: int = 404,
) -> tuple[dict, dict, set[int]]:
    """Return ``(art, space, mine)`` when ``viewer`` may see ``artifact_id``."""
    art, space, _min_epoch, mine = visible_artifact_scope(
        conn, artifact_id, viewer, space_id=space_id, not_member_status=not_member_status
    )
    return art, space, mine


def approval_has_compliance_stage(approval: dict) -> bool:
    """True when ``approval`` has a Compliance review stage (``role == 'compliance'``)."""
    return any(
        isinstance(st, dict) and st.get("role") == "compliance" for st in (approval.get("stages") or [])
    )


def compliance_may_see_space_item(
    conn,
    space: dict,
    viewer: str,
    *,
    person: dict | None = None,
    message_id: str | None = None,
    approval: dict | None = None,
    task_id: str | None = None,
) -> bool:
    """Single rule for Compliance visibility across the product.

    - In ``division`` spaces: active Compliance officers may inspect content, approvals, citations, and
      provenance for governance and oversight.
    - In ``personal`` and ``private`` spaces: zero god-mode. Compliance sees ONLY items they were explicitly
      asked to decide on (an approval with a ``compliance`` stage) or items submitted/released to them
      (a ``release_request`` referencing the message).
    """
    if space["kind"] == "division" and can(conn, viewer, "oversight.read"):
        return True
    if not can(conn, viewer, "approvals.compliance"):
        return False
    if approval is not None and approval_has_compliance_stage(approval):
        return True
    if (
        message_id
        and conn.execute(
            "select 1 from release_request where source_message_id = %s or released_message_id = %s limit 1",
            (message_id, message_id),
        ).fetchone()
    ):
        return True
    if task_id:
        task_aprs = conn.execute("select stages from approval where task_id = %s", (task_id,)).fetchall()
        if any(approval_has_compliance_stage(a) for a in task_aprs):
            return True
        if conn.execute(
            """select 1 from release_request rr
               join message m on m.message_id in (rr.source_message_id, rr.released_message_id)
               where m.task_id = %s limit 1""",
            (task_id,),
        ).fetchone():
            return True
    return False


def viewer_may_read_approval(
    conn,
    approval: dict,
    viewer: str,
    *,
    person: dict | None = None,
    include_future_stages: bool = False,
    allow_division_compliance: bool = True,
) -> bool:
    """Single check for whether ``viewer`` may inspect ``approval`` (draft body, stages, or outcome).

    - Requester and peer access require live room visibility via ``visible_task`` (refusing removed
      members, expired wall-crossings, and late joiners to pre-join or restricted threads).
    - Compliance access follows ``compliance_may_see_space_item`` (or strictly ``approval_has_compliance_stage``
      when ``allow_division_compliance=False``).
    - Division-admin access requires a ``division_admin`` stage matching the viewer's division scope.
    - What an agent does for somebody in Conclave may be about another, private room. Then neither the room it was asked
      in nor its division's oversight gives access, and those who decide a step must be allowed to read the content.
    """
    from session_svc.approvals.approval_engine import (
        about_elsewhere,
        can_decide_approval_stage,
        confirmation_blocked,
        role_step_blocked,
    )

    if person is None:
        try:
            person = require_active_principal(conn, viewer)
        except HTTPException:
            return False
    elif not person.get("active", True) or person.get("is_service"):
        return False

    task = conn.execute("select * from task where task_id = %s", (approval["task_id"],)).fetchone()
    if not task:
        return False
    space = conn.execute("select * from space where space_id = %s", (task["space_id"],)).fetchone()
    if not space:
        return False
    expire_wall_crossings(conn, space_id=task["space_id"], principal_id=viewer)

    member_visible = False
    try:
        visible_task(conn, approval["task_id"], viewer)
        member_visible = True
    except HTTPException:
        member_visible = False

    if approval.get("approver") == viewer and member_visible:
        return True

    stages = approval.get("stages") or []
    idx = int(approval.get("current_stage") or 0)
    cur_role = (
        stages[idx].get("role", "requester")
        if stages and idx < len(stages) and isinstance(stages[idx], dict)
        else "requester"
    )
    if (
        approval.get("status") == "pending"
        and (cur_role not in ("requester", "peer", "space_member") or member_visible)
        and can_decide_approval_stage(conn, approval, viewer)[0]
    ):
        return True

    elsewhere = about_elsewhere(approval)
    if (
        allow_division_compliance
        and not elsewhere
        and space["kind"] == "division"
        and can(conn, viewer, "oversight.read")
    ):
        return True
    readable = confirmation_blocked(conn, approval, viewer, task=task) is None
    if readable and approval_has_compliance_stage(approval) and can(conn, viewer, "approvals.compliance"):
        return True

    for st in stages:
        if not isinstance(st, dict):
            continue
        role = st.get("role", "requester")
        decided_by_me = st.get("decided_by") == viewer
        if not decided_by_me and not include_future_stages:
            continue
        if role in ("requester", "peer", "space_member") and member_visible and not elsewhere:
            return True
        if role == "access_role" and role_step_blocked(conn, approval, st, viewer, task=task) is None:
            return True
        if (
            role == "division_admin"
            and readable
            and can(conn, viewer, "approvals.division", str(st.get("division_id") or "*"))
        ):
            return True
    return False


def cancel_member_work_in_space(conn, space_id: str, principal_id: str) -> list[str]:
    """Cancel queued launches, running tasks, and pending approvals for a member who left or lost access.

    Lock order matches the rest of the service: ``agent_launch`` -> ``task`` -> ``approval``.
    Used uniformly across voluntary leaves, member removal, expired/revoked wall-crossings, entitlement/barrier
    rescoping, and admission-policy narrowing so every access loss has the exact same effect.
    """
    from session_svc.live.hub import hub

    cancelled_launches = conn.execute(
        """update agent_launch set status = 'cancelled'
           where space_id = %s and requested_by = %s and status in ('queued', 'claimed', 'started')
           returning purpose, purpose_ref""",
        (space_id, principal_id),
    ).fetchall()
    wf_run_ids = [
        r["purpose_ref"] for r in cancelled_launches if r["purpose"] == "workflow" and r.get("purpose_ref")
    ]
    if wf_run_ids:
        conn.execute(
            "update workflow_run set status = 'cancelled', completed_at = now() where run_id = any(%s) and status in ('queued', 'running')",
            (wf_run_ids,),
        )
    cancelled = conn.execute(
        """update task set status = 'cancelled', ended_at = now()
           where space_id = %s and status = 'running'
             and (
               requested_by = %s
               or root_task_id in (
                 select task_id from task where space_id = %s and requested_by = %s
               )
             )
           returning task_id, root_task_id, epoch""",
        (space_id, principal_id, space_id, principal_id),
    ).fetchall()
    cancelled_ids = [r["task_id"] for r in cancelled]
    conn.execute(
        """update approval a set status = 'cancelled', decided_at = now()
           from task t
           where a.task_id = t.task_id
             and t.space_id = %s
             and a.status = 'pending'
             and (a.approver = %s or t.requested_by = %s or a.task_id = any(%s))""",
        (space_id, principal_id, principal_id, cancelled_ids),
    )
    for root_tid, ep in {(r["root_task_id"], r["epoch"]) for r in cancelled}:
        hub.clear_task(space_id, root_tid, ep, terminal=True, conn=conn)
    return cancelled_ids


def approval_still_authorized_to_send(conn, approval: dict) -> tuple[bool, str]:
    """Re-verify live room membership, epoch validity, and approver authority right before sending."""
    from session_svc.spaces.epochs import epoch_info

    task = conn.execute("select * from task where task_id = %s", (approval["task_id"],)).fetchone()
    if not task:
        return False, "blocked: this was not approved"
    expire_wall_crossings(conn, space_id=task["space_id"])
    task = conn.execute("select * from task where task_id = %s", (approval["task_id"],)).fetchone()
    if not task or task["status"] == "cancelled":
        return False, "blocked: task was cancelled"
    ep = epoch_info(conn, task["space_id"], task["epoch"])
    if ep and ep.get("end_reason") == "revocation":
        return False, "blocked: access to this room was revoked"
    approver_row = conn.execute(
        "select active, is_service from principal where principal_id = %s",
        (approval["approver"],),
    ).fetchone()
    if approver_row and approver_row.get("is_service"):
        from conclave_policy import authorize_tool

        if task.get("purpose") != "workflow":
            return False, "blocked: service run cannot send without workflow authorization"
        auth_by = approval.get("authorized_by")
        if not auth_by:
            return False, "blocked: missing human authorizer for service workflow"
        try:
            auth_person = require_active_principal(conn, str(auth_by))
        except HTTPException:
            return False, "blocked: authorizing approver account is inactive"
        if not authorize_tool(auth_person, approval["tool"], writes=True):
            return False, "blocked: authorizing approver no longer has action permission"
    else:
        try:
            visible_task(conn, task["task_id"], approval["approver"])
        except HTTPException:
            return False, "blocked: requester no longer has access to this room"
    for st in approval.get("stages") or []:
        if not isinstance(st, dict) or st.get("status") != "approved":
            continue
        decider = st.get("decided_by")
        if not decider:
            continue
        role = st.get("role", "requester")
        if role in ("requester", "peer", "space_member"):
            try:
                visible_task(conn, task["task_id"], str(decider))
            except HTTPException:
                return False, "blocked: an approver no longer has access to this room"
        elif role == "compliance":
            if not can(conn, str(decider), "approvals.compliance"):
                return False, "blocked: compliance approver is no longer active"
        elif role == "division_admin":
            try:
                require_active_principal(conn, str(decider))
            except HTTPException:
                return False, "blocked: approver account is inactive"
            if not can(conn, str(decider), "approvals.division", str(st.get("division_id") or "*")):
                return False, "blocked: approver no longer holds division_admin authority"
    return True, ""
