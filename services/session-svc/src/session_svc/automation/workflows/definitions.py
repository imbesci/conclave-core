from __future__ import annotations

from conclave_policy import viewer_permitted
from conclave_service import new_id
from fastapi import HTTPException

from session_svc.access.permissions import require_permission
from session_svc.access.viewer_access.rooms import require_active_principal, room_scope
from session_svc.agents.model_pool import require_enabled_model
from session_svc.automation.workflows.access import (
    _can_manage_workflow,
    _filter_run_for_viewer,
    _viewer_space_floor,
)
from session_svc.automation.workflows.schemas import WorkflowIn
from session_svc.automation.workflows.triggers import (
    _replace_triggers,
    _slugify,
    _trigger_view,
    _validate_triggers,
)
from session_svc.config.connector_ids import _SLUG_RE
from session_svc.config.platform_settings import latest_platform_config
from session_svc.spaces.membership.acting_for import made_for_whom
from session_svc.spaces.membership.lookups import _ensure_personal_space


def _hydrate_workflows(conn, rows: list[dict], *, viewer: str) -> list[dict]:
    if not rows:
        return []
    ids = [r["workflow_id"] for r in rows]
    trigs_by_wf: dict[str, list[dict]] = {wid: [] for wid in ids}
    for t in conn.execute(
        "select * from workflow_trigger where workflow_id = any(%s) order by created_at", (ids,)
    ).fetchall():
        trigs_by_wf[t["workflow_id"]].append(_trigger_view(t))
    mine = set(viewer_permitted(conn, viewer))
    raw_runs = conn.execute(
        """
        select distinct on (workflow_id)
          workflow_id, run_id, trigger_kind, status, epoch, label_ids, summary, error, started_at, completed_at
        from workflow_run
        where workflow_id = any(%s)
        order by workflow_id, started_at desc
        """,
        (ids,),
    ).fetchall()
    last_by_wf = {r["workflow_id"]: r for r in raw_runs}
    by_agent = made_for_whom(conn, "workflow", ids)
    out: list[dict] = []
    for r in rows:
        lr = last_by_wf.get(r["workflow_id"])
        if lr is not None:
            is_mem, sp_kind, min_ep = _viewer_space_floor(conn, r.get("space_id"), viewer)
            lr = _filter_run_for_viewer(lr, is_member=is_mem, space_kind=sp_kind, min_epoch=min_ep, mine=mine)
        out.append(
            {
                **r,
                "triggers": trigs_by_wf.get(r["workflow_id"], []),
                "last_run": lr,
                "agent_made_for": by_agent.get(r["workflow_id"]),
                "can_manage": _can_manage_workflow(conn, r, viewer),
            }
        )
    return out


def _workflow_labels(conn, body: WorkflowIn, label_ids: list[int] | None, space_id):
    from session_svc.governance.content_guard.checking import (
        check_text_dlp_global,
        classify_and_check_room_content,
    )

    wf_texts = [body.name.strip(), body.description.strip(), body.instructions]
    wf_labels = list(label_ids or [])
    if space_id:
        sp_row = conn.execute("select * from space where space_id = %s", (space_id,)).fetchone()
        if sp_row:
            wf_labels = classify_and_check_room_content(
                conn,
                space=sp_row,
                actor=body.actor,
                texts=wf_texts,
                existing_label_ids=wf_labels,
                epoch=int(sp_row["current_epoch"]),
                enforce_actor=True,
                enforce_epoch=True,
                enforce_epoch_on_existing=False,
                include_space_admission=(sp_row["kind"] == "private" and bool(sp_row.get("admission"))),
            )
    else:
        check_text_dlp_global(conn, texts=wf_texts, actor=body.actor)
    return wf_labels


def make_workflow(conn, body: WorkflowIn, *, label_ids: list[int] | None = None) -> dict:
    """Save a new workflow, where ``body.actor`` may. ``label_ids`` are those of what it was written from."""
    trig_specs = _validate_triggers(body.triggers)
    slug = (body.slug or "").strip().lower() or _slugify(body.name)
    if not _SLUG_RE.fullmatch(slug):
        raise HTTPException(400, f"invalid workflow slug {slug!r}")
    require_active_principal(conn, body.actor)
    require_enabled_model(latest_platform_config(conn), body.model_id)
    owner_id: str | None = None
    div_id = body.division_id
    space_id = body.space_id
    run_as = "owner"
    approver_mode = body.approver_mode or "owner"

    if body.scope == "template":
        require_permission(conn, body.actor, "automations.manage", division_id=div_id)
        space_id = None
        run_as = "owner"
    elif body.scope == "user":
        owner_id = body.actor
        div_id = None
        run_as = "owner"
        approver_mode = "owner"
        if space_id:
            sp, _min_ep, _mine = room_scope(conn, space_id, body.actor)
            if sp["kind"] != "personal":
                raise HTTPException(400, "user-scoped workflow must target your personal space")
        else:
            space_id = _ensure_personal_space(conn, body.actor)
    elif body.scope == "space":
        if not space_id:
            raise HTTPException(400, "space-scoped workflow requires space_id")
        sp, _min_ep, _mine = room_scope(conn, space_id, body.actor)
        owner_id = body.actor
        div_id = sp.get("division_id")
        run_as = "owner"
        approver_mode = "owner"
    elif body.scope == "division":
        if not space_id:
            raise HTTPException(400, "division workflow requires space_id")
        sp = conn.execute("select * from space where space_id = %s", (space_id,)).fetchone()
        if not sp or sp["kind"] != "division":
            raise HTTPException(400, "division workflow must target a division space")
        div_id = div_id or sp.get("division_id")
        if not div_id or sp.get("division_id") != div_id:
            raise HTTPException(400, "space does not belong to specified division")
        require_permission(conn, body.actor, "automations.manage", division_id=div_id)
        run_as = "space_service"
        approver_mode = (
            body.approver_mode
            if body.approver_mode in ("division_admin", "space_member")
            else "division_admin"
        )

    wf_labels = _workflow_labels(conn, body, label_ids, space_id)

    wid = new_id("wf")
    row = conn.execute(
        """
        insert into workflow_agent (
          workflow_id, slug, name, description, scope, owner_principal_id, division_id, space_id,
          run_as, instructions, allowed_tools, write_policy, approver_mode, output_mode,
          model_id, thinking_level, token_budget, enabled, created_by, label_ids
        )
        values (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
        returning *
        """,
        (
            wid,
            slug,
            body.name.strip(),
            body.description.strip(),
            body.scope,
            owner_id,
            div_id,
            space_id,
            run_as,
            body.instructions,
            body.allowed_tools,
            body.write_policy,
            approver_mode,
            body.output_mode,
            body.model_id.strip(),
            body.thinking_level,
            body.token_budget,
            body.enabled,
            body.actor,
            wf_labels,
        ),
    ).fetchone()
    trigs = _replace_triggers(conn, wid, trig_specs)
    return {**row, "triggers": trigs, "last_run": None}
