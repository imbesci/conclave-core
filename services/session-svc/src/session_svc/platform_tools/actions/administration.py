from __future__ import annotations

import json
from typing import Annotated, Any, Literal

from conclave_service import new_id
from fastapi import HTTPException
from pydantic import Field, StringConstraints

from session_svc.access.permissions import can
from session_svc.access.viewer_access.messages import visible_message
from session_svc.access.viewer_access.rooms import room_scope
from session_svc.access.viewer_access.threads import effective_thread_visibility
from session_svc.features.catalog import DEFAULT_APPROVAL_POLICY
from session_svc.features.evaluation import ensure_feature_catalog
from session_svc.features.requests import notify_feature_stage_in_tx
from session_svc.features.validation import is_feature_owner
from session_svc.governance.content_guard.checking import classify_text_to_label_ids
from session_svc.platform_tools.actions.common import OptShort, ShortStr, _require_operator_tool
from session_svc.platform_tools.making.inputs import Input
from session_svc.platform_tools.making.proposals import Ask, Proposal
from session_svc.verification.send_gate.provenance import release_requested


class AdminProposeFeatureIn(Input):
    feature_key: ShortStr
    action: Literal["enable", "disable", "lift_kill", "set_rule", "remove_rule"]
    scope_kind: Literal["global", "division", "space", "group", "user"] | None = None
    scope_id: OptShort = ""
    effect: Literal["allow", "deny"] | None = None
    reason: Annotated[str, StringConstraints(strip_whitespace=True, max_length=1000)] = ""


def _admin_feat_card(conn, ask: Ask, plan: dict) -> Proposal:
    person = ask.who.principal_id
    _require_operator_tool(conn, ask.task, ask.space, "admin.propose_feature_request")
    ensure_feature_catalog(conn)
    flag = conn.execute(
        "select * from feature_flag where feature_key = %s", (ask.args.feature_key,)
    ).fetchone()
    if not flag:
        raise HTTPException(404, f"unknown feature {ask.args.feature_key!r}")
    if not (can(conn, person, "features.govern") or is_feature_owner(conn, person, flag)):
        raise HTTPException(403, "not authorized to propose changes for this feature")
    if ask.args.action in ("set_rule", "remove_rule") and not ask.args.scope_kind:
        raise HTTPException(400, f"action {ask.args.action!r} requires scope_kind")
    if ask.args.action == "set_rule" and ask.args.effect not in ("allow", "deny"):
        raise HTTPException(400, "set_rule requires effect ('allow' or 'deny')")
    return Proposal(
        [
            ("Feature", flag["display_name"]),
            ("Action", ask.args.action),
            ("Scope", ask.args.scope_kind or "global"),
        ],
        ask.args.reason or f"Submit feature change request ({ask.args.action}) for {flag['display_name']}.",
        plan,
        elsewhere=True,
        labels=ask.labels,
    )


def _admin_feat_make(conn, ask: Ask, _plan: dict) -> tuple[str, str, dict[str, Any]]:
    person = ask.who.principal_id
    _require_operator_tool(conn, ask.task, ask.space, "admin.propose_feature_request")
    ensure_feature_catalog(conn)
    flag = conn.execute(
        "select * from feature_flag where feature_key = %s for update", (ask.args.feature_key,)
    ).fetchone()
    if not flag:
        raise HTTPException(404, f"unknown feature {ask.args.feature_key!r}")
    if not (can(conn, person, "features.govern") or is_feature_owner(conn, person, flag)):
        raise HTTPException(403, "not authorized to propose changes for this feature")
    a = ask.args
    desired: dict[str, Any] = {}
    scope_kind = a.scope_kind
    scope_id = a.scope_id or None
    if a.action in ("set_rule", "remove_rule"):
        if scope_kind == "global":
            scope_id = "*"
        elif not scope_id:
            raise HTTPException(400, f"scope_kind {scope_kind!r} requires scope_id")
        desired = {
            "scope_kind": scope_kind,
            "scope_id": scope_id,
            **({"effect": a.effect} if a.action == "set_rule" else {}),
        }

    policy = flag.get("approval_policy") or DEFAULT_APPROVAL_POLICY
    stages_cfg = list(policy.get("enable_stages") or []) or [{"kind": "owner", "label": "Feature owner"}]
    snapped = [
        {
            "stage": i + 1,
            "kind": st["kind"],
            **({"id": st["id"]} if st.get("id") else {}),
            "label": st.get("label") or st.get("id") or st["kind"],
            "status": "pending",
            "decided_by": None,
            "decided_at": None,
        }
        for i, st in enumerate(stages_cfg)
    ]
    req_id = new_id("freq")
    row = conn.execute(
        """insert into feature_change_request (
             request_id, feature_key, action, desired_state, reason, requested_by,
             stages, current_stage, status
           )
           values (%s, %s, %s, %s::jsonb, %s, %s, %s::jsonb, 0, 'pending')
           returning *""",
        (req_id, a.feature_key, a.action, json.dumps(desired), a.reason, person, json.dumps(snapped)),
    ).fetchone()
    notify_feature_stage_in_tx(conn, row, flag)
    return (
        "feature_request",
        req_id,
        {"request_id": req_id, "feature_key": a.feature_key, "action": a.action, "status": "pending"},
    )


class ComplianceProposeIn(Input):
    kind: Literal["wall_crossing", "release"]
    principal_id: OptShort = ""
    space_id: OptShort = ""
    purpose: Annotated[str, StringConstraints(strip_whitespace=True, max_length=1000)] = ""
    duration_hours: int = Field(default=72, ge=1, le=720)
    source_message_id: OptShort = ""
    target_space_id: OptShort = ""
    redacted_text: Annotated[str, StringConstraints(strip_whitespace=True, max_length=16000)] = ""
    justification: Annotated[str, StringConstraints(strip_whitespace=True, max_length=2000)] = ""


def _comp_propose_card(conn, ask: Ask, plan: dict) -> Proposal:
    person = ask.who.principal_id
    _require_operator_tool(conn, ask.task, ask.space, "compliance.propose_request")
    a = ask.args
    if a.kind == "wall_crossing":
        if not a.principal_id or not a.space_id or len(a.purpose) < 3:
            raise HTTPException(
                422, "wall_crossing requires principal_id, space_id, and purpose (min 3 chars)"
            )
        p_row = conn.execute(
            "select principal_id, display_name, active, is_service from principal where principal_id = %s",
            (a.principal_id,),
        ).fetchone()
        if not p_row or not p_row["active"] or p_row["is_service"]:
            raise HTTPException(404, f"unknown or inactive principal {a.principal_id}")
        sp = conn.execute(
            "select space_id, kind, name from space where space_id = %s", (a.space_id,)
        ).fetchone()
        is_member = bool(
            sp
            and conn.execute(
                "select 1 from space_member where space_id = %s and principal_id = %s",
                (sp["space_id"], person),
            ).fetchone()
        )
        space_display = (
            sp["name"]
            if (sp and (sp["kind"] == "division" or (sp["kind"] == "private" and is_member)))
            else a.space_id
        )
        return Proposal(
            [
                ("Request", "Wall-crossing exception"),
                ("Principal", p_row["display_name"]),
                ("Space", space_display),
                ("Duration", f"{a.duration_hours}h"),
            ],
            a.purpose,
            plan,
            elsewhere=True,
            labels=ask.labels,
        )
    if not a.source_message_id or not a.target_space_id or not a.redacted_text or len(a.justification) < 3:
        raise HTTPException(
            422, "release requires source_message_id, target_space_id, redacted_text, and justification"
        )
    src, src_space, _mine = visible_message(conn, a.source_message_id, person)
    if src["kind"] != "agent" or src["body"].get("released"):
        raise HTTPException(404, "unknown source agent message")
    tgt, _ep, _m = room_scope(conn, a.target_space_id, person)
    _eff_ep, src_labels, _rid = effective_thread_visibility(
        conn, src_space, epoch=int(src["epoch"]), label_ids=src["label_ids"] or [], source_message=src
    )
    combined_rel_labels = sorted(
        {*src_labels, *ask.labels, *classify_text_to_label_ids(conn, [a.redacted_text, a.justification])}
    )
    if combined_rel_labels:
        forbidden = conn.execute(
            """select distinct g.group_id from label l
               join acg_group g on g.group_id = any(l.all_of || l.any_of)
               where l.label_id = any(%s) and not g.allow_release""",
            (combined_rel_labels,),
        ).fetchall()
        if forbidden:
            raise HTTPException(
                403, "Content carrying restricted barrier or deal-wall labels cannot be released."
            )
    preview_text = a.redacted_text if len(a.redacted_text) <= 400 else f"{a.redacted_text[:400]}…"
    return Proposal(
        [
            ("Request", "Compliance declassification release"),
            ("Source room", src_space["name"]),
            ("Target room", tgt["name"]),
            ("Redacted text", preview_text),
        ],
        a.justification,
        plan,
        elsewhere=True,
        labels=combined_rel_labels,
    )


def _comp_propose_make(conn, ask: Ask, _plan: dict) -> tuple[str, str, dict[str, Any]]:
    person = ask.who.principal_id
    _require_operator_tool(conn, ask.task, ask.space, "compliance.propose_request")
    a = ask.args
    if a.kind == "wall_crossing":
        sp = conn.execute("select * from space where space_id = %s", (a.space_id,)).fetchone()
        cid = new_id("wc")
        if sp and sp["kind"] != "personal":
            conn.execute(
                """insert into wall_crossing (crossing_id, principal_id, space_id, requested_by, purpose, duration_hours)
                   values (%s, %s, %s, %s, %s, %s)""",
                (cid, a.principal_id, a.space_id, person, a.purpose, a.duration_hours),
            )
        return "wall_crossing", cid, {"crossing_id": cid, "kind": "wall_crossing", "status": "pending"}

    src, src_space, _mine = visible_message(conn, a.source_message_id, person)
    if src["kind"] != "agent" or src["body"].get("released"):
        raise HTTPException(404, "unknown message")
    room_scope(conn, a.target_space_id, person)
    _eff_ep, src_labels, _rid = effective_thread_visibility(
        conn, src_space, epoch=int(src["epoch"]), label_ids=src["label_ids"] or [], source_message=src
    )
    combined_rel_labels = sorted(
        {*src_labels, *ask.labels, *classify_text_to_label_ids(conn, [a.redacted_text, a.justification])}
    )
    if combined_rel_labels:
        forbidden = conn.execute(
            """select distinct g.group_id from label l
               join acg_group g on g.group_id = any(l.all_of || l.any_of)
               where l.label_id = any(%s) and not g.allow_release""",
            (combined_rel_labels,),
        ).fetchall()
        if forbidden:
            raise HTTPException(
                403, "Content carrying restricted barrier or deal-wall labels cannot be released."
            )
    rid = new_id("rel")
    row = conn.execute(
        """insert into release_request (
             release_id, source_message_id, source_space_id, target_space_id, requested_by,
             original_label_ids, redacted_text, justification
           )
           values (%s, %s, %s, %s, %s, %s, %s, %s)
           returning *""",
        (
            rid,
            a.source_message_id,
            src["space_id"],
            a.target_space_id,
            person,
            combined_rel_labels,
            a.redacted_text,
            a.justification,
        ),
    ).fetchone()
    release_requested(conn, row)
    return "release_request", rid, {"release_id": rid, "kind": "release", "status": "pending"}
