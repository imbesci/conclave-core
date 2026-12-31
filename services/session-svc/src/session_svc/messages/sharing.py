from __future__ import annotations

import json
from typing import Any

from conclave_labels import label_set_readable
from conclave_service import new_id
from fastapi import HTTPException

from session_svc.access.viewer_access.messages import visible_message
from session_svc.access.viewer_access.rooms import room_scope
from session_svc.access.viewer_access.threads import effective_thread_visibility
from session_svc.governance.content_guard.admission import space_admission_labels
from session_svc.governance.content_guard.checking import classify_and_check_room_content
from session_svc.governance.content_guard.normalizing import extract_text_values
from session_svc.live.hub.live_hub import hub
from session_svc.spaces.epochs import epoch_info
from session_svc.spaces.membership.lookups import _principal, _space
from session_svc.verification.send_gate.provenance import require_verified_message


def shareable_answer(
    conn, message_id: str, shared_by: str, target_space_id: str
) -> tuple[dict, dict, dict, list[int], bool]:
    """``(message, its room, the target room, the copy's labels, needs a check there too)`` for an answer that may be copied
    into another room; 4xx otherwise. When blocked, never names who or which source caused the block."""
    src, src_space, _mine = visible_message(conn, message_id, shared_by)
    if src["kind"] != "agent":
        raise HTTPException(404, "unknown message")
    if src["body"].get("released") or src["body"].get("no_reshare"):
        raise HTTPException(
            403,
            {
                "error": "share_blocked",
                "reason": "Compliance-released items cannot be re-shared outside their approved room.",
            },
        )
    room_scope(conn, target_space_id, shared_by)
    require_verified_message(conn, src, target_space_id=target_space_id)
    from session_svc.verification.send_gate.provenance import message_provenance_details

    _eff_epoch, eff_labels, _rid = effective_thread_visibility(
        conn,
        src_space,
        epoch=int(src["epoch"]),
        label_ids=src["label_ids"] or [],
        source_message=src,
    )
    needs_ver, _check_labels, inherited_labels = message_provenance_details(conn, src)
    src_adm_labels = (
        set(space_admission_labels(conn, src_space))
        if src_space["kind"] == "private" and src_space.get("admission")
        else set()
    )
    copy_labels = sorted(set(eff_labels) | inherited_labels | src_adm_labels)
    target = _space(conn, target_space_id, for_update=True)
    target_epoch = epoch_info(conn, target["space_id"], target["current_epoch"])
    permitted = set(target_epoch["permitted_label_ids"]) if target_epoch else set()

    def _raise_share_blocked() -> None:
        prompt = None
        if src["task_id"]:
            prow = conn.execute(
                """select coalesce(nullif(body->>'rendered_prompt', ''), body->>'prompt') as prompt
                   from message where task_id = %s and kind = 'task' order by created_at limit 1""",
                (src["task_id"],),
            ).fetchone()
            prompt = prow["prompt"] if prow else None
        raise HTTPException(
            403,
            {
                "error": "share_blocked",
                "reason": "Not everyone in this room can access everything this answer used.",
                "prompt": prompt,
            },
        )

    if not label_set_readable(copy_labels, permitted):
        _raise_share_blocked()
    try:
        copy_labels = classify_and_check_room_content(
            conn,
            space=target,
            actor=shared_by,
            texts=extract_text_values(src.get("body")),
            existing_label_ids=copy_labels,
            epoch=int(target["current_epoch"]),
            enforce_actor=True,
            enforce_epoch=True,
            enforce_epoch_on_existing=True,
            include_space_admission=True,
        )
    except HTTPException as exc:
        if exc.status_code == 403:
            _raise_share_blocked()
        raise
    return src, src_space, target, copy_labels, needs_ver


def share_answer(
    conn, message_id: str, shared_by: str, target_space_id: str, about: dict[str, Any] | None = None
) -> dict:
    """Copy an agent's answer into another room. ``about`` adds to what the copy says of itself."""
    src, src_space, target, copy_labels, needs_ver = shareable_answer(
        conn, message_id, shared_by, target_space_id
    )
    sharer = _principal(conn, shared_by)["display_name"]
    origin = "their workspace" if src_space["kind"] == "personal" else src_space["name"]
    copied_body = {
        k: v
        for k, v in (src["body"] or {}).items()
        if k
        not in {
            "playbook_id",
            "playbook_run_id",
            "previous_run_id",
            "playbook_slug",
            "playbook_name",
            "playbook_diff",
            "material_change",
            "by_agent",
        }
    }
    new_body = {
        **copied_body,
        **(about or {}),
        "shared_by": shared_by,
        "shared_by_name": sharer,
        "shared_from": origin,
        "shared_from_space_id": src["space_id"],
        "shared_from_message_id": message_id,
    }
    if needs_ver:
        new_body["verification_required"] = True
    new_msg_id = new_id("msg")
    conn.execute(
        """insert into message (message_id, space_id, epoch, author, kind, body, label_ids, task_id)
           values (%s, %s, %s, %s, %s, %s, %s, %s)""",
        (
            new_msg_id,
            target["space_id"],
            target["current_epoch"],
            src["author"],
            src["kind"],
            json.dumps(new_body),
            copy_labels,
            src["task_id"],
        ),
    )
    hub.publish_space_event(target["space_id"], "message", epoch=int(target["current_epoch"]), conn=conn)
    return {"message_id": new_msg_id, "space_id": target["space_id"], "epoch": target["current_epoch"]}


def _started_from_skill(conn, task_id: str, space_id: str, skill_id: str) -> set[int]:
    """The labels of a request that holds the text of a skill an agent wrote. Its run counts as having read the skill."""
    from session_svc.agents.skills.access import log_skill

    sk = conn.execute(
        """select * from skill s where skill_id = %s
             and (label_ids <> '{}' or exists (select 1 from agent_made where object_id = s.skill_id))""",
        (skill_id,),
    ).fetchone()
    task = conn.execute(
        "select * from task where task_id = %s and space_id = %s", (task_id, space_id)
    ).fetchone()
    if not sk or not task:
        return set()
    log_skill(conn, task, sk)
    return set(sk["label_ids"])
