from __future__ import annotations

import re
from typing import Any

from fastapi import HTTPException

from session_svc.access.viewer_access.messages import visible_artifact_scope
from session_svc.calculators.scenarios.copying import copy_calculator, room_for_calculator_copy
from session_svc.calculators.scenarios.storage import SCENARIO_KIND
from session_svc.diagrams.access import DIAGRAM_KIND
from session_svc.diagrams.copying import copy_diagram, room_for_diagram_copy
from session_svc.features.evaluation import is_feature_enabled
from session_svc.files.room_files import log_reads
from session_svc.grids.runs.ending import readable_by_space
from session_svc.platform_tools.making.audience import _in_room, _planned, _target
from session_svc.platform_tools.making.cloning import _check_copyable_artifact, _clone_artifact_to_room
from session_svc.platform_tools.making.inputs import NOT_FOR_ALL, one_line
from session_svc.platform_tools.making.proposals import Ask, Proposal
from session_svc.platform_tools.making.sharing_checks import (
    _check_agent_artifact_verification,
    _check_no_reshare,
)
from session_svc.platform_tools.task_access import is_alone
from session_svc.spaces.membership.acting_for import rooms_behind
from session_svc.spaces.membership.lookups import _principal
from session_svc.spaces.membership.untrusted_reads import task_has_untrusted_reads


def _carry_reads(
    conn,
    source: dict,
    room: dict,
    run: dict,
    *,
    extra_labels: list[int] | None = None,
    extra_rooms: set[str] | None = None,
) -> None:
    """The brief comes from what the source run read, so the new run starts out as if it had read that too: with the same
    labels, the rooms it came from, and outside content still counted as such."""
    outside = task_has_untrusted_reads(conn, source["root_task_id"], exempt_history=True) or bool(extra_rooms)
    read = conn.execute(
        "select distinct label_id from read_log where root_task_id = %s", (source["root_task_id"],)
    ).fetchall()
    labels = sorted({*(r["label_id"] for r in read), *(extra_labels or [])})
    rooms = {room["space_id"], *rooms_behind(conn, runs=[source["root_task_id"]]), *(extra_rooms or set())}
    log_reads(
        conn,
        run,
        "history",
        [(f"brief:{r}", labels, {"from_space": r, "untrusted": outside}) for r in sorted(rooms)],
    )


_COPIES = {
    SCENARIO_KIND: ("calculator", "scenarios", "calculators"),
    DIAGRAM_KIND: ("diagram", "diagrams", "diagrams"),
}


def _item(conn, ask: Ask, artifact_id: str) -> tuple[dict, dict]:
    """A saved calculator, diagram, uploaded file, or artifact that the person may open, and its room."""
    try:
        art, room, _since, _mine = visible_artifact_scope(conn, artifact_id, ask.who.principal_id)
    except HTTPException as exc:
        if exc.status_code != 404:
            raise
        art = None
    if not art:
        raise HTTPException(404, "no calculator or diagram, or file, of this person has that id")
    hidden_from_room = not ask.alone and (
        room["space_id"] != ask.space["space_id"]
        or not readable_by_space(conn, ask.space, art["label_ids"] or [])
    )
    _check_no_reshare(conn, art, neutral_404=hidden_from_room)
    if art["kind"] in _COPIES:
        what, _path, feature = _COPIES[art["kind"]]
        if not is_feature_enabled(conn, feature, ask.who.principal_id, space_id=room["space_id"]):
            raise HTTPException(403, f"{what}s are turned off in the room that it is in")
        return art, room
    if (art.get("classification_state") or "ready") != "ready":
        if hidden_from_room:
            raise HTTPException(404, "no calculator or diagram, or file, of this person has that id")
        raise HTTPException(409, "This file has not finished security screening and cannot be copied yet.")
    return art, room


def _copy_find(conn, ask: Ask) -> dict:
    found = re.search(r"\bart_\w+", ask.args.item)
    if not found:
        raise HTTPException(422, "give the file's, calculator's or diagram's id or link")
    art, room = _item(conn, ask, found[0])
    target = _target(conn, ask, ask.args.room)
    if target["space_id"] == room["space_id"]:
        raise HTTPException(409, "it is already in that room")
    return {"space_id": target["space_id"], "artifact_id": art["artifact_id"]}


def _copy_card(conn, ask: Ask, plan: dict) -> Proposal:
    art, source = _item(conn, ask, plan["artifact_id"])
    person = ask.who.principal_id
    target_preview = _planned(conn, ask, plan)
    if art["kind"] in _COPIES:
        ver_lids = _check_agent_artifact_verification(conn, art, source, target_preview)
        labels = sorted({*(art["label_ids"] or []), *ver_lids})
        room, seen_by = _in_room(conn, ask, plan, labels)
        what, path, _feature = _COPIES[art["kind"]]
        if art["kind"] == SCENARIO_KIND:
            room_for_calculator_copy(conn, art, room["space_id"], person)
            stays = "Its saved cases go with it. Its sources, comments and earlier versions don't."
        else:
            room_for_diagram_copy(conn, art, room["space_id"], person)
            stays = "Its comments, earlier versions and unsaved changes don't go with it."
        return Proposal(
            [
                ("Room", room["name"]),
                ("Who can see it", seen_by),
                ("What", f"{art['title']} ({what}, version {art['version']})"),
                ("From", source["name"]),
            ],
            stays,
            plan,
            labels=labels,
            rooms=(source["space_id"], *rooms_behind(conn, things=[art["artifact_id"]])),
            link=(f"Open this {what}", f"/{path}/{art['artifact_id']}"),
        )
    labels, _is_unscreened = _check_copyable_artifact(
        conn,
        art,
        source,
        target_preview,
        person,
        ask.labels,
        check_target=True,
        allow_unscreened_solo=is_alone(conn, target_preview),
    )
    room, seen_by = _in_room(conn, ask, plan, labels)
    display_name = one_line(art.get("name") or art.get("title") or art["artifact_id"])
    return Proposal(
        [
            ("Room", room["name"]),
            ("Who can see it", seen_by),
            ("What", f"{display_name} ({art['kind']})"),
            ("From", source["name"]),
        ],
        "A separate copy of this file is placed in the destination room. Later edits to the original don't reach the copy.",
        plan,
        labels=labels,
        rooms=(source["space_id"], *rooms_behind(conn, things=[art["artifact_id"]])),
        link=("Open this file", f"/spaces/{source['space_id']}/artifacts/{art['artifact_id']}"),
    )


def _copy(conn, ask: Ask, plan: dict) -> tuple[str, str, dict[str, Any]]:
    conn.execute("select 1 from artifact where artifact_id = %s for update", (plan["artifact_id"],))
    art, source = _item(conn, ask, plan["artifact_id"])
    person = ask.who.principal_id
    target_preview = _planned(conn, ask, plan)
    if art["kind"] in _COPIES:
        ver_lids = _check_agent_artifact_verification(conn, art, source, target_preview)
        base_lids = sorted({*(art["label_ids"] or []), *ver_lids})
        room, _ = _in_room(conn, ask, plan, base_lids)
        by = f"{_principal(conn, person)['display_name']}, through an agent"
        copy = copy_calculator if art["kind"] == SCENARIO_KIND else copy_diagram
        copied = copy(conn, art, room["space_id"], person, saved_by_name=by)
        new_aid = copied["artifact_id"]
        merged_lids = sorted({*(copied.get("label_ids") or []), *base_lids})
        if not readable_by_space(conn, room, merged_lids):
            raise HTTPException(403, NOT_FOR_ALL)
        origin_is_agent = bool(art.get("task_id") or art.get("origin_is_agent"))
        conn.execute(
            """update artifact
                  set label_ids = array(select distinct unnest(label_ids || %s::int[]) order by 1),
                      copied_from_artifact_id = %s,
                      copied_from_space_id = %s,
                      origin_is_agent = %s
                where artifact_id = %s""",
            (merged_lids, art["artifact_id"], source["space_id"], origin_is_agent, new_aid),
        )
        return art["kind"], new_aid, {"source_space_id": source["space_id"]}
    labels, is_unscreened = _check_copyable_artifact(
        conn,
        art,
        source,
        target_preview,
        person,
        ask.labels,
        check_target=True,
        allow_unscreened_solo=is_alone(conn, target_preview),
    )
    room, _ = _in_room(conn, ask, plan, labels)
    cloned = _clone_artifact_to_room(
        conn,
        art,
        target_space=room,
        actor=person,
        label_ids=labels,
        source_space_id=source["space_id"],
        unscreened_copy=is_unscreened,
    )
    return (
        "artifact",
        cloned["artifact_id"],
        {
            "source_artifact_id": art["artifact_id"],
            "source_space_id": source["space_id"],
        },
    )
