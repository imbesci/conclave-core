from __future__ import annotations

import re
from typing import Any

from conclave_labels import label_set_readable
from fastapi import HTTPException

from session_svc.calculators.scenarios.copying import copy_calculator
from session_svc.calculators.scenarios.storage import SCENARIO_KIND
from session_svc.diagrams.copying import copy_diagram
from session_svc.files.uploads.known_files import _division_upload_labels
from session_svc.files.uploads.room_files import _room_file_min_epoch
from session_svc.grids.runs.ending import readable_by_space
from session_svc.platform_tools.making.cloning import _check_copyable_artifact, _clone_artifact_to_room
from session_svc.platform_tools.making.copy_item import _COPIES, _carry_reads, _item
from session_svc.platform_tools.making.inputs import NAMES_SHOWN, NOT_THERE, START, one_line
from session_svc.platform_tools.making.proposals import Ask, Proposal
from session_svc.platform_tools.making.sharing_checks import _check_agent_artifact_verification
from session_svc.spaces.epochs import epoch_info
from session_svc.spaces.membership.acting_for import rooms_behind
from session_svc.spaces.membership.lookups import _principal
from session_svc.spaces.personal_sessions import open_personal_session
from session_svc.tasks.creation.chat_run import start_chat_run


def _resolve_start_file(conn, ask: Ask, ref: str) -> tuple[dict, dict]:
    """Resolve one file reference (artifact_id/link or filename in current room) for ``conclave.start_session``."""
    linked = re.search(r"\bart_\w+", ref)
    if linked:
        return _item(conn, ask, linked[0])
    floor = _room_file_min_epoch(conn, ask.space)
    rows = conn.execute(
        """select * from artifact
           where space_id = %s and deleted_at is null and classification_state = 'ready' and epoch >= %s
           order by created_at desc, artifact_id desc""",
        (ask.space["space_id"], floor),
    ).fetchall()
    want = ref.strip().casefold()
    matches = [
        r
        for r in rows
        if (r["name"].strip().casefold() == want or (r.get("title") or "").strip().casefold() == want)
        and ask.who.can_read(ask.space["space_id"], r["epoch"], r["label_ids"])
        and (ask.alone or readable_by_space(conn, ask.space, r["label_ids"] or []))
    ]
    if not matches:
        raise HTTPException(404, f"no readable file or artifact called {ref!r} (pass its artifact_id)")
    return _item(conn, ask, matches[0]["artifact_id"])


def _start_find(conn, ask: Ask) -> dict:
    if not ask.args.files:
        return {}
    file_ids: list[str] = []
    seen: set[str] = set()
    for ref in ask.args.files:
        art, _src_room = _resolve_start_file(conn, ask, ref)
        aid = art["artifact_id"]
        if aid not in seen:
            seen.add(aid)
            file_ids.append(aid)
    return {"file_ids": file_ids}


def _start_card(conn, ask: Ask, plan: dict) -> Proposal:
    if conn.execute(
        "select 1 from agent_made where object_id = %s and tool = %s", (ask.space["space_id"], START)
    ).fetchone():
        raise HTTPException(403, "a session that an agent started can't start another one")
    file_ids: list[str] = list(plan.get("file_ids") or [])
    all_labels: set[int] = set(ask.labels)
    src_rooms: set[str] = set()
    names: list[str] = []
    for aid in file_ids:
        art, src_room = _item(conn, ask, aid)
        if art["kind"] in _COPIES:
            div_lids = _division_upload_labels(conn, src_room)
            ver_lids = _check_agent_artifact_verification(conn, art, src_room, None)
            flabels = sorted({*(art.get("label_ids") or []), *div_lids, *ver_lids})
        else:
            flabels, _unscreened = _check_copyable_artifact(
                conn,
                art,
                src_room,
                None,
                ask.who.principal_id,
                ask.labels,
                check_target=False,
                allow_unscreened_solo=True,
            )
        all_labels.update(flabels)
        src_rooms.add(src_room["space_id"])
        src_rooms.update(rooms_behind(conn, things=[art["artifact_id"]]))
        names.append(one_line(art.get("name") or art.get("title") or aid))
    sorted_labels = sorted(all_labels)
    if not label_set_readable(sorted_labels, ask.who.labels):
        raise HTTPException(403, NOT_THERE)
    fields: list[tuple[str, str]] = [
        ("Title", ask.args.title),
        ("Who can see it", "Only you"),
        ("What happens", "An agent starts on this brief"),
    ]
    text = ask.args.brief
    if names:
        more = len(names) - NAMES_SHOWN
        shown = ", ".join(names[:NAMES_SHOWN]) + (f" and {more} more" if more > 0 else "")
        fields.append(("Files carried over", f"{len(names)} file{'s' if len(names) != 1 else ''}: {shown}"))
        text = f"{ask.args.brief}\n\nAttached files\n" + "\n".join(f"- {n}" for n in names)
    return Proposal(
        fields,
        text,
        plan,
        labels=sorted_labels,
        rooms=tuple(sorted(src_rooms)),
    )


def _open_and_launch_session(
    conn,
    ask: Ask,
    person,
    resolved_files: list[tuple[dict, dict, list[int], bool]],
    src_rooms: set[str],
    sorted_labels,
) -> tuple[str, str, dict[str, Any]]:
    from session_svc.verification.checks.settings import MODES as VER_MODES
    from session_svc.verification.checks.settings import room_modes

    new = open_personal_session(conn, person, ask.args.title)
    new_permitted = set(epoch_info(conn, new["space_id"], new["epoch"])["permitted_label_ids"])
    if not label_set_readable(sorted_labels, new_permitted):
        raise HTTPException(403, NOT_THERE)
    origin_spaces = {ask.space["space_id"], *src_rooms, *rooms_behind(conn, runs=[ask.task["root_task_id"]])}
    strictest = max(
        (room_modes(conn, sid)["mode"] for sid in origin_spaces), key=VER_MODES.index, default="off"
    )
    if strictest != "off":
        conn.execute(
            "update space set verification_mode = %s, verification_changed_by = %s, verification_changed_at = now() where space_id = %s",
            (strictest, person, new["space_id"]),
        )
    attached: list[dict[str, Any]] = []
    by = f"{_principal(conn, person)['display_name']}, through an agent"
    for art, src_room, flabels, is_unscreened in resolved_files:
        if art["kind"] in _COPIES:
            copy_fn = copy_calculator if art["kind"] == SCENARIO_KIND else copy_diagram
            copied = copy_fn(conn, art, new["space_id"], person, saved_by_name=by)
            new_aid = copied["artifact_id"]
            merged_lids = sorted({*(copied.get("label_ids") or []), *flabels})
            origin_is_agent = bool(art.get("task_id") or art.get("origin_is_agent"))
            conn.execute(
                """update artifact
                      set label_ids = array(select distinct unnest(label_ids || %s::int[]) order by 1),
                          copied_from_artifact_id = %s,
                          copied_from_space_id = %s,
                          origin_is_agent = %s
                    where artifact_id = %s""",
                (merged_lids, art["artifact_id"], src_room["space_id"], origin_is_agent, new_aid),
            )
            attached.append(
                {
                    "artifact_id": new_aid,
                    "source_artifact_id": art["artifact_id"],
                    "name": art.get("name") or art.get("title") or new_aid,
                    "kind": art["kind"],
                    "size_bytes": art.get("size_bytes"),
                }
            )
        else:
            cloned = _clone_artifact_to_room(
                conn,
                art,
                target_space=new,
                actor=person,
                label_ids=flabels,
                source_space_id=src_room["space_id"],
                unscreened_copy=is_unscreened,
            )
            attached.append(
                {
                    "artifact_id": cloned["artifact_id"],
                    "source_artifact_id": art["artifact_id"],
                    "name": cloned["name"],
                    "kind": cloned["kind"],
                    "size_bytes": cloned["size_bytes"],
                }
            )
    prompt = ask.args.brief
    about: dict[str, Any] = {"by_agent": True}
    if attached:
        lines = [
            f"- {f['name']} (artifact_id: {f['artifact_id']}, kind: {f['kind']}, copied_from: {f['source_artifact_id']})"
            for f in attached
        ]
        prompt = (
            f"{ask.args.brief}\n\n"
            "[ATTACHED FILES IN THIS SESSION]\n"
            "The following files were carried over into this session. Use these exact new `artifact_id` values "
            "with `room_files__read`, `room_files__search`, `artifacts__read`, `sandbox__load_data`, or `sandbox__office_inspect`:\n"
            + "\n".join(lines)
        )
        about["attachments"] = [
            {
                "artifact_id": f["artifact_id"],
                "name": f["name"],
                "kind": f["kind"],
                "size_bytes": f["size_bytes"],
            }
            for f in attached
        ]
    run = start_chat_run(conn, new["space_id"], person, prompt, about, label_ids=sorted_labels)
    _carry_reads(conn, ask.task, ask.space, run, extra_labels=sorted_labels, extra_rooms=src_rooms)
    extra: dict[str, Any] = {"task_id": run["task_id"]}
    if attached:
        extra["attached_files"] = attached
    return "space", new["space_id"], extra


def _start(conn, ask: Ask, plan: dict) -> tuple[str, str, dict[str, Any]]:

    person = ask.who.principal_id
    file_ids: list[str] = list(plan.get("file_ids") or [])
    if file_ids:
        conn.execute(
            "select artifact_id from artifact where artifact_id = any(%s) order by artifact_id for update",
            (sorted(file_ids),),
        ).fetchall()
    resolved_files: list[tuple[dict, dict, list[int], bool]] = []
    all_labels: set[int] = set(ask.labels)
    src_rooms: set[str] = set()
    for aid in file_ids:
        art, src_room = _item(conn, ask, aid)
        if art["kind"] in _COPIES:
            ver_lids = _check_agent_artifact_verification(conn, art, src_room, None)
            flabels = sorted(
                {*(art.get("label_ids") or []), *_division_upload_labels(conn, src_room), *ver_lids}
            )
            is_unscreened = False
        else:
            flabels, is_unscreened = _check_copyable_artifact(
                conn, art, src_room, None, person, ask.labels, check_target=False, allow_unscreened_solo=True
            )
        all_labels.update(flabels)
        src_rooms.add(src_room["space_id"])
        src_rooms.update(rooms_behind(conn, things=[art["artifact_id"]]))
        resolved_files.append((art, src_room, flabels, is_unscreened))
    sorted_labels = sorted(all_labels)
    return _open_and_launch_session(conn, ask, person, resolved_files, src_rooms, sorted_labels)
