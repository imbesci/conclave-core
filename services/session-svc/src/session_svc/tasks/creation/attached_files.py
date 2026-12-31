from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any

from conclave_labels import Label, label_set_readable
from conclave_policy import intern_label
from fastapi import HTTPException

from session_svc.files.uploads.room_files import _room_file_min_epoch
from session_svc.spaces.epochs import epoch_info
from session_svc.spaces.membership.lookups import _space
from session_svc.tasks.creation.new_task import TaskPlace

MAX_ATTACHED_ARTIFACTS = 50


@dataclass(frozen=True)
class _RoomView:
    """What the room's agents may see at the task's epoch."""

    space: dict[str, Any]
    epoch: int
    first_epoch: int
    permitted_label_ids: set[int]


def attach_files(conn, task_id: str, place: TaskPlace, artifact_ids: list[str], label_ids: list[int]) -> None:
    """Log the files a task starts from as read; the extra labels go with the first of them."""
    room = _room_view(conn, place)
    if label_ids and not label_set_readable(label_ids, room.permitted_label_ids):
        raise HTTPException(403, "preflight source labels exceed current room epoch")
    extra = set(label_ids)
    for artifact_id in dict.fromkeys(artifact_ids):
        artifact = _visible_artifact(conn, room, artifact_id)
        labels = (
            set(artifact["label_ids"] or [])
            | extra
            | _unsaved_edit_labels(conn, room, artifact)
            | _comment_labels(conn, room, artifact)
        )
        _log_read(conn, task_id, artifact, labels or {int(intern_label(conn, Label.of([], [])))})
        extra = set()


def _room_view(conn, place: TaskPlace) -> _RoomView:
    space = _space(conn, place.space_id, for_update=False)
    epoch = epoch_info(conn, place.space_id, int(place.epoch))
    if not epoch:
        raise HTTPException(409, "space epoch unavailable")
    return _RoomView(
        space, int(place.epoch), _room_file_min_epoch(conn, space), set(epoch["permitted_label_ids"])
    )


def _visible_artifact(conn, room: _RoomView, artifact_id: str) -> dict[str, Any]:
    artifact = conn.execute(
        "select * from artifact where artifact_id = %s and space_id = %s and deleted_at is null",
        (artifact_id, room.space["space_id"]),
    ).fetchone()
    if not artifact:
        raise HTTPException(404, "unknown source artifact")
    if room.space["kind"] == "private" and artifact["epoch"] < room.first_epoch:
        raise HTTPException(
            403,
            "cannot reference an artifact created before newer room members joined",
        )
    if not label_set_readable(artifact["label_ids"], room.permitted_label_ids):
        raise HTTPException(403, "source artifact labels exceed current room epoch")
    return artifact


def _unsaved_edit_labels(conn, room: _RoomView, artifact: dict[str, Any]) -> set[int]:
    """Labels of edits to a diagram that people have made but not saved yet."""
    if artifact.get("kind") != "diagram" or not artifact.get("series_id"):
        return set()
    live = conn.execute(
        """
        select base_artifact_id, base_version, vis_epoch, vis_labels, dirty
        from diagram_live_state
        where series_id = %s
        """,
        (artifact["series_id"],),
    ).fetchone()
    if (
        not live
        or not live["dirty"]
        or live["base_artifact_id"] != artifact["artifact_id"]
        or int(live["base_version"]) != int(artifact["version"])
        or not label_set_readable(live["vis_labels"], room.permitted_label_ids)
    ):
        return set()
    if room.space["kind"] == "private" and not room.first_epoch <= int(live["vis_epoch"]) <= room.epoch:
        return set()
    return set(live["vis_labels"] or [])


def _comment_labels(conn, room: _RoomView, artifact: dict[str, Any]) -> set[int]:
    comments = conn.execute(
        """
        select c.label_ids, pa.label_ids as parent_label_ids
        from artifact_comment c
        join artifact pa on pa.artifact_id = c.artifact_id
        where c.space_id = %s and c.series_id = %s
          and c.epoch >= %s and pa.epoch >= %s
        """,
        (room.space["space_id"], artifact["series_id"], room.first_epoch, room.first_epoch),
    ).fetchall()
    labels: set[int] = set()
    for comment in comments:
        both = (comment["label_ids"], comment["parent_label_ids"])
        if all(label_set_readable(label_ids, room.permitted_label_ids) for label_ids in both):
            labels.update(*(label_ids or [] for label_ids in both))
    return labels


def _log_read(conn, task_id: str, artifact: dict[str, Any], label_ids: set[int]) -> None:
    evidence = json.dumps({"kind": "artifact", "title": artifact.get("title") or artifact["name"]})
    for i, label_id in enumerate(sorted(label_ids)):
        conn.execute(
            """
            insert into read_log (task_id, root_task_id, label_id, server, object_ref, evidence)
            values (%s, %s, %s, 'artifacts', %s, %s)
            """,
            (task_id, task_id, int(label_id), artifact["artifact_id"], evidence if i == 0 else "{}"),
        )
