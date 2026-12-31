from __future__ import annotations

from conclave_labels import label_set_readable
from fastapi import HTTPException

from session_svc.files.room_files import log_reads
from session_svc.spaces.epochs import epoch_info
from session_svc.tasks.creation.attached_files import MAX_ATTACHED_ARTIFACTS, attach_files
from session_svc.tasks.creation.new_task import NewTask, TaskPlace


def record_starting_sources(conn, task_id: str, new: NewTask, place: TaskPlace) -> None:
    """Log what the task starts from as read, so its answers carry those labels."""
    label_ids = sorted({int(label_id) for label_id in (new.source_taint_label_ids or [])})
    if place.parent_task_id:
        if label_ids:
            raise HTTPException(422, "source_taint_label_ids is only valid on root tasks")
        return
    if place.prompt_label_ids:
        _log_start(conn, task_id, "prompt", "prompt", place.prompt_label_ids)
    artifact_ids = [a for a in (new.source_artifact_ids or [])[:MAX_ATTACHED_ARTIFACTS] if a]
    if artifact_ids:
        attach_files(conn, task_id, place, artifact_ids, label_ids)
    elif label_ids:
        start = epoch_info(conn, place.space_id, int(place.epoch))
        if not start or not label_set_readable(label_ids, set(start["permitted_label_ids"])):
            raise HTTPException(403, "what this starts from includes information that this room may not see")
        _log_start(conn, task_id, "history", "start", label_ids)


def _log_start(conn, task_id: str, server: str, ref: str, label_ids: list[int]) -> None:
    log_reads(conn, {"task_id": task_id, "root_task_id": task_id}, server, [(ref, label_ids, {})])
