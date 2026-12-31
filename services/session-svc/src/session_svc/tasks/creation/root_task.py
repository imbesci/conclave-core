from __future__ import annotations

from typing import Any

from fastapi import HTTPException

from session_svc.config.platform_settings import latest_platform_config
from session_svc.governance.compliance.wall_crossings import expire_wall_crossings
from session_svc.governance.content_guard.admission import space_admission_labels
from session_svc.governance.content_guard.checking import classify_and_check_room_content
from session_svc.messages.threads import require_thread
from session_svc.spaces.membership.lookups import _principal, _space
from session_svc.spaces.membership.task_context import intersect_scope
from session_svc.tasks.creation.agent_scope import agent_scope
from session_svc.tasks.creation.new_task import NewTask, TaskPlace
from session_svc.tasks.creation.requesters import check_requester
from session_svc.tasks.spend import require_budget

_WORKFLOW_TOOLS = ("workflow_state.*", "digest.*", "events.emit")


def place_root_task(conn, new: NewTask, definition) -> TaskPlace:
    if not (new.space_id and new.requested_by):
        raise HTTPException(400, "a root task needs space_id and requested_by")
    expire_wall_crossings(conn, space_id=new.space_id)
    requester = _principal(conn, new.requested_by)
    if not requester.get("active", True):
        raise HTTPException(403, "account is inactive")
    space = _lock_open_room(conn, new.space_id)
    check_requester(conn, space, requester, service_allowed=new.allow_service_requester)
    is_service = bool(requester.get("is_service"))
    config = latest_platform_config(conn)
    _check_room_capacity(conn, new, space, config)
    if new.thread_root_id:
        require_thread(conn, space, new.thread_root_id, None if is_service else new.requested_by)
    require_budget(conn, space.get("division_id"))
    scope = sorted(agent_scope(conn, new, definition, requester, space, config))
    if new.allowed_tools:
        scope = intersect_scope(new.allowed_tools, scope)
    if new.purpose == "workflow" and new.agent_role == "lead":
        scope = sorted({*scope, *_WORKFLOW_TOOLS})
    return TaskPlace(
        space_id=new.space_id,
        epoch=space["current_epoch"],
        requested_by=new.requested_by,
        scope=scope,
        purpose=new.purpose,
        purpose_ref=new.purpose_ref,
        thread_root_id=new.thread_root_id,
        can_ask=new.can_ask and new.purpose == "chat" and not is_service,
        prompt_label_ids=_prompt_label_ids(conn, new, space, is_service),
    )


def _lock_open_room(conn, space_id: str) -> dict[str, Any]:
    space = _space(conn, space_id, for_update=True)
    if space.get("archived_at") is not None:
        raise HTTPException(
            409,
            "this room is closed"
            if space.get("closed_by")
            else "this session is archived; unarchive it to start new tasks",
        )
    return space


def _check_room_capacity(conn, new: NewTask, space: dict[str, Any], config: dict[str, Any]) -> None:
    limit = int(config["max_concurrent_tasks_per_room"])
    if space.get("division_id"):
        division = conn.execute(
            "select max_concurrent_tasks_per_room from division where division_id = %s",
            (space["division_id"],),
        ).fetchone()
        if division:
            limit = min(limit, int(division["max_concurrent_tasks_per_room"]))
    running = conn.execute(
        """select count(*)::int as n from task
           where space_id = %s and parent_task_id is null and status = 'running' and purpose = 'chat'""",
        (new.space_id,),
    ).fetchone()["n"]
    if new.purpose == "chat" and running >= limit:
        raise HTTPException(429, f"room concurrency limit ({limit} running tasks) reached")


def _prompt_label_ids(conn, new: NewTask, space: dict[str, Any], is_service: bool) -> list[int]:
    """The labels of what the task is asked, checked against what the room and the person may see."""
    has_admission = space["kind"] == "private" and bool(space.get("admission"))
    texts = [text for text in (new.prompt, new.title) if isinstance(text, str) and text.strip()]
    label_ids: set[int] = set()
    if texts:
        label_ids.update(
            classify_and_check_room_content(
                conn,
                space=space,
                actor=None if is_service else new.requested_by,
                texts=texts,
                epoch=int(space["current_epoch"]),
                enforce_actor=not is_service,
                enforce_epoch=True,
                include_space_admission=has_admission,
            )
        )
    if has_admission:
        label_ids.update(space_admission_labels(conn, space))
    return sorted(label_ids)
