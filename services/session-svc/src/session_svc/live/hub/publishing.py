from __future__ import annotations

from typing import Any

from conclave_db import after_commit

from session_svc.live.drafts import AUTH_EVICT_CHANNEL, MAX_DRAFT_CHARS, utc_iso


def _base_stream_event(
    space_id: str, task_id: str, epoch: int, kind: str, seq: int, role: str
) -> dict[str, Any]:
    event: dict[str, Any] = {
        "type": "stream",
        "kind": kind,
        "space_id": space_id,
        "task_id": task_id,
        "epoch": epoch,
        "seq": seq,
        "role": role,
    }
    return event


def _add_text_fields(
    thread_root_id: str | None,
    text: str | None,
    delta: str | None,
    vis_epoch: int | None,
    vis_labels: list[int] | None,
    event: dict[str, Any],
) -> None:
    if thread_root_id:
        event["thread_root_id"] = thread_root_id
    if vis_epoch is not None:
        event["_vis_epoch"] = int(vis_epoch)
    if vis_labels:
        event["_vis_labels"] = list(vis_labels)
    if text is not None:
        event["text"] = text[:MAX_DRAFT_CHARS]
    if delta is not None:
        event["delta"] = delta[:16_384]


def _add_progress_fields(
    thinking: str | None,
    reset: bool,
    terminal: bool,
    step_id: str | None,
    tool: str | None,
    event: dict[str, Any],
) -> None:
    if thinking is not None:
        event["thinking"] = thinking[:MAX_DRAFT_CHARS]
    if reset:
        event["reset"] = True
    if terminal:
        event["terminal"] = True
    if step_id is not None:
        event["step_id"] = step_id
    if tool is not None:
        event["tool"] = tool


def _add_tool_fields(
    label: str | None,
    status: str | None,
    args_preview: str | None,
    detail: str | None,
    error: str | None,
    event: dict[str, Any],
) -> None:
    if label is not None:
        event["label"] = label
    if status is not None:
        event["status"] = status
    if args_preview is not None:
        event["args_preview"] = args_preview[:400]
    if detail is not None:
        event["detail"] = detail[:1200]
    if error is not None:
        event["error"] = error[:1200]


class Publishing:
    def publish_stream(
        self,
        *,
        space_id: str,
        task_id: str,
        epoch: int,
        kind: str,
        seq: int = 0,
        role: str = "lead",
        thread_root_id: str | None = None,
        text: str | None = None,
        delta: str | None = None,
        thinking: str | None = None,
        reset: bool = False,
        terminal: bool = False,
        step_id: str | None = None,
        tool: str | None = None,
        label: str | None = None,
        status: str | None = None,
        args_preview: str | None = None,
        detail: str | None = None,
        error: str | None = None,
        steer_id: str | None = None,
        author: str | None = None,
        mode: str | None = None,
        applied: bool | None = None,
        lines: int | None = None,
        chars: int | None = None,
        preview: str | None = None,
        vis_epoch: int | None = None,
        vis_labels: list[int] | None = None,
        agent_task_id: str | None = None,
        parent_task_id: str | None = None,
        child_task_id: str | None = None,
        title: str | None = None,
        started_at: str | None = None,
        ended_at: str | None = None,
        run_started_at: str | None = None,
        child_created_at: str | None = None,
        conn=None,
    ) -> dict[str, Any]:
        """``task_id`` is the run whose draft this belongs to, ``agent_task_id`` the task of the agent that sent it, with
        ``parent_task_id`` when that is a subagent. ``child_task_id`` links a lead's delegate step to its subagent. The run's and the subagent's
        own start (``run_started_at``, ``child_created_at``) are for the draft. Pages hear them from it: every frame gets the
        draft's ``run_started_at``, and one about a subagent all that the draft has on it, as ``subagent``."""
        event = _base_stream_event(space_id, task_id, epoch, kind, seq, role)
        _add_text_fields(thread_root_id, text, delta, vis_epoch, vis_labels, event)
        _add_progress_fields(thinking, reset, terminal, step_id, tool, event)
        _add_tool_fields(label, status, args_preview, detail, error, event)
        if steer_id is not None:
            event["steer_id"] = steer_id
        if author is not None:
            event["author"] = author[:120]
        if mode is not None:
            event["mode"] = mode[:32]
        if applied is not None:
            event["applied"] = bool(applied)
        if lines is not None:
            event["lines"] = int(lines)
        if chars is not None:
            event["chars"] = int(chars)
        if preview is not None:
            event["preview"] = preview[:600]
        if agent_task_id:
            event["agent_task_id"] = agent_task_id
        if parent_task_id:
            event["parent_task_id"] = parent_task_id
        if child_task_id:
            event["child_task_id"] = child_task_id
        if title:
            event["title"] = title[:120]
        if started_at:
            event["started_at"] = utc_iso(started_at)
        if ended_at:
            event["ended_at"] = utc_iso(ended_at)
        event["_at"] = utc_iso()
        if kind in ("activity", "subagent"):
            event["server_time"] = event["_at"]
        if run_started_at:
            event["_run_started_at"] = run_started_at
        if child_created_at:
            event["_child_created_at"] = child_created_at

        pg_event = dict(event)
        if kind == "token" and "delta" in pg_event:
            pg_event.pop("text", None)
        if kind == "thinking" and "delta" in pg_event:
            pg_event.pop("thinking", None)
        self._pg_notify(conn, pg_event)
        after_commit(conn, lambda sid=space_id, ev=event: self._dispatch_local(sid, ev))
        return event

    def clear_task(
        self,
        space_id: str,
        task_id: str,
        epoch: int = 0,
        *,
        terminal: bool = False,
        thread_root_id: str | None = None,
        vis_epoch: int | None = None,
        vis_labels: list[int] | None = None,
        conn=None,
    ) -> None:
        self.publish_stream(
            space_id=space_id,
            task_id=task_id,
            epoch=epoch,
            kind="clear",
            terminal=terminal,
            thread_root_id=thread_root_id,
            vis_epoch=vis_epoch,
            vis_labels=vis_labels,
            conn=conn,
        )

    def update_subagent_status(
        self,
        space_id: str,
        task_id: str,
        child_task_id: str,
        status: str,
        *,
        ended_at: str | None = None,
        epoch: int = 0,
        thread_root_id: str | None = None,
        vis_epoch: int | None = None,
        vis_labels: list[int] | None = None,
        conn=None,
    ) -> None:
        """Tell those who watch run ``task_id`` how one of its subagents ended. The run itself goes on."""
        self.publish_stream(
            space_id=space_id,
            task_id=task_id,
            epoch=epoch,
            kind="subagent",
            status=status,
            ended_at=ended_at or utc_iso(),
            child_task_id=child_task_id,
            thread_root_id=thread_root_id,
            vis_epoch=vis_epoch,
            vis_labels=vis_labels,
            conn=conn,
        )

    def publish_space_event(
        self,
        space_id: str,
        kind: str,
        *,
        epoch: int | None = None,
        task_id: str | None = None,
        thread_root_id: str | None = None,
        vis_epoch: int | None = None,
        vis_labels: list[int] | None = None,
        conn=None,
    ) -> None:
        event: dict[str, Any] = {"type": "space_event", "kind": kind, "space_id": space_id}
        if epoch is not None:
            event["epoch"] = epoch
        if task_id is not None:
            event["task_id"] = task_id
        if thread_root_id:
            event["_thread_root_id"] = thread_root_id
        if vis_epoch is not None:
            event["_vis_epoch"] = int(vis_epoch)
        if vis_labels:
            event["_vis_labels"] = list(vis_labels)
        self._pg_notify(conn, event)
        after_commit(conn, lambda sid=space_id, ev=event: self._dispatch_local(sid, ev))

    def publish_auth_evict(
        self,
        conn,
        *,
        external_oid: str | None = None,
        principal_id: str | None = None,
    ) -> None:
        """Broadcast an immediate L1 auth-cache eviction to all edge replicas over PostgreSQL LISTEN/NOTIFY."""
        if not external_oid and not principal_id:
            return
        event: dict[str, Any] = {
            "type": "auth_evict",
            "space_id": AUTH_EVICT_CHANNEL,
        }
        if external_oid:
            event["external_oid"] = external_oid
        if principal_id:
            event["principal_id"] = principal_id
        self._pg_notify(conn, event)
        after_commit(conn, lambda ev=event: self._dispatch_local(AUTH_EVICT_CHANNEL, ev))
