"""Which Python session a task belongs to, and whether it may still use it.

The sandbox service keeps one sandbox and one running Python per conversation. It never decides which conversation that
is, and never takes it from the model or a browser: it asks here, and the answer comes from the task's own row.

* A personal chat is one conversation: the space.
* In a shared room or division, a thread is a conversation, and the main feed is another. Threads run side by side about
  different things, so one shared session would let two of them overwrite each other's variables (``df`` in one thread
  silently becoming ``df`` from another) and spread one thread's labels to every other answer in the room.
* Background runs (monitors, grids, playbooks and so on) get a session of their own that ends with the run.

A new epoch is always a new session, so nobody who joins later can reach what was computed before.
"""

from __future__ import annotations

import json
from typing import Any

from conclave_db import Database
from conclave_labels import label_set_readable
from conclave_policy import viewer_permitted
from conclave_service import EdgeOrCoreCaller, new_id, require_caller_roles
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from .compliance import expire_wall_crossings
from .epochs import epoch_info
from .events import emit
from .helpers import _principal, _space, _task
from .live import hub
from .viewer_access import room_scope, visible_thread

RESET_KIND = "sandbox.reset"
_SandboxCaller = require_caller_roles("sandbox:conclave-sandbox-mcp")


class ScopeIn(BaseModel):
    """``label_ids``: everything that ever entered the session the task is about to use."""

    label_ids: list[int] = Field(default_factory=list, max_length=5000)


class ScopeRef(BaseModel):
    space_id: str = Field(max_length=200)
    epoch: int = Field(ge=0)
    thread_root_id: str | None = Field(default=None, max_length=200)
    root_task_id: str | None = Field(default=None, max_length=200)
    background: bool = False


class ScopesIn(BaseModel):
    scopes: list[ScopeRef] = Field(max_length=200)


class ResetIn(BaseModel):
    actor: str = Field(min_length=1, max_length=200)
    thread_root_id: str | None = Field(default=None, max_length=200)


def _reset_marker(conn, space_id: str, thread_root_id: str | None) -> int:
    """The last time a person asked to start fresh, as an event number: no clocks to compare."""
    row = conn.execute(
        "select coalesce(max(event_id), 0) as m from domain_event where kind = %s and space_id = %s and ref_id = %s",
        (RESET_KIND, space_id, thread_root_id or ""),
    ).fetchone()
    return int(row["m"])


def _scope_key(space_id: str, epoch: int, thread_root_id: str | None, root_task_id: str | None) -> str:
    if root_task_id:
        return f"run:{root_task_id}"
    return f"thread:{space_id}:e{epoch}:{thread_root_id}" if thread_root_id else f"chat:{space_id}:e{epoch}"


def task_scope(conn, task: dict, label_ids: list[int]) -> dict[str, Any]:
    root = task if task["root_task_id"] == task["task_id"] else _task(conn, task["root_task_id"])
    space = _space(conn, root["space_id"])
    requester = _principal(conn, root["requested_by"])
    service = bool(requester.get("is_service"))
    background = service or root["purpose"] != "chat"
    thread = None if background or space["kind"] == "personal" else root.get("thread_root_id")
    info = epoch_info(conn, space["space_id"], root["epoch"])
    revoked = info is None or (info["ended"] and info["end_reason"] == "revocation")

    # Every check is made in this one transaction, so an answer never mixes two states of the room.
    running = task["status"] == "running" and root["status"] == "running"
    permitted = set(info["permitted_label_ids"]) if info else set()
    allowed = running and not revoked and bool(requester.get("active", True))
    if allowed and not service:
        expire_wall_crossings(conn, space_id=space["space_id"], principal_id=root["requested_by"])
        allowed = bool(
            conn.execute(
                "select 1 from space_member where space_id = %s and principal_id = %s",
                (space["space_id"], root["requested_by"]),
            ).fetchone()
        ) and label_set_readable(label_ids, viewer_permitted(conn, root["requested_by"]))
    allowed = allowed and label_set_readable(label_ids, permitted)
    return {
        "key": _scope_key(space["space_id"], root["epoch"], thread, root["task_id"] if background else None),
        "space_id": space["space_id"],
        "epoch": root["epoch"],
        "thread_root_id": thread,
        "root_task_id": root["task_id"],
        "requested_by": root["requested_by"],
        "background": background,
        "running": running,
        "revoked": revoked,
        "allowed": allowed,
        "reset_marker": 0 if background else _reset_marker(conn, space["space_id"], thread),
    }


def _alive(conn, ref: ScopeRef) -> bool:
    if ref.background:
        row = conn.execute("select status from task where task_id = %s", (ref.root_task_id,)).fetchone()
        return bool(row and row["status"] == "running")
    row = conn.execute(
        """select s.kind, s.current_epoch = e.epoch as current, e.end_reason
           from space s join epoch e using (space_id) where s.space_id = %s and e.epoch = %s""",
        (ref.space_id, ref.epoch),
    ).fetchone()
    if not row or row["end_reason"] == "revocation":
        return False
    if ref.thread_root_id and not conn.execute(
        "select 1 from message where message_id = %s and space_id = %s", (ref.thread_root_id, ref.space_id)
    ).fetchone():
        return False
    if row["current"]:
        return True
    # Someone joined or left: an answer already under way may finish, then its session goes.
    return bool(
        conn.execute(
            """select 1 from task where space_id = %s and epoch = %s and status = 'running' and purpose = 'chat'
                 and (%s or thread_root_id is not distinct from %s) limit 1""",
            (ref.space_id, ref.epoch, row["kind"] == "personal", ref.thread_root_id),
        ).fetchone()
    )


def build_sandbox_router(db: Database) -> APIRouter:
    router = APIRouter()

    @router.post("/v1/tasks/{task_id}/sandbox-scope")
    def sandbox_scope(task_id: str, body: ScopeIn, _=_SandboxCaller) -> dict:
        """The session this task belongs to, and whether its person may see everything that session holds."""
        with db.tx() as conn:
            return task_scope(conn, _task(conn, task_id), body.label_ids)

    @router.post("/v1/sandbox-scopes/check")
    def check_scopes(body: ScopesIn, _=_SandboxCaller) -> dict:
        """For clean-up: which sessions still belong to something, in the order they were asked about."""
        with db.tx() as conn:
            return {
                "scopes": [
                    {
                        "alive": _alive(conn, r),
                        "reset_marker": 0 if r.background else _reset_marker(conn, r.space_id, r.thread_root_id),
                    }
                    for r in body.scopes
                ]
            }

    @router.post("/v1/spaces/{space_id}/python-session/reset")
    def reset_python(space_id: str, body: ResetIn, _=EdgeOrCoreCaller) -> dict:
        """A person asks for a clean Python in this chat or thread. The sandbox wipes the old one before its next use."""
        if "\x00" in body.actor or (body.thread_root_id and "\x00" in body.thread_root_id):
            raise HTTPException(400, "NUL bytes are not permitted in text fields")
        with db.tx() as conn:
            from .viewer_access import effective_thread_visibility

            space, _min_epoch, _mine = room_scope(conn, space_id, body.actor)
            thread = None if space["kind"] == "personal" else body.thread_root_id
            if thread:
                visible_thread(conn, space_id, thread, body.actor)
            vis_epoch, vis_labels, _rid = effective_thread_visibility(
                conn, space, epoch=int(space["current_epoch"]), thread_root_id=thread
            )
            emit(
                conn,
                RESET_KIND,
                ref_id=thread or "",
                space_id=space_id,
                epoch=vis_epoch,
                actor=body.actor,
                label_ids=vis_labels,
            )
            conn.execute(
                """insert into message (message_id, space_id, epoch, author, kind, body, label_ids, thread_root_id)
                   values (%s, %s, %s, 'system', 'event', %s, %s, %s)""",
                (
                    new_id("msg"),
                    space_id,
                    vis_epoch,
                    json.dumps({"text": "Python was started fresh · earlier variables and working files are gone"}),
                    vis_labels,
                    thread,
                ),
            )
            hub.publish_space_event(
                space_id,
                "message",
                epoch=vis_epoch,
                thread_root_id=thread,
                vis_epoch=vis_epoch,
                vis_labels=vis_labels,
                conn=conn,
            )
        return {"ok": True}

    return router
