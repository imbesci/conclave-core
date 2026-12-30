"""Which Python session a task belongs to, and whether it may still use it.

The sandbox service keeps one sandbox and one running Python per conversation. It never decides which conversation that
is, and never takes it from the model or a browser: it asks here, and the answer comes from the task's own row.

* A personal chat is one conversation: the space.
* In a shared room or division, a thread is a conversation, and the main feed is another. Threads run side by side about
  different things, so one shared session would let two of them overwrite each other's variables (``df`` in one thread
  silently becoming ``df`` from another) and spread one thread's labels to every other answer in the room.
* Background runs (monitors, grids, playbooks and so on) get a session of their own that ends with the run.
* A subagent gets a session of its own too, whatever its lead works in, so that neither can overwrite the other's
  variables or files. It is kept until the whole run ends, so that the lead can still take files from a subagent that is
  done, or give it more to do. ``parent_scope_key`` names the lead's session, from which the subagent may copy files it is
  told about. Starting fresh in a chat or thread starts its subagents' sessions fresh too.

A new epoch is always a new session, so nobody who joins later can reach what was computed before.
"""

from __future__ import annotations

import json
import re
from typing import Any, Literal

from conclave_db import Database
from conclave_labels import label_set_readable
from conclave_policy import viewer_permitted
from conclave_service import EdgeOrCoreCaller, new_id, require_caller_roles
from fastapi import APIRouter, HTTPException
from pydantic import AwareDatetime, BaseModel, Field, field_validator

from .compliance import expire_wall_crossings
from .epochs import epoch_info
from .events import emit
from .helpers import _principal, _space, _task
from .live import hub
from .viewer_access import room_scope, visible_thread

RESET_KIND = "sandbox.reset"
MAX_AUDIT_DETAIL_BYTES = 4000
SessionKind = Literal["conversation", "run", "sub"]
_EVENT_KIND_RE = re.compile(r"^[a-z]+(\.[a-z_]+)+$")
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
    #: Left out by sandbox servers from before subagents had sessions of their own.
    session_kind: SessionKind | None = None
    owner_task_id: str | None = Field(default=None, max_length=200)

    @property
    def kind(self) -> SessionKind:
        return self.session_kind or ("run" if self.background else "conversation")


class ScopesIn(BaseModel):
    scopes: list[ScopeRef] = Field(max_length=200)


class ResetIn(BaseModel):
    actor: str = Field(min_length=1, max_length=200)
    thread_root_id: str | None = Field(default=None, max_length=200)


class SandboxAuditIn(BaseModel):
    """Something that happened to a Python session or its sandbox. Ids and counts, never what is in a file."""

    task_id: str = Field(min_length=1, max_length=200)
    session_id: str = Field(min_length=1, max_length=200)
    session_kind: SessionKind
    event_kind: str = Field(min_length=1, max_length=80)
    sandbox_id: str | None = Field(default=None, max_length=200)
    parent_session_id: str | None = Field(default=None, max_length=200)
    detail: dict[str, Any] = Field(default_factory=dict)
    #: The sandbox's own number for the event. It sends one again when it can't tell whether we have it.
    source_event_id: int | None = Field(default=None, ge=1, le=2**63 - 1)

    #: When it happened there, which can be long before we hear of it. Without it, now.
    occurred_at: AwareDatetime | None = None

    @field_validator("event_kind")
    @classmethod
    def _known_shape(cls, value: str) -> str:
        if not _EVENT_KIND_RE.fullmatch(value):
            raise ValueError("event_kind must look like 'sandbox.created'")
        return value

    @field_validator("detail")
    @classmethod
    def _small(cls, value: dict[str, Any]) -> dict[str, Any]:
        if len(json.dumps(value).encode()) > MAX_AUDIT_DETAIL_BYTES:
            raise ValueError("detail is too large")
        return value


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
    conversation_key = _scope_key(space["space_id"], root["epoch"], thread, root["task_id"] if background else None)
    sub = task["parent_task_id"] is not None
    kind: SessionKind = "sub" if sub else "run" if background else "conversation"
    return {
        "key": f"sub:{task['task_id']}" if sub else conversation_key,
        "parent_scope_key": conversation_key if sub else None,
        "session_kind": kind,
        "owner_task_id": task["task_id"] if sub else root["task_id"] if background else None,
        "space_id": space["space_id"],
        "epoch": root["epoch"],
        "thread_root_id": thread,
        "root_task_id": root["task_id"],
        "requested_by": root["requested_by"],
        "background": kind == "run",
        "running": running,
        "revoked": revoked,
        "allowed": allowed,
        "reset_marker": 0 if background else _reset_marker(conn, space["space_id"], thread),
    }


def build_sandbox_router(db: Database) -> APIRouter:
    router = APIRouter()

    @router.post("/v1/tasks/{task_id}/sandbox-scope")
    def sandbox_scope(task_id: str, body: ScopeIn, _=_SandboxCaller) -> dict:
        """The session this task belongs to, and whether its person may see everything that session holds."""
        with db.tx() as conn:
            return task_scope(conn, _task(conn, task_id), body.label_ids)

    @router.post("/v1/sandbox-scopes/check")
    def check_scopes(body: ScopesIn, _=_SandboxCaller) -> dict:
        """For clean-up: which sessions still belong to something and which are at work, in the order they were asked about."""
        refs = body.scopes
        if not refs:
            return {"scopes": []}
        with db.tx(bind_trace=False) as conn:
            sub_owner_ids = sorted({r.owner_task_id for r in refs if r.kind == "sub" and r.owner_task_id})
            run_owner_ids = sorted(
                {owner for r in refs if r.kind == "run" and (owner := (r.owner_task_id or r.root_task_id))}
            )
            conv_refs = [r for r in refs if r.kind == "conversation"]

            # 1. Bulk-load all subagent tasks + their roots + epochs + requester is_service in 1 query.
            sub_info: dict[str, dict[str, Any]] = {}
            if sub_owner_ids:
                for row in conn.execute(
                    """select c.task_id, c.parent_task_id, c.space_id, c.epoch, c.status as child_status,
                              r.status as root_status, r.purpose as root_purpose,
                              coalesce(p.is_service, false) as is_service,
                              e.end_reason
                       from task c
                       join task r on r.task_id = c.root_task_id
                       left join principal p on p.principal_id = r.requested_by
                       left join epoch e on e.space_id = c.space_id and e.epoch = c.epoch
                       where c.task_id = any(%s)""",
                    (sub_owner_ids,),
                ).fetchall():
                    sub_info[row["task_id"]] = row

            # 2. Bulk-load run tasks in 1 query.
            run_status: dict[str, str] = {}
            if run_owner_ids:
                for row in conn.execute(
                    "select task_id, status from task where task_id = any(%s)",
                    (run_owner_ids,),
                ).fetchall():
                    run_status[row["task_id"]] = row["status"]

            # 3. Bulk-load conversation spaces+epochs, thread root messages, and non-current active chat tasks.
            conv_epochs: dict[tuple[str, int], dict[str, Any]] = {}
            conv_threads: set[tuple[str, str]] = set()
            stale_conv_running: set[tuple[str, int, str | None]] = set()
            if conv_refs:
                conv_spaces = sorted({r.space_id for r in conv_refs})
                conv_ep_nums = sorted({r.epoch for r in conv_refs})
                wanted_ep_pairs = {(r.space_id, r.epoch) for r in conv_refs}
                for row in conn.execute(
                    """select s.space_id, e.epoch, s.kind, s.current_epoch = e.epoch as current, e.end_reason
                       from space s join epoch e using (space_id)
                       where s.space_id = any(%s) and e.epoch = any(%s)""",
                    (conv_spaces, conv_ep_nums),
                ).fetchall():
                    key = (row["space_id"], int(row["epoch"]))
                    if key in wanted_ep_pairs:
                        conv_epochs[key] = row

                thread_ids = sorted({r.thread_root_id for r in conv_refs if r.thread_root_id})
                if thread_ids:
                    for row in conn.execute(
                        "select space_id, message_id from message where space_id = any(%s) and message_id = any(%s)",
                        (conv_spaces, thread_ids),
                    ).fetchall():
                        conv_threads.add((row["space_id"], row["message_id"]))

                stale_spaces = sorted(
                    {
                        r.space_id
                        for r in conv_refs
                        if (ep := conv_epochs.get((r.space_id, r.epoch))) is not None
                        and ep["end_reason"] != "revocation"
                        and not ep["current"]
                    }
                )
                if stale_spaces:
                    for row in conn.execute(
                        """select distinct space_id, epoch, thread_root_id
                           from task
                           where space_id = any(%s) and status = 'running' and purpose = 'chat'""",
                        (stale_spaces,),
                    ).fetchall():
                        stale_conv_running.add((row["space_id"], int(row["epoch"]), row["thread_root_id"]))
                        # Sentinel for personal rooms (any thread_root_id counts).
                        stale_conv_running.add((row["space_id"], int(row["epoch"]), "__any__"))

            # 4. Bulk-load latest sandbox.reset markers for all (space_id, thread_root_id or '') pairs in 1 query.
            reset_pairs: set[tuple[str, str]] = set()
            for r in refs:
                if r.kind == "conversation":
                    reset_pairs.add((r.space_id, r.thread_root_id or ""))
                elif r.kind == "sub" and r.owner_task_id:
                    info = sub_info.get(r.owner_task_id)
                    if (
                        info is not None
                        and info["space_id"] == r.space_id
                        and info["root_purpose"] == "chat"
                        and not info["is_service"]
                    ):
                        reset_pairs.add((r.space_id, r.thread_root_id or ""))
            reset_markers: dict[tuple[str, str], int] = {}
            if reset_pairs:
                r_spaces = sorted({s for s, _ in reset_pairs})
                r_refs = sorted({ref for _, ref in reset_pairs})
                for row in conn.execute(
                    """select space_id, ref_id, max(event_id) as m
                       from domain_event
                       where kind = %s and space_id = any(%s) and ref_id = any(%s)
                       group by space_id, ref_id""",
                    (RESET_KIND, r_spaces, r_refs),
                ).fetchall():
                    reset_markers[(row["space_id"], row["ref_id"])] = int(row["m"])

            out: list[dict[str, Any]] = []
            for r in refs:
                kind = r.kind
                if kind == "sub":
                    info = sub_info.get(r.owner_task_id or "")
                    alive = bool(
                        info is not None
                        and info["parent_task_id"] is not None
                        and info["space_id"] == r.space_id
                        and int(info["epoch"]) == r.epoch
                        and info["child_status"] != "cancelled"
                        and info["root_status"] == "running"
                        and info["end_reason"] != "revocation"
                    )
                    running = bool(info is not None and info["child_status"] == "running")
                    if (
                        info is not None
                        and info["space_id"] == r.space_id
                        and info["root_purpose"] == "chat"
                        and not info["is_service"]
                    ):
                        marker = reset_markers.get((r.space_id, r.thread_root_id or ""), 0)
                    else:
                        marker = 0
                elif kind == "run":
                    owner = r.owner_task_id or r.root_task_id or ""
                    alive = run_status.get(owner) == "running"
                    running = True
                    marker = 0
                else:
                    ep = conv_epochs.get((r.space_id, r.epoch))
                    if (
                        not ep
                        or ep["end_reason"] == "revocation"
                        or (r.thread_root_id and (r.space_id, r.thread_root_id) not in conv_threads)
                    ):
                        alive = False
                    elif ep["current"]:
                        alive = True
                    elif ep["kind"] == "personal":
                        alive = (r.space_id, r.epoch, "__any__") in stale_conv_running
                    else:
                        alive = (r.space_id, r.epoch, r.thread_root_id) in stale_conv_running
                    running = True
                    marker = reset_markers.get((r.space_id, r.thread_root_id or ""), 0)
                out.append({"alive": alive, "running": running, "reset_marker": marker})
            return {"scopes": out}

    @router.post("/v1/sandbox-audit")
    def record_sandbox_audit(body: SandboxAuditIn, _=_SandboxCaller) -> dict:
        """Keep a sandbox lifecycle event in the audit trail, once however often it is sent. Whose it is comes from the
        task's row, not the caller."""
        event_id = new_id("sbe")
        with db.tx() as conn:
            task = _task(conn, body.task_id)
            added = conn.execute(
                """insert into sandbox_audit_event (event_id, space_id, epoch, task_id, root_task_id, session_id,
                                                    session_kind, sandbox_id, parent_session_id, event_kind, detail,
                                                    source_event_id, occurred_at)
                   values (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, coalesce(%s, now()))
                   on conflict (session_id, source_event_id) where source_event_id is not null do nothing
                   returning event_id""",
                (
                    event_id, task["space_id"], task["epoch"], task["task_id"], task["root_task_id"], body.session_id,
                    body.session_kind, body.sandbox_id, body.parent_session_id, body.event_kind, json.dumps(body.detail),
                    body.source_event_id, body.occurred_at,
                ),
            ).fetchone()  # fmt: skip
            if not added:
                event_id = conn.execute(
                    "select event_id from sandbox_audit_event where session_id = %s and source_event_id = %s",
                    (body.session_id, body.source_event_id),
                ).fetchone()["event_id"]
        return {"event_id": event_id}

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
