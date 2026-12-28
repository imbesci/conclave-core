"""Live token streaming, multiplayer presence, typing indicators, and SSE space updates."""

from __future__ import annotations

import asyncio
import json
import time
from typing import Any, Literal

from conclave_db import Database
from conclave_labels import label_set_readable
from conclave_service import AppCaller, EdgeOrCoreCaller
from fastapi import APIRouter, HTTPException
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field

from .access_watch import WAKE, backstop, watch
from .helpers import _context_label_set, _space
from .live import hub, strip_internal, utc_iso
from .viewer_access import (
    hidden_thread_roots,
    live_thread_visibility,
    room_scope,
    thread_root_visible,
    visible_thread,
)


class PresenceIn(BaseModel):
    principal_id: str = Field(min_length=1, max_length=120)
    online: bool = True
    client_id: str = Field(default="default", min_length=1, max_length=64)
    every_seconds: float | None = Field(default=None, ge=5, le=120, description="How often this page says so again")


class TypingIn(BaseModel):
    principal_id: str = Field(min_length=1, max_length=120)
    typing: bool = True
    thread_root_id: str | None = Field(default=None, max_length=120)


class StreamEventIn(BaseModel):
    kind: Literal["token", "thinking", "writing", "activity", "steer", "clear"]
    seq: int = Field(default=0, ge=0)
    role: str = Field(default="lead", max_length=40)
    text: str | None = Field(default=None, max_length=131_072)
    delta: str | None = Field(default=None, max_length=16_384)
    thinking: str | None = Field(default=None, max_length=131_072)
    reset: bool = False
    step_id: str | None = Field(default=None, max_length=120)
    tool: str | None = Field(default=None, max_length=120)
    label: str | None = Field(default=None, max_length=240)
    title: str | None = Field(default=None, max_length=120, description="On a delegate step: what the lead calls it")
    started_at: str | None = Field(default=None, max_length=64)
    ended_at: str | None = Field(default=None, max_length=64)
    status: str | None = Field(default=None, max_length=32)
    args_preview: str | None = Field(default=None, max_length=400)
    detail: str | None = Field(default=None, max_length=1200)
    error: str | None = Field(default=None, max_length=1200)
    steer_id: str | None = Field(default=None, max_length=120)
    author: str | None = Field(default=None, max_length=120)
    mode: Literal["steer", "follow_up"] | None = None
    applied: bool | None = None
    lines: int | None = Field(default=None, ge=0, le=1_000_000)
    chars: int | None = Field(default=None, ge=0, le=10_000_000)
    preview: str | None = Field(default=None, max_length=600)
    child_task_id: str | None = Field(default=None, max_length=120)


def build_realtime_router(db: Database) -> APIRouter:
    router = APIRouter()

    @router.post("/v1/spaces/{space_id}/presence")
    def update_space_presence(space_id: str, body: PresenceIn, _=EdgeOrCoreCaller) -> dict:
        with db.tx() as conn:
            if body.online:
                room_scope(conn, space_id, body.principal_id)
            p = conn.execute(
                "select display_name from principal where principal_id = %s", (body.principal_id,)
            ).fetchone()
            dname = p["display_name"] if p else body.principal_id
            hub.update_presence(
                space_id,
                body.principal_id,
                dname,
                online=body.online,
                client_id=body.client_id,
                every_seconds=body.every_seconds,
                conn=conn,
            )
        # What it goes by: a page that is told nothing here, by an older version, has to report every 15 seconds.
        return {"ok": True, "viewers": hub.active_presence(space_id), "every_seconds": body.every_seconds}

    @router.post("/v1/spaces/{space_id}/typing")
    def update_space_typing(space_id: str, body: TypingIn, _=EdgeOrCoreCaller) -> dict:
        with db.tx() as conn:
            vis_epoch: int | None = None
            vis_labels: list[int] = []
            if body.typing:
                if body.thread_root_id:
                    root, _space_row, _min_ep, _mine = visible_thread(
                        conn, space_id, body.thread_root_id, body.principal_id
                    )
                    vis_epoch = int(root["epoch"])
                    vis_labels = list(root["label_ids"] or [])
                else:
                    room_scope(conn, space_id, body.principal_id)
            else:
                mem = conn.execute(
                    "select 1 from space_member where space_id = %s and principal_id = %s",
                    (space_id, body.principal_id),
                ).fetchone()
                if not mem:
                    return {"ok": True}
            p = conn.execute(
                "select display_name from principal where principal_id = %s", (body.principal_id,)
            ).fetchone()
            dname = p["display_name"] if p else body.principal_id
            hub.update_typing(
                space_id,
                body.principal_id,
                dname,
                typing=body.typing,
                thread_root_id=body.thread_root_id,
                vis_epoch=vis_epoch,
                vis_labels=vis_labels,
                conn=conn,
            )
        return {"ok": True}

    @router.post("/v1/tasks/{task_id}/stream")
    def push_task_stream(task_id: str, body: StreamEventIn, _=AppCaller) -> dict:
        """Ephemeral live streaming update from an active agent task (never written to WORM audit)."""
        with db.tx() as conn:
            # FOR SHARE serializes cleanly against deliver()/set_status() exclusive task UPDATEs (M9). The root first, as
            # there: ending a run locks it and then its subagents.
            conn.execute(
                "select 1 from task where task_id = (select root_task_id from task where task_id = %s) for share",
                (task_id,),
            )
            t = conn.execute(
                "select task_id, root_task_id, parent_task_id, agent_role, title, space_id, epoch, status, thread_root_id,"
                " created_at from task where task_id = %s for share",
                (task_id,),
            ).fetchone()
            if not t:
                raise HTTPException(404, "unknown task")
            # The live answer is the lead's. Of a subagent only the steps are shown, under the lead's.
            is_child = t["parent_task_id"] is not None
            if is_child and body.kind != "activity":
                return {"ignored": True, "reason": "child_stream_activity_only"}
            run_started_at = t["created_at"]
            if body.kind != "clear":
                if t["status"] != "running":
                    return {"ignored": True, "status": t["status"]}
                if t["root_task_id"] != task_id:
                    rt = conn.execute(
                        "select status, created_at from task where task_id = %s for share", (t["root_task_id"],)
                    ).fetchone()
                    if not rt or rt["status"] != "running":
                        return {"ignored": True, "status": rt["status"] if rt else "missing"}
                    run_started_at = rt["created_at"]
            space = _space(conn, t["space_id"], for_update=False)
            if body.kind != "clear" and t["epoch"] != space["current_epoch"]:
                return {"ignored": True, "status": "stale_epoch"}
            tr_id = t.get("thread_root_id")
            vis_epoch = int(t["epoch"])
            vis_labels: list[int] = []
            if tr_id:
                r_epoch, r_labels = live_thread_visibility(conn, t["space_id"], tr_id)
                if r_epoch is not None:
                    vis_epoch = min(vis_epoch, r_epoch)
                vis_labels = r_labels
            # A draft shows what the agent has read, so it is for the people who may open the finished answer.
            vis_labels = sorted({*vis_labels, *_context_label_set(conn, t)})
            child = t if is_child else None
            if body.child_task_id and not is_child:
                child = conn.execute(
                    "select task_id, title, created_at from task"
                    " where task_id = %s and root_task_id = %s and parent_task_id is not null",
                    (body.child_task_id, task_id),
                ).fetchone()
            hub.publish_stream(
                space_id=t["space_id"],
                task_id=t["root_task_id"],
                epoch=int(t["epoch"]),
                kind=body.kind,
                seq=body.seq,
                role=t["agent_role"] if is_child and "role" not in body.model_fields_set else body.role,
                agent_task_id=t["task_id"],
                parent_task_id=t["parent_task_id"],
                child_task_id=child["task_id"] if child and not is_child else None,
                title=(body.title or "").strip() or (child["title"] if child else None),
                started_at=body.started_at,
                ended_at=body.ended_at,
                run_started_at=utc_iso(run_started_at),
                child_created_at=utc_iso(child["created_at"]) if child else None,
                thread_root_id=tr_id,
                vis_epoch=vis_epoch,
                vis_labels=vis_labels,
                text=body.text,
                delta=body.delta,
                thinking=body.thinking,
                reset=body.reset,
                step_id=body.step_id,
                tool=body.tool,
                label=body.label,
                status=body.status,
                args_preview=body.args_preview,
                detail=body.detail,
                error=body.error,
                steer_id=body.steer_id,
                author=body.author,
                mode=body.mode,
                applied=body.applied,
                lines=body.lines,
                chars=body.chars,
                preview=body.preview,
                conn=conn,
            )
        return {"ok": True}

    @router.get("/v1/spaces/{space_id}/live-stream")
    async def space_live_stream(space_id: str, viewer: str, _=EdgeOrCoreCaller):
        """Per-viewer SSE stream of active task token/activity drafts and space refresh events."""
        # Listen first and look second: what happens in between then comes twice, not never.
        q, unsub = hub.subscribe(space_id)
        try:
            return _live_stream(space_id, viewer, q, unsub)
        except BaseException:
            unsub()
            raise

    def _live_stream(space_id: str, viewer: str, q, unsub) -> StreamingResponse:
        checked_at = time.monotonic()
        with db.tx() as conn:
            space, min_epoch, mine = room_scope(conn, space_id, viewer)
            is_private = space["kind"] == "private"
            raw_initial = hub.active_snapshots(
                space_id, min_epoch=min_epoch, permitted=mine, private=is_private
            )
            hidden_init = hidden_thread_roots(
                conn, space, min_epoch, mine, (s.get("thread_root_id") for s in raw_initial)
            )
            initial = [
                s
                for s in raw_initial
                if not s.get("thread_root_id") or s["thread_root_id"] not in hidden_init
            ]
            initial_presence = hub.active_presence(space_id)
        told = {s["task_id"]: s["seq"] for s in initial}

        def _still_member() -> tuple[bool, int, set[int]]:
            with db.tx() as conn:
                try:
                    _sp, floor, permitted = room_scope(conn, space_id, viewer)
                    return True, floor, permitted
                except HTTPException:
                    return False, 0, set()

        def _check_thread(tr_id: str, floor: int, permitted: set[int]) -> bool:
            with db.tx() as conn:
                return thread_root_visible(conn, space, floor, permitted, tr_id)

        def _entry_visible(
            ev: dict[str, Any], floor: int, permitted: set[int]
        ) -> bool | None:
            """Fast in-memory check: True/False if decisive, None if a thread_root_id DB lookup is needed."""
            vis_ep = ev.get("_vis_epoch")
            ev_ep = vis_ep if isinstance(vis_ep, int) else ev.get("epoch")
            if is_private and isinstance(ev_ep, int) and ev_ep < floor:
                return False
            vis_labels = ev.get("_vis_labels")
            if vis_labels and not label_set_readable(vis_labels, permitted):
                return False
            tr_id = ev.get("thread_root_id") or ev.get("_thread_root_id")
            if tr_id and vis_ep is None:
                return None
            return True

        async def _gen():
            cur_min_epoch = min_epoch
            cur_mine = mine
            last_check = checked_at  # when the last check began: a change during it counts as after it
            last_keepalive = time.monotonic()
            check_interval = 2.0  # while nobody tells us about changes; see access_watch
            anyway_after = backstop()
            keepalive_interval = 10.0
            unwake = watch.wake(viewer, q)

            sees_other_things = False
            unsure = False  # something was held back for a label that may be newer than the last check

            async def _look_again() -> bool:
                nonlocal cur_min_epoch, cur_mine, last_check, sees_other_things, unsure
                began, before = time.monotonic(), (cur_min_epoch, cur_mine)
                ok, cur_min_epoch, cur_mine = await asyncio.to_thread(_still_member)
                last_check, unsure = began, False
                sees_other_things = sees_other_things or (cur_min_epoch, cur_mine) != before
                return ok

            try:
                for snap in initial:
                    yield f"data: {json.dumps(snap, separators=(',', ':'))}\n\n"
                if initial_presence:
                    yield f"data: {json.dumps({'type': 'presence', 'space_id': space_id, 'viewers': initial_presence}, separators=(',', ':'))}\n\n"
                while True:
                    # Membership, wall-crossings, active flag and entitlements, before anything is sent (M7/H1/C3).
                    if (
                        watch.due(viewer, last_check, alone_every=check_interval, backstop=anyway_after)
                        or (unsure and time.monotonic() - last_check >= check_interval)
                    ) and not await _look_again():
                        yield f"data: {json.dumps({'type': 'revoked', 'space_id': space_id})}\n\n"
                        return
                    if sees_other_things:  # more or less of the same room, which the page has to load again
                        sees_other_things = False
                        yield f"data: {json.dumps({'type': 'space_event', 'kind': 'message', 'space_id': space_id, 'epoch': cur_min_epoch})}\n\n"
                    if time.monotonic() - last_keepalive >= keepalive_interval:
                        last_keepalive = time.monotonic()
                        yield ": keepalive\n\n"
                    try:
                        ev = await asyncio.wait_for(q.get(), timeout=check_interval)
                    except TimeoutError:
                        told.clear()  # what was queued while the snapshot was taken has been dealt with
                        continue
                    if ev is WAKE:
                        continue
                    if watch.due(viewer, last_check, alone_every=check_interval, backstop=anyway_after) and not await _look_again():
                        yield f"data: {json.dumps({'type': 'revoked', 'space_id': space_id})}\n\n"
                        return
                    if ev.get("kind") in ("token", "thinking", "writing", "clear") and ev.get("task_id") in told:
                        if 0 < (ev.get("seq") or 0) <= told[ev["task_id"]]:
                            continue  # already in the snapshot this began with
                        del told[ev["task_id"]]
                    if ev.get("type") == "space_event" and ev.get("kind") == "epoch" and not await _look_again():
                        yield f"data: {json.dumps({'type': 'revoked', 'space_id': space_id})}\n\n"
                        return
                    if ev.get("type") == "typing":
                        filtered_typers = []
                        for typer in ev.get("typers") or []:
                            if not isinstance(typer, dict):
                                continue
                            vis = _entry_visible(typer, cur_min_epoch, cur_mine)
                            if vis is None:
                                vis = await asyncio.to_thread(
                                    _check_thread, str(typer["thread_root_id"]), cur_min_epoch, cur_mine
                                )
                            if vis:
                                filtered_typers.append(typer)
                        out_ev = strip_internal({**ev, "typers": filtered_typers})
                        last_keepalive = time.monotonic()
                        yield f"data: {json.dumps(out_ev, separators=(',', ':'))}\n\n"
                        continue
                    vis = _entry_visible(ev, cur_min_epoch, cur_mine)
                    if vis is False and ev.get("_vis_labels"):
                        # Perhaps a label made since the last look. That changes nobody's access, so nobody tells us.
                        unsure = True
                    if unsure and not vis and time.monotonic() - last_check >= check_interval:
                        if not await _look_again():
                            yield f"data: {json.dumps({'type': 'revoked', 'space_id': space_id})}\n\n"
                            return
                        vis = _entry_visible(ev, cur_min_epoch, cur_mine)
                    if vis is None:
                        tr_id = str(ev.get("thread_root_id") or ev.get("_thread_root_id"))
                        vis = await asyncio.to_thread(_check_thread, tr_id, cur_min_epoch, cur_mine)
                    if not vis:
                        continue
                    last_keepalive = time.monotonic()
                    yield f"data: {json.dumps(strip_internal(ev), separators=(',', ':'))}\n\n"
            finally:
                unwake()
                unsub()

        return StreamingResponse(
            _gen(),
            media_type="text/event-stream",
            headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
        )

    return router
