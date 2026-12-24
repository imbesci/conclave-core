"""Live token streaming, multiplayer presence, typing indicators, and SSE space updates."""

from __future__ import annotations

import asyncio
import json
import time
from typing import Literal

from conclave_db import Database
from conclave_service import EdgeOrCoreCaller, ServiceCaller
from fastapi import APIRouter, HTTPException
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field

from .helpers import _space
from .live import hub
from .threads import require_thread


class PresenceIn(BaseModel):
    principal_id: str = Field(min_length=1, max_length=120)
    online: bool = True
    client_id: str = Field(default="default", min_length=1, max_length=64)


class TypingIn(BaseModel):
    principal_id: str = Field(min_length=1, max_length=120)
    typing: bool = True
    thread_root_id: str | None = Field(default=None, max_length=120)


class StreamEventIn(BaseModel):
    kind: Literal["token", "thinking", "activity", "steer", "clear"]
    seq: int = Field(default=0, ge=0)
    role: str = Field(default="lead", max_length=40)
    text: str | None = Field(default=None, max_length=131_072)
    delta: str | None = Field(default=None, max_length=16_384)
    thinking: str | None = Field(default=None, max_length=131_072)
    reset: bool = False
    step_id: str | None = Field(default=None, max_length=120)
    tool: str | None = Field(default=None, max_length=120)
    label: str | None = Field(default=None, max_length=240)
    status: str | None = Field(default=None, max_length=32)
    args_preview: str | None = Field(default=None, max_length=400)
    detail: str | None = Field(default=None, max_length=1200)
    error: str | None = Field(default=None, max_length=1200)
    steer_id: str | None = Field(default=None, max_length=120)
    author: str | None = Field(default=None, max_length=120)
    mode: Literal["steer", "follow_up"] | None = None
    applied: bool | None = None


def build_realtime_router(db: Database) -> APIRouter:
    router = APIRouter()

    @router.post("/v1/spaces/{space_id}/presence")
    def update_space_presence(space_id: str, body: PresenceIn, _=EdgeOrCoreCaller) -> dict:
        with db.tx() as conn:
            if body.online:
                mem = conn.execute(
                    "select 1 from space_member where space_id = %s and principal_id = %s",
                    (space_id, body.principal_id),
                ).fetchone()
                if not mem:
                    raise HTTPException(404, "unknown space")
            p = conn.execute(
                "select display_name, active from principal where principal_id = %s", (body.principal_id,)
            ).fetchone()
            if body.online and (not p or not p.get("active", True)):
                raise HTTPException(403, "account is inactive")
            dname = p["display_name"] if p else body.principal_id
            hub.update_presence(
                space_id, body.principal_id, dname, online=body.online, client_id=body.client_id, conn=conn
            )
        return {"ok": True, "viewers": hub.active_presence(space_id)}


    @router.post("/v1/spaces/{space_id}/typing")
    def update_space_typing(space_id: str, body: TypingIn, _=EdgeOrCoreCaller) -> dict:
        with db.tx() as conn:
            mem = conn.execute(
                "select 1 from space_member where space_id = %s and principal_id = %s",
                (space_id, body.principal_id),
            ).fetchone()
            if not mem:
                if body.typing:
                    raise HTTPException(404, "unknown space")
                return {"ok": True}
            p = conn.execute(
                "select display_name, active from principal where principal_id = %s", (body.principal_id,)
            ).fetchone()
            if body.typing and (not p or not p.get("active", True)):
                raise HTTPException(403, "account is inactive")
            dname = p["display_name"] if p else body.principal_id
            if body.typing and body.thread_root_id:
                require_thread(conn, _space(conn, space_id), body.thread_root_id, body.principal_id)
            hub.update_typing(
                space_id, body.principal_id, dname, typing=body.typing, thread_root_id=body.thread_root_id, conn=conn
            )
        return {"ok": True}

    @router.post("/v1/tasks/{task_id}/stream")
    def push_task_stream(task_id: str, body: StreamEventIn, _=ServiceCaller) -> dict:
        """Ephemeral live streaming update from an active agent task (never written to WORM audit)."""
        with db.tx() as conn:
            # FOR SHARE serializes cleanly against deliver()/set_status() exclusive task UPDATEs (M9).
            t = conn.execute(
                "select task_id, root_task_id, space_id, epoch, status, thread_root_id from task where task_id = %s for share",
                (task_id,),
            ).fetchone()
            if not t:
                raise HTTPException(404, "unknown task")
            if body.kind != "clear":
                if t["status"] != "running":
                    return {"ignored": True, "status": t["status"]}
                if t["root_task_id"] != task_id:
                    rt = conn.execute(
                        "select status from task where task_id = %s for share", (t["root_task_id"],)
                    ).fetchone()
                    if not rt or rt["status"] != "running":
                        return {"ignored": True, "status": rt["status"] if rt else "missing"}
            space = _space(conn, t["space_id"], for_update=False)
            if body.kind != "clear" and t["epoch"] != space["current_epoch"]:
                return {"ignored": True, "status": "stale_epoch"}
            hub.publish_stream(
                space_id=t["space_id"],
                task_id=t["root_task_id"],
                epoch=int(t["epoch"]),
                kind=body.kind,
                seq=body.seq,
                role=body.role,
                thread_root_id=t.get("thread_root_id"),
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
                conn=conn,
            )
        return {"ok": True}


    @router.get("/v1/spaces/{space_id}/live-stream")
    async def space_live_stream(space_id: str, viewer: str, _=EdgeOrCoreCaller):
        """Per-viewer SSE stream of active task token/activity drafts and space refresh events."""
        with db.tx() as conn:
            space = _space(conn, space_id, for_update=False)
            mem = conn.execute(
                "select joined_epoch from space_member where space_id = %s and principal_id = %s",
                (space_id, viewer),
            ).fetchone()
            if not mem:
                raise HTTPException(404, "unknown space")
            min_epoch = int(mem["joined_epoch"]) if space["kind"] == "private" else 0
            initial = hub.active_snapshots(space_id, min_epoch=min_epoch)
            initial_presence = hub.active_presence(space_id)

        def _still_member() -> tuple[bool, int]:
            with db.tx() as conn:
                sp = conn.execute("select kind from space where space_id = %s", (space_id,)).fetchone()
                m = conn.execute(
                    "select joined_epoch from space_member where space_id = %s and principal_id = %s",
                    (space_id, viewer),
                ).fetchone()
                if not sp or not m:
                    return False, 0
                return True, (int(m["joined_epoch"]) if sp["kind"] == "private" else 0)

        q, unsub = hub.subscribe(space_id)

        async def _gen():
            cur_min_epoch = min_epoch
            last_check = time.monotonic()
            last_keepalive = last_check
            check_interval = 2.0
            keepalive_interval = 10.0
            try:
                for snap in initial:
                    yield f"data: {json.dumps(snap, separators=(',', ':'))}\n\n"
                if initial_presence:
                    yield f"data: {json.dumps({'type': 'presence', 'space_id': space_id, 'viewers': initial_presence}, separators=(',', ':'))}\n\n"
                while True:
                    now = time.monotonic()
                    # Recheck membership on a 2s wall-clock cadence even while tokens stream continuously (M7).
                    if now - last_check >= check_interval:
                        ok, cur_min_epoch = await asyncio.to_thread(_still_member)
                        last_check = time.monotonic()
                        if not ok:
                            yield f"data: {json.dumps({'type': 'revoked', 'space_id': space_id})}\n\n"
                            return
                    wait_for_s = max(0.05, check_interval - (time.monotonic() - last_check))
                    try:
                        ev = await asyncio.wait_for(q.get(), timeout=wait_for_s)
                    except TimeoutError:
                        now = time.monotonic()
                        ok, cur_min_epoch = await asyncio.to_thread(_still_member)
                        last_check = now
                        if not ok:
                            yield f"data: {json.dumps({'type': 'revoked', 'space_id': space_id})}\n\n"
                            return
                        if now - last_keepalive >= keepalive_interval:
                            last_keepalive = now
                            yield ": keepalive\n\n"
                        continue
                    if ev.get("type") == "space_event" and ev.get("kind") == "epoch":
                        ok, cur_min_epoch = await asyncio.to_thread(_still_member)
                        last_check = time.monotonic()
                        if not ok:
                            yield f"data: {json.dumps({'type': 'revoked', 'space_id': space_id})}\n\n"
                            return
                    ev_epoch = ev.get("epoch")
                    if space["kind"] == "private" and isinstance(ev_epoch, int) and ev_epoch < cur_min_epoch:
                        continue
                    last_keepalive = time.monotonic()
                    yield f"data: {json.dumps(ev, separators=(',', ':'))}\n\n"
            finally:
                unsub()

        return StreamingResponse(
            _gen(),
            media_type="text/event-stream",
            headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
        )

    return router
