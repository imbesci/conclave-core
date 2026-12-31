from __future__ import annotations

import asyncio
import json
import time
from typing import Any

from conclave_db import Database
from conclave_labels import label_set_readable
from conclave_service import EdgeOrCoreCaller
from fastapi import APIRouter, HTTPException
from fastapi.responses import StreamingResponse

from session_svc.diagrams.access import (
    _can_viewer_read_row,
    _load_inline_elements,
    _require_viewer_diagram_meta,
    _true_latest_meta,
)
from session_svc.diagrams.live_editing.hub import diagram_hub
from session_svc.diagrams.live_state import _read_live_state_readonly
from session_svc.diagrams.model import validation
from session_svc.live.drafts import strip_internal


def add_live_stream_routes(router: APIRouter, db: Database) -> None:
    @router.get("/v1/diagrams/{diagram_id}/live-stream")
    async def diagram_live_stream(diagram_id: str, viewer: str, _=EdgeOrCoreCaller):
        """Per-viewer SSE stream for live multiplayer Excalidraw collaboration with strict C1/M19/L11 enforcement."""
        from session_svc.access.live_access_watch import WAKE, backstop, watch

        validation.validate_diagram_payload(diagram_id, viewer)

        def _preflight() -> tuple[str, str, bool]:
            with db.tx(bind_trace=False) as conn:
                space, _mem, art, _mine = _require_viewer_diagram_meta(conn, diagram_id, viewer)
                return str(art["series_id"]), str(art["artifact_id"]), space["kind"] == "private"

        series_id, req_artifact_id, is_private = await asyncio.to_thread(_preflight)

        def _load_initial() -> tuple[bool, dict[str, Any], int, int, set[int], str]:
            with db.tx() as conn:
                sp, m, a, permitted = _require_viewer_diagram_meta(conn, req_artifact_id, viewer)
                floor = int(m["joined_epoch"])
                true_latest = _true_latest_meta(conn, sp["space_id"], series_id) or a
                live_state = _read_live_state_readonly(conn, true_latest)
                can_live = (
                    a["artifact_id"] == true_latest["artifact_id"]
                    and _can_viewer_read_row(sp, floor, permitted, true_latest)
                    and label_set_readable(live_state["vis_labels"], permitted)
                    and (sp["kind"] != "private" or int(live_state["vis_epoch"]) >= floor)
                )
                if not can_live:
                    persisted_els = _load_inline_elements(conn, a["artifact_id"])
                    paused_reason = (
                        "superseded"
                        if a["artifact_id"] != true_latest["artifact_id"]
                        and not _can_viewer_read_row(sp, floor, permitted, true_latest)
                        else "historical"
                    )
                    snap = {
                        "type": "diagram_snapshot",
                        "series_id": series_id,
                        "artifact_id": a["artifact_id"],
                        "version": int(a["version"]),
                        "seq": 0,
                        "live": False,
                        "paused_reason": paused_reason,
                        "elements": persisted_els,
                        "dirty": False,
                        "dirty_by": "",
                        "collaborators": [],
                    }
                    return False, snap, 0, floor, permitted, a["artifact_id"]

                snap = {
                    "type": "diagram_snapshot",
                    "series_id": series_id,
                    "artifact_id": live_state["base_artifact_id"],
                    "version": int(live_state["base_version"]),
                    "seq": int(live_state["seq"]),
                    "live": True,
                    "elements": live_state["elements"],
                    "dirty": bool(live_state["dirty"]),
                    "dirty_by": str(live_state["dirty_by"] or ""),
                    "collaborators": diagram_hub.collaborators_for(series_id),
                }
                return True, snap, int(live_state["seq"]), floor, permitted, live_state["base_artifact_id"]

        def _check_access() -> tuple[str, int, set[int]]:
            """Return ('ok' | 'paused' | 'revoked', min_epoch, permitted_labels) using narrow queries (H2, C1, L11)."""
            with db.tx() as conn:
                try:
                    sp, m, _a, permitted = _require_viewer_diagram_meta(conn, req_artifact_id, viewer)
                except HTTPException:
                    return "revoked", 0, set()
                floor = int(m["joined_epoch"])
                true_latest = _true_latest_meta(conn, sp["space_id"], series_id)
                if true_latest is None:
                    return "revoked", 0, set()
                if not _can_viewer_read_row(sp, floor, permitted, true_latest):
                    return "paused", floor, permitted
                lr = conn.execute(
                    "select vis_epoch, vis_labels from diagram_live_state where series_id = %s",
                    (series_id,),
                ).fetchone()
                if lr is not None and (
                    not label_set_readable(lr["vis_labels"], permitted)
                    or (sp["kind"] == "private" and int(lr["vis_epoch"]) < floor)
                ):
                    return "paused", floor, permitted
                return "ok", floor, permitted

        def _event_visible(ev: dict[str, Any], floor: int, permitted: set[int]) -> bool:
            vis_ep = ev.get("_vis_epoch")
            if is_private and isinstance(vis_ep, int) and vis_ep < floor:
                return False
            vis_labels = ev.get("_vis_labels")
            return not (vis_labels and not label_set_readable(vis_labels, permitted))

        async def _gen():
            q, unsub = diagram_hub.subscribe(series_id)
            unwake = watch.wake(viewer, q)
            try:
                checked_at = time.monotonic()
                (
                    can_live,
                    initial_snap,
                    snap_seq,
                    cur_min_epoch,
                    cur_mine,
                    _base_art,
                ) = await asyncio.to_thread(_load_initial)
                yield f"data: {json.dumps(initial_snap, separators=(',', ':'))}\n\n"
                if not can_live:
                    return

                seen_seqs: set[int] = set()
                expected_next_seq = snap_seq + 1
                gap_since: float | None = None
                last_check = checked_at
                last_keepalive = time.monotonic()
                check_interval = 2.0
                anyway_after = backstop()
                keepalive_interval = 10.0

                async def _emit_resync() -> bool:
                    nonlocal \
                        snap_seq, \
                        cur_min_epoch, \
                        cur_mine, \
                        expected_next_seq, \
                        gap_since, \
                        last_keepalive, \
                        last_check
                    began = time.monotonic()
                    try:
                        live_ok, fresh_snap, fresh_seq, cur_min_epoch, cur_mine, _ = await asyncio.to_thread(
                            _load_initial
                        )
                    except HTTPException:
                        yield_msg = {"type": "revoked", "series_id": series_id}
                        nonlocal _pending_terminal
                        _pending_terminal = yield_msg
                        return False
                    last_check = began
                    snap_seq = fresh_seq
                    seen_seqs.clear()
                    expected_next_seq = fresh_seq + 1
                    gap_since = None
                    last_keepalive = time.monotonic()
                    nonlocal _pending_resync_snap
                    _pending_resync_snap = fresh_snap
                    return live_ok

                _pending_terminal: dict[str, Any] | None = None
                _pending_resync_snap: dict[str, Any] | None = None
                unsure = False
                checked_unreadable: set[frozenset[int]] = set()

                while True:
                    now = time.monotonic()
                    if watch.due(viewer, last_check, alone_every=check_interval, backstop=anyway_after) or (
                        unsure and now - last_check >= check_interval
                    ):
                        began = time.monotonic()
                        state, cur_min_epoch, cur_mine = await asyncio.to_thread(_check_access)
                        last_check, unsure = began, False
                        checked_unreadable.clear()
                        if state == "revoked":
                            yield f"data: {json.dumps({'type': 'revoked', 'series_id': series_id})}\n\n"
                            return
                        if state == "paused":
                            yield f"data: {json.dumps({'type': 'live_paused', 'series_id': series_id, 'reason': 'superseded'})}\n\n"
                            return
                    if gap_since is not None and now - gap_since >= 1.5:
                        live_ok = await _emit_resync()
                        if _pending_terminal is not None:
                            yield f"data: {json.dumps(_pending_terminal, separators=(',', ':'))}\n\n"
                            return
                        if _pending_resync_snap is not None:
                            yield f"data: {json.dumps(_pending_resync_snap, separators=(',', ':'))}\n\n"
                            _pending_resync_snap = None
                        if not live_ok:
                            return
                    if now - last_keepalive >= keepalive_interval:
                        last_keepalive = now
                        yield ": keepalive\n\n"
                    wait_for_s = 1.5 if gap_since is not None else check_interval
                    try:
                        ev = await asyncio.wait_for(q.get(), timeout=wait_for_s)
                    except TimeoutError:
                        continue
                    if ev is WAKE:
                        continue

                    if ev.get("type") == "_resync_needed":
                        live_ok = await _emit_resync()
                        if _pending_terminal is not None:
                            yield f"data: {json.dumps(_pending_terminal, separators=(',', ':'))}\n\n"
                            return
                        if _pending_resync_snap is not None:
                            yield f"data: {json.dumps(_pending_resync_snap, separators=(',', ':'))}\n\n"
                            _pending_resync_snap = None
                        if not live_ok:
                            return
                        continue

                    if watch.due(viewer, last_check, alone_every=check_interval, backstop=anyway_after) or (
                        unsure and time.monotonic() - last_check >= check_interval
                    ):
                        began = time.monotonic()
                        state, cur_min_epoch, cur_mine = await asyncio.to_thread(_check_access)
                        last_check, unsure = began, False
                        checked_unreadable.clear()
                        if state == "revoked":
                            yield f"data: {json.dumps({'type': 'revoked', 'series_id': series_id})}\n\n"
                            return
                        if state == "paused":
                            yield f"data: {json.dumps({'type': 'live_paused', 'series_id': series_id, 'reason': 'superseded'})}\n\n"
                            return

                    ev_seq = ev.get("seq")
                    if isinstance(ev_seq, int) and ev_seq > 0:
                        if ev_seq < expected_next_seq or ev_seq in seen_seqs:
                            continue
                        seen_seqs.add(ev_seq)
                        while expected_next_seq in seen_seqs:
                            seen_seqs.discard(expected_next_seq)
                            expected_next_seq += 1
                        if len(seen_seqs) > 512:
                            live_ok = await _emit_resync()
                            if _pending_terminal is not None:
                                yield f"data: {json.dumps(_pending_terminal, separators=(',', ':'))}\n\n"
                                return
                            if _pending_resync_snap is not None:
                                yield f"data: {json.dumps(_pending_resync_snap, separators=(',', ':'))}\n\n"
                                _pending_resync_snap = None
                            if not live_ok:
                                return
                            continue
                        if ev_seq > expected_next_seq:
                            if gap_since is None:
                                gap_since = time.monotonic()
                        elif not seen_seqs:
                            gap_since = None

                    if not _event_visible(ev, cur_min_epoch, cur_mine):
                        vis_labels = ev.get("_vis_labels")
                        vis_set = frozenset(int(x) for x in vis_labels) if vis_labels else None
                        if (
                            vis_set
                            and not label_set_readable(vis_set, cur_mine)
                            and (
                                vis_set not in checked_unreadable
                                or time.monotonic() - last_check >= check_interval
                            )
                        ):
                            began = time.monotonic()
                            state, cur_min_epoch, cur_mine = await asyncio.to_thread(_check_access)
                            last_check, unsure = began, False
                            if state == "revoked":
                                yield f"data: {json.dumps({'type': 'revoked', 'series_id': series_id})}\n\n"
                                return
                            if state == "paused":
                                yield f"data: {json.dumps({'type': 'live_paused', 'series_id': series_id, 'reason': 'superseded'})}\n\n"
                                return
                            if label_set_readable(vis_set, cur_mine):
                                checked_unreadable.clear()
                            else:
                                if len(checked_unreadable) >= 64:
                                    checked_unreadable.clear()
                                checked_unreadable.add(vis_set)
                        if not _event_visible(ev, cur_min_epoch, cur_mine):
                            if ev.get("type") == "diagram_version":
                                yield f"data: {json.dumps({'type': 'live_paused', 'series_id': series_id, 'reason': 'superseded'})}\n\n"
                                return
                            if vis_set:
                                unsure = True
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
