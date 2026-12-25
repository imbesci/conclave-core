"""Real-time multiplayer presence and pub/sub broker for collaborative Excalidraw diagrams.

Authoritative live canvas state (`elements`, `seq`, `dirty`, `vis_epoch`, `vis_labels`) lives in PostgreSQL
(`diagram_live_state`) so every EKS replica and every agent `diagrams.read`/`diagrams.update` observes identical,
atomic state (H3). This in-memory hub is strictly limited to ephemeral collaborator cursors/presence and SSE
fan-out over `live.py`'s `LISTEN/NOTIFY` channel, with bounded room/collaborator caps (L8, M4), `client_id`
principal ownership binding (M4), and defensive pointer sanitization (C3).
"""

from __future__ import annotations

import asyncio
import hashlib
import math
import threading
import time
from collections import defaultdict
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from conclave_db import after_commit

CURSOR_TTL_SECONDS = 35.0
ROOM_TTL_SECONDS = 1800.0
SWEEP_INTERVAL_SECONDS = 5.0
MAX_COLLABORATORS_PER_ROOM = 64
MAX_LIVE_ROOMS = 2000
MAX_POINTER_COORD = 1_000_000.0

_COLLAB_COLORS: list[tuple[str, str]] = [
    ("#2563eb", "#dbeafe"),  # blue
    ("#059669", "#d1fae5"),  # emerald
    ("#d97706", "#fef3c7"),  # amber
    ("#dc2626", "#fee2e2"),  # red
    ("#7c3aed", "#ede9fe"),  # violet
    ("#0891b2", "#cffafe"),  # cyan
    ("#db2777", "#fce7f3"),  # pink
    ("#4f46e5", "#e0e7ff"),  # indigo
]


def color_for_principal(principal_id: str) -> dict[str, str]:
    idx = int(hashlib.sha256(principal_id.encode("utf-8")).hexdigest()[:8], 16) % len(_COLLAB_COLORS)
    stroke, bg = _COLLAB_COLORS[idx]
    return {"stroke": stroke, "background": bg}


def sanitize_pointer(raw: Any) -> dict[str, Any] | None:
    """Defensively coerce an untrusted cursor pointer dict into finite bounded floats (fixes C3)."""
    if not isinstance(raw, dict):
        return None
    rx = raw.get("x")
    ry = raw.get("y")
    if isinstance(rx, bool) or isinstance(ry, bool) or rx is None or ry is None:
        return None
    try:
        fx = float(rx)
        fy = float(ry)
    except (TypeError, ValueError, OverflowError):
        return None
    if not (math.isfinite(fx) and math.isfinite(fy)):
        return None
    if abs(fx) > MAX_POINTER_COORD or abs(fy) > MAX_POINTER_COORD:
        return None
    tool = "laser" if raw.get("tool") == "laser" else "pointer"
    return {"x": round(fx, 2), "y": round(fy, 2), "tool": tool}


@dataclass
class _CollabCursor:
    client_id: str
    principal_id: str
    display_name: str
    color: dict[str, str]
    pointer: dict[str, Any] | None = None
    button: str = "up"
    selected_ids: dict[str, bool] = field(default_factory=dict)
    last_seen: float = field(default_factory=time.monotonic)

    def to_wire(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "client_id": self.client_id,
            "principal_id": self.principal_id,
            "display_name": self.display_name,
            "color": self.color,
            "button": self.button,
            "selectedElementIds": dict(self.selected_ids),
        }
        if self.pointer is not None:
            out["pointer"] = dict(self.pointer)
        return out


@dataclass
class _DiagramPresenceRoom:
    series_id: str
    space_id: str
    vis_epoch: int
    vis_labels: list[int]
    collaborators: dict[str, _CollabCursor] = field(default_factory=dict)
    updated_at: float = field(default_factory=time.monotonic)


class DiagramLiveHub:
    """Thread-safe ephemeral presence & pub/sub fan-out broker for collaborative diagrams."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._rooms: dict[str, _DiagramPresenceRoom] = {}
        self._subs: dict[str, set[tuple[asyncio.AbstractEventLoop, asyncio.Queue[dict[str, Any]]]]] = defaultdict(set)
        self._last_sweep = time.monotonic()

    def _fanout(
        self,
        targets: list[tuple[asyncio.AbstractEventLoop, asyncio.Queue[dict[str, Any]]]],
        event: dict[str, Any],
    ) -> None:
        for loop, q in targets:
            if loop.is_closed():
                continue

            def _put(queue=q, item=event) -> None:
                if queue.full():
                    # N4 / H3: On queue overflow, drain stale frames and request an authoritative Postgres resync snapshot.
                    while not queue.empty():
                        try:
                            queue.get_nowait()
                        except asyncio.QueueEmpty:
                            break
                    try:
                        queue.put_nowait({"type": "_resync_needed"})
                    except asyncio.QueueFull:
                        pass
                    return
                try:
                    queue.put_nowait(item)
                except asyncio.QueueFull:
                    pass

            try:
                loop.call_soon_threadsafe(_put)
            except RuntimeError:
                pass

    def _prune_cursors_locked(self, room: _DiagramPresenceRoom, now: float) -> bool:
        stale = [cid for cid, c in room.collaborators.items() if now - c.last_seen > CURSOR_TTL_SECONDS]
        for cid in stale:
            room.collaborators.pop(cid, None)
        return bool(stale)

    def _evict_excess_rooms_locked(self) -> None:
        if len(self._rooms) < MAX_LIVE_ROOMS:
            return
        # Evict oldest rooms with no active subscribers first; fall back to oldest overall.
        idle = [
            (room.updated_at, sid)
            for sid, room in self._rooms.items()
            if not self._subs.get(sid)
        ]
        candidates = idle if idle else [(room.updated_at, sid) for sid, room in self._rooms.items()]
        candidates.sort()
        excess = max(1, len(self._rooms) - MAX_LIVE_ROOMS + 1)
        for _, sid in candidates[:excess]:
            self._rooms.pop(sid, None)

    def _sweep_locked(
        self, *, force: bool = False
    ) -> list[tuple[list[tuple[asyncio.AbstractEventLoop, asyncio.Queue[dict[str, Any]]]], dict[str, Any]]]:
        now = time.monotonic()
        if not force and now - self._last_sweep < SWEEP_INTERVAL_SECONDS:
            return []
        self._last_sweep = now
        notes: list[tuple[list[tuple[asyncio.AbstractEventLoop, asyncio.Queue[dict[str, Any]]]], dict[str, Any]]] = []
        drop_rooms: list[str] = []
        for sid, room in self._rooms.items():
            expired_c = self._prune_cursors_locked(room, now)
            targets = list(self._subs.get(sid, ()))
            if expired_c and targets:
                notes.append(
                    (
                        targets,
                        {
                            "type": "diagram_collaborators",
                            "series_id": sid,
                            "collaborators": [c.to_wire() for c in room.collaborators.values()],
                            "_vis_epoch": room.vis_epoch,
                            "_vis_labels": list(room.vis_labels),
                        },
                    )
                )
            if not targets and not room.collaborators and now - room.updated_at > ROOM_TTL_SECONDS:
                drop_rooms.append(sid)
        for sid in drop_rooms:
            self._rooms.pop(sid, None)
        return notes

    def trigger_resync_all(self) -> None:
        """Ask all live diagram streams to resync from Postgres after a PG LISTEN reconnect (N4, H3)."""
        with self._lock:
            all_targets = [entry for subs in self._subs.values() for entry in subs]
        if all_targets:
            self._fanout(all_targets, {"type": "_resync_needed"})

    def sweep_stale(self, *, force: bool = False) -> None:
        """Periodically prune expired cursors and idle presence rooms (called from live.py's listener loop — L8)."""
        with self._lock:
            notes = self._sweep_locked(force=force)
        for nt_targets, nt_ev in notes:
            self._fanout(nt_targets, nt_ev)

    def _ensure_room_locked(
        self,
        *,
        series_id: str,
        space_id: str,
        vis_epoch: int,
        vis_labels: list[int],
    ) -> _DiagramPresenceRoom:
        room = self._rooms.get(series_id)
        if room is None:
            self._evict_excess_rooms_locked()
            room = _DiagramPresenceRoom(
                series_id=series_id,
                space_id=space_id,
                vis_epoch=vis_epoch,
                vis_labels=list(vis_labels),
            )
            self._rooms[series_id] = room
        else:
            room.vis_epoch = min(room.vis_epoch, vis_epoch)
            if vis_labels:
                room.vis_labels = sorted(set(room.vis_labels) | set(vis_labels))
        return room

    def owns_or_unclaimed(self, series_id: str, client_id: str, principal_id: str) -> bool:
        """Return False if ``client_id`` is currently active in this room under a different principal (fixes M4)."""
        cid = str(client_id or "")[:64]
        pid = str(principal_id or "")[:120]
        if not cid or not pid:
            return False
        now = time.monotonic()
        with self._lock:
            room = self._rooms.get(series_id)
            if room is None:
                return True
            self._prune_cursors_locked(room, now)
            cur = room.collaborators.get(cid)
            return cur is None or cur.principal_id == pid

    def collaborators_for(self, series_id: str) -> list[dict[str, Any]]:
        """Return non-stale active collaborator wire entries for a diagram series."""
        now = time.monotonic()
        with self._lock:
            room = self._rooms.get(series_id)
            if room is None:
                return []
            self._prune_cursors_locked(room, now)
            return [c.to_wire() for c in room.collaborators.values()]

    def _apply_local_op(self, op: dict[str, Any]) -> None:
        if not isinstance(op, dict):
            return
        series_id = str(op.get("series_id") or "")
        if not series_id:
            return
        kind = str(op.get("op") or "")
        now = time.monotonic()
        vis_ep = int(op["_vis_epoch"]) if isinstance(op.get("_vis_epoch"), int) else 1
        vis_lbls = [int(x) for x in (op.get("_vis_labels") or []) if isinstance(x, int)]
        emit: dict[str, Any] | None = None

        with self._lock:
            notes = self._sweep_locked(force=False)
            room = self._rooms.get(series_id)
            if room is None and kind in ("join", "cursor", "elements", "version_saved"):
                room = self._ensure_room_locked(
                    series_id=series_id,
                    space_id=str(op.get("space_id") or ""),
                    vis_epoch=vis_ep,
                    vis_labels=vis_lbls,
                )
            elif room is not None:
                room.updated_at = now
                if kind == "version_saved":
                    # Reset room visibility metadata to the newly saved authoritative version.
                    room.vis_epoch = vis_ep
                    room.vis_labels = list(vis_lbls)
                else:
                    room.vis_epoch = min(room.vis_epoch, vis_ep)
                    if vis_lbls:
                        room.vis_labels = sorted(set(room.vis_labels) | set(vis_lbls))

            cid = str(op.get("client_id") or "")[:64]
            pid = str(op.get("principal_id") or "")[:120]
            dname = str(op.get("display_name") or pid)[:120]

            if room is not None:
                if kind == "join" and cid and pid:
                    self._prune_cursors_locked(room, now)
                    existing = room.collaborators.get(cid)
                    if existing is not None and existing.principal_id != pid:
                        # Reject client_id hijack from another principal (M4).
                        emit = None
                    elif existing is not None or len(room.collaborators) < MAX_COLLABORATORS_PER_ROOM:
                        room.collaborators[cid] = _CollabCursor(
                            client_id=cid,
                            principal_id=pid,
                            display_name=dname,
                            color=color_for_principal(pid),
                            last_seen=now,
                        )
                        emit = {
                            "type": "diagram_collaborators",
                            "series_id": series_id,
                            "collaborators": [c.to_wire() for c in room.collaborators.values()],
                            "_vis_epoch": room.vis_epoch,
                            "_vis_labels": list(room.vis_labels),
                        }
                elif kind == "leave" and cid and pid:
                    existing = room.collaborators.get(cid)
                    removed = room.collaborators.pop(cid, None) if (existing and existing.principal_id == pid) else None
                    expired = self._prune_cursors_locked(room, now)
                    if removed is not None or expired:
                        emit = {
                            "type": "diagram_collaborators",
                            "series_id": series_id,
                            "collaborators": [c.to_wire() for c in room.collaborators.values()],
                            "_vis_epoch": room.vis_epoch,
                            "_vis_labels": list(room.vis_labels),
                        }
                elif kind == "cursor" and cid and pid:
                    self._prune_cursors_locked(room, now)
                    cur = room.collaborators.get(cid)
                    if cur is not None and cur.principal_id != pid:
                        # Reject client_id hijack (M4).
                        emit = None
                    elif cur is not None or len(room.collaborators) < MAX_COLLABORATORS_PER_ROOM:
                        if cur is None:
                            cur = _CollabCursor(
                                client_id=cid,
                                principal_id=pid,
                                display_name=dname,
                                color=color_for_principal(pid),
                            )
                            room.collaborators[cid] = cur
                        cur.last_seen = now
                        if dname:
                            cur.display_name = dname
                        ptr = sanitize_pointer(op.get("pointer"))
                        if ptr is not None:
                            cur.pointer = ptr
                        if isinstance(op.get("button"), str):
                            cur.button = "down" if op["button"] == "down" else "up"
                        if isinstance(op.get("selectedElementIds"), dict):
                            cur.selected_ids = {
                                str(k)[:80]: True
                                for k, v in list(op["selectedElementIds"].items())[:100]
                                if v
                            }
                        emit = {
                            "type": "diagram_cursor",
                            "series_id": series_id,
                            "sender_client_id": cid,
                            "collaborator": cur.to_wire(),
                            "_vis_epoch": room.vis_epoch,
                            "_vis_labels": list(room.vis_labels),
                        }
                elif kind == "elements":
                    changed = op.get("elements")
                    if isinstance(changed, list) and changed:
                        emit = {
                            "type": "diagram_elements",
                            "series_id": series_id,
                            "seq": int(op.get("seq") or 0),
                            "sender_client_id": cid,
                            "actor": pid,
                            "actor_name": dname,
                            "elements": changed,
                            "dirty": True,
                            "_vis_epoch": vis_ep,
                            "_vis_labels": list(vis_lbls),
                        }
                    if cid and cid in room.collaborators and room.collaborators[cid].principal_id == pid:
                        room.collaborators[cid].last_seen = now
                elif kind == "version_saved":
                    emit = {
                        "type": "diagram_version",
                        "series_id": series_id,
                        "seq": int(op.get("seq") or 0),
                        "artifact_id": str(op.get("artifact_id") or ""),
                        "version": int(op.get("version") or 1),
                        "title": str(op.get("title") or ""),
                        "saved_by": str(op.get("saved_by") or ""),
                        "saved_by_name": str(op.get("saved_by_name") or ""),
                        "author_role": op.get("author_role"),
                        "save_note": str(op.get("save_note") or ""),
                        "sender_client_id": str(op.get("sender_client_id") or ""),
                        "replace": bool(op.get("replace", False)),
                        "elements": op.get("elements") if isinstance(op.get("elements"), list) else [],
                        "_vis_epoch": vis_ep,
                        "_vis_labels": list(vis_lbls),
                    }
            targets = list(self._subs.get(series_id, ()))

        for nt_targets, nt_ev in notes:
            self._fanout(nt_targets, nt_ev)
        if emit and targets:
            self._fanout(targets, emit)

    def apply_pg_event(self, payload: dict[str, Any]) -> None:
        """Called by `live.py`'s PG LISTEN thread when another EKS pod publishes a `diagram_op`."""
        self._apply_local_op(payload)

    def publish_op(
        self,
        *,
        space_id: str,
        series_id: str,
        op: str,
        payload: dict[str, Any],
        vis_epoch: int,
        vis_labels: list[int],
        conn=None,
    ) -> None:
        from .live import hub

        hub.ensure_pg_listener()
        event: dict[str, Any] = {
            "type": "diagram_op",
            "space_id": space_id,
            "series_id": series_id,
            "op": op,
            "_vis_epoch": int(vis_epoch),
            "_vis_labels": list(vis_labels),
            **payload,
        }
        if conn is not None:
            hub._pg_notify(conn, event)
            after_commit(conn, lambda ev=event: self._apply_local_op(ev))
        else:
            self._apply_local_op(event)

    def subscribe(self, series_id: str) -> tuple[asyncio.Queue[dict[str, Any]], Callable[[], None]]:
        loop = asyncio.get_running_loop()
        q: asyncio.Queue[dict[str, Any]] = asyncio.Queue(maxsize=256)
        entry = (loop, q)
        with self._lock:
            self._subs[series_id].add(entry)

        def _unsub() -> None:
            with self._lock:
                s = self._subs.get(series_id)
                if s:
                    s.discard(entry)
                    if not s:
                        self._subs.pop(series_id, None)

        return q, _unsub


diagram_hub = DiagramLiveHub()
