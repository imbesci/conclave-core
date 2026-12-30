"""Sub-50ms live streaming hub for session-svc: token deltas, tool activity, presence, typing, and space events.

Ephemeral in-memory drafts, room presence, and typing indicators live ONLY while active and are cleared upon delivery,
disconnect, cancellation, failure, or TTL expiry (never written to WORM audit). A background PostgreSQL
``LISTEN conclave_live`` loop relays notifications across replicas on EKS so multi-pod deployments behave identically
to local single-process runs.
"""

from __future__ import annotations

import asyncio
import json
import logging
import threading
import time
import uuid
from collections import Counter, defaultdict
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

import psycopg
from conclave_db import after_commit
from conclave_labels import label_set_readable

log = logging.getLogger("conclave.session.live")

MAX_DRAFT_CHARS = 131_072
MAX_ACTIVITIES_PER_AGENT = 40  # each agent keeps its own latest steps, so busy ones never push out another's
MAX_TOTAL_ACTIVITIES = 200
MAX_SUBAGENTS = 100
ENDED = ("done", "failed", "cancelled")
DRAFT_TTL_SECONDS = 3600.0  # a step can be silent for long; the end of a run clears its draft at once
CLOSED_TOMBSTONE_TTL_SECONDS = 120.0
PRESENCE_TTL_SECONDS = 40.0  # for a page that doesn't say how often it reports; else two and a half times that
TYPING_TTL_SECONDS = 6.0
SWEEP_INTERVAL_SECONDS = 5.0
NOTIFY_CHANNEL = "conclave_live"
AUTH_EVICT_CHANNEL = "auth:evict"


def utc_iso(value: datetime | str | None = None) -> str:
    """A time as an ISO string in UTC. Anything that isn't a time gives the present one."""
    if isinstance(value, str):
        try:
            value = datetime.fromisoformat(value)
        except ValueError:
            value = None
    if value is None:
        value = datetime.now(UTC)
    return (value if value.tzinfo else value.replace(tzinfo=UTC)).astimezone(UTC).isoformat()


@dataclass
class TaskStreamDraft:
    task_id: str
    space_id: str
    epoch: int
    role: str = "lead"
    thread_root_id: str | None = None
    vis_epoch: int | None = None
    vis_labels: list[int] = field(default_factory=list)
    text: str = ""
    thinking: str = ""
    thinking_before: str = ""  # the reasoning of the model's earlier turns, kept in front of the present one
    activities: list[dict[str, Any]] = field(default_factory=list)
    subagents: dict[str, dict[str, Any]] = field(default_factory=dict)  # by the subagent's task id, oldest first
    subagent_steps: dict[str, set[str]] = field(default_factory=dict)  # every step counted, also those no longer listed
    steers: list[dict[str, Any]] = field(default_factory=list)
    writing: dict[str, Any] | None = None  # the tool call the model is still writing: {"tool", "lines"}
    phase: str = ""  # the kind of the last frame, so whoever opens the page later sees what is going on now
    started_at: str | None = None  # when the run began, not when its first frame came
    seq: int = 0
    updated_at: float = field(default_factory=time.monotonic)

    @property
    def effective_epoch(self) -> int:
        return min(self.epoch, self.vis_epoch) if self.vis_epoch is not None else self.epoch

    def snapshot(self) -> dict[str, Any]:
        snap: dict[str, Any] = {
            "type": "stream",
            "kind": "snapshot",
            "task_id": self.task_id,
            "space_id": self.space_id,
            "epoch": self.epoch,
            "role": self.role,
            "text": self.text,
            "thinking": self.thinking,
            "activities": list(self.activities),
            "subagents": [dict(s) for s in self.subagents.values()],
            "steers": list(self.steers),
            "writing": self.writing,
            "phase": self.phase,
            "seq": self.seq,
            "started_at": self.started_at,
        }
        if self.thread_root_id:
            snap["thread_root_id"] = self.thread_root_id
        return snap

    def add_activity(self, event: dict[str, Any], *, from_subagent: bool) -> None:
        """Keep a step, under the agent that took it, and bring its subagent up to date. The event gets the step's title
        and times and how the subagent stands, so that open pages show the same as those opened later."""
        now = event.get("_at") or utc_iso()
        agent = str(event.get("agent_task_id") or self.task_id)
        step_id = str(event.get("step_id") or event.get("tool") or len(self.activities))
        entry: dict[str, Any] = {
            "step_id": step_id,
            "tool": str(event.get("tool") or ""),
            "label": str(event.get("label") or ""),
            "role": str(event.get("role") or self.role),
            "status": str(event.get("status") or "running"),
            "agent_task_id": agent,
        }
        for key, limit in (
            ("parent_task_id", 120), ("child_task_id", 120), ("title", 120), ("args_preview", 400), ("detail", 1200),
            ("error", 1200), ("started_at", 64), ("ended_at", 64),
        ):  # fmt: skip
            if event.get(key):
                entry[key] = str(event[key])[:limit]
        if entry["status"] in ENDED:
            entry.setdefault("ended_at", now)
        else:
            entry.pop("ended_at", None)  # it goes on
        for idx, existing in enumerate(self.activities):
            if existing["step_id"] == step_id and existing["agent_task_id"] == agent:
                for key in ("args_preview", "child_task_id"):
                    if existing.get(key):
                        entry.setdefault(key, existing[key])
                # What it is called and when it got in line, began and ended is settled the first time it is said.
                for key in ("title", "queued_at", "started_at", *(("ended_at",) if entry["status"] in ENDED else ())):
                    if existing.get(key):
                        entry[key] = existing[key]
                self.activities[idx] = entry
                break
        else:
            self.activities.append(entry)
            self._trim_activities(agent)
        if entry["status"] != "queued":
            entry.setdefault("started_at", now)
        elif not entry.get("started_at"):  # one that worked before is only back in line
            entry.setdefault("queued_at", now)
        began = event.get("_child_created_at") or now
        if from_subagent:
            event["subagent"] = dict(self._subagent_step(agent, entry, began))
        elif entry.get("child_task_id"):
            event["subagent"] = dict(self._delegate_step(entry, str(event.get("started_at") or began)))
        for key in ("title", "queued_at", "started_at", "ended_at"):
            event.pop(key, None)
            if entry.get(key):
                event[key] = entry[key]

    def _trim_activities(self, agent: str) -> None:
        """Drop the oldest step of an agent with too many, or of the one with the most when there are too many in all."""
        counts = Counter(a["agent_task_id"] for a in self.activities)
        if counts[agent] <= MAX_ACTIVITIES_PER_AGENT:
            if len(self.activities) <= MAX_TOTAL_ACTIVITIES:
                return
            agent = counts.most_common(1)[0][0]
        self.activities.pop(next(i for i, a in enumerate(self.activities) if a["agent_task_id"] == agent))

    def _subagent(self, task_id: str, parent: str | None) -> dict[str, Any]:
        sub = self.subagents.get(task_id)
        if sub is None:
            sub = {"task_id": task_id, "parent_task_id": parent or self.task_id, "role": "", "status": "running", "step_count": 0}
            self.subagents[task_id] = sub
            if len(self.subagents) > MAX_SUBAGENTS:
                oldest = next(iter(self.subagents))
                self.subagents.pop(oldest)
                self.subagent_steps.pop(oldest, None)
        return sub

    def _delegate_step(self, entry: dict[str, Any], began: str) -> dict[str, Any]:
        """The lead's own step for a subagent: what it was asked, and how that stands."""
        sub = self._subagent(entry["child_task_id"], self.task_id)
        sub["role"] = entry["tool"].partition(".")[2] or sub["role"]
        if sub["status"] in ENDED and sub.get("spawned_from_step_id") not in (None, entry["step_id"]):
            # Another call for the same subagent: its lead gave it more to do.
            sub["status"] = "running"
            sub.pop("ended_at", None)
        sub["spawned_from_step_id"] = entry["step_id"]
        sub.setdefault("queued_at", entry.get("queued_at") or began)
        if entry.get("title"):
            sub.setdefault("title", entry["title"])
        if entry.get("args_preview"):
            sub["brief"] = entry["args_preview"]
        for key in ("detail", "error"):
            sub.pop(key, None)
            if entry.get(key):
                sub[key] = entry[key]
        if sub["status"] not in ENDED:
            sub["status"] = entry["status"]
            if entry["status"] == "running" or entry["status"] in ENDED:
                sub.setdefault("started_at", began)
            if entry["status"] in ENDED:
                sub["ended_at"] = entry["ended_at"]
        return sub

    def _subagent_step(self, agent: str, entry: dict[str, Any], began: str) -> dict[str, Any]:
        """A subagent's step. It waits only when none of its steps is still going, and stays in line for a slot until one
        goes on: what its other steps say meanwhile was sent before."""
        sub = self._subagent(agent, entry.get("parent_task_id"))
        sub["role"] = entry["role"]
        sub["last_step_label"] = entry["label"]
        sub.setdefault("queued_at", began)
        sub.setdefault("first_step_id", entry["step_id"])
        sub["last_step_id"] = entry["step_id"]
        if entry.get("title"):
            sub.setdefault("title", entry["title"])
        steps = self.subagent_steps.setdefault(agent, set())
        steps.add(entry["step_id"])
        sub["step_count"] = len(steps)
        if sub["status"] not in ENDED and (sub["status"] != "queued" or entry["status"] == "running"):
            now = {a["status"] for a in self.activities if a["agent_task_id"] == agent}
            waits = "waiting" in now and "running" not in now
            if not waits and sub["status"] in ("waiting", "queued"):
                sub.pop("detail", None)
            sub["status"] = "waiting" if waits else "running"
            if not waits:
                sub.setdefault("started_at", began)
        return sub


def strip_internal(event: dict[str, Any]) -> dict[str, Any]:
    """Remove internal visibility metadata (underscore-prefixed keys) before emitting an SSE frame."""
    out = {k: v for k, v in event.items() if not k.startswith("_")}
    if out.get("type") == "typing" and isinstance(out.get("typers"), list):
        out["typers"] = [
            {k: v for k, v in t.items() if not k.startswith("_")} if isinstance(t, dict) else t
            for t in out["typers"]
        ]
    return out


@dataclass
class _PresenceEntry:
    display_name: str
    # Multi-tab reference map: client_id -> last_seen_monotonic
    clients: dict[str, float] = field(default_factory=dict)


class LiveHub:
    """Thread-safe pub/sub broker bridging sync FastAPI routes and async SSE subscribers."""

    def __init__(self) -> None:
        self.origin_id = uuid.uuid4().hex[:12]
        self._lock = threading.Lock()
        self._drafts: dict[str, dict[str, TaskStreamDraft]] = defaultdict(dict)
        # Tombstones for terminally cleared tasks (done/cancelled/failed) so late in-flight frames never resurrect drafts.
        self._closed_tasks: dict[str, float] = {}
        # Ephemeral room presence (never defaultdict, so misses/leaves never allocate empty space entries — M11):
        # space_id -> { principal_id: _PresenceEntry }
        self._presence: dict[str, dict[str, _PresenceEntry]] = {}
        # Ephemeral room typing: space_id -> { principal_id: (display_name, expires_at_monotonic, thread_root_id, vis_epoch, vis_labels) }
        self._typing: dict[str, dict[str, tuple[str, float, str | None, int | None, list[int]]]] = {}
        self._last_sweep = time.monotonic()
        self._last_spillover_prune = 0.0
        # space_id -> set of (loop, asyncio.Queue)
        self._subs: dict[str, set[tuple[asyncio.AbstractEventLoop, asyncio.Queue[dict[str, Any]]]]] = defaultdict(set)
        self._pg_stop = threading.Event()
        self._pg_lock = threading.Lock()
        self._pg_thread: threading.Thread | None = None
        self._pg_conn_factory: Callable[[], Any] | None = None

    def ensure_pg_listener(self) -> None:
        """Restart the cross-replica PG LISTEN thread if it ever exited unexpectedly (fixes C3)."""
        with self._pg_lock:
            if self._pg_conn_factory is not None and not self._pg_stop.is_set() and (
                self._pg_thread is None or not self._pg_thread.is_alive()
            ):
                self._start_pg_listener_locked(self._pg_conn_factory)

    def start_pg_listener(self, conn_factory) -> None:
        """Start a persistent background PG LISTEN thread for cross-replica fan-out on EKS."""
        with self._pg_lock:
            self._pg_conn_factory = conn_factory
            if self._pg_thread and self._pg_thread.is_alive():
                return
            self._start_pg_listener_locked(conn_factory)

    def _start_pg_listener_locked(self, conn_factory) -> None:
        self._pg_stop.clear()

        def _run() -> None:
            backoff = 0.5
            connected_once = False
            while not self._pg_stop.is_set():
                try:
                    with conn_factory() as conn:
                        conn.autocommit = True
                        conn.execute(f"listen {NOTIFY_CHANNEL}")
                        backoff = 0.5
                        if connected_once:
                            try:
                                from .diagram_live import diagram_hub

                                diagram_hub.trigger_resync_all()
                            except Exception:
                                log.debug("diagram hub resync trigger failed", exc_info=True)
                        connected_once = True
                        # Keep ONE connection open across notifies(timeout=2.0) windows (H3).
                        while not self._pg_stop.is_set():
                            # Taken in full before any is handled: the connection is locked while it hands them out, so
                            # loading a spilled frame meanwhile would wait forever.
                            for note in list(conn.notifies(timeout=2.0, stop_after=1)):
                                if self._pg_stop.is_set():
                                    break
                                try:
                                    payload = json.loads(note.payload)
                                except (json.JSONDecodeError, TypeError) as exc:
                                    log.debug("ignoring malformed pg notify payload: %s", exc)
                                    continue
                                if not isinstance(payload, dict):
                                    continue
                                # Skip notifications emitted by this same pod to prevent double delivery (H2).
                                if payload.get("origin") == self.origin_id:
                                    continue
                                payload.pop("origin", None)
                                sid = payload.get("space_id")
                                if not sid:
                                    continue
                                ptype = payload.get("type")
                                if ptype == "spillover":
                                    frame_id = str(payload.get("frame_id") or "")
                                    if not frame_id:
                                        continue
                                    try:
                                        row = conn.execute(
                                            "select payload from live_frame_spillover where frame_id = %s",
                                            (frame_id,),
                                        ).fetchone()
                                    except psycopg.Error as exc:
                                        log.debug("failed to load spillover frame %s: %s", frame_id, exc)
                                        continue
                                    if not row:
                                        continue
                                    spilled = row[0] if not isinstance(row, dict) else row.get("payload")
                                    if isinstance(spilled, str):
                                        try:
                                            spilled = json.loads(spilled)
                                        except (json.JSONDecodeError, TypeError):
                                            continue
                                    if not isinstance(spilled, dict):
                                        continue
                                    payload = spilled
                                    payload.pop("origin", None)
                                    sid = payload.get("space_id") or sid
                                    ptype = payload.get("type")
                                try:
                                    if ptype == "presence_op":
                                        self._apply_presence_local(
                                            sid,
                                            str(payload.get("principal_id") or ""),
                                            str(payload.get("display_name") or ""),
                                            online=bool(payload.get("online")),
                                            client_id=str(payload.get("client_id") or "default"),
                                            ttl=float(payload.get("ttl") or PRESENCE_TTL_SECONDS),
                                        )
                                    elif ptype == "typing_op":
                                        self._apply_typing_local(
                                            sid,
                                            str(payload.get("principal_id") or ""),
                                            str(payload.get("display_name") or ""),
                                            typing=bool(payload.get("typing")),
                                            thread_root_id=payload.get("thread_root_id") or None,
                                            vis_epoch=payload.get("_vis_epoch"),
                                            vis_labels=payload.get("_vis_labels"),
                                        )
                                    elif ptype == "diagram_op":
                                        from .diagram_live import diagram_hub

                                        diagram_hub.apply_pg_event(payload)
                                    else:
                                        self._dispatch_local(sid, payload, from_pg=True)
                                except Exception:
                                    # Isolate bad payload so LISTEN loop never dies (C3).
                                    log.exception("live pg listener failed to dispatch %s event", ptype)
                            self._sweep_stale()
                            try:
                                from .diagram_live import diagram_hub

                                diagram_hub.sweep_stale()
                            except Exception:
                                log.debug("diagram hub sweep failed", exc_info=True)
                except Exception as exc:  # noqa: BLE001  also a failed AWS sign-in: nothing else would start this thread again
                    if not self._pg_stop.is_set():
                        log.warning("live pg listener reconnecting in %.1fs: %s", backoff, exc)
                        self._pg_stop.wait(backoff)
                        backoff = min(backoff * 2.0, 5.0)

        self._pg_thread = threading.Thread(target=_run, name="conclave-live-pg", daemon=True)
        self._pg_thread.start()

    def stop(self) -> None:
        self._pg_stop.set()

    def _fanout(
        self,
        targets: list[tuple[asyncio.AbstractEventLoop, asyncio.Queue[dict[str, Any]]]],
        event: dict[str, Any],
    ) -> None:
        for loop, q in targets:
            if loop.is_closed() or (isinstance(q, _ChangesOnly) and event.get("type") != "space_event"):
                continue

            def _put(queue=q, item=event) -> None:
                if queue.full():
                    try:
                        queue.get_nowait()
                    except asyncio.QueueEmpty:
                        pass
                try:
                    queue.put_nowait(item)
                except asyncio.QueueFull:
                    pass

            try:
                loop.call_soon_threadsafe(_put)
            except RuntimeError:
                pass

    def _presence_list_locked(self, space_id: str, now: float) -> tuple[list[dict[str, str]], bool]:
        """Return (sorted_viewers, expired_any). Removes expired client tabs & empty space dicts."""
        pmap = self._presence.get(space_id)
        if not pmap:
            return [], False
        expired_principals: list[str] = []
        for pid, entry in pmap.items():
            stale_cids = [cid for cid, until in entry.clients.items() if now > until]
            for cid in stale_cids:
                entry.clients.pop(cid, None)
            if not entry.clients:
                expired_principals.append(pid)
        for pid in expired_principals:
            pmap.pop(pid, None)
        if not pmap:
            self._presence.pop(space_id, None)
            return [], bool(expired_principals)
        viewers = [
            {"principal_id": pid, "display_name": entry.display_name}
            for pid, entry in sorted(pmap.items(), key=lambda kv: kv[1].display_name.lower())
        ]
        return viewers, bool(expired_principals)

    def _typing_list_locked(self, space_id: str, now: float) -> tuple[list[dict[str, Any]], bool]:
        """Return (sorted_typers, expired_any). Removes expired typers & empty space dicts."""
        tmap = self._typing.get(space_id)
        if not tmap:
            return [], False
        expired = [pid for pid, item in tmap.items() if now >= item[1]]
        for pid in expired:
            tmap.pop(pid, None)
        if not tmap:
            self._typing.pop(space_id, None)
            return [], bool(expired)
        typers: list[dict[str, Any]] = []
        for pid, (name, _, thread, ve, vl) in sorted(tmap.items(), key=lambda kv: kv[1][0].lower()):
            entry: dict[str, Any] = {"principal_id": pid, "display_name": name}
            if thread:
                entry["thread_root_id"] = thread
            if ve is not None:
                entry["_vis_epoch"] = ve
            if vl:
                entry["_vis_labels"] = list(vl)
            typers.append(entry)
        return typers, bool(expired)

    def _sweep_all_locked(
        self, *, force: bool = False
    ) -> list[tuple[list[tuple[asyncio.AbstractEventLoop, asyncio.Queue[dict[str, Any]]]], dict[str, Any]]]:
        now = time.monotonic()
        if not force and now - self._last_sweep < SWEEP_INTERVAL_SECONDS:
            return []
        self._last_sweep = now
        empty_spaces: list[str] = []
        for sid, space_map in self._drafts.items():
            stale = [tid for tid, d in space_map.items() if now - d.updated_at > DRAFT_TTL_SECONDS]
            for tid in stale:
                space_map.pop(tid, None)
            if not space_map:
                empty_spaces.append(sid)
        for sid in empty_spaces:
            self._drafts.pop(sid, None)
        expired_closed = [
            tid for tid, ts in self._closed_tasks.items() if now - ts > CLOSED_TOMBSTONE_TTL_SECONDS
        ]
        for tid in expired_closed:
            self._closed_tasks.pop(tid, None)

        notifications: list[
            tuple[list[tuple[asyncio.AbstractEventLoop, asyncio.Queue[dict[str, Any]]]], dict[str, Any]]
        ] = []
        for sid in list(self._presence.keys()):
            viewers, expired_any = self._presence_list_locked(sid, now)
            if expired_any:
                targets = list(self._subs.get(sid, ()))
                if targets:
                    notifications.append((targets, {"type": "presence", "space_id": sid, "viewers": viewers}))
        for sid in list(self._typing.keys()):
            typers, expired_any = self._typing_list_locked(sid, now)
            if expired_any:
                targets = list(self._subs.get(sid, ()))
                if targets:
                    notifications.append((targets, {"type": "typing", "space_id": sid, "typers": typers}))
        return notifications

    def _sweep_stale(self) -> None:
        with self._lock:
            notes = self._sweep_all_locked(force=False)
        for targets, ev in notes:
            self._fanout(targets, ev)

    def _prune_locked(self, space_id: str) -> None:
        now = time.monotonic()
        space_map = self._drafts.get(space_id)
        if not space_map:
            return
        stale = [tid for tid, d in space_map.items() if now - d.updated_at > DRAFT_TTL_SECONDS]
        for tid in stale:
            space_map.pop(tid, None)
        if not space_map:
            self._drafts.pop(space_id, None)

    def _apply_presence_local(
        self,
        space_id: str,
        principal_id: str,
        display_name: str,
        *,
        online: bool,
        client_id: str = "default",
        ttl: float = PRESENCE_TTL_SECONDS,
    ) -> list[dict[str, str]]:
        if not space_id or not principal_id:
            return []
        cid = (client_id or "default")[:64]
        now = time.monotonic()
        with self._lock:
            pmap = self._presence.get(space_id)
            was_online = bool(pmap and principal_id in pmap and pmap[principal_id].clients)
            typing_changed = False
            if online:
                if pmap is None:
                    pmap = {}
                    self._presence[space_id] = pmap
                entry = pmap.get(principal_id)
                if entry is None:
                    entry = _PresenceEntry(display_name=display_name or principal_id)
                    pmap[principal_id] = entry
                else:
                    if display_name:
                        entry.display_name = display_name
                entry.clients[cid] = now + ttl
            else:
                if pmap is not None:
                    entry = pmap.get(principal_id)
                    if entry is not None:
                        entry.clients.pop(cid, None)
                        if not entry.clients:
                            pmap.pop(principal_id, None)
                            tmap = self._typing.get(space_id)
                            if tmap is not None:
                                typing_changed = tmap.pop(principal_id, None) is not None
                                if not tmap:
                                    self._typing.pop(space_id, None)
                    if not pmap:
                        self._presence.pop(space_id, None)

            viewers, expired_pres = self._presence_list_locked(space_id, now)
            now_online = any(v["principal_id"] == principal_id for v in viewers)
            typers, expired_typ = self._typing_list_locked(space_id, now)
            targets = list(self._subs.get(space_id, ()))
            presence_changed = (was_online != now_online) or expired_pres
            emit_typing = typing_changed or expired_typ
        if presence_changed and targets:
            self._fanout(targets, {"type": "presence", "space_id": space_id, "viewers": viewers})
        if emit_typing and targets:
            self._fanout(targets, {"type": "typing", "space_id": space_id, "typers": typers})
        return viewers

    def _apply_typing_local(
        self,
        space_id: str,
        principal_id: str,
        display_name: str,
        *,
        typing: bool,
        thread_root_id: str | None = None,
        vis_epoch: int | None = None,
        vis_labels: list[int] | None = None,
    ) -> list[dict[str, Any]]:
        if not space_id or not principal_id:
            return []
        now = time.monotonic()
        with self._lock:
            tmap = self._typing.get(space_id)
            was_typing = bool(tmap and principal_id in tmap)
            if typing:
                if tmap is None:
                    tmap = {}
                    self._typing[space_id] = tmap
                tmap[principal_id] = (
                    display_name or principal_id,
                    now + TYPING_TTL_SECONDS,
                    thread_root_id,
                    vis_epoch,
                    list(vis_labels or []),
                )
            elif tmap is not None:
                tmap.pop(principal_id, None)
                if not tmap:
                    self._typing.pop(space_id, None)
            typers, expired_typ = self._typing_list_locked(space_id, now)
            targets = list(self._subs.get(space_id, ()))
            changed = typing or was_typing or expired_typ
        if changed and targets:
            self._fanout(targets, {"type": "typing", "space_id": space_id, "typers": typers})
        return typers

    def update_presence(
        self,
        space_id: str,
        principal_id: str,
        display_name: str,
        *,
        online: bool,
        client_id: str = "default",
        every_seconds: float | None = None,
        conn=None,
    ) -> list[dict[str, str]]:
        cid = (client_id or "default")[:64]
        ttl = every_seconds * 2.5 if every_seconds else PRESENCE_TTL_SECONDS
        op = {
            "type": "presence_op",
            "space_id": space_id,
            "principal_id": principal_id,
            "display_name": display_name,
            "online": online,
            "client_id": cid,
            "ttl": ttl,
        }
        self._pg_notify(conn, op)
        if conn is not None:
            after_commit(
                conn,
                lambda sid=space_id, pid=principal_id, dn=display_name, on=online, c=cid: self._apply_presence_local(
                    sid, pid, dn, online=on, client_id=c, ttl=ttl
                ),
            )
            return self.active_presence(space_id)
        return self._apply_presence_local(space_id, principal_id, display_name, online=online, client_id=cid, ttl=ttl)

    def update_typing(
        self,
        space_id: str,
        principal_id: str,
        display_name: str,
        *,
        typing: bool,
        thread_root_id: str | None = None,
        vis_epoch: int | None = None,
        vis_labels: list[int] | None = None,
        conn=None,
    ) -> list[dict[str, Any]]:
        op: dict[str, Any] = {
            "type": "typing_op",
            "space_id": space_id,
            "principal_id": principal_id,
            "display_name": display_name,
            "typing": typing,
            **({"thread_root_id": thread_root_id} if thread_root_id else {}),
            **({"_vis_epoch": vis_epoch} if vis_epoch is not None else {}),
            **({"_vis_labels": list(vis_labels)} if vis_labels else {}),
        }
        self._pg_notify(conn, op)
        if conn is not None:
            after_commit(
                conn,
                lambda sid=space_id, pid=principal_id, dn=display_name, ty=typing, th=thread_root_id, ve=vis_epoch, vl=list(vis_labels or []): self._apply_typing_local(
                    sid, pid, dn, typing=ty, thread_root_id=th, vis_epoch=ve, vis_labels=vl
                ),
            )
            return self.active_typing(space_id)
        return self._apply_typing_local(
            space_id,
            principal_id,
            display_name,
            typing=typing,
            thread_root_id=thread_root_id,
            vis_epoch=vis_epoch,
            vis_labels=vis_labels,
        )

    def active_presence(self, space_id: str) -> list[dict[str, str]]:
        now = time.monotonic()
        with self._lock:
            viewers, expired_any = self._presence_list_locked(space_id, now)
            targets = list(self._subs.get(space_id, ())) if expired_any else []
        if expired_any and targets:
            self._fanout(targets, {"type": "presence", "space_id": space_id, "viewers": viewers})
        return viewers

    def active_typing(self, space_id: str) -> list[dict[str, str]]:
        now = time.monotonic()
        with self._lock:
            typers, expired_any = self._typing_list_locked(space_id, now)
            targets = list(self._subs.get(space_id, ())) if expired_any else []
        if expired_any and targets:
            self._fanout(targets, {"type": "typing", "space_id": space_id, "typers": typers})
        return typers

    def _apply_to_draft_locked(self, event: dict[str, Any]) -> bool:
        """Apply stream event to in-memory draft. Returns False if duplicate/stale/tombstoned and should be dropped."""
        space_id = event.get("space_id")
        task_id = event.get("task_id")
        if not space_id or not task_id:
            return False
        self._prune_locked(space_id)
        kind = event.get("kind")
        if kind == "clear":
            space_map = self._drafts.get(space_id)
            if space_map:
                space_map.pop(task_id, None)
                if not space_map:
                    self._drafts.pop(space_id, None)
            if event.get("terminal"):
                self._closed_tasks[task_id] = time.monotonic()
            return True

        # Reject late/in-flight frames for terminally completed/cancelled/failed tasks (M9).
        closed_at = self._closed_tasks.get(task_id)
        if closed_at is not None:
            if time.monotonic() - closed_at <= CLOSED_TOMBSTONE_TTL_SECONDS:
                return False
            self._closed_tasks.pop(task_id, None)

        draft = self._drafts.get(space_id, {}).get(task_id)
        if kind == "subagent":
            # How a subagent ended, for those who watch its run. It starts no draft and touches nothing of the lead's.
            sub = draft.subagents.get(str(event.get("child_task_id") or "")) if draft else None
            if not sub or sub["status"] in ENDED:
                return False
            sub["status"] = str(event.get("status") or "done")
            sub["ended_at"] = event["ended_at"] = str(event.get("ended_at") or event.get("_at") or utc_iso())
            sub.pop("detail", None)
            event["subagent"] = dict(sub)
            event["run_started_at"] = draft.started_at
            draft.updated_at = time.monotonic()
            return True
        from_subagent = bool(event.get("parent_task_id")) or (event.get("agent_task_id") or task_id) != task_id
        if from_subagent and kind != "activity":
            return False
        ev_vis_epoch = event.get("_vis_epoch")
        ev_vis_labels = list(event.get("_vis_labels") or [])
        if not draft:
            draft = TaskStreamDraft(
                task_id=task_id,
                space_id=space_id,
                epoch=int(event.get("epoch") or 0),
                role="lead" if from_subagent else str(event.get("role") or "lead"),
                thread_root_id=str(event["thread_root_id"]) if event.get("thread_root_id") else None,
                vis_epoch=int(ev_vis_epoch) if isinstance(ev_vis_epoch, int) else None,
                vis_labels=ev_vis_labels,
                started_at=event.get("_run_started_at") or event.get("_at") or utc_iso(),
            )
            self._drafts[space_id][task_id] = draft
        else:
            if event.get("thread_root_id") and not draft.thread_root_id:
                draft.thread_root_id = str(event["thread_root_id"])
            if isinstance(ev_vis_epoch, int):
                draft.vis_epoch = (
                    min(draft.vis_epoch, ev_vis_epoch) if draft.vis_epoch is not None else ev_vis_epoch
                )
            if ev_vis_labels:
                draft.vis_labels = sorted(set(draft.vis_labels) | set(ev_vis_labels))
        # For pages that are open since before the run began and so never get a snapshot of it.
        event["run_started_at"] = draft.started_at

        if from_subagent:
            # The draft is the lead's: a subagent adds its steps and leaves the words, the phase and the counter alone.
            draft.updated_at = time.monotonic()
            draft.add_activity(event, from_subagent=True)
            # An open page lists only the latest steps, so it can't tell a new one from one it no longer has.
            event["step_count"] = draft.subagents[str(event.get("agent_task_id") or task_id)]["step_count"]
            return True

        seq = int(event.get("seq") or 0)
        # Reject duplicate or out-of-order token/thinking frames (seq <= draft.seq) so deltas are strictly idempotent (H2).
        if kind in ("token", "thinking", "writing") and seq and seq <= draft.seq:
            return False
        if seq and seq > draft.seq:
            draft.seq = seq
        draft.updated_at = time.monotonic()
        if event.get("role"):
            draft.role = str(event["role"])

        reset = bool(event.get("reset"))
        if kind != "steer":
            draft.phase = str(kind)
            if kind == "writing":
                w: dict[str, Any] = {"tool": str(event.get("tool") or ""), "lines": int(event.get("lines") or 0)}
                if event.get("chars") is not None:
                    w["chars"] = int(event["chars"])
                if isinstance(event.get("preview"), str) and event["preview"]:
                    w["preview"] = event["preview"][:600]
                draft.writing = w
            else:
                draft.writing = None
        if kind == "token":
            if isinstance(event.get("text"), str):
                draft.text = event["text"][:MAX_DRAFT_CHARS]
            elif isinstance(event.get("delta"), str):
                draft.text = (event["delta"] if reset else draft.text + event["delta"])[:MAX_DRAFT_CHARS]
        elif kind == "thinking":
            # Each model turn starts its reasoning afresh. The earlier turns stay, as they do on an open page.
            if reset:
                draft.thinking_before = f"{draft.thinking}\n\n" if draft.thinking else ""
                draft.thinking = draft.thinking_before
            if isinstance(event.get("thinking"), str):
                draft.thinking = (draft.thinking_before + event["thinking"])[-MAX_DRAFT_CHARS:]
            elif isinstance(event.get("delta"), str):
                draft.thinking = (draft.thinking + event["delta"])[-MAX_DRAFT_CHARS:]
        elif kind == "activity":
            draft.add_activity(event, from_subagent=False)
        elif kind == "steer":
            steer_id = str(event.get("steer_id") or "")
            if steer_id:
                applied = bool(event.get("applied"))
                updated = False
                for idx, existing in enumerate(draft.steers):
                    if existing.get("steer_id") == steer_id:
                        draft.steers[idx] = {
                            "steer_id": steer_id,
                            "author": str(event.get("author") or existing.get("author") or ""),
                            "text": str(event.get("text") if event.get("text") is not None else existing.get("text") or "")[:2000],
                            "applied": bool(existing.get("applied")) or applied,
                        }
                        updated = True
                        break
                if not updated:
                    draft.steers.append(
                        {
                            "steer_id": steer_id,
                            "author": str(event.get("author") or ""),
                            "text": str(event.get("text") or "")[:2000],
                            **({"mode": str(event["mode"])} if event.get("mode") else {}),
                            "applied": applied,
                        }
                    )
                    if len(draft.steers) > 30:
                        draft.steers = draft.steers[-30:]
        return True

    def _dispatch_local(self, space_id: str, event: dict[str, Any], *, from_pg: bool = False) -> None:
        with self._lock:
            notes = self._sweep_all_locked(force=False)
            if event.get("type") == "stream" and not self._apply_to_draft_locked(event):
                targets = []
            else:
                targets = list(self._subs.get(space_id, ()))
        for nt_targets, nt_ev in notes:
            self._fanout(nt_targets, nt_ev)
        if targets:
            self._fanout(targets, event)

    def _pg_notify(self, conn, event: dict[str, Any]) -> None:
        if conn is None:
            return
        try:
            tagged = {**event, "origin": self.origin_id}
            raw = json.dumps(tagged, separators=(",", ":"))
            if len(raw.encode("utf-8")) <= 7000:
                conn.execute("select pg_notify(%s, %s)", (NOTIFY_CHANNEL, raw))
            else:
                # Spill frames >7KB to transient UNLOGGED storage and notify peers by frame_id so
                # multi-replica EKS deployments never silently drop large stream payloads.
                frame_id = f"lf_{uuid.uuid4().hex[:20]}"
                space_id = str(event.get("space_id") or "")
                conn.execute(
                    "insert into live_frame_spillover (frame_id, space_id, payload) values (%s, %s, %s::jsonb)",
                    (frame_id, space_id, raw),
                )
                # Keep spillover table tiny without scanning/deleting on every single >7KB frame.
                now_mono = time.monotonic()
                if now_mono - self._last_spillover_prune >= 30.0:
                    self._last_spillover_prune = now_mono
                    conn.execute(
                        "delete from live_frame_spillover where created_at < now() - interval '60 seconds'"
                    )
                pointer = json.dumps(
                    {
                        "type": "spillover",
                        "frame_id": frame_id,
                        "space_id": space_id,
                        "origin": self.origin_id,
                    },
                    separators=(",", ":"),
                )
                conn.execute("select pg_notify(%s, %s)", (NOTIFY_CHANNEL, pointer))
        except (psycopg.Error, TypeError, ValueError) as exc:
            log.debug("pg_notify skipped: %s", exc)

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
        event: dict[str, Any] = {
            "type": "stream",
            "kind": kind,
            "space_id": space_id,
            "task_id": task_id,
            "epoch": epoch,
            "seq": seq,
            "role": role,
        }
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
        event["_at"] = utc_iso()  # one clock for every replica
        if kind in ("activity", "subagent"):
            event["server_time"] = event["_at"]  # so a page whose own clock is off can still tell how long things take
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

    def active_snapshots(
        self,
        space_id: str,
        *,
        min_epoch: int = 0,
        permitted: set[int] | frozenset[int] | None = None,
        private: bool = True,
    ) -> list[dict[str, Any]]:
        with self._lock:
            notes = self._sweep_all_locked(force=False)
            self._prune_locked(space_id)
            now = utc_iso()
            snaps = [
                {**d.snapshot(), "server_time": now}
                for d in self._drafts.get(space_id, {}).values()
                if (not private or d.effective_epoch >= min_epoch)
                and (permitted is None or label_set_readable(d.vis_labels, permitted))
            ]
        for nt_targets, nt_ev in notes:
            self._fanout(nt_targets, nt_ev)
        return snaps

    def subscribe(self, space_id: str) -> tuple[asyncio.Queue[dict[str, Any]], Callable[[], None]]:
        loop = asyncio.get_running_loop()
        q: asyncio.Queue[dict[str, Any]] = asyncio.Queue(maxsize=256)
        entry = (loop, q)
        with self._lock:
            self._subs[space_id].add(entry)

        def _unsub() -> None:
            with self._lock:
                s = self._subs.get(space_id)
                if s:
                    s.discard(entry)
                    if not s:
                        self._subs.pop(space_id, None)

        return q, _unsub


    def subscribe_changes(
        self, channels: set[str]
    ) -> tuple[asyncio.Queue[dict[str, Any]], Callable[[set[str]], None], Callable[[], None]]:
        """One queue over many channels that hears only "something changed" events, never drafts or typing.

        Returns the queue, a function that swaps the set of channels, and one that ends the subscription.
        """
        entry = (asyncio.get_running_loop(), _ChangesOnly(maxsize=256))
        current: set[str] = set()

        def _set(wanted: set[str]) -> None:
            nonlocal current
            with self._lock:
                for ch in wanted - current:
                    self._subs[ch].add(entry)
                for ch in current - wanted:
                    s = self._subs.get(ch)
                    if s:
                        s.discard(entry)
                        if not s:
                            self._subs.pop(ch, None)
                current = set(wanted)

        _set(channels)
        return entry[1], _set, lambda: _set(set())


class _ChangesOnly(asyncio.Queue):
    def full(self) -> bool:  # a full queue already says "look again"; dropping the newest loses nothing
        return False

    def put_nowait(self, item: dict[str, Any]) -> None:
        if self.qsize() < self.maxsize:
            super().put_nowait(item)


hub = LiveHub()
