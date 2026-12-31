"""Sub-50ms live streaming hub for session-svc: token deltas, tool activity, presence, typing, and space events.

Ephemeral in-memory drafts, room presence, and typing indicators live ONLY while active and are cleared upon delivery,
disconnect, cancellation, failure, or TTL expiry (never written to WORM audit). A background PostgreSQL
``LISTEN conclave_live`` loop relays notifications across replicas on EKS so multi-pod deployments behave identically
to local single-process runs.
"""

from __future__ import annotations

import logging
import time
from collections import Counter
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

log = logging.getLogger("conclave.session.live")


MAX_DRAFT_CHARS = 131_072


MAX_ACTIVITIES_PER_AGENT = 40


MAX_TOTAL_ACTIVITIES = 200


MAX_SUBAGENTS = 100


ENDED = ("done", "failed", "cancelled")


DRAFT_TTL_SECONDS = 3600.0


CLOSED_TOMBSTONE_TTL_SECONDS = 120.0


PRESENCE_TTL_SECONDS = 40.0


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
    thinking_before: str = ""
    activities: list[dict[str, Any]] = field(default_factory=list)
    subagents: dict[str, dict[str, Any]] = field(default_factory=dict)
    subagent_steps: dict[str, set[str]] = field(default_factory=dict)
    steers: list[dict[str, Any]] = field(default_factory=list)
    writing: dict[str, Any] | None = None
    phase: str = ""
    started_at: str | None = None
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
            ("parent_task_id", 120),
            ("child_task_id", 120),
            ("title", 120),
            ("args_preview", 400),
            ("detail", 1200),
            ("error", 1200),
            ("started_at", 64),
            ("ended_at", 64),
        ):
            if event.get(key):
                entry[key] = str(event[key])[:limit]
        if entry["status"] in ENDED:
            entry.setdefault("ended_at", now)
        else:
            entry.pop("ended_at", None)
        for idx, existing in enumerate(self.activities):
            if existing["step_id"] == step_id and existing["agent_task_id"] == agent:
                for key in ("args_preview", "child_task_id"):
                    if existing.get(key):
                        entry.setdefault(key, existing[key])
                for key in (
                    "title",
                    "queued_at",
                    "started_at",
                    *(("ended_at",) if entry["status"] in ENDED else ()),
                ):
                    if existing.get(key):
                        entry[key] = existing[key]
                self.activities[idx] = entry
                break
        else:
            self.activities.append(entry)
            self._trim_activities(agent)
        if entry["status"] != "queued":
            entry.setdefault("started_at", now)
        elif not entry.get("started_at"):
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
            sub = {
                "task_id": task_id,
                "parent_task_id": parent or self.task_id,
                "role": "",
                "status": "running",
                "step_count": 0,
            }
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
