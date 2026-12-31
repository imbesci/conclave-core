from __future__ import annotations

import time
from typing import Any

from session_svc.live.drafts import (
    CLOSED_TOMBSTONE_TTL_SECONDS,
    ENDED,
    MAX_DRAFT_CHARS,
    TaskStreamDraft,
    utc_iso,
)


class Drafts:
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

        closed_at = self._closed_tasks.get(task_id)
        if closed_at is not None:
            if time.monotonic() - closed_at <= CLOSED_TOMBSTONE_TTL_SECONDS:
                return False
            self._closed_tasks.pop(task_id, None)

        draft = self._drafts.get(space_id, {}).get(task_id)
        if kind == "subagent":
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
        from_subagent = (
            bool(event.get("parent_task_id")) or (event.get("agent_task_id") or task_id) != task_id
        )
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
        event["run_started_at"] = draft.started_at

        if from_subagent:
            draft.updated_at = time.monotonic()
            draft.add_activity(event, from_subagent=True)
            event["step_count"] = draft.subagents[str(event.get("agent_task_id") or task_id)]["step_count"]
            return True

        seq = int(event.get("seq") or 0)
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
                w: dict[str, Any] = {
                    "tool": str(event.get("tool") or ""),
                    "lines": int(event.get("lines") or 0),
                }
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
                            "text": str(
                                event.get("text")
                                if event.get("text") is not None
                                else existing.get("text") or ""
                            )[:2000],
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
