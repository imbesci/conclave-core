from __future__ import annotations

from typing import Any

from conclave_db import Database
from conclave_labels import label_set_readable
from fastapi import APIRouter

from session_svc.calculators.house.delivery import text_with_notes
from session_svc.config.tool_policy import check_tool_policy_allowed
from session_svc.governance.content_guard.admission import space_admission_labels
from session_svc.messages.history.routes.history_sources import (
    _find_removed_scenarios,
    _history_answer,
    _keep_thread_root,
    _load_room_history,
    _load_thread_history,
)
from session_svc.messages.history.taint import _active_task_for_context
from session_svc.questions.wording import question_turn
from session_svc.spaces.epochs import epoch_info
from session_svc.spaces.membership.barriers import _AgentsOrCoreCaller


def add_task_history_routes(router: APIRouter, db: Database) -> None:
    @router.get("/v1/tasks/{task_id}/history")
    def list_task_history(task_id: str, limit: int = 24, _=_AgentsOrCoreCaller) -> dict:
        """Return recent conversation turns for multi-turn chat, propagating IFC labels and FIDES taint.

        Phase 0 guarantees:
        - Includes persisted mid-run ``steer`` messages alongside ``chat``, ``task``, ``agent``, and ``question``.
        - Reserves a protected character budget for the requester's own non-bridged turns so verbose assistant
          replies cannot evict corrections.
        - Carries personal-session history across non-revocation epoch rotations (still enforcing current labels).
        - Marks verified non-bridged requester turns with ``trusted_requester: True``.
        """
        cap = max(1, min(limit, 32))
        max_turn_chars = 2_400
        max_requester_chars = 6_000
        max_other_chars = 8_000
        with db.tx() as conn:
            task, space, info = _active_task_for_context(conn, task_id)
            if (task.get("purpose") or "chat") != "chat":
                return {"turns": [], "truncated": False}
            if str(task.get("requested_by") or "").startswith("svc:"):
                return {"turns": [], "truncated": False}
            if conn.execute(
                "select 1 from playbook_run where task_id in (%s, %s) limit 1",
                (task["task_id"], task["root_task_id"]),
            ).fetchone():
                return {"turns": [], "truncated": False}
            if (
                check_tool_policy_allowed(
                    conn, task, space, "history.read", check_scope=False, enforce_promoted_approval=False
                )
                is not None
            ):
                return {"turns": [], "truncated": False}

            permitted = set(info["permitted_label_ids"]) if info else set()
            div_labels = space_admission_labels(conn, space)
            if div_labels:
                info = epoch_info(conn, space["space_id"], task["epoch"])
                permitted = set(info["permitted_label_ids"]) if info else set()
                if not label_set_readable(div_labels, permitted):
                    return {"turns": [], "truncated": False}

            if space["kind"] == "personal":
                rev_row = conn.execute(
                    """select max(epoch) as rev_ep from epoch
                       where space_id = %s and epoch < %s and end_reason = 'revocation'""",
                    (space["space_id"], int(task["epoch"])),
                ).fetchone()
                min_hist_epoch = (
                    (int(rev_row["rev_ep"]) + 1) if (rev_row and rev_row["rev_ep"] is not None) else 1
                )
                epoch_clause = "m.epoch >= %s and m.epoch <= %s"
                epoch_params: tuple[Any, ...] = (min_hist_epoch, int(task["epoch"]))
            else:
                min_hist_epoch = int(task["epoch"])
                epoch_clause = "m.epoch = %s"
                epoch_params = (int(task["epoch"]),)

            thread_root = task.get("thread_root_id")
            earlier_hidden = False
            if thread_root:
                earlier_hidden, rows = _load_thread_history(
                    conn,
                    task,
                    space,
                    permitted,
                    min_hist_epoch,
                    epoch_clause,
                    epoch_params,
                    thread_root,
                    earlier_hidden,
                )
            else:
                rows = _load_room_history(conn, task, space, epoch_clause, epoch_params)

            removed_scenario_ids = _find_removed_scenarios(conn, space, rows)

            def _extract_turn(r: dict) -> str | None:
                if not label_set_readable(r["label_ids"], permitted):
                    return None
                body = r["body"] if isinstance(r["body"], dict) else {}
                if body.get("released") or body.get("no_reshare"):
                    return None
                if r["kind"] == "agent" and r.get("msg_task_status") == "failed":
                    return None
                if r["kind"] == "chat":
                    if body.get("removed_scenario_card"):
                        return None
                    if removed_scenario_ids:
                        atts = [a for a in (body.get("attachments") or []) if isinstance(a, dict)]
                        if atts and all(
                            a.get("kind") == "scenario"
                            and str(a.get("artifact_id") or "") in removed_scenario_ids
                            for a in atts
                        ):
                            return None
                if r["kind"] == "task":
                    raw_text = str(body.get("prompt") or "").strip()
                elif r["kind"] == "question":
                    raw_text = question_turn(body)
                elif r["kind"] == "steer":
                    raw_text = str(body.get("text") or "").strip()
                else:
                    raw_text = text_with_notes(body).strip()
                return raw_text or None

            def _is_trusted_requester_turn(r: dict) -> bool:
                body = r["body"] if isinstance(r["body"], dict) else {}
                if (
                    body.get("via_bridge")
                    or body.get("shared_from")
                    or body.get("untrusted")
                    or body.get("by_agent")
                ):
                    return False
                if r["author"] != task["requested_by"]:
                    return False
                if r["kind"] in ("task", "steer"):
                    return True
                return r["kind"] == "chat" and space["kind"] == "personal"

            chosen: list[tuple[dict, str]] = []
            requester_chars = 0
            other_chars = 0
            truncated = False
            for r in rows:
                raw_text = _extract_turn(r)
                if not raw_text:
                    continue
                if len(chosen) >= cap:
                    truncated = True
                    break
                clipped = raw_text[:max_turn_chars] + ("…" if len(raw_text) > max_turn_chars else "")
                if _is_trusted_requester_turn(r):
                    if requester_chars + len(clipped) > max_requester_chars and any(
                        _is_trusted_requester_turn(x) for x, _ in chosen
                    ):
                        truncated = True
                        continue
                    requester_chars += len(clipped)
                else:
                    if other_chars + len(clipped) > max_other_chars and chosen:
                        truncated = True
                        continue
                    other_chars += len(clipped)
                chosen.append((r, clipped))

            _keep_thread_root(
                conn, task, space, epoch_clause, epoch_params, thread_root, chosen, _extract_turn
            )

            return _history_answer(
                conn, task, space, div_labels, earlier_hidden, chosen, truncated, _is_trusted_requester_turn
            )
