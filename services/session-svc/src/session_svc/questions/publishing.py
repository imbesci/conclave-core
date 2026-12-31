from __future__ import annotations

import json
from datetime import UTC, datetime
from typing import Any

from fastapi import HTTPException

from session_svc.access.viewer_access.threads import live_thread_visibility
from session_svc.features.evaluation import is_feature_enabled
from session_svc.live.hub.live_hub import hub
from session_svc.notifications.notify import user_channel
from session_svc.questions.answers import recommended_answer
from session_svc.questions.schemas import FEATURE, OFF
from session_svc.questions.wording import answer_words


def questions_allowed(conn, task: dict) -> bool:
    """Whether this run may ask at all: started by a person in the conversation, itself and not a subagent of it, with
    the feature on for them."""
    if (
        not task["can_ask"]
        or task["purpose"] != "chat"
        or task["parent_task_id"] is not None
        or task["agent_role"] != "lead"
    ):
        return False
    person = conn.execute(
        "select is_service from principal where principal_id = %s", (task["requested_by"],)
    ).fetchone()
    return bool(
        person
        and not person["is_service"]
        and is_feature_enabled(conn, FEATURE, task["requested_by"], space_id=task["space_id"])
    )


def _name(conn, principal_id: str | None) -> str:
    row = conn.execute(
        "select display_name from principal where principal_id = %s", (principal_id,)
    ).fetchone()
    return row["display_name"] if row else "Someone"


def _publish(conn, q: dict) -> None:
    """The card, for those who may read it; for everyone else in the conversation only that something changed, so that
    the room shows as waiting or no longer waiting."""
    hub.publish_space_event(
        q["space_id"],
        "message",
        epoch=q["epoch"],
        task_id=q["task_id"],
        thread_root_id=q["thread_root_id"],
        vis_epoch=q["epoch"],
        vis_labels=q["label_ids"],
        conn=conn,
    )
    _, root_labels = live_thread_visibility(conn, q["space_id"], q["thread_root_id"])
    hub.publish_space_event(
        q["space_id"],
        "question",
        epoch=q["epoch"],
        thread_root_id=q["thread_root_id"],
        vis_epoch=q["epoch"],
        vis_labels=root_labels,
        conn=conn,
    )


def _settle(
    conn, q: dict, status: str, via: str, *, answer: dict | None = None, answered_by: str | None = None
) -> dict:
    """Close a pending question whose row is locked. Triggers bring the card and the notification up to date and put the
    run on the list of those to wake (migration 0043)."""
    row = conn.execute(
        """update agent_question set status = %s, via = %s, answer = %s, answer_text = %s, answered_by = %s, settled_at = now()
           where question_id = %s and status = 'pending' returning *""",
        (
            status,
            via,
            json.dumps(answer) if answer else None,
            answer_words(q["spec"], answer) if answer else "",
            answered_by,
            q["question_id"],
        ),
    ).fetchone()
    _publish(conn, row)
    asker = conn.execute("select requested_by from task where task_id = %s", (q["task_id"],)).fetchone()[
        "requested_by"
    ]
    hub.publish_space_event(user_channel(asker), "notification", conn=conn)
    return row


def _locked(conn, question_id: str) -> tuple[dict, dict]:
    """The run and then the question, locked in the order of every path that ends a run."""
    at = conn.execute("select task_id from agent_question where question_id = %s", (question_id,)).fetchone()
    if not at:
        raise HTTPException(404, "unknown question")
    task = conn.execute("select * from task where task_id = %s for share", (at["task_id"],)).fetchone()
    q = conn.execute(
        "select * from agent_question where question_id = %s for update", (question_id,)
    ).fetchone()
    return task, q


def _close_if_over(conn, task: dict, q: dict) -> dict:
    """Settle a question whose time is up or that may no longer be asked. Decided here, whoever happens to look first."""
    if q["status"] != "pending":
        return q
    if q["expires_at"] <= datetime.now(UTC):
        return _settle(conn, q, "expired", "deadline", answer=recommended_answer(q["spec"]))
    if not questions_allowed(conn, task):
        return _settle(conn, q, "withdrawn", "feature_off")
    return q


def _settled_words(conn, q: dict) -> str:
    """What became of a question, for someone whose own answer came too late."""
    if q["status"] == "answered":
        who = _name(conn, q["answered_by"])
        return f"{who} answered this already" + (
            ", in a message to the agent." if q["via"] == "message" else "."
        )
    return {
        "expired": "Nobody answered in time, so the agent went on or stopped.",
        "withdrawn": OFF,
        "cancelled": "The run has ended, so this question is closed.",
    }[q["status"]]


def _left_to_agent(answer: dict) -> bool:
    return bool(answer.get("you_decide")) or any(
        a.get("you_decide") for a in (answer.get("answers") or {}).values()
    )


def outcome(conn, q: dict) -> dict[str, Any]:
    """What the agent hears. What people wrote is under ``answer``, apart from the instructions in ``note``."""
    out: dict[str, Any] = {
        "question_id": q["question_id"],
        "status": q["status"],
        "expires_at": q["expires_at"],
    }
    if q["status"] == "pending":
        return out
    asked = q["spec"]["question"]
    out["question"] = asked
    out["go_on"] = True
    no_approval = "This is an answer to your question and not an approval: an action that needs approval still needs it."
    if q["status"] == "answered":
        out["answered_by"] = _name(conn, q["answered_by"])
        out["answer"] = q["answer_text"]
        if q["via"] == "message":
            out["note"] = (
                f"They wrote to you in place of using the card. Follow what they wrote. {no_approval}"
            )
        elif _left_to_agent(q["answer"]):
            out["note"] = (
                "Where the answer is “You decide”, choose what suits the request best and say in your result what you chose. "
                + no_approval
            )
        else:
            out["note"] = f"Go on with this answer and don't ask about it again. {no_approval}"
    elif q["status"] == "expired" and q["answer"]:
        out["answer"] = q["answer_text"]
        out["note"] = (
            "Nobody answered within 3 days. Go on with your recommended answer, given here, and say in your result that "
            f"nobody answered and what you assumed. {no_approval}"
        )
    elif q["status"] == "expired":
        out["go_on"] = False
        out["note"] = f"Nobody answered this question within 3 days: “{asked}”"
    elif q["status"] == "withdrawn":
        out["note"] = (
            "Questions were turned off before anyone answered. Make the assumption that suits the request best and list it "
            "in your result. Don't ask again."
        )
    else:
        out["go_on"] = False
        out["note"] = "The run was ended while the question was open."
    return out
