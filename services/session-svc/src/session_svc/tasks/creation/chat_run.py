from __future__ import annotations

from typing import Any

from conclave_service import new_id

from session_svc.tasks.creation.creating import create_task_in_tx
from session_svc.tasks.creation.new_task import NewTask
from session_svc.tasks.creation.task_message import post_task_message_in_tx


def start_chat_run(
    conn,
    space_id: str,
    person: str,
    prompt: str,
    about: dict[str, Any],
    *,
    label_ids: list[int] | None = None,
) -> dict:
    """Start the lead on ``prompt`` as if ``person`` had asked it in the room, for a request that didn't come from the web app."""
    new = NewTask(agent_role="lead", space_id=space_id, requested_by=person, prompt=prompt)
    task = create_task_in_tx(conn, new)
    message_id = post_task_message_in_tx(
        conn,
        space_id=space_id,
        epoch=task["epoch"],
        author=person,
        task_id=task["task_id"],
        label_ids=label_ids,
        body={"prompt": prompt, "role": "lead", **about},
        seed_read_log=not bool(about.get("by_agent")),
    )
    conn.execute(
        """insert into agent_launch (launch_id, space_id, requested_by, role, prompt, purpose, purpose_ref, spec, group_key,
                                     status, task_id, attempts, claimed_at)
           values (%s, %s, %s, 'lead', %s, 'chat', %s, '{}', %s, 'claimed', %s, 99, now() - interval '1 day')""",
        (new_id("lnc"), space_id, person, prompt, message_id, f"chat:{space_id}", task["task_id"]),
    )
    return task
