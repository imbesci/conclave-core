"""Subagents: what ends with them, what doesn't, what they may do, and what the audit trail keeps of their sandboxes."""

from __future__ import annotations

import asyncio
import json
import uuid

from tests.conftest import ok


def lead(cf, w, room=None, who=None):
    return cf.task(room or w["room"], who or w["ann"], role=w["role"])["task_id"]


def child(cf, w, parent, **extra):
    return ok(cf.s.post("/v1/tasks", json={"agent_role": w["role"], "parent_task_id": parent, **extra}))[
        "task_id"
    ]


def status(cf, task):
    return cf.sql("select status, ended_at from task where task_id = %s", task)[0]


def ask(cf, task):
    """An approval this task is waiting for."""
    return ok(
        cf.s.post(
            "/v1/approvals",
            json={
                "task_id": task,
                "tool": "actions.email_send",
                "args_digest": f"sha256:{uuid.uuid4().hex}",
                "summary": {"action": "Send email", "to": ["x@example.com"], "subject": "s"},
            },
        )
    )["approval_id"]


def background(cf, w, **extra):
    """A run that a feature started, which ends with a result."""
    from session_svc.app import db
    from session_svc.tasks.creation.creating import create_task_in_tx
    from session_svc.tasks.creation.new_task import NewTask

    with db.tx() as conn:
        return create_task_in_tx(
            conn,
            NewTask(
                agent_role=w["role"],
                space_id=w["room"],
                requested_by=w["ann"],
                purpose="subagent_test",
                purpose_ref="1",
                **extra,
            ),
        )["task_id"]


def approval(cf, approval_id):
    return cf.sql("select status from approval where approval_id = %s", approval_id)[0]["status"]


def stream(cf, task, text, seq=1, kind="token", **extra):
    return ok(cf.s.post(f"/v1/tasks/{task}/stream", json={"kind": kind, "seq": seq, "text": text, **extra}))


def step(cf, task, step_id, status="running", **extra):
    """One step of an agent, as the harness reports it."""
    body = {
        "kind": "activity",
        "step_id": step_id,
        "tool": "docs.read",
        "label": f"Step {step_id}",
        "status": status,
        **extra,
    }
    return ok(cf.s.post(f"/v1/tasks/{task}/stream", json=body))


def draft(room, task):
    from session_svc.live.hub.live_hub import hub

    return hub._drafts.get(room, {}).get(task)


def mint(cf, task, tool):
    return cf.b.post("/v1/task-tokens", json={"task_id": task, "tool": tool})


def heard(room, viewers, act, until):
    """What each of ``viewers`` gets on their open page while ``act`` runs, up to a frame that has ``until`` in it."""
    from session_svc.app import db
    from session_svc.live.realtime_router import build_realtime_router

    routes = build_realtime_router(db).routes
    live = next(r.endpoint for r in routes if getattr(r, "path", "") == "/v1/spaces/{space_id}/live-stream")

    async def drain(pages):
        got = []
        async for chunk in pages:
            text = chunk.decode() if isinstance(chunk, bytes) else str(chunk)
            got += [json.loads(line[6:]) for line in text.splitlines() if line.startswith("data: ")]
            if until in text:
                return got

    async def run():
        pages = [(await live(room, viewer=v)).body_iterator for v in viewers]
        tasks = [asyncio.create_task(drain(p)) for p in pages]
        await asyncio.to_thread(act)
        try:
            return await asyncio.wait_for(asyncio.gather(*tasks), timeout=10)
        finally:
            for p in pages:
                await p.aclose()

    return asyncio.run(run())


def deliver(cf, task, **extra):
    return cf.s.post(f"/v1/tasks/{task}/deliver", json={"body": {"text": "Answer."}, **extra})
