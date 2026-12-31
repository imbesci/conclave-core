from __future__ import annotations

import pytest

from tests.conftest import CoreFactory, ok
from tests.monitors.checks.helpers import WATCHER_TOOLS, _job


@pytest.fixture(scope="module")
def w(apps):
    f = CoreFactory(apps)
    with f.tx() as conn:
        conn.execute("delete from grid")
        conn.execute("delete from agent_launch where status = 'queued'")
    group = f.group("mg", "Desk")
    people = {
        n: f.principal(n, n.title(), groups=[group] if n != "cy" else []) for n in ("ada", "bo", "cy", "dee")
    }
    for role, tools in (
        ("watcher", WATCHER_TOOLS),
        (
            "lead",
            [*WATCHER_TOOLS, "monitors.*", "scenarios.*", "grids.*", "artifacts.*", "actions.email_send"],
        ),
    ):
        ok(f.s.post("/v1/agent-definitions", json={"role": role, "version": 900, "tools": tools}))
    return {
        **people,
        "group": group,
        "label": f.label(all_of=[group]),
        "plain": f.label(),
        "s": f.s,
        "tag": f.tag,
        "f": f,
    }


@pytest.fixture()
def tx(apps):
    from session_svc.app import db

    return db.tx


@pytest.fixture(autouse=True)
def _quiet_queue(request, apps):
    """Each test starts with no queued runs and with the event cursor at the present."""
    if "w" not in request.fixturenames:
        return
    from session_svc.app import db

    with db.tx() as conn:
        conn.execute("update agent_launch set status = 'cancelled' where status = 'queued'")
        conn.execute("update task set status = 'cancelled' where status = 'running'")
        conn.execute("update monitor set state = 'paused'")
    _job("launch-outcomes")
    _job("monitor-events")
