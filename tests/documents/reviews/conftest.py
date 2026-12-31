from __future__ import annotations

import pytest

from tests.conftest import CoreFactory, ok


@pytest.fixture(scope="module")
def world(apps):
    f = CoreFactory(apps)
    g = f.group("g", "Review")
    p = {
        n: f.principal(n, f"{n.title()} {f.tag}", groups=[g] if n in ("ada", "bo") else [])
        for n in ("ada", "bo", "cy", "dee")
    }
    if not f.sql("select 1 from agent_definition where role = 'lead'"):
        tools = ["artifacts.read", "artifacts.create", "artifacts.revise", "actions.email_send", "docs.read"]
        ok(
            f.s.post(
                "/v1/agent-definitions",
                json={"role": "lead", "version": 1, "tools": tools, "description": "test"},
            )
        )
    return {**p, "tag": f.tag, "label": f.label(all_of=[g]), "f": f}
