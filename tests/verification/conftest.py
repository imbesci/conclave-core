from __future__ import annotations

import pytest

from tests.conftest import CoreFactory, ok
from tests.verification.helpers import Verify


@pytest.fixture(scope="module")
def world(apps):
    f = CoreFactory(apps)
    g = f.group("g", "Desk")
    f.group("x", "Extra")
    p = {
        n: f.principal(n, n.title(), groups=[g] if n != "bo" else [])
        for n in ("ada", "bo", "cy", "dee", "eve", "pat", "lex")
    }
    f.role(p["pat"], "platform_admin")
    f.role(p["lex"], "compliance_admin")
    for role, tools in (("lead", ["docs.read", "actions.email_send"]), ("checker", ["docs.read"])):
        ok(f.s.post("/v1/agent-definitions", json={"role": role, "version": 90, "tools": tools}))
    return {**p, "tag": f.tag, "label": f.label(all_of=[g]), "free": f.label(), "f": f}


@pytest.fixture()
def v(apps, world):
    return Verify(apps, world)
