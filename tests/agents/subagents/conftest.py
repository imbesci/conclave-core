from __future__ import annotations

import pytest

from tests.conftest import ok


@pytest.fixture()
def world(cf):
    credit, deal = cf.group("credit"), cf.group("deal")
    ann = cf.principal("ann", groups=[credit, deal])
    bob = cf.principal("bob", groups=[credit])
    role = cf.uid("lead")
    ok(
        cf.s.post(
            "/v1/agent-definitions",
            json={
                "role": role,
                "version": 1,
                "tools": ["store1.search", "docs.read", "sandbox.*", "actions.email_send"],
            },
        )
    )
    room = cf.space(ann, [bob])
    return {
        "ann": ann,
        "bob": bob,
        "role": role,
        "room": room,
        "credit": cf.label([credit]),
        "deal": cf.label([deal]),
    }
