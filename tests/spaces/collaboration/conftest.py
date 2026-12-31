from __future__ import annotations

import pytest

from tests.conftest import CoreFactory, ok


@pytest.fixture(scope="module")
def collab_world(apps):
    f = CoreFactory(apps)
    s = f.s
    for gid in ("col-credit", "col-eq", "col-falcon"):
        f.group(gid, allow_release=gid != "col-falcon", raw=True)
    for pid, name, gs in (
        ("zoe_v", "Zoe Vance", ["col-credit", "col-falcon"]),
        ("sam_p", "Sam Patel", ["col-credit"]),
        ("uma_c", "Uma Chen", ["col-eq"]),
        ("rex_l", "Rex Lin", ["col-eq"]),
    ):
        f.principal(pid, name, groups=gs, barrier="public", raw=True)

    ok(
        s.post(
            "/v1/divisions",
            json={"division_id": "colcredit", "display_name": "Col Credit", "group_ids": ["col-credit"]},
        )
    )
    f.role("rex_l", "platform_admin")
    f.role("zoe_v", "division_admin", "colcredit")
    for role, tools in (
        ("lead", ["store1.search", "store1.get", "docs.search", "sandbox.*", "actions.email_send"]),
        ("skill_lead", ["store1.*", "docs.*", "room_files.*", "skills.load"]),
        ("skill_reviewer", ["store1.get", "docs.read"]),
    ):
        ok(s.post("/v1/agent-definitions", json={"role": role, "version": 1, "tools": tools}))
    return f


@pytest.fixture(scope="module")
def credit_desk(collab_world) -> str:
    """The Credit division's room, which both of its people are in."""
    s = collab_world.s
    ok(
        s.post(
            "/v1/spaces",
            json={
                "space_id": "div-col-mem",
                "kind": "division",
                "division_id": "colcredit",
                "name": "Credit Desk",
                "created_by": "zoe_v",
                "admission": [["col-credit"]],
            },
        )
    )
    ok(s.post("/v1/spaces/div-col-mem/members", json={"principal_id": "sam_p", "added_by": "sam_p"}))
    return "div-col-mem"
