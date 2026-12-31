from __future__ import annotations

import uuid

import pytest

from tests.conftest import ok
from tests.platform_tools.making.helpers import POST, Maker


@pytest.fixture(scope="module")
def m(apps):
    desk = Maker(apps)
    yield desk
    desk.f.sql(
        "update agent_launch set status = 'cancelled' where space_id in (select space_id from space where created_by = %s)",
        desk.id("ivy"),
    )


@pytest.fixture
def senior_room(m):
    """A division room with a rule that Kim's role approves every post there."""
    tag = uuid.uuid4().hex[:6]
    div, role, name = f"div{tag}", f"r{tag}", f"Head {tag}"
    ok(
        m.s.post(
            "/v1/divisions",
            json={"actor": "system", "division_id": div, "display_name": div, "group_ids": [m.group]},
        )
    )
    m.f.sql("insert into access_role (role_id, name) values (%s, %s)", role, name)
    m.f.sql(
        "insert into principal_role (principal_id, role, scope_id, granted_by) values (%s, %s, %s, 'system')",
        m.id("kim"),
        role,
        div,
    )
    room = m.f.space(
        m.id("ivy"),
        [m.id("kim")],
        name=f"Desk {tag}",
        kind="division",
        admission=[[m.group]],
        division_id=div,
    )
    rule = ok(
        m.s.post(
            "/v1/approval-policies",
            json={
                "actor": "system",
                "name": f"Posts {tag}",
                "owner_tier": "division",
                "division_id": div,
                "tool_pattern": POST,
                "stages": [{"role": "access_role", "role_id": role}],
            },
        )
    )["policy_id"]
    yield room, role, name, rule
    m.f.sql("delete from approval_policy where policy_id = %s", rule)
