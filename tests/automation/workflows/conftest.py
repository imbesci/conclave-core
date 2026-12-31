from __future__ import annotations

import pytest

from tests.conftest import ok


@pytest.fixture()
def wf_env(cf):
    s = cf.s
    cf.group("grp_wf_ib", "IB Workflow Group", raw=True)
    cf.group("grp_wf_secret", "Restricted Secret Group", raw=True)

    ok(
        s.post(
            "/v1/agent-definitions",
            json={
                "role": "lead",
                "version": 0,
                "tools": [
                    "store1.*",
                    "docs.*",
                    "crm.*",
                    "actions.*",
                    "sandbox.*",
                    "artifacts.*",
                    "memory.*",
                    "history.*",
                    "room_files.*",
                    "skills.*",
                ],
                "description": "Lead agent",
            },
        )
    )

    for pid, name in (
        ("wf_admin", "Workflow Admin"),
        ("wf_alice", "Alice Banker"),
        ("wf_bob", "Bob Analyst"),
    ):
        cf.principal(pid, name, groups=["grp_wf_ib"], raw=True)
    ok(
        s.post(
            "/v1/principals",
            json={
                "principal_id": "wf_readonly",
                "display_name": "ReadOnly User",
                "groups": ["grp_wf_ib"],
                "can_act": False,
            },
        )
    )
    cf.role("wf_admin", "platform_admin")
    ok(
        s.post(
            "/v1/divisions",
            json={
                "actor": "wf_admin",
                "division_id": "div_wf",
                "display_name": "IB Workflow Division",
                "group_ids": ["grp_wf_ib"],
            },
        )
    )
    cf.role("wf_admin", "division_admin", "div_wf")

    div_space_id = ok(
        s.post(
            "/v1/divisions/div_wf/spaces",
            json={"actor": "wf_admin", "name": "IB Desk Room", "admission": [["grp_wf_ib"]]},
        ),
        200,
    )["space_id"]
    for member in ("wf_admin", "wf_alice", "wf_bob", "wf_readonly"):
        s.post(f"/v1/spaces/{div_space_id}/members", json={"principal_id": member, "added_by": "wf_admin"})
    priv_space = cf.space("wf_alice", ["wf_bob"], name="Deal Alpha Private")
    from session_svc.automation.event_bus.dispatching import _pass_over_events

    with cf.tx() as conn:
        _pass_over_events(conn)

    yield {"s": s, "p": cf.p, "b": cf.b, "cf": cf, "div_space_id": div_space_id, "priv_space_id": priv_space}

    with cf.tx() as conn:
        conn.execute(
            "update agent_launch set status = 'cancelled' where purpose = 'workflow' and status in ('queued', 'claimed', 'started')"
        )
        conn.execute("update workflow_trigger set enabled = false")
        conn.execute(
            """update workflow_trigger set batch_event_ids = '{}', batch_max_chain_depth = 0, batch_untrusted = false,
                      batch_attempts = 0, batch_due_at = null, batch_updated_at = null where batch_due_at is not null"""
        )
