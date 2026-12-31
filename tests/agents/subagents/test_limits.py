from __future__ import annotations

import httpx
import jwt
import pytest

from tests.agents.subagents.helpers import child, lead, mint, status
from tests.conftest import ok


def test_a_subagent_cannot_delegate_further(cf, world):
    kid = child(cf, world, lead(cf, world))
    body = {"agent_role": world["role"], "parent_task_id": kid}
    r = cf.s.post("/v1/tasks", json=body)
    assert (r.status_code, r.json()["detail"]) == (400, "nested delegation beyond depth 1 is not permitted")
    ok(cf.s.post(f"/v1/tasks/{kid}/status", json={"status": "done"}))
    assert cf.s.post("/v1/tasks", json=body).status_code == 400
    assert cf.s.post("/v1/tasks", json={**body, "parent_task_id": "t_none"}).status_code == 404


def test_allowed_tools_only_ever_narrow_a_subagent(cf, world):
    root = lead(cf, world)

    def tools(allowed):
        return set(
            cf.sql(
                "select scope from task where task_id = %s", child(cf, world, root, allowed_tools=allowed)
            )[0]["scope"]
        )

    assert tools(["store1.search"]) == {"store1.search"}
    assert tools(["sandbox.python", "crm.search"]) == {"sandbox.python"}, "nothing the lead doesn't have"
    assert tools(["sandbox.python", "sandbox.reset", "sandbox.release"]) == {"sandbox.python"}
    assert tools([]) == set(), "an empty list means no tools"
    assert tools(None) == {"store1.search", "docs.read", "sandbox.*"}


def test_a_subagent_may_never_reset_or_release_a_sandbox(cf, world):
    from session_svc.config.tool_policy import check_tool_policy_allowed

    root = lead(cf, world)
    kid = child(cf, world, root)
    assert "sandbox.*" in cf.sql("select scope from task where task_id = %s", kid)[0]["scope"]
    ok(mint(cf, kid, "sandbox.python"))
    with cf.tx() as conn:
        rows = {
            t: conn.execute("select * from task where task_id = %s", (t,)).fetchone() for t in (root, kid)
        }
        for tool in ("sandbox.reset", "sandbox.release"):
            refused = mint(cf, kid, tool)
            assert refused.status_code == 403 and "not available to a delegated task" in refused.text
            ok(mint(cf, root, tool))
            assert "not available to a delegated task" in check_tool_policy_allowed(
                conn, rows[kid], None, tool
            )
            assert check_tool_policy_allowed(conn, rows[root], None, tool) is None
        assert check_tool_policy_allowed(conn, rows[kid], None, "sandbox.python") is None


def test_a_subagent_gets_nothing_once_its_run_is_over(cf, world):
    from session_svc.config.tool_policy import check_tool_policy_allowed

    root = lead(cf, world)
    kid = child(cf, world, root)
    ok(mint(cf, kid, "store1.search"))
    cf.sql("update task set status = 'done' where task_id = %s", root)
    refused = mint(cf, kid, "store1.search")
    assert refused.status_code == 403 and "root task is done" in refused.text
    with cf.tx() as conn:
        row = conn.execute("select * from task where task_id = %s", (kid,)).fetchone()
        assert "is done" in check_tool_policy_allowed(conn, row, None, "store1.search")
    cf.sql("update task set root_task_id = 't_gone' where task_id = %s", kid)
    refused = mint(cf, kid, "store1.search")
    assert refused.status_code == 403 and "root task is missing" in refused.text


@pytest.mark.parametrize("ended", ["done", "missing"])
async def test_a_token_minted_before_the_run_ended_is_refused_after(cf, world, monkeypatch, ended):
    from conclave_contracts import TaskTokenClaims
    from conclave_mcp_kit import CoreClient, guard

    root = lead(cf, world)
    kid = child(cf, world, root)
    core = CoreClient("sandbox", session_url="http://core", transport=httpx.ASGITransport(app=cf.s.app))

    async def check(token):
        claims = TaskTokenClaims(**jwt.decode(token, options={"verify_signature": False}))
        monkeypatch.setattr(guard, "current_claims", lambda: claims)
        return await guard.Guard("sandbox", core).check("python")

    of_kid, of_root = (ok(mint(cf, t, "sandbox.python"))["token"] for t in (kid, root))
    assert (await check(of_kid)).claims.task_id == kid and (await check(of_root)).claims.task_id == root

    if ended == "done":
        cf.sql("update task set status = 'done' where task_id = %s", root)
    else:
        cf.sql("update task set root_task_id = 't_gone' where task_id = %s", kid)
    assert status(cf, kid)["status"] == "running"
    with pytest.raises(PermissionError, match="the task must stop"):
        await check(of_kid)
