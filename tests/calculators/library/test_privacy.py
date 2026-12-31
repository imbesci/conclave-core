from __future__ import annotations

import math

from tests.calculators.library.helpers import P, _create_calc, _golden, _new_task, _task_slugs
from tests.conftest import ok


def test_personal_by_default_with_no_administrator_view_and_a_room_toggle(env):
    s = env["s"]

    calc = ok(
        _create_calc(
            s,
            "ana",
            "fund-iv-waterfall",
            when_to_use="Use whenever computing Fund IV net LP returns or carry drag.",
            category="Funds",
            tags=["funds", "carry"],
            test_cases=_golden(12.4, "Base 15% gross"),
        ),
        201,
    )
    cid = calc["calc_id"]
    assert (calc["scope"], calc["owner_id"], calc["agent_discoverable"]) == ("personal", P + "ana", False)
    assert calc["test_results"]["all_passed"] is True and calc["test_results"]["passed"] == 1

    for intruder in (P + "boris", P + "plat", P + "comp", P + "divadmin"):
        assert s.get(f"/v1/calculators/{cid}", params={"viewer": intruder}).status_code == 404
        assert (
            s.patch(f"/v1/calculators/{cid}", json={"actor": intruder, "title": "Hacked"}).status_code == 404
        )
        assert s.delete(f"/v1/calculators/{cid}", params={"actor": intruder}).status_code == 404
        assert all(
            c["calc_id"] != cid
            for c in s.get("/v1/calculators", params={"viewer": intruder}).json()["calculators"]
        )

    t_personal = _new_task(env, env["ana_personal"], P + "ana")
    assert "fund-iv-waterfall" not in _task_slugs(s, t_personal)
    assert (
        s.post(f"/v1/tasks/{t_personal}/scenarios/run", json={"slug": "fund-iv-waterfall"}).status_code == 404
    )

    assert (
        ok(s.patch(f"/v1/calculators/{cid}", json={"actor": P + "ana", "agent_discoverable": True}), 200)[
            "agent_discoverable"
        ]
        is True
    )
    assert any(
        c.get("slug") == "fund-iv-waterfall" and c["scope"] == "personal"
        for c in s.get(f"/v1/tasks/{t_personal}/calculators").json()
    )

    rj = ok(
        s.post(
            f"/v1/tasks/{t_personal}/scenarios/run",
            json={"slug": "fund-iv-waterfall", "inputs": {"gross_return": 20.0}, "include_working": True},
        ),
        200,
    )
    net_res = next(x for x in rj["results"] if x["name"] == "net_return")
    assert (
        math.isclose(net_res["value"], 0.164, rel_tol=1e-6)
        and net_res["text"] == "16.40%"
        and len(rj["working"]) == 3
    )

    brows = ok(
        s.post(
            f"/v1/tasks/{t_personal}/scenarios/run",
            json={
                "slug": "fund-iv-waterfall",
                "batch": [
                    {"label": "Downside", "inputs": {"gross_return": 6.0}},
                    {"label": "Upside", "inputs": {"gross_return": 25.0}},
                ],
            },
        ),
        200,
    )["batch_results"]
    assert [r["label"] for r in brows] == ["Downside", "Upside"]

    for shared_space in (env["credit_space"], env["priv_credit"]):
        t_shared = _new_task(env, shared_space, P + "ana")
        assert "fund-iv-waterfall" not in _task_slugs(s, t_shared)
        assert (
            s.post(f"/v1/tasks/{t_shared}/scenarios/run", json={"slug": "fund-iv-waterfall"}).status_code
            == 404
        )
