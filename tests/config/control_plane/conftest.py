from __future__ import annotations

import pytest

from tests.config.control_plane.helpers import BASE_CREDIT_TOOLS
from tests.conftest import CoreFactory, ok


@pytest.fixture(scope="module")
def cfg_world(apps):
    f = CoreFactory(apps)
    for gid, name, rel in [
        ("cfg-res", "Research", True),
        ("cfg-cr", "Credit", True),
        ("cfg-eq", "Equities", True),
        ("cfg-deal", "Deal Secret", False),
    ]:
        f.group(gid, name, allow_release=rel, raw=True)

    for pid, name, is_comp, gs in [
        ("cfg_plat", "Frank Platform", False, ["cfg-res"]),
        ("cfg_div", "Grace CreditLead", False, ["cfg-res", "cfg-cr"]),
        ("cfg_comp", "Hannah Compliance", True, ["cfg-res"]),
        ("cfg_user", "Ivan Analyst", False, ["cfg-res", "cfg-cr"]),
    ]:
        f.principal(pid, name, barrier="public", is_compliance=is_comp, groups=gs, raw=True)

    for did, name, gids, tools in [
        ("div_credit", "Credit Division", ["cfg-res", "cfg-cr"], BASE_CREDIT_TOOLS),
        ("div_equities", "Equities Division", ["cfg-res", "cfg-eq"], ["store1.*", "docs.*"]),
    ]:
        ok(
            f.s.post(
                "/v1/divisions",
                json={
                    "division_id": did,
                    "display_name": name,
                    "group_ids": gids,
                    "enabled_tools": tools,
                    "max_concurrent_tasks_per_room": 2,
                },
            )
        )

    f.role("cfg_plat", "platform_admin")
    f.role("cfg_div", "division_admin", "div_credit")
    f.role("cfg_comp", "compliance_admin")
    ok(f.s.post("/v1/agent-definitions", json={"role": "cfg_lead", "version": 1, "tools": BASE_CREDIT_TOOLS}))
    return {"res": f.label(any_of=["cfg-res"]), "cr": f.label(all_of=["cfg-cr"]), "f": f}


@pytest.fixture(scope="module")
def credit_room(cfg_world) -> str:
    """The Credit division's room, with its analyst in it."""
    s = cfg_world["f"].s
    ok(
        s.post(
            "/v1/divisions/div_credit/spaces",
            json={
                "actor": "cfg_div",
                "name": "Credit General",
                "admission": [["cfg-cr"]],
                "space_id": "div_credit-gen",
            },
        )
    )
    ok(s.post("/v1/spaces/div_credit-gen/members", json={"principal_id": "cfg_user", "added_by": "cfg_user"}))
    return "div_credit-gen"
