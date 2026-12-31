from __future__ import annotations

import os

import pytest

from tests.conftest import CoreFactory, ok


@pytest.fixture
def db_url(apps) -> str:
    return os.environ["CONCLAVE_APP_DB_URL"]


@pytest.fixture(scope="module")
def mem_world(apps):
    f = CoreFactory(apps, prefix="amem")
    s = f.s
    for gid in ("mem-credit", "mem-equity", "mem-dealx"):
        f.group(gid, allow_release=(gid != "mem-dealx"), raw=True)
    f.label(["mem-dealx"])
    f.label(["mem-credit"])

    f.principal("alice_m", "Alice Memory", groups=["mem-credit", "mem-dealx"], barrier="public", raw=True)
    f.principal("bob_m", "Bob Memory", groups=["mem-credit"], barrier="public", raw=True)
    f.principal("cara_m", "Cara Memory", groups=["mem-equity"], barrier="public", raw=True)
    f.principal("admin_m", "Admin Memory", groups=["mem-credit"], barrier="public", raw=True)

    ok(
        s.post(
            "/v1/divisions",
            json={"division_id": "div_mcredit", "display_name": "Memory Credit", "group_ids": ["mem-credit"]},
        )
    )
    ok(
        s.post(
            "/v1/divisions",
            json={"division_id": "div_mequity", "display_name": "Memory Equity", "group_ids": ["mem-equity"]},
        )
    )
    f.role("admin_m", "division_admin", "div_mcredit")
    f.role("admin_m", "platform_admin", "*")

    ok(
        s.post(
            "/v1/agent-definitions",
            json={
                "role": "mem_lead",
                "version": 1,
                "tools": [
                    "store1.*",
                    "docs.*",
                    "room_files.*",
                    "memory.*",
                ],
            },
        )
    )
    return f
