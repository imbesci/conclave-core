from __future__ import annotations

import pytest

from tests.conftest import CoreFactory, ok


@pytest.fixture(scope="module")
def ext_world(apps):
    f = CoreFactory(apps)
    for gid in ("acg-credit", "acg-deals", "acg-equities"):
        f.group(gid, gid, raw=True)
    for pid, name, gs in [
        ("ps_ana", "PS Ana", ["acg-credit", "acg-deals"]),
        ("ps_ben", "PS Ben", ["acg-credit"]),
        ("ps_admin", "PS Admin", ["acg-credit"]),
    ]:
        f.principal(pid, name, barrier="public", groups=gs, raw=True)
    f.role("ps_admin", "platform_admin")
    ok(
        f.s.post(
            "/v1/agent-definitions",
            json={"role": "ps_lead", "version": 1, "tools": ["store1.*", "actions.*"]},
        )
    )
    return f
