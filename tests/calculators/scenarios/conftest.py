from __future__ import annotations

import pytest

from tests.conftest import CoreFactory, ok


@pytest.fixture(scope="module")
def world(apps):
    f = CoreFactory(apps)
    g_credit, g_secret = f.group("cred"), f.group("sec")
    people = {
        n: f.principal(
            n,
            n.title(),
            groups=[g_credit] if n == "ben" else [g_credit, g_secret],
            is_compliance=n == "admin",
        )
        for n in ("ana", "ben", "cy", "late", "admin")
    }
    f.role(people["admin"], "compliance_admin")
    ok(
        f.s.post(
            "/v1/agent-definitions",
            json={
                "role": "lead",
                "version": 10,
                "tools": [
                    "store1.*",
                    "docs.*",
                    "room_files.*",
                    "artifacts.*",
                    "scenarios.create",
                    "scenarios.read",
                    "scenarios.update",
                ],
                "description": "lead with scenarios",
            },
        )
    )
    return {
        **people,
        "room": f.space(people["ana"], [people["ben"]], name="Credit Deal Room"),
        "solo": f.space(people["ana"], name="Ana Solo Deal"),
        "g_credit": g_credit,
        "g_secret": g_secret,
        "lbl_credit": f.label([g_credit]),
        "lbl_secret": f.label([g_secret]),
    }
