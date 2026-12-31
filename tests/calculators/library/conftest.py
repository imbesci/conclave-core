from __future__ import annotations

import pytest

from tests.calculators.library.helpers import P
from tests.conftest import CoreFactory, ok


@pytest.fixture(scope="module")
def env(apps, db_sql):
    f = CoreFactory(apps)
    s = f.s
    for g in ("credit", "wealth", "quant"):
        f.group(P + g, g.title(), raw=True)
        f.label([P + g])
    for who, groups in (
        ("ana", ["credit", "quant"]),
        ("boris", ["credit"]),
        ("cara", ["wealth"]),
        ("divadmin", ["credit"]),
        ("plat", ["credit"]),
        ("comp", ["credit"]),
    ):
        f.principal(P + who, f"CL {who.title()}", groups=[P + g for g in groups], raw=True)
    ok(
        s.post(
            "/v1/divisions",
            json={
                "actor": "system",
                "division_id": P + "credit",
                "display_name": "Credit",
                "group_ids": [P + "credit"],
                "max_concurrent_tasks_per_room": 20,
            },
        )
    )
    ok(
        s.post(
            "/v1/divisions",
            json={
                "actor": "system",
                "division_id": P + "wealth",
                "display_name": "Wealth",
                "group_ids": [P + "wealth"],
            },
        )
    )
    for who, role, scope in (
        ("divadmin", "division_admin", P + "credit"),
        ("plat", "platform_admin", "*"),
        ("comp", "compliance_admin", "*"),
    ):
        f.role(P + who, role, scope)
    ok(
        s.post(
            "/v1/agent-definitions",
            json={
                "role": "cl_lead",
                "version": 1,
                "tools": [
                    "room_files.search",
                    "room_files.read",
                    "scenarios.list",
                    "scenarios.run",
                    "scenarios.create",
                    "scenarios.read",
                    "scenarios.update",
                ],
                "model": "m",
                "description": "d",
            },
        )
    )

    yield {
        "s": s,
        "f": f,
        "sql": db_sql,
        "ana_personal": f.space(P + "ana", name="Ana Personal", kind="personal"),
        "credit_space": f.space(
            P + "ana",
            [P + "boris"],
            name="Credit Desk",
            kind="division",
            division_id=P + "credit",
            admission=[[P + "credit"]],
        ),
        "priv_credit": f.space(P + "ana", [P + "boris"], name="Credit Deal Private"),
        "priv_mixed": f.space(P + "ana", [P + "cara"], name="Cross-Div Private"),
    }
    db_sql("delete from feature_change_request")
    db_sql("delete from feature_flag_rule")
    db_sql(
        "update feature_flag set default_enabled = true, kill_switched = false, kill_reason = '', killed_by = null, killed_at = null"
    )
