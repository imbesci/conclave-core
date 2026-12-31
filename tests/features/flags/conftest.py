import os

import psycopg
import pytest
from psycopg.rows import dict_row

from tests.features.flags.helpers import P, _sql


@pytest.fixture(scope="module")
def core(apps):
    s = apps["session"]
    for g in ("credit", "wealth", "pilot"):
        s.post("/v1/groups", json={"group_id": P + g, "display_name": g.title()}).raise_for_status()
    for who, groups in (
        ("super", ["credit"]),
        ("plat", ["credit"]),
        ("comp", ["credit"]),
        ("owner", ["credit"]),
        ("ana", ["credit"]),
        ("ben", ["wealth"]),
        ("both", ["credit", "wealth"]),
    ):
        s.post(
            "/v1/principals",
            json={"principal_id": P + who, "display_name": who.title(), "groups": [P + g for g in groups]},
        ).raise_for_status()
    s.post(
        "/v1/divisions",
        json={
            "actor": "system",
            "division_id": P + "credit",
            "display_name": "Credit",
            "group_ids": [P + "credit"],
        },
    ).raise_for_status()
    s.post(
        "/v1/divisions",
        json={
            "actor": "system",
            "division_id": P + "wealth",
            "display_name": "Wealth",
            "group_ids": [P + "wealth"],
        },
    ).raise_for_status()
    for who, role in (("super", "super_admin"), ("plat", "platform_admin"), ("comp", "compliance_admin")):
        s.post("/v1/roles", json={"principal_id": P + who, "role": role, "scope_id": "*"}).raise_for_status()
    s.post(
        "/v1/agent-definitions",
        json={
            "role": "ff_lead",
            "version": 1,
            "tools": ["docs.search", "scenarios.create", "diagrams.create", "grids.read"],
            "model": "m",
            "description": "d",
        },
    ).raise_for_status()
    yield s
    _sql("delete from feature_change_request")
    _sql("delete from feature_flag_rule")
    _sql(
        """update feature_flag
           set default_enabled = true, kill_switched = false, kill_reason = '', killed_by = null, killed_at = null,
               private_room_policy = null,
               owners = '[{"kind":"role","id":"platform_admin"}]'::jsonb,
               approval_policy = '{"enable_stages":[{"kind":"owner","label":"Feature owner"}],"disable_requires_approval":false,"allow_owner_self_approve":true,"reminder_hours":24,"ttl_hours":168}'::jsonb"""
    )
    with psycopg.connect(os.environ["CONCLAVE_APP_DB_URL"], autocommit=True, row_factory=dict_row) as conn:
        from session_svc.config.platform_settings import append_platform_config, latest_platform_config

        if latest_platform_config(conn)["feature_private_room_policy"] != "acting_user":
            append_platform_config(
                conn, {"feature_private_room_policy": "acting_user"}, changed_by="system", reason="test reset"
            )
    _sql("delete from principal_role where principal_id = %s", P + "super")
