from __future__ import annotations

import uuid

import pytest

from tests.conftest import ok


@pytest.fixture()
def mp(cf):
    """Fresh isolated principals, groups, and deal barriers for multiplayer controls tests."""
    s, p, b = cf.s, cf.p, cf.b
    tag = uuid.uuid4().hex[:6]

    g_team = f"mp_team_{tag}"
    g_titan = f"mp_titan_{tag}"
    g_apex = f"mp_apex_{tag}"
    g_excl = f"mp_excl_{tag}"
    g_folder_a = f"mp_fld_a_{tag}"
    g_folder_b = f"mp_fld_b_{tag}"

    ok(s.post("/v1/groups", json={"group_id": g_team, "display_name": "Deal Team", "allow_release": True}))
    titan_code = f"TITAN_{tag}"
    apex_code = f"APEX_{tag}"
    ok(
        s.post(
            "/v1/groups",
            json={
                "group_id": g_titan,
                "display_name": "Project Titan",
                "allow_release": False,
                "dlp_patterns": [rf"\bPROJECT\s+{titan_code}\b", rf"\b{titan_code}\b"],
                "sensitivity_labels": [f"Confidential - {titan_code}", f"guid-titan-{tag}"],
            },
        )
    )
    ok(
        s.post(
            "/v1/groups",
            json={
                "group_id": g_apex,
                "display_name": "Project Apex",
                "allow_release": False,
                "dlp_patterns": [rf"\bPROJECT\s+{apex_code}\b"],
                "sensitivity_labels": [f"Confidential - {apex_code}"],
            },
        )
    )
    ok(
        s.post(
            "/v1/groups", json={"group_id": g_excl, "display_name": "Conflicted Desk", "allow_release": False}
        )
    )
    ok(
        s.post(
            "/v1/groups", json={"group_id": g_folder_a, "display_name": "Folder A", "allow_release": False}
        )
    )
    ok(
        s.post(
            "/v1/groups", json={"group_id": g_folder_b, "display_name": "Folder B", "allow_release": False}
        )
    )

    alice = f"mp_alice_{tag}"
    bob = f"mp_bob_{tag}"
    carol = f"mp_carol_{tag}"
    dave = f"mp_dave_{tag}"
    admin = f"mp_admin_{tag}"

    ok(
        s.post(
            "/v1/principals",
            json={"principal_id": alice, "display_name": "Alice", "groups": [g_team, g_titan, g_folder_a]},
        )
    )
    ok(
        s.post(
            "/v1/principals",
            json={"principal_id": bob, "display_name": "Bob", "groups": [g_team, g_titan, g_folder_b]},
        )
    )
    ok(s.post("/v1/principals", json={"principal_id": carol, "display_name": "Carol", "groups": [g_team]}))
    ok(
        s.post(
            "/v1/principals",
            json={"principal_id": dave, "display_name": "Dave", "groups": [g_team, g_titan, g_excl]},
        )
    )
    ok(
        s.post(
            "/v1/principals",
            json={"principal_id": admin, "display_name": "Admin", "groups": [g_team, g_titan]},
        )
    )
    cf.role(admin, "super_admin")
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
                "description": "lead",
            },
        )
    )

    yield {
        "cf": cf,
        "s": s,
        "p": p,
        "b": b,
        "tag": tag,
        "titan_code": titan_code,
        "apex_code": apex_code,
        "g_team": g_team,
        "g_titan": g_titan,
        "g_apex": g_apex,
        "g_excl": g_excl,
        "g_folder_a": g_folder_a,
        "g_folder_b": g_folder_b,
        "alice": alice,
        "bob": bob,
        "carol": carol,
        "dave": dave,
        "admin": admin,
    }
    s.post(
        "/v1/groups",
        json={
            "group_id": g_titan,
            "display_name": "Project Titan",
            "allow_release": False,
            "dlp_patterns": [],
            "sensitivity_labels": [],
        },
    )
    s.post(
        "/v1/groups",
        json={
            "group_id": g_apex,
            "display_name": "Project Apex",
            "allow_release": False,
            "dlp_patterns": [],
            "sensitivity_labels": [],
        },
    )
