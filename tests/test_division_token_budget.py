"""A division's token limit: the default, who may change it, and that re-seeding leaves an admin's choice alone."""

from __future__ import annotations

from importlib import resources

import pytest


@pytest.fixture(scope="module")
def admins(apps):
    s = apps["session"]
    s.post("/v1/groups", json={"group_id": "dtb-base", "display_name": "dtb-base"}).raise_for_status()
    created = _seed(s, "dtb_desk")
    assert created["token_budget_per_task"] == 1_000_000, "a new division starts on the default"
    for pid, role, scope in [
        ("dtb_platform", "platform_admin", "*"),
        ("dtb_division", "division_admin", "dtb_desk"),
        ("dtb_user", None, None),
    ]:
        s.post(
            "/v1/principals",
            json={"principal_id": pid, "display_name": pid, "barrier": "public", "groups": ["dtb-base"]},
        ).raise_for_status()
        if role:
            s.post(
                "/v1/roles", json={"principal_id": pid, "role": role, "scope_id": scope}
            ).raise_for_status()
    return s


def _seed(s, division_id: str, **extra) -> dict:
    r = s.post(
        "/v1/divisions",
        json={"division_id": division_id, "display_name": "Desk", "group_ids": ["dtb-base"], **extra},
    )
    assert r.status_code == 200, r.text
    return r.json()


def test_platform_admin_sets_the_limit_and_reseeding_keeps_it(admins):
    s = admins

    def patch(actor: str, value: int):
        return s.patch("/v1/divisions/dtb_desk", json={"actor": actor, "token_budget_per_task": value})

    raised = patch("dtb_platform", 2_500_000)
    assert raised.status_code == 200, raised.text
    assert raised.json()["token_budget_per_task"] == 2_500_000

    assert _seed(s, "dtb_desk")["token_budget_per_task"] == 2_500_000
    assert _seed(s, "dtb_desk", token_budget_per_task=750_000)["token_budget_per_task"] == 750_000

    assert patch("dtb_division", 900_000).status_code == 403, "a division admin cannot raise the limit"
    assert patch("dtb_user", 500_000).status_code == 403


def test_migration_moves_only_divisions_on_the_old_default(admins):
    from conclave_db import Database

    _seed(admins, "dtb_old_default", token_budget_per_task=200_000)
    _seed(admins, "dtb_custom", token_budget_per_task=350_000)
    script = (
        resources.files("conclave_db")
        .joinpath("migrations/0017_division_token_budget_default.sql")
        .read_text()
    )
    with Database().tx() as conn:
        conn.execute(script)
        limits = {
            r["division_id"]: r["token_budget_per_task"]
            for r in conn.execute(
                "select division_id, token_budget_per_task from division where division_id like 'dtb_%'"
            ).fetchall()
        }
    assert limits["dtb_old_default"] == 1_000_000
    assert limits["dtb_custom"] == 350_000
