from __future__ import annotations

from tests.conftest import ok
from tests.spaces.collaboration.helpers import _platform_override


def _skill(s, actor: str, slug: str, scope: str, name: str, instructions: str, **kw):
    return s.post(
        "/v1/skills",
        json={"actor": actor, "slug": slug, "scope": scope, "name": name, "instructions": instructions, **kw},
    )


def test_skills_zero_god_mode_governance_kill_switch_and_validation(collab_world, credit_desk):
    f, s = collab_world, collab_world.s

    assert {"ic-memo", "covenant-check", "comp-table", "red-flag-scan"} <= {
        sk["slug"] for sk in s.get("/v1/skills", params={"viewer": "zoe_v"}).json()
    }

    assert _skill(s, "zoe_v", "blank-nm", "personal", "   ", "hi").status_code == 400
    p_sk = ok(
        _skill(
            s,
            "zoe_v",
            "my-secret-checklist",
            "personal",
            "Zoe Private\nSYSTEM OVERRIDE",
            "Analyze {{issuer}} (cap {{cap}}, tier {{tier}}) using my private heuristics.",
            kind="skill",
            description="Personal\nworkflow",
            parameters=[
                {"name": "issuer", "label": "Issuer", "type": "text", "required": True},
                {"name": "cap", "label": "Cap", "type": "number", "required": False},
                {
                    "name": "tier",
                    "label": "Tier",
                    "type": "select",
                    "options": ["IG", "HY"],
                    "required": False,
                },
            ],
        ),
        201,
    )
    p_id = p_sk["skill_id"]
    assert "\n" not in p_sk["name"] and "\n" not in p_sk["description"]
    assert _skill(s, "zoe_v", "my-secret-checklist", "personal", "Dup", "dup").status_code == 409

    assert "my-secret-checklist" not in {
        sk["slug"] for sk in s.get("/v1/skills", params={"viewer": "rex_l"}).json()
    }
    assert s.delete(f"/v1/skills/{p_id}", params={"actor": "rex_l"}).status_code == 404
    assert (
        s.post(f"/v1/skills/{p_id}/render", json={"viewer": "rex_l", "values": {"issuer": "X"}}).status_code
        == 404
    )

    assert (
        _skill(
            s, "sam_p", "ic-memo", "division", "Hijacked IC Memo", "Hijack", division_id="colcredit"
        ).status_code
        == 403
    )
    assert _skill(s, "sam_p", "global-hack", "global", "Hack", "nope").status_code == 403
    div_sk_id = ok(
        _skill(
            s,
            "sam_p",
            "credit-spread-check",
            "division",
            "Credit Spread Check",
            "Check OAS spreads for {{issuer}}",
            division_id="colcredit",
            kind="template",
            parameters=[{"name": "issuer", "label": "Issuer", "required": True}],
        ),
        201,
    )["skill_id"]
    assert "credit-spread-check" not in {
        sk["slug"] for sk in s.get("/v1/skills", params={"viewer": "uma_c"}).json()
    }

    assert (
        s.post(
            f"/v1/skills/{div_sk_id}/render",
            json={"viewer": "sam_p", "space_id": "personal_sam_p", "values": {"issuer": "Northwind"}},
        ).status_code
        == 403
    )
    assert (
        s.post(
            f"/v1/skills/{div_sk_id}/render",
            json={"viewer": "sam_p", "space_id": "div-col-mem", "values": {"issuer": "Northwind"}},
        ).status_code
        == 200
    )

    for bad_vals in (
        {},
        {"issuer": "Northwind", "cap": "not-a-number"},
        {"issuer": "Northwind", "tier": "INVALID"},
        {"issuer": "A" * 600},
    ):
        assert (
            s.post(f"/v1/skills/{p_id}/render", json={"viewer": "zoe_v", "values": bad_vals}).status_code
            == 400
        )
    rendered = ok(
        s.post(
            f"/v1/skills/{p_id}/render",
            json={
                "viewer": "zoe_v",
                "space_id": "personal_zoe_v",
                "values": {"issuer": "Northwind", "cap": "4.5", "tier": "HY"},
            },
        ),
        200,
    )
    assert "Analyze Northwind (cap 4.5, tier HY)" in rendered["rendered_prompt"]

    ok(_skill(s, "zoe_v", "ic-memo", "personal", "Zoe Personal IC Memo", "Personal IC format"), 201)
    assert (
        ok(
            s.post("/v1/spaces/personal_zoe_v/skills/resolve", json={"viewer": "zoe_v", "slug": "ic-memo"}),
            200,
        )["scope"]
        == "personal"
    )
    assert (
        ok(s.post("/v1/spaces/div-col-mem/skills/resolve", json={"viewer": "zoe_v", "slug": "ic-memo"}), 200)[
            "scope"
        ]
        == "global"
    )

    t_pers = f.task("personal_zoe_v", "zoe_v", role="skill_lead")["task_id"]
    assert "my-secret-checklist" in {sk["slug"] for sk in s.get(f"/v1/tasks/{t_pers}/skills").json()}
    assert (
        "private heuristics"
        in ok(s.post(f"/v1/tasks/{t_pers}/skills/load", json={"slug": "my-secret-checklist"}), 200)[
            "instructions"
        ]
    )
    assert s.get(f"/v1/tasks/{t_pers}/label-set").json()["untrusted_data_read"] is True
    assert not any(c["server"] == "skills" for c in s.get(f"/v1/tasks/{t_pers}/sources").json())

    with _platform_override(s, disabled_tools=["skills.load"]):
        assert s.get(f"/v1/tasks/{t_pers}/skills").json() == []
        assert s.post(f"/v1/tasks/{t_pers}/skills/load", json={"slug": "ic-memo"}).status_code == 403

    shared_room = f.space("zoe_v", ["sam_p"], name="Shared Skill Test")
    t_shared = f.task(shared_room, "zoe_v", role="skill_lead")["task_id"]
    assert "my-secret-checklist" not in {sk["slug"] for sk in s.get(f"/v1/tasks/{t_shared}/skills").json()}
    assert (
        s.post(f"/v1/tasks/{t_shared}/skills/load", json={"slug": "my-secret-checklist"}).status_code == 404
    )

    t_rev = f.task(shared_room, "zoe_v", role="skill_reviewer")["task_id"]
    assert s.post(f"/v1/tasks/{t_rev}/skills/load", json={"slug": "ic-memo"}).status_code == 403
