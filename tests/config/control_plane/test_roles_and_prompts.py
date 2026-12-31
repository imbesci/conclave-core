from __future__ import annotations

from tests.config.control_plane.helpers import _div, _plat
from tests.conftest import ok


def test_scoped_admin_rbac_and_ceiling_enforcement(apps, cfg_world):
    s = apps["session"]
    assert _plat(s, "cfg_user", "nope", actions_frozen=True).status_code == 403
    assert _div(s, "cfg_user", label_mode="strict").status_code == 403

    assert _plat(s, "cfg_comp", "model change", lead_model="other").status_code == 403
    assert ok(_plat(s, "cfg_comp", "incident freeze", actions_frozen=True), 200)["actions_frozen"] is True
    ok(_plat(s, "cfg_plat", "clear freeze", actions_frozen=False))

    assert _div(s, "cfg_div", max_concurrent_tasks_per_room=50).status_code == 400
    assert _div(s, "cfg_div", group_ids=["cfg-deal"]).status_code == 403

    roles = s.get("/v1/principals/cfg_plat").json()["roles"]
    assert any(r["role"] == "platform_admin" for r in roles) and not any(
        r["role"] == "compliance_admin" for r in roles
    )


def test_platform_system_prompts_rbac_validation_merge_and_runtime(apps, cfg_world):
    s = apps["session"]
    assert _plat(s, "cfg_comp", "nope", system_prompts={"lead": "Custom"}).status_code == 403
    assert _plat(s, "cfg_plat", "bad role", system_prompts={"bogus": "hi"}).status_code == 400
    assert _plat(s, "cfg_plat", "too long", system_prompts={"lead": "x" * 32_001}).status_code == 400

    lead_only = {"lead": "Answer concisely in bullet points."}
    both = {**lead_only, "reviewer": "Check every figure."}
    assert (
        ok(_plat(s, "cfg_plat", "Set lead prompt", system_prompts=lead_only), 200)["system_prompts"]
        == lead_only
    )
    assert (
        ok(
            _plat(s, "cfg_plat", "Add reviewer prompt", system_prompts={"reviewer": "Check every figure."}),
            200,
        )["system_prompts"]
        == both
    )
    assert s.get("/v1/config/runtime").json()["system_prompts"] == both

    assert (
        ok(_plat(s, "cfg_plat", "Touch runtime", max_task_runtime_seconds=600), 200)["system_prompts"] == both
    )
    assert (
        ok(_plat(s, "cfg_plat", "Clear prompts", system_prompts={"lead": "   ", "reviewer": ""}), 200)[
            "system_prompts"
        ]
        == {}
    )
