from tests.features.flags.helpers import P, _sql


def test_new_whole_feature_gates_subagents_sandbox_memory_releases_and_model_picker(core, apps):
    """Verify comprehensive whole-feature enforcement for newly consolidated and added flags."""
    broker = apps["broker"]
    sp = core.post(
        "/v1/spaces",
        json={"kind": "private", "name": "Whole Flags Room", "created_by": P + "ana", "members": [P + "ana"]},
    ).json()["space_id"]
    core.post(
        "/v1/agent-definitions",
        json={
            "role": "ff_sub_lead",
            "version": 1,
            "tools": ["docs.search", "sandbox.*", "actions.*"],
            "model": "m",
            "description": "d",
        },
    ).raise_for_status()
    core.post(
        "/v1/agent-definitions",
        json={"role": "subagent", "version": 1, "tools": ["*"], "model": "m", "description": "sub"},
    ).raise_for_status()
    root_task = core.post(
        "/v1/tasks",
        json={"space_id": sp, "requested_by": P + "ana", "agent_role": "ff_sub_lead"},
    ).json()["task_id"]

    try:
        core.post(
            "/v1/features/parallel_subagents/kill", json={"actor": P + "plat", "killed": True}
        ).raise_for_status()
        t_rec = core.get(f"/v1/tasks/{root_task}").json()
        assert "delegate" in t_rec["disabled_feature_tools"]
        child_r = core.post(
            "/v1/tasks",
            json={"parent_task_id": root_task, "agent_role": "subagent", "title": "Child"},
        )
        assert child_r.status_code == 403
        core.post(
            "/v1/features/parallel_subagents/kill", json={"actor": P + "plat", "killed": False}
        ).raise_for_status()

        core.post(
            "/v1/features/sandbox_python/kill", json={"actor": P + "plat", "killed": True}
        ).raise_for_status()
        assert (
            broker.post("/v1/task-tokens", json={"task_id": root_task, "tool": "sandbox.python"}).status_code
            == 403
        )
        assert (
            broker.post("/v1/task-tokens", json={"task_id": root_task, "tool": "sandbox.acquire"}).status_code
            == 200
        )
        assert core.get("/v1/slide-packs", params={"viewer": P + "ana"}).status_code == 200

        core.post(
            "/v1/features/office_deliverables/kill", json={"actor": P + "plat", "killed": True}
        ).raise_for_status()
        assert core.get("/v1/slide-packs", params={"viewer": P + "ana"}).status_code == 403
        assert (
            broker.post(
                "/v1/task-tokens", json={"task_id": root_task, "tool": "sandbox.office_create"}
            ).status_code
            == 403
        )
        assert (
            broker.post("/v1/task-tokens", json={"task_id": root_task, "tool": "sandbox.acquire"}).status_code
            == 403
        )
        assert "sandbox.*" in core.get(f"/v1/tasks/{root_task}").json()["disabled_feature_tools"]
        core.post(
            "/v1/features/sandbox_python/kill", json={"actor": P + "plat", "killed": False}
        ).raise_for_status()
        core.post(
            "/v1/features/office_deliverables/kill", json={"actor": P + "plat", "killed": False}
        ).raise_for_status()

        core.post(
            "/v1/features/redacted_releases/kill", json={"actor": P + "plat", "killed": True}
        ).raise_for_status()
        assert core.get("/v1/releases", params={"viewer": P + "ana"}).status_code == 403
        core.post(
            "/v1/features/redacted_releases/kill", json={"actor": P + "plat", "killed": False}
        ).raise_for_status()
        assert core.get("/v1/releases", params={"viewer": P + "ana"}).status_code == 200

        core.post("/v1/features/memory/kill", json={"actor": P + "plat", "killed": True}).raise_for_status()
        assert core.get("/v1/memories", params={"viewer": P + "ana"}).status_code == 403
        assert core.get(f"/v1/spaces/{sp}/memories", params={"viewer": P + "ana"}).status_code == 403
        core.post("/v1/features/memory/kill", json={"actor": P + "plat", "killed": False}).raise_for_status()
        assert core.get("/v1/memories", params={"viewer": P + "ana"}).status_code == 200

        core.post(
            "/v1/features/model_picker/kill", json={"actor": P + "plat", "killed": True}
        ).raise_for_status()
        assert (
            core.patch(
                f"/v1/principals/{P}ana/preferences",
                json={"default_thinking": "high"},
            ).status_code
            == 403
        )
        assert (
            core.patch(
                f"/v1/principals/{P}ana/preferences",
                json={"theme": "dark"},
            ).status_code
            == 200
        )
        core.post(
            "/v1/features/model_picker/kill", json={"actor": P + "plat", "killed": False}
        ).raise_for_status()
    finally:
        _sql("update feature_flag set default_enabled = true, kill_switched = false")
