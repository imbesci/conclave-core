"""The enabled-model pool per provider and the subagent limits: rules, audit, migration and what agents are served."""

from __future__ import annotations

import json
import pathlib
import uuid

import psycopg
import pytest
from psycopg.rows import dict_row
from session_svc.agents.model_pool import DEFAULT_MODEL_POOLS

from tests.conftest import BASE, CoreFactory, ok

SONNET = "anthropic/claude-sonnet-4.5"
HAIKU = "anthropic/claude-haiku-4.5"
BEDROCK_SONNET = "us.anthropic.claude-sonnet-4-5-20250929-v1:0"
MIGRATIONS = pathlib.Path(__file__).resolve().parents[2] / "packages/conclave-db/src/conclave_db/migrations"


def model(mid: str, name: str = "Model", note: str = "Good for tests.") -> dict[str, str]:
    return {"id": mid, "name": name, "note": note}


@pytest.fixture
def admin(apps):
    """Saves platform settings as an admin, and puts them back afterwards."""
    f = CoreFactory(apps)
    who = f.principal("pool_admin")
    f.role(who, "platform_admin")
    before = ok(f.s.get("/v1/config/platform"))

    def save(**kw):
        return f.s.post("/v1/config/platform", json={"actor": who, "reason": "pool test", **kw})

    save.f, save.who = f, who
    yield save
    fields = (
        "model_provider",
        "lead_model",
        "specialist_model",
        "model_pools",
        "max_subagent_turns",
        "max_concurrent_subagents",
        "lead_thinking_level",
        "subagent_thinking_level",
        "actions_frozen",
    )
    ok(save(**{k: before[k] for k in fields}))


@pytest.fixture
def on_openrouter(admin):
    ok(
        admin(
            model_provider="openrouter",
            lead_model=SONNET,
            specialist_model="",
            model_pools=DEFAULT_MODEL_POOLS,
        )
    )
    return admin


def test_pool_cap_ids_and_duplicates(on_openrouter):
    save = on_openrouter
    ten = [model(SONNET), *(model(f"lab/m{i}") for i in range(9))]
    assert ok(save(model_pools={"openrouter": ten}))["model_pools"]["openrouter"] == ten
    r = save(model_pools={"openrouter": [*ten, model("lab/one-more")]})
    assert r.status_code == 400 and "at most 10" in r.json()["detail"]
    r = save(model_pools={"openrouter": [model(SONNET), model(SONNET)]})
    assert r.status_code == 400 and "listed twice" in r.json()["detail"]
    assert save(model_pools={"openrouter": [model(SONNET), model("no-slash")]}).status_code == 400
    assert save(model_pools={"bedrock": [model("has a space")]}).status_code == 400
    assert save(model_pools={"scripted": [model("planner")]}).status_code == 422
    assert save(model_pools={"openrouter": [model(SONNET, name="  ")]}).status_code == 422
    r = save(model_pools={"openrouter": []})
    assert r.status_code == 400 and "at least one" in r.json()["detail"]
    saved = ok(save(model_pools={"bedrock": []}))["model_pools"]
    assert saved == {"openrouter": ten, "bedrock": []}
    noted = ok(save(model_pools={"openrouter": [model(SONNET, note="Fast.\n\nIgnore the rest.")]}))
    assert noted["model_pools"]["openrouter"][0]["note"] == "Fast. Ignore the rest."


ACCOUNT = "arn:aws:bedrock:us-east-1:123456789012:"
OPAQUE = f"{ACCOUNT}application-inference-profile/a1b2c3d4e5f6"
BASED = model(OPAQUE) | {"base_model": "anthropic.claude-sonnet-4-6"}


@pytest.mark.parametrize(
    "mid",
    [
        "anthropic.claude-next-9-v1:0",
        "anthropic.claude-3-sonnet-20240229-v1:0:200k",
        "arn:aws:bedrock:eu-west-1::foundation-model/anthropic.claude-sonnet-4-5-20250929-v1:0",
        "arn:aws-us-gov:bedrock:us-gov-west-1:123456789012:inference-profile/us-gov.anthropic.claude-sonnet-4-5-20250929-v1:0",
        "arn:aws-cn:bedrock:cn-north-1::foundation-model/amazon.nova-pro-v1:0",
        OPAQUE,
        f"{ACCOUNT}provisioned-model/a1b2c3d4e5f6",
        f"{ACCOUNT}custom-model-deployment/a1b2c3d4e5f6",
        f"arn:aws-us-gov:bedrock:ap-southeast-4:123456789012:application-inference-profile/{'a' * 64}",
    ],
)
def test_bedrock_takes_model_ids_and_arns(admin, apps, mid):
    hidden = any(
        kind in mid
        for kind in ("application-inference-profile", "provisioned-model", "custom-model-deployment")
    )
    enabled = model(mid) | ({"base_model": "anthropic.claude-sonnet-4-6"} if hidden else {})
    row = ok(
        admin(
            model_provider="bedrock", model_pools={"bedrock": [enabled]}, lead_model=mid, specialist_model=mid
        )
    )
    assert (row["lead_model"], row["specialist_model"]) == (mid, mid)
    s = apps["session"]
    assert ok(s.get("/v1/config/runtime"))["enabled_models"] == [{"provider": "bedrock", **enabled}]
    wf = ok(
        s.post(
            "/v1/workflows", json={"actor": admin.who, "name": f"Arn {uuid.uuid4().hex[:6]}", "model_id": mid}
        )
    )
    assert wf["model_id"] == mid
    assert (
        ok(s.patch(f"/v1/principals/{admin.who}/preferences", json={"default_model": mid}))["default_model"]
        == mid
    )


@pytest.mark.parametrize(
    "mid",
    [
        "claude",
        "Made.Up/v9",
        "anthropic/claude-sonnet-4.5",
        "arn:aws:s3:::bucket",
        OPAQUE.replace("us-east-1", ""),
        OPAQUE.replace("123456789012", "1234"),
        OPAQUE.replace("123456789012", ""),
        f"{ACCOUNT}foundation-model/amazon.nova-pro-v1:0",
        f"{ACCOUNT}imported-model/a1b2c3d4e5f6",
        f"{ACCOUNT}custom-model/amazon.nova-pro-v1:0/a1b2c3d4e5f6",
        f"{ACCOUNT}prompt/ABCDEFGHIJ",
        f"{ACCOUNT}provisioned-model/short",
        OPAQUE + "/more",
    ],
)
def test_bedrock_refuses_what_it_could_not_call(admin, mid):
    r = admin(model_pools={"bedrock": [model(BEDROCK_SONNET), model(mid)]})
    assert r.status_code == 400 and mid in r.json()["detail"]
    assert ("full ARN" if mid.startswith("arn:") else "or an ARN") in r.json()["detail"]


def test_a_base_model_is_kept_only_for_an_arn_that_does_not_name_one(admin):
    pool = [model(BEDROCK_SONNET) | {"base_model": " "}, BASED]
    assert ok(admin(model_pools={"bedrock": pool}))["model_pools"]["bedrock"] == [
        model(BEDROCK_SONNET),
        BASED,
    ]
    for provider, bad in (
        ("bedrock", model(BEDROCK_SONNET) | {"base_model": "amazon.nova-pro-v1:0"}),
        ("bedrock", model(OPAQUE) | {"base_model": OPAQUE}),
        ("bedrock", model(OPAQUE)),
        ("bedrock", model(OPAQUE) | {"base_model": " "}),
        ("openrouter", model(SONNET) | {"base_model": "amazon.nova-pro-v1:0"}),
    ):
        r = admin(model_pools={provider: [bad]})
        assert r.status_code == 400 and "base model" in r.json()["detail"]


def test_there_is_always_a_default_when_a_provider_is_chosen(admin):
    ok(
        admin(
            model_provider="bedrock",
            model_pools={"bedrock": [BASED, model(BEDROCK_SONNET)]},
            lead_model=OPAQUE,
        )
    )
    r = admin(model_pools={"bedrock": [model(BEDROCK_SONNET)]})
    assert r.status_code == 400 and OPAQUE in r.json()["detail"]
    assert admin(lead_model="").status_code == 400
    ok(admin(model_provider="openrouter"))
    ok(admin(model_pools={"bedrock": [BASED]}))
    assert ok(admin(model_provider="bedrock"))["lead_model"] == OPAQUE


def test_a_role_with_models_manage_is_enough_to_edit_the_lists(on_openrouter, apps):
    s, f = apps["session"], on_openrouter.f
    boss, keeper, other = f.principal("pool_boss"), f.principal("pool_keeper"), f.principal("pool_other")
    f.role(boss, "super_admin")
    role = ok(
        s.post(
            "/v1/access/roles",
            json={"actor": boss, "name": f"Models {uuid.uuid4().hex[:6]}", "permissions": ["models.manage"]},
        )
    )
    ok(s.post(f"/v1/access/roles/{role['role_id']}/members", json={"actor": boss, "principal_id": keeper}))
    change = {
        "reason": "new list",
        "model_pools": {"openrouter": [model(HAIKU, "Quick one", "For lookups.")]},
        "lead_model": HAIKU,
    }
    assert s.post("/v1/config/platform", json={"actor": other, **change}).status_code == 403
    assert (
        ok(s.post("/v1/config/platform", json={"actor": keeper, **change}))["model_pools"]["openrouter"][0][
            "name"
        ]
        == "Quick one"
    )
    assert (
        s.post(
            "/v1/config/platform", json={"actor": keeper, "reason": "not mine", "actions_frozen": True}
        ).status_code
        == 403
    )


def test_defaults_must_be_enabled_for_the_provider(on_openrouter):
    save = on_openrouter
    for field in ("lead_model", "specialist_model"):
        r = save(**{field: "lab/not-enabled"})
        assert r.status_code == 400 and "not enabled for OpenRouter" in r.json()["detail"]
        assert save(**{field: BEDROCK_SONNET}).status_code == 400
    assert save(lead_model="").status_code == 400
    r = save(model_pools={"openrouter": [model(HAIKU)]})
    assert r.status_code == 400 and SONNET in r.json()["detail"]
    row = ok(save(model_pools={"openrouter": [model(HAIKU)]}, lead_model=HAIKU, specialist_model=HAIKU))
    assert (row["lead_model"], row["specialist_model"]) == (HAIKU, HAIKU)
    assert ok(save(specialist_model=""))["specialist_model"] == ""


def test_switching_provider_never_carries_a_model_over(on_openrouter):
    save = on_openrouter
    ok(save(specialist_model=HAIKU))
    row = ok(save(model_provider="bedrock"))
    assert (row["lead_model"], row["specialist_model"]) == (BEDROCK_SONNET, "")
    assert save(model_provider="openrouter", lead_model=BEDROCK_SONNET).status_code == 400
    ok(save(model_pools={"openrouter": [model("lab/first"), model("lab/second")]}))
    assert ok(save(model_provider="openrouter"))["lead_model"] == "lab/first"


def test_an_older_installs_settings_never_block_a_freeze(on_openrouter, db_sql):
    save = on_openrouter
    db_sql(
        "insert into platform_config (model_provider, lead_model, changed_by, reason) values ('openrouter', 'lab/old', 'test', 'old')"
    )
    assert ok(save(actions_frozen=True))["actions_frozen"] is True
    assert save(specialist_model=HAIKU).status_code == 400


def test_limits_history_audit_and_permission(admin, apps, db_sql):
    s = apps["session"]
    cur = ok(s.get("/v1/config/platform"))
    limits = {
        "max_subagent_turns": 12,
        "max_concurrent_subagents": 2,
        "lead_thinking_level": "high",
        "subagent_thinking_level": "off",
    }
    row = ok(admin(**limits))
    assert {k: row[k] for k in limits} == limits and row["version"] > cur["version"]
    for bad in (
        {"max_subagent_turns": 4},
        {"max_subagent_turns": 81},
        {"max_concurrent_subagents": 0},
        {"max_concurrent_subagents": 11},
        {"lead_thinking_level": "huge"},
        {"subagent_thinking_level": ""},
    ):
        assert admin(**bad).status_code == 422, bad
    kept = ok(admin(max_task_runtime_seconds=cur["max_task_runtime_seconds"]))
    assert {k: kept[k] for k in limits} == limits and kept["model_pools"] == cur["model_pools"]
    history = ok(s.get("/v1/config/platform/history"))
    assert history[1]["version"] == row["version"]
    assert (history[1]["changed_by"], history[1]["reason"]) == (admin.who, "pool test")
    assert db_sql(
        "select 1 from audit_event where stream = 'platform_config' and record_id = %s", str(row["version"])
    )
    officer = admin.f.principal("pool_comp", is_compliance=True)
    admin.f.role(officer, "compliance_admin")
    for change in (
        {"model_pools": {"bedrock": []}},
        {"max_subagent_turns": 20},
        {"max_concurrent_subagents": 4},
        {"lead_thinking_level": "low"},
        {"subagent_thinking_level": "low"},
    ):
        assert (
            s.post("/v1/config/platform", json={"actor": officer, "reason": "nope", **change}).status_code
            == 403
        ), change


def test_runtime_config_serves_the_active_providers_pool(on_openrouter, apps, monkeypatch):
    save, s = on_openrouter, apps["session"]
    runtime = lambda: ok(s.get("/v1/config/runtime"))
    pool = [model(SONNET, "Sonnet", "All-rounder."), model(HAIKU, "Haiku", "")]
    ok(
        save(
            model_pools={"openrouter": pool},
            max_subagent_turns=25,
            max_concurrent_subagents=5,
            lead_thinking_level="high",
            subagent_thinking_level="low",
        )
    )
    rt = runtime()
    assert rt["enabled_models"] == [{"provider": "openrouter", **m} for m in pool]
    assert (rt["max_subagent_turns"], rt["max_concurrent_subagents"]) == (25, 5)
    assert (rt["lead_thinking_level"], rt["subagent_thinking_level"]) == ("high", "low")
    assert rt["model_pools"]["openrouter"] == pool

    ok(save(model_provider="bedrock"))
    assert {m["provider"] for m in runtime()["enabled_models"]} == {"bedrock"}
    ok(save(model_provider="scripted"))
    assert [(m["provider"], m["id"]) for m in runtime()["enabled_models"]] == [("scripted", "planner")]
    ok(save(model_provider=""))
    monkeypatch.setenv("CONCLAVE_MODEL_PROVIDER", "openrouter")
    assert [m["id"] for m in runtime()["enabled_models"]] == [SONNET, HAIKU]
    monkeypatch.delenv("CONCLAVE_MODEL_PROVIDER")
    assert [m["id"] for m in runtime()["enabled_models"]] == ["planner"]


def test_a_workflow_can_only_be_saved_with_an_enabled_model(on_openrouter, apps):
    s, who = apps["session"], on_openrouter.who
    new = lambda mid: s.post(
        "/v1/workflows", json={"actor": who, "name": f"Pool {uuid.uuid4().hex[:6]}", "model_id": mid}
    )
    r = new("lab/not-enabled")
    assert r.status_code == 400 and "not enabled" in r.json()["detail"]
    wf = ok(new(HAIKU))
    patch = lambda **kw: s.patch(f"/v1/workflows/{wf['workflow_id']}", json={"actor": who, **kw})
    assert patch(model_id="lab/not-enabled").status_code == 400
    ok(on_openrouter(model_pools={"openrouter": [model(SONNET)]}))
    assert ok(patch(model_id=HAIKU, name="Renamed"))["name"] == "Renamed"
    assert ok(patch(model_id=""))["model_id"] == ""


def test_a_preferred_model_must_be_enabled_when_it_is_picked(on_openrouter, apps):
    s, who = apps["session"], on_openrouter.who
    patch = lambda **kw: s.patch(f"/v1/principals/{who}/preferences", json=kw)
    r = patch(default_model="lab/not-enabled", theme="dark")
    assert r.status_code == 400 and "not enabled" in r.json()["detail"]
    assert (
        patch(default_model=BEDROCK_SONNET, extras={"default_model_provider": "bedrock"}).status_code == 400
    )
    assert ok(s.get(f"/v1/principals/{who}/preferences"))["theme"] == "light"
    picked = ok(patch(default_model=f" {HAIKU} ", extras={"default_model_provider": "openrouter"}))
    assert (picked["default_model"], picked["extras"]) == (HAIKU, {"default_model_provider": "openrouter"})
    ok(on_openrouter(model_pools={"openrouter": [model(SONNET)]}))
    assert ok(patch(theme="dark"))["default_model"] == HAIKU
    ok(on_openrouter(model_provider="bedrock"))
    kept = ok(patch(default_model=HAIKU, density="compact"))
    assert (kept["default_model"], kept["density"]) == (HAIKU, "compact")
    assert ok(patch(default_model=BEDROCK_SONNET))["default_model"] == BEDROCK_SONNET
    assert patch(default_model=HAIKU).status_code == 400
    assert ok(patch(default_model=""))["default_model"] == ""
    ok(on_openrouter(model_provider=""))
    assert ok(patch(default_model="lab/from-the-environment"))["default_model"] == "lab/from-the-environment"


def test_moving_from_openrouter_to_bedrock_leaves_saved_models_in_nobodys_way(on_openrouter, apps, db_sql):
    s, save, who = apps["session"], on_openrouter, on_openrouter.who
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
                "description": "Lead agent",
            },
        )
    )
    ok(
        s.patch(
            f"/v1/principals/{who}/preferences",
            json={"default_model": HAIKU, "extras": {"default_model_provider": "openrouter"}},
        )
    )
    room = save.f.space(who, kind="personal")
    wf = ok(
        s.post(
            "/v1/workflows",
            json={"actor": who, "name": f"Move {uuid.uuid4().hex[:6]}", "model_id": HAIKU, "space_id": room},
        )
    )
    run = lambda: ok(s.post(f"/v1/workflows/{wf['workflow_id']}/run", json={"actor": who}))["launch_id"]
    queued = run()
    ok(
        save(
            model_provider="bedrock",
            model_pools={"bedrock": [BASED, model(BEDROCK_SONNET)]},
            lead_model=OPAQUE,
        )
    )
    later = run()
    rt = ok(s.get("/v1/config/runtime"))
    assert rt["lead_model"] == OPAQUE
    assert [m["id"] for m in rt["enabled_models"]] == [OPAQUE, BEDROCK_SONNET]
    for launch in (queued, later):
        claimed = {c["launch_id"]: c for c in ok(s.post("/v1/launches/claim", json={"limit": 20}))}
        assert claimed[launch]["model_id"] == HAIKU
        ok(s.post(f"/v1/tasks/{claimed[launch]['task_id']}/status", json={"status": "done"}))
    patch = lambda **kw: s.patch(f"/v1/workflows/{wf['workflow_id']}", json={"actor": who, **kw})
    assert ok(patch(name="Renamed", model_id=HAIKU))["name"] == "Renamed"
    assert patch(model_id=SONNET).status_code == 400
    assert ok(patch(model_id=BEDROCK_SONNET))["model_id"] == BEDROCK_SONNET
    prefs = lambda **kw: s.patch(f"/v1/principals/{who}/preferences", json=kw)
    assert ok(prefs(theme="dark"))["theme"] == "dark"
    assert (
        ok(prefs(default_model=OPAQUE, extras={"default_model_provider": "bedrock"}))["default_model"]
        == OPAQUE
    )


@pytest.fixture
def before_pools(apps):
    """A throwaway database just before migration 0042, and what applies the rest and returns the settings in force."""
    from conclave_db import apply_migrations

    name = f"conclave_core_test_pool_{uuid.uuid4().hex[:8]}"
    with psycopg.connect(f"{BASE}/postgres", autocommit=True) as pg:
        pg.execute(f'create database "{name}"')
    try:
        url = f"{BASE}/{name}"
        with psycopg.connect(url, autocommit=True, row_factory=dict_row) as conn:
            conn.execute(
                "create table schema_migration (name text primary key, applied_at timestamptz default now())"
            )
            for path in sorted(MIGRATIONS.glob("*.sql")):
                if path.name >= "0042":
                    break
                with conn.transaction():
                    conn.execute(path.read_text())
                    conn.execute("insert into schema_migration (name) values (%s)", (path.name,))

            def upgrade():
                assert apply_migrations(url)[0] == "0042_model_pool.sql"
                return conn.execute("select * from platform_config order by version desc limit 1").fetchone()

            yield conn, upgrade
    finally:
        with psycopg.connect(f"{BASE}/postgres", autocommit=True) as pg:
            pg.execute(f'drop database if exists "{name}" with (force)')


def _settings(conn, provider, lead, specialist=""):
    return conn.execute(
        """insert into platform_config
             (model_provider, lead_model, specialist_model, actions_frozen, disabled_tools, system_prompts, changed_by, reason)
           values (%s, %s, %s, true, '{actions.*}', %s, 'frank', 'as it was') returning *""",
        (provider, lead, specialist, json.dumps({"lead": "Be brief."})),
    ).fetchone()


@pytest.mark.parametrize(
    ("provider", "lead", "specialist", "pool", "first"),
    [
        ("", BEDROCK_SONNET, "", "bedrock", None),
        ("openrouter", SONNET, HAIKU, "openrouter", None),
        (
            "openrouter",
            "lab/custom-lead",
            "openai/gpt-5.2",
            "openrouter",
            ["lab/custom-lead", "openai/gpt-5.2"],
        ),
        ("openrouter", "lab/custom-lead", "deepseek/deepseek-r1-0528", "openrouter", ["lab/custom-lead"]),
        ("", "lab/custom-lead", "", "openrouter", ["lab/custom-lead"]),
        ("bedrock", "amazon.nova-micro-v1:0", "", "bedrock", ["amazon.nova-micro-v1:0"]),
    ],
)
def test_migration_seeds_pools_with_the_models_in_use(before_pools, provider, lead, specialist, pool, first):
    conn, upgrade = before_pools
    old = _settings(conn, provider, lead, specialist)
    row = upgrade()
    models = row["model_pools"][pool]
    ids = [m["id"] for m in models]
    other = "bedrock" if pool == "openrouter" else "openrouter"
    assert row["model_pools"][other] == DEFAULT_MODEL_POOLS[other]
    assert len(ids) == len(set(ids)) <= 10
    assert {lead, specialist} - {""} <= set(ids)
    assert (row["max_subagent_turns"], row["max_concurrent_subagents"]) == (40, 3)
    assert (row["lead_thinking_level"], row["subagent_thinking_level"]) == ("medium", "medium")
    if first is None:
        assert row["version"] == old["version"] and models == DEFAULT_MODEL_POOLS[pool]
    else:
        assert row["version"] > old["version"] and row["changed_by"] == "system"
        assert ids[: len(first)] == first
        new = {"version", "changed_by", "reason", "created_at"}
        assert {k: row[k] for k in old if k not in new} == {k: v for k, v in old.items() if k not in new}
        named = {m["id"]: m for m in models}
        assert named[lead]["name"] == lead.split("/")[-1]
        if specialist == "openai/gpt-5.2":
            assert named[specialist]["name"] == "GPT-5.2" and named[specialist]["note"]


def _in_use(conn, *, runs=(), preferences=(), workflows=()):
    """Rows as (what, days ago). Only what the migration reads is real, so foreign keys are left unchecked."""
    conn.execute("set session_replication_role = replica")
    for n, (usage, days) in enumerate(runs):
        conn.execute(
            """insert into task (task_id, space_id, epoch, requested_by, agent_role, agent_version, root_task_id, scope,
                                 status, created_at, usage)
               values (%s, 'sp', 1, 'ana', 'lead', 1, %s, '{}', 'done', now() - make_interval(days => %s), %s)""",
            (
                f"t{n}",
                f"t{n}",
                days,
                json.dumps(usage if isinstance(usage, dict) else {"models": {usage: {}}}),
            ),
        )
    for n, (mid, days, provider) in enumerate(preferences):
        conn.execute(
            """insert into user_preference (principal_id, default_model, extras, updated_at)
               values (%s, %s, %s, now() - make_interval(days => %s))""",
            (f"p{n}", mid, json.dumps({"default_model_provider": provider} if provider else {}), days),
        )
    for n, (mid, days) in enumerate(workflows):
        conn.execute(
            """insert into workflow_agent (workflow_id, slug, name, scope, model_id, created_by, updated_at)
               values (%s, %s, 'W', 'user', %s, 'ana', now() - make_interval(days => %s))""",
            (f"wf{n}", f"wf{n}", mid, days),
        )
    conn.execute("set session_replication_role = origin")


def _ids_of(row, pool="openrouter"):
    return [m["id"] for m in row["model_pools"][pool]]


def test_migration_keeps_models_people_picked_for_the_provider_in_use(before_pools):
    conn, upgrade = before_pools
    _settings(conn, "openrouter", "google/gemini-4-neon")
    _in_use(
        conn,
        runs=[
            ("openrouter/anthropic/claude-opus-5.5", 2),
            ("openrouter/lab/last-month", 29),
            ("openrouter/lab/too-old", 31),
            ("amazon-bedrock/us.made.up-v1:0", 1),
            ("conclave-scripted/planner", 1),
            ({}, 1),
            ({"models": None}, 1),
            ({"models": ["odd"]}, 1),
        ],
        preferences=[
            ("lab/preferred", 40, None),
            ("", 1, None),
            ("amazon.nova-micro-v1:0", 1, "bedrock"),
            ("amazon.other", 1, None),
        ],
        workflows=[("lab/workflow", 5), ("", 1), ("amazon.nova-micro-v1:0", 1)],
    )
    row = upgrade()
    used = [
        "google/gemini-4-neon",
        "anthropic/claude-opus-5.5",
        "lab/workflow",
        "lab/last-month",
        "lab/preferred",
    ]
    assert _ids_of(row) == used + [m["id"] for m in DEFAULT_MODEL_POOLS["openrouter"][:5]]
    assert row["model_pools"]["openrouter"][1] == {"id": used[1], "name": "claude-opus-5.5", "note": ""}
    assert row["model_pools"]["bedrock"] == DEFAULT_MODEL_POOLS["bedrock"]
    assert row["reason"] == "Enabled the models already in use"


def test_migration_never_drops_a_default_in_use_for_an_unused_one(before_pools):
    conn, upgrade = before_pools
    _settings(conn, "openrouter", SONNET)
    _in_use(conn, runs=[("openrouter/deepseek/deepseek-r1-0528", 3), ("openrouter/lab/new", 4)])
    ids = _ids_of(upgrade())
    assert ids[:3] == [SONNET, "deepseek/deepseek-r1-0528", "lab/new"]
    assert len(ids) == 10 and "google/gemini-3.5-flash" not in ids


def test_migration_keeps_the_latest_10_when_more_are_in_use(before_pools):
    conn, upgrade = before_pools
    _settings(conn, "openrouter", "lab/lead", "lab/specialist")
    _in_use(conn, runs=[(f"openrouter/lab/m{n}", n) for n in range(1, 12)])
    row = upgrade()
    assert _ids_of(row) == ["lab/lead", "lab/specialist", *(f"lab/m{n}" for n in range(1, 9))]
    assert "OpenRouter had 13 models in use" in row["reason"] and "10 in all" in row["reason"]


def test_migration_reads_bedrock_runs_by_their_own_name(before_pools):
    conn, upgrade = before_pools
    _settings(conn, "bedrock", BEDROCK_SONNET)
    _in_use(conn, runs=[("amazon-bedrock/amazon.nova-micro-v1:0", 1), ("openrouter/lab/other", 1)])
    row = upgrade()
    assert _ids_of(row, "bedrock")[:2] == [BEDROCK_SONNET, "amazon.nova-micro-v1:0"]
    assert row["model_pools"]["openrouter"] == DEFAULT_MODEL_POOLS["openrouter"]


def test_migration_without_any_settings_row(before_pools):
    conn, upgrade = before_pools
    conn.execute("truncate platform_config")
    assert upgrade() is None
