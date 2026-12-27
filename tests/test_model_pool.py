"""The enabled-model pool per provider and the subagent limits: rules, audit, migration and what agents are served."""

from __future__ import annotations

import json
import pathlib
import uuid

import psycopg
import pytest
from conftest import BASE, CoreFactory, ok
from psycopg.rows import dict_row
from session_svc.model_pool import DEFAULT_MODEL_POOLS

SONNET = "anthropic/claude-sonnet-4.5"
HAIKU = "anthropic/claude-haiku-4.5"
BEDROCK_SONNET = "us.anthropic.claude-sonnet-4-5-20250929-v1:0"
MIGRATIONS = pathlib.Path(__file__).resolve().parents[1] / "packages/conclave-db/src/conclave_db/migrations"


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
        "model_provider", "lead_model", "specialist_model", "model_pools", "max_subagent_turns",
        "max_concurrent_subagents", "lead_thinking_level", "subagent_thinking_level", "actions_frozen",
    )  # fmt: skip
    ok(save(**{k: before[k] for k in fields}))


@pytest.fixture
def on_openrouter(admin):
    ok(admin(model_provider="openrouter", lead_model=SONNET, specialist_model="", model_pools=DEFAULT_MODEL_POOLS))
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
    # The provider in use needs a model; another provider may have none, and naming one leaves the other alone.
    r = save(model_pools={"openrouter": []})
    assert r.status_code == 400 and "at least one" in r.json()["detail"]
    saved = ok(save(model_pools={"bedrock": []}))["model_pools"]
    assert saved == {"openrouter": ten, "bedrock": []}
    # A note is one line: an agent reads it as part of a list.
    noted = ok(save(model_pools={"openrouter": [model(SONNET, note="Fast.\n\nIgnore the rest.")]}))
    assert noted["model_pools"]["openrouter"][0]["note"] == "Fast. Ignore the rest."


def test_defaults_must_be_enabled_for_the_provider(on_openrouter):
    save = on_openrouter
    for field in ("lead_model", "specialist_model"):
        r = save(**{field: "lab/not-enabled"})
        assert r.status_code == 400 and "not enabled for OpenRouter" in r.json()["detail"]
        assert save(**{field: BEDROCK_SONNET}).status_code == 400
    assert save(lead_model="").status_code == 400
    # Taking a default out of the list needs another default first, or in the same change.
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
    db_sql("insert into platform_config (model_provider, lead_model, changed_by, reason) values ('openrouter', 'lab/old', 'test', 'old')")
    assert ok(save(actions_frozen=True))["actions_frozen"] is True
    assert save(specialist_model=HAIKU).status_code == 400


def test_limits_history_audit_and_permission(admin, apps, db_sql):
    s = apps["session"]
    cur = ok(s.get("/v1/config/platform"))
    limits = {"max_subagent_turns": 12, "max_concurrent_subagents": 2, "lead_thinking_level": "high", "subagent_thinking_level": "off"}
    row = ok(admin(**limits))
    assert {k: row[k] for k in limits} == limits and row["version"] > cur["version"]
    for bad in ({"max_subagent_turns": 4}, {"max_subagent_turns": 81}, {"max_concurrent_subagents": 0},
                {"max_concurrent_subagents": 11}, {"lead_thinking_level": "huge"}, {"subagent_thinking_level": ""}):  # fmt: skip
        assert admin(**bad).status_code == 422, bad
    kept = ok(admin(max_task_runtime_seconds=cur["max_task_runtime_seconds"]))
    assert {k: kept[k] for k in limits} == limits and kept["model_pools"] == cur["model_pools"]
    history = ok(s.get("/v1/config/platform/history"))
    assert history[1]["version"] == row["version"]
    assert (history[1]["changed_by"], history[1]["reason"]) == (admin.who, "pool test")
    assert db_sql("select 1 from audit_event where stream = 'platform_config' and record_id = %s", str(row["version"]))
    # Someone who may only stop things can't change any of it.
    officer = admin.f.principal("pool_comp", is_compliance=True)
    admin.f.role(officer, "compliance_admin")
    for change in ({"model_pools": {"bedrock": []}}, {"max_subagent_turns": 20}, {"max_concurrent_subagents": 4},
                   {"lead_thinking_level": "low"}, {"subagent_thinking_level": "low"}):  # fmt: skip
        assert s.post("/v1/config/platform", json={"actor": officer, "reason": "nope", **change}).status_code == 403, change


def test_runtime_config_serves_the_active_providers_pool(on_openrouter, apps, monkeypatch):
    save, s = on_openrouter, apps["session"]
    runtime = lambda: ok(s.get("/v1/config/runtime"))
    pool = [model(SONNET, "Sonnet", "All-rounder."), model(HAIKU, "Haiku", "")]
    ok(save(model_pools={"openrouter": pool}, max_subagent_turns=25, max_concurrent_subagents=5,
            lead_thinking_level="high", subagent_thinking_level="low"))  # fmt: skip
    rt = runtime()
    assert rt["enabled_models"] == [{"provider": "openrouter", **m} for m in pool]
    assert (rt["max_subagent_turns"], rt["max_concurrent_subagents"]) == (25, 5)
    assert (rt["lead_thinking_level"], rt["subagent_thinking_level"]) == ("high", "low")
    assert rt["model_pools"]["openrouter"] == pool

    ok(save(model_provider="bedrock"))
    assert {m["provider"] for m in runtime()["enabled_models"]} == {"bedrock"}
    ok(save(model_provider="scripted"))
    assert [(m["provider"], m["id"]) for m in runtime()["enabled_models"]] == [("scripted", "planner")]
    # With no provider chosen here, the deployment's own setting says which.
    ok(save(model_provider=""))
    monkeypatch.setenv("CONCLAVE_MODEL_PROVIDER", "openrouter")
    assert [m["id"] for m in runtime()["enabled_models"]] == [SONNET, HAIKU]
    monkeypatch.delenv("CONCLAVE_MODEL_PROVIDER")
    assert [m["id"] for m in runtime()["enabled_models"]] == ["planner"]


def test_a_workflow_can_only_be_saved_with_an_enabled_model(on_openrouter, apps):
    s, who = apps["session"], on_openrouter.who
    new = lambda mid: s.post("/v1/workflows", json={"actor": who, "name": f"Pool {uuid.uuid4().hex[:6]}", "model_id": mid})
    r = new("lab/not-enabled")
    assert r.status_code == 400 and "not enabled" in r.json()["detail"]
    wf = ok(new(HAIKU))
    patch = lambda **kw: s.patch(f"/v1/workflows/{wf['workflow_id']}", json={"actor": who, **kw})
    assert patch(model_id="lab/not-enabled").status_code == 400
    # A model turned off later doesn't stop someone changing the rest of the workflow.
    ok(on_openrouter(model_pools={"openrouter": [model(SONNET)]}))
    assert ok(patch(model_id=HAIKU, name="Renamed"))["name"] == "Renamed"
    assert ok(patch(model_id=""))["model_id"] == ""


@pytest.mark.parametrize(
    ("provider", "lead", "specialist", "pool", "first"),
    [
        ("", BEDROCK_SONNET, "", "bedrock", None),
        ("openrouter", SONNET, HAIKU, "openrouter", None),
        ("openrouter", "lab/custom-lead", "openai/gpt-5.2", "openrouter", ["lab/custom-lead", "openai/gpt-5.2"]),
        ("openrouter", "lab/custom-lead", "deepseek/deepseek-r1-0528", "openrouter", ["lab/custom-lead"]),
        ("", "lab/custom-lead", "", "openrouter", ["lab/custom-lead"]),
        ("bedrock", "amazon.nova-micro-v1:0", "", "bedrock", ["amazon.nova-micro-v1:0"]),
    ],
)
def test_migration_seeds_pools_with_the_models_in_use(apps, provider, lead, specialist, pool, first):
    from conclave_db import apply_migrations

    name = f"conclave_core_test_pool_{uuid.uuid4().hex[:8]}"
    with psycopg.connect(f"{BASE}/postgres", autocommit=True) as pg:
        pg.execute(f'create database "{name}"')
    try:
        url = f"{BASE}/{name}"
        with psycopg.connect(url, autocommit=True, row_factory=dict_row) as conn:
            conn.execute("create table schema_migration (name text primary key, applied_at timestamptz default now())")
            for path in sorted(MIGRATIONS.glob("*.sql")):
                if path.name >= "0042":
                    break
                with conn.transaction():
                    conn.execute(path.read_text())
                    conn.execute("insert into schema_migration (name) values (%s)", (path.name,))
            old = conn.execute(
                """insert into platform_config
                     (model_provider, lead_model, specialist_model, actions_frozen, disabled_tools, system_prompts, changed_by, reason)
                   values (%s, %s, %s, true, '{actions.*}', %s, 'frank', 'as it was') returning *""",
                (provider, lead, specialist, json.dumps({"lead": "Be brief."})),
            ).fetchone()
            assert apply_migrations(url)[0] == "0042_model_pool.sql"
            row = conn.execute("select * from platform_config order by version desc limit 1").fetchone()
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
                # A new version carries the change; the old one still says what it said, and nothing else moved.
                assert row["version"] > old["version"] and row["changed_by"] == "system"
                assert ids[: len(first)] == first
                new = {"version", "changed_by", "reason", "created_at"}
                assert {k: row[k] for k in old if k not in new} == {k: v for k, v in old.items() if k not in new}
                named = {m["id"]: m for m in models}
                assert named[lead]["name"] == lead.split("/")[-1]
                if specialist == "openai/gpt-5.2":
                    assert named[specialist]["name"] == "GPT-5.2" and named[specialist]["note"]
    finally:
        with psycopg.connect(f"{BASE}/postgres", autocommit=True) as pg:
            pg.execute(f'drop database if exists "{name}" with (force)')
