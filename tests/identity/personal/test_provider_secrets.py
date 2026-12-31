from __future__ import annotations

from tests.conftest import ok


def test_encrypted_write_only_provider_secrets_and_model_provider(ext_world):
    s = ext_world.s

    assert s.get("/v1/config/provider-secrets", params={"actor": "ps_ana"}).status_code == 403
    assert (
        s.put(
            "/v1/config/provider-secrets/openrouter",
            json={"actor": "ps_ana", "api_key": "sk-or-v1-secretkey9999"},
        ).status_code
        == 403
    )

    raw_key = "sk-or-v1-testsecretvalue1234567890abcd"
    put_res = s.put(
        "/v1/config/provider-secrets/openrouter",
        json={"actor": "ps_admin", "api_key": raw_key, "reason": "Enable OpenRouter testing"},
    )
    assert put_res.status_code == 200 and raw_key not in put_res.text
    assert put_res.json()["configured"] is True and put_res.json()["hint"].endswith("abcd")

    meta = s.get("/v1/config/provider-secrets", params={"actor": "ps_admin"})
    assert (
        meta.status_code == 200
        and raw_key not in meta.text
        and meta.json()["openrouter"]["source"] == "stored"
    )

    assert ok(s.get("/v1/internal/provider-secrets/openrouter"), 200)["api_key"] == raw_key

    ok(
        s.post(
            "/v1/config/platform",
            json={
                "actor": "ps_admin",
                "reason": "Switch to OpenRouter",
                "model_provider": "openrouter",
                "lead_model": "anthropic/claude-sonnet-4.5",
                "specialist_model": "google/gemini-2.5-flash",
                "model_pools": {
                    "openrouter": [
                        {"id": "anthropic/claude-sonnet-4.5", "name": "Claude Sonnet 4.5"},
                        {"id": "google/gemini-2.5-flash", "name": "Gemini 2.5 Flash"},
                    ]
                },
            },
        ),
        200,
    )
    rt = s.get("/v1/config/runtime").json()
    assert (
        rt["model_provider"],
        rt["lead_model"],
        rt["specialist_model"],
        rt["openrouter_secret_stored"],
    ) == (
        "openrouter",
        "anthropic/claude-sonnet-4.5",
        "google/gemini-2.5-flash",
        True,
    )
    assert raw_key not in str(rt)

    assert (
        ok(s.delete("/v1/config/provider-secrets/openrouter", params={"actor": "ps_admin"}), 200)[
            "configured"
        ]
        is False
    )
    assert s.get("/v1/internal/provider-secrets/openrouter").json()["configured"] is False

    assert (
        s.post(
            "/v1/config/platform",
            json={
                "actor": "ps_admin",
                "reason": "Invalid model check",
                "model_provider": "openrouter",
                "lead_model": "us.anthropic.claude-sonnet-4-5-20250929-v1:0",
            },
        ).status_code
        == 400
    )

    short_key = "sk-123"
    err422 = s.put("/v1/config/provider-secrets/openrouter", json={"actor": "ps_admin", "api_key": short_key})
    assert err422.status_code == 422 and short_key not in err422.text
    ok(
        s.post(
            "/v1/config/platform",
            json={"actor": "ps_admin", "reason": "Restore default provider", "model_provider": ""},
        )
    )
