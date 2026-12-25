"""Tests for server-backed per-user UI and workspace preferences."""

from __future__ import annotations

import uuid


def _new_user(s, tag: str) -> str:
    pid = f"pref_{tag}_{uuid.uuid4().hex[:6]}"
    s.post(
        "/v1/principals",
        json={"principal_id": pid, "display_name": f"Pref {tag}", "groups": []},
    ).raise_for_status()
    return pid


def test_user_preferences_defaults_patch_merge_and_isolation(apps):
    s = apps["session"]
    u1 = _new_user(s, "one")
    u2 = _new_user(s, "two")

    # Defaults before any row exists.
    r0 = s.get(f"/v1/principals/{u1}/preferences")
    assert r0.status_code == 200, r0.text
    d0 = r0.json()
    assert d0["principal_id"] == u1
    assert d0["theme"] == "light"
    assert d0["density"] == "comfortable"
    assert d0["enter_to_send"] is True
    assert d0["default_model"] == ""
    assert d0["default_thinking"] == ""
    assert d0["extras"] == {}

    # Partial PATCH updates only specified fields and persists across reads.
    r1 = s.patch(
        f"/v1/principals/{u1}/preferences",
        json={
            "theme": "dark",
            "density": "compact",
            "enter_to_send": False,
            "default_model": "google/gemini-4-neon",
            "default_thinking": "high",
            "extras": {"sidebar_collapsed": True, "recent_currency": "USD"},
        },
    )
    assert r1.status_code == 200, r1.text
    d1 = r1.json()
    assert d1["theme"] == "dark"
    assert d1["density"] == "compact"
    assert d1["enter_to_send"] is False
    assert d1["default_model"] == "google/gemini-4-neon"
    assert d1["default_thinking"] == "high"
    assert d1["extras"] == {"sidebar_collapsed": True, "recent_currency": "USD"}
    assert d1["updated_at"] is not None

    # Second partial PATCH keeps prior fields and shallow-merges extras (null deletes a key).
    r2 = s.patch(
        f"/v1/principals/{u1}/preferences",
        json={"theme": "system", "extras": {"recent_currency": None, "table_wrap": False}},
    )
    assert r2.status_code == 200, r2.text
    d2 = r2.json()
    assert d2["theme"] == "system"
    assert d2["density"] == "compact"
    assert d2["enter_to_send"] is False
    assert d2["default_model"] == "google/gemini-4-neon"
    assert d2["extras"] == {"sidebar_collapsed": True, "table_wrap": False}

    # Another user is completely isolated and unaffected.
    d_other = s.get(f"/v1/principals/{u2}/preferences").json()
    assert d_other["theme"] == "light"
    assert d_other["extras"] == {}


def test_user_preferences_validation_and_unknown_user(apps):
    s = apps["session"]
    u = _new_user(s, "val")

    # Unknown principal rejected by require_active_principal.
    assert s.get("/v1/principals/does_not_exist_pref/preferences").status_code in (403, 404)
    assert s.patch("/v1/principals/does_not_exist_pref/preferences", json={"theme": "dark"}).status_code in (403, 404)

    # Invalid enum values rejected.
    assert s.patch(f"/v1/principals/{u}/preferences", json={"theme": "neon"}).status_code == 422
    assert s.patch(f"/v1/principals/{u}/preferences", json={"density": "giant"}).status_code == 422
    assert s.patch(f"/v1/principals/{u}/preferences", json={"default_thinking": "galaxy"}).status_code == 422

    # Invalid extra key or nested object rejected.
    assert s.patch(f"/v1/principals/{u}/preferences", json={"extras": {"bad key!": 1}}).status_code == 400
    assert s.patch(f"/v1/principals/{u}/preferences", json={"extras": {"nested": {"a": 1}}}).status_code == 400
