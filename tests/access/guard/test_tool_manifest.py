from __future__ import annotations

from tests.access.guard.helpers import SESSION_SVC_DIR


def test_agent_tools_manifest_pinned_hash_and_routes():
    """Guard against accidental drift between core's agent_tools_manifest.json and conclave-agents."""
    import hashlib
    import json

    manifest_path = SESSION_SVC_DIR / "agents" / "agent_tools_manifest.json"
    raw = manifest_path.read_bytes()
    assert (
        hashlib.sha256(raw).hexdigest() == "e46d2c7e37958f503e1c951adb59b0bcaf80c6b91acd63c0ed4723ae793a4644"
    )
    tools = json.loads(raw.decode("utf-8"))
    assert len(tools) == 105
    assert any(t["name"] == "events.emit" and t["path"] == "/v1/bus-events/emit" for t in tools)
