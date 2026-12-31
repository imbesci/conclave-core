from __future__ import annotations

from tests.access.guard.helpers import SESSION_SVC_DIR


def test_agent_tools_manifest_pinned_hash_and_routes():
    """Guard against accidental drift between core's agent_tools_manifest.json and conclave-agents."""
    import hashlib
    import json

    manifest_path = SESSION_SVC_DIR / "agents" / "agent_tools_manifest.json"
    raw = manifest_path.read_bytes()
    assert (
        hashlib.sha256(raw).hexdigest() == "f83cb8acb83e1c19e6d00697303e29ce93f20e2bc6320870b0c38d5aa978eda8"
    )
    tools = json.loads(raw.decode("utf-8"))
    assert len(tools) == 105
    assert any(t["name"] == "events.emit" and t["path"] == "/v1/bus-events/emit" for t in tools)
