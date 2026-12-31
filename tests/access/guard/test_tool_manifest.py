from __future__ import annotations

from tests.access.guard.helpers import SESSION_SVC_DIR


def test_agent_tools_manifest_pinned_hash_and_routes():
    """Guard against accidental drift between core's agent_tools_manifest.json and conclave-agents."""
    import hashlib
    import json

    manifest_path = SESSION_SVC_DIR / "agents" / "agent_tools_manifest.json"
    raw = manifest_path.read_bytes()
    assert (
        hashlib.sha256(raw).hexdigest() == "72af6e8e0a860aeef9920c63e14f5c28861ca64bafb1299995265f25c6d23282"
    )
    tools = json.loads(raw.decode("utf-8"))
    assert len(tools) == 105
    assert any(t["name"] == "events.emit" and t["path"] == "/v1/bus-events/emit" for t in tools)
