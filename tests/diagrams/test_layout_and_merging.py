from __future__ import annotations

import pytest
from session_svc.diagrams.model import compiling, describing, limits, merging, sanitizing
from session_svc.diagrams.model import indices as model_indices
from session_svc.diagrams.model.patching import applying

from tests.diagrams.helpers import _rect


def test_compile_semantic_spec_auto_layout_magnetic_arrows_frames_and_indices():
    doc = compiling.compile_semantic_spec(
        title="Payment Architecture",
        description="Client to settlement ledger",
        layout="lr",
        nodes=[
            {"id": "core_zone", "type": "frame", "label": "Core Services"},
            {"id": "client", "type": "ellipse", "label": "Web App", "color": "blue"},
            {
                "id": "api",
                "type": "rectangle",
                "label": "Gateway API",
                "color": "indigo",
                "frameId": "core_zone",
            },
            {
                "id": "ledger",
                "type": "rectangle",
                "label": "Ledger DB",
                "color": "green",
                "frameId": "core_zone",
            },
        ],
        edges=[
            {"id": "e1", "from": "client", "to": "api", "label": "HTTPS"},
            {"id": "e2", "from": "api", "to": "ledger", "label": "SQL"},
        ],
    )
    assert doc["type"] == "excalidraw" and doc["version"] == 2
    by_id = {e["id"]: e for e in doc["elements"]}

    indices = [e.get("index") for e in doc["elements"]]
    assert all(isinstance(i, str) and len(i) >= 2 for i in indices)
    assert indices == sorted(indices) and len(set(indices)) == len(indices)

    assert by_id["client"]["x"] < by_id["api"]["x"] < by_id["ledger"]["x"]

    assert {"text", "arrow"} <= {b["type"] for b in by_id["api"]["boundElements"]}
    assert by_id["e1"]["startBinding"]["elementId"] == "client"
    assert by_id["e1"]["endBinding"]["elementId"] == "api"

    fr = by_id["core_zone"]
    assert fr["x"] < by_id["api"]["x"]
    assert fr["x"] + fr["width"] > by_id["ledger"]["x"] + by_id["ledger"]["width"]

    sem = describing.summarize_semantic(doc)
    assert (sem["frame_count"], sem["node_count"], sem["edge_count"]) == (1, 3, 2)
    assert any(e["from"] == "client" and e["to"] == "api" and e["label"] == "HTTPS" for e in sem["edges"])


def test_compile_semantic_spec_cyclic_graph_does_not_crash():
    """M13: State machines with cycles (idle->running, idle->paused, running<->paused) must lay out cleanly."""
    doc = compiling.compile_semantic_spec(
        title="Task State Machine",
        layout="lr",
        nodes=[
            {"id": "idle", "type": "ellipse", "label": "Idle"},
            {"id": "running", "type": "rectangle", "label": "Running"},
            {"id": "paused", "type": "rectangle", "label": "Paused"},
        ],
        edges=[
            {"from": "idle", "to": "running"},
            {"from": "idle", "to": "paused"},
            {"from": "running", "to": "paused"},
            {"from": "paused", "to": "running"},
        ],
    )
    sem = describing.summarize_semantic(doc)
    assert (sem["node_count"], sem["edge_count"]) == (3, 4)


def test_compile_semantic_spec_returns_actionable_problems():
    with pytest.raises(limits.DiagramProblems) as exc_info:
        compiling.compile_semantic_spec(
            title="Bad Diagram",
            nodes=[{"id": "a", "type": "rectangle", "label": "A", "frameId": "missing_frame"}],
            edges=[{"from": "a", "to": "missing_node"}],
        )
    joined = " | ".join(exc_info.value.problems)
    assert "missing_frame" in joined and "missing_node" in joined


def test_apply_patch_preserves_human_freedraw_and_reroutes_arrows():
    v1 = compiling.compile_semantic_spec(
        title="Co-edit Canvas",
        nodes=[
            {"id": "z1", "type": "frame", "label": "Zone 1"},
            {
                "id": "a",
                "type": "rectangle",
                "label": "Intake",
                "x": 100,
                "y": 100,
                "width": 160,
                "height": 70,
                "frameId": "z1",
            },
            {
                "id": "b",
                "type": "rectangle",
                "label": "Review",
                "x": 400,
                "y": 100,
                "width": 160,
                "height": 70,
            },
        ],
        edges=[{"id": "e1", "from": "a", "to": "b", "label": "Next"}],
    )
    v1["elements"].append(
        {
            "id": "human_sketch_1",
            "type": "freedraw",
            "x": 50,
            "y": 300,
            "width": 120,
            "height": 40,
            "points": [[0, 0], [40, 10], [120, 40]],
            "strokeColor": "#dc2626",
            "version": 3,
            "versionNonce": 999,
            "isDeleted": False,
        }
    )
    old_arrow_x = next(e["x"] for e in v1["elements"] if e["id"] == "e1")

    v2 = applying.apply_patch(
        v1,
        update_nodes=[{"id": "b", "x": 650, "y": 240, "label": "Compliance Review"}],
        add_nodes=[
            {"id": "c", "type": "ellipse", "label": "Approved", "color": "green"},
            {"id": "a2", "type": "rectangle", "label": "Intake Child", "frameId": "z1"},
        ],
        add_edges=[{"id": "e2", "from": "b", "to": "c", "label": "Cleared"}],
    )
    by_id = {e["id"]: e for e in v2["elements"]}
    assert "human_sketch_1" in by_id and not by_id["human_sketch_1"]["isDeleted"]
    assert by_id["e1"]["x"] != old_arrow_x or by_id["e1"]["points"][-1][1] > 0
    assert by_id["z1"]["x"] + by_id["z1"]["width"] >= by_id["a2"]["x"] + by_id["a2"]["width"]

    v3 = applying.apply_patch(
        v2,
        remove_ids=["c"],
        add_nodes=[{"id": "c", "type": "ellipse", "label": "Reborn Approved", "color": "blue"}],
        update_edges=[{"id": "e1", "from": "a", "to": "c", "label": "Direct"}],
    )
    c_matches = [e for e in v3["elements"] if e["id"] == "c"]
    assert len(c_matches) == 1 and not c_matches[0]["isDeleted"]
    assert next(e for e in v3["elements"] if e["id"] == "e1")["endBinding"]["elementId"] == "c"

    for kw, expected in (
        ({"update_nodes": [{"id": "e1", "width": 500}]}, "update_edges"),
        (
            {"add_nodes": [{"id": "x1", "type": "rectangle", "label": "X", "frameId": "no_such_frame"}]},
            "no_such_frame",
        ),
        ({"update_edges": [{"id": "e1", "bogus_field": 123}]}, "bogus_field"),
    ):
        with pytest.raises(limits.DiagramProblems) as exc:
            applying.apply_patch(v3, **kw)
        assert expected in str(exc.value)


def test_reconcile_elements_excalidraw_tie_break_order_independence_version_clamp_and_link_policy():
    """Verifies M5 (link policy), M8 (lower versionNonce wins ties), L2 (version clamping), and M12 (tombstones)."""
    el_a = _rect("n1", 10, 10, 100, 50, version=2, versionNonce=50)
    el_b = _rect("n1", 90, 40, 100, 50, version=2, versionNonce=10)
    assert merging.reconcile_elements([el_a], [el_b])[0][0]["x"] == 90
    assert merging.reconcile_elements([el_b], [el_a])[0][0]["x"] == 90

    m_dup, ch_dup, sb_dup = merging.reconcile_elements_with_sync(
        [el_a], [_rect("dup_el", version=87, versionNonce=11)], clamp_version_jumps=True
    )
    assert len(ch_dup) == 1 and m_dup[-1]["version"] == 87 and sb_dup == []

    m_poison, _, sb_poison = merging.reconcile_elements_with_sync(
        [el_a],
        [_rect("n1", 500, 500, 100, 50, version=2_000_000_000, versionNonce=1)],
        clamp_version_jumps=True,
    )
    clamped = 2 + limits.MAX_VERSION_JUMP_EXISTING
    assert m_poison[0]["version"] == clamped and len(sb_poison) == 1 and sb_poison[0]["version"] == clamped

    assert (
        merging.reconcile_elements_with_sync(
            [el_a], [{"id": "ghost_del", "type": "rectangle", "isDeleted": True}]
        )[1]
        == []
    )

    z_els = [
        {"id": "front", "type": "rectangle", "index": "a5"},
        {"id": "back", "type": "rectangle", "index": "a0"},
        {"id": "new_no_idx", "type": "rectangle"},
    ]
    model_indices.assign_missing_indices(z_els)
    assert [e["id"] for e in z_els] == ["back", "front", "new_no_idx"]
    assert z_els[0]["index"] < z_els[1]["index"] < z_els[2]["index"]

    corpus = describing.dlp_scan_corpus(
        elements=[
            {"id": "t1", "type": "text", "text": "AKIAIOSFOD"},
            {"id": "decoy", "type": "text", "text": "totally benign decoy box"},
            {"id": "t2", "type": "text", "text": "NN7EXAMPLE"},
        ]
    )
    assert any("AKIAIOSFODNN7EXAMPLE" in s for s in corpus)

    for bad_link in (
        "javascript:alert(1)",
        "https://evil.example",
        "//evil.example",
        "/\\evil.example",
        "/\t/evil.example",
    ):
        san = sanitizing.sanitize_raw_element({"id": "lk", "type": "rectangle", "link": bad_link})
        assert san is not None and san["link"] is None, f"failed to strip {bad_link!r}"
    good = sanitizing.sanitize_raw_element(
        {"id": "lk", "type": "rectangle", "link": "/diagrams/art_123?tab=1"}
    )
    assert good is not None and good["link"] == "/diagrams/art_123?tab=1"

    san_dirty = sanitizing.sanitize_raw_element(
        {
            "id": "x1",
            "type": "rectangle",
            "strokeColor": "AKIAIOSFODNN7EXAMPLE",
            "customData": {"secret": "AKIAIOSFODNN7EXAMPLE"},
            "unknownKey": "boom",
        }
    )
    assert san_dirty is not None and "customData" not in san_dirty and "unknownKey" not in san_dirty
    assert san_dirty["strokeColor"] == "#1e293b"

    doc, warnings = merging.normalize_document(
        {
            "title": "Clean",
            "elements": [
                _rect("live1", 0, 0, isDeleted=False),
                _rect("dead1", 0, 0, isDeleted=True),
                {"id": "img1", "type": "image", "x": 0, "y": 0, "width": 80, "height": 40},
            ],
        },
        strip_deleted=True,
    )
    assert [e["id"] for e in doc["elements"]] == ["live1"] and warnings and "image" in warnings[0]


def test_reserved_connector_id_and_pointer_sanitization(apps):
    """M16: 'diagrams' is reserved; C3: malformed pointers never raise in sanitize_pointer or DiagramLiveHub."""
    from session_svc.config import connector_ids
    from session_svc.diagrams.live_editing.hub import DiagramLiveHub
    from session_svc.diagrams.live_editing.pointers import sanitize_pointer

    assert "diagrams" in connector_ids._RESERVED_CONNECTOR_IDS
    for bad_ptr in (
        None,
        "abc",
        [1, 2],
        {"x": "abc", "y": 1},
        {"x": float("nan"), "y": 0},
        {"x": 10**400, "y": 0},
        {"x": True, "y": 0},
    ):
        assert sanitize_pointer(bad_ptr) is None
    assert sanitize_pointer({"x": 12.345, "y": -50, "tool": "laser"}) == {
        "x": 12.35,
        "y": -50.0,
        "tool": "laser",
    }

    DiagramLiveHub().apply_pg_event(
        {
            "type": "diagram_op",
            "space_id": "sp1",
            "series_id": "ser1",
            "op": "cursor",
            "client_id": "c1",
            "principal_id": "ana",
            "pointer": {"x": "not-a-number", "y": 10**400},
        }
    )
