"""Core unit + integration tests for collaborative Excalidraw diagrams: model, auto-layout, live sync, agent tools, IFC, DLP, and search."""

from __future__ import annotations

import json
import uuid

import pytest
from session_svc import diagram_model as dm

# ------------------------------------------------------------------ Pure unit tests for diagram_model


def test_compile_semantic_spec_auto_layout_magnetic_arrows_frames_and_indices():
    doc = dm.compile_semantic_spec(
        title="Payment Architecture",
        description="Client to settlement ledger",
        layout="lr",
        nodes=[
            {"id": "core_zone", "type": "frame", "label": "Core Services"},
            {"id": "client", "type": "ellipse", "label": "Web App", "color": "blue"},
            {"id": "api", "type": "rectangle", "label": "Gateway API", "color": "indigo", "frameId": "core_zone"},
            {"id": "ledger", "type": "rectangle", "label": "Ledger DB", "color": "green", "frameId": "core_zone"},
        ],
        edges=[
            {"id": "e1", "from": "client", "to": "api", "label": "HTTPS"},
            {"id": "e2", "from": "api", "to": "ledger", "label": "SQL"},
        ],
    )
    assert doc["type"] == "excalidraw"
    assert doc["version"] == 2
    by_id = {e["id"]: e for e in doc["elements"]}

    # M7: Every compiled element carries a valid, strictly increasing fractional index
    indices = [e.get("index") for e in doc["elements"]]
    assert all(isinstance(i, str) and len(i) >= 2 for i in indices)
    assert indices == sorted(indices) and len(set(indices)) == len(indices)

    # Nodes placed left-to-right in strict topological order (client.x < api.x < ledger.x)
    assert by_id["client"]["x"] < by_id["api"]["x"] < by_id["ledger"]["x"]

    # Bound labels attached to shapes and arrows
    api_bounds = {b["type"] for b in by_id["api"]["boundElements"]}
    assert "text" in api_bounds and "arrow" in api_bounds

    # Arrow bindings point to exact source & destination IDs
    assert by_id["e1"]["startBinding"]["elementId"] == "client"
    assert by_id["e1"]["endBinding"]["elementId"] == "api"

    # Frame automatically encompasses both api and ledger
    fr = by_id["core_zone"]
    assert fr["x"] < by_id["api"]["x"]
    assert fr["x"] + fr["width"] > by_id["ledger"]["x"] + by_id["ledger"]["width"]

    sem = dm.summarize_semantic(doc)
    assert sem["frame_count"] == 1
    assert sem["node_count"] == 3
    assert sem["edge_count"] == 2
    assert any(e["from"] == "client" and e["to"] == "api" and e["label"] == "HTTPS" for e in sem["edges"])


def test_compile_semantic_spec_cyclic_graph_does_not_crash():
    """M13: State machines with cycles (idle->running, idle->paused, running<->paused) must lay out cleanly."""
    doc = dm.compile_semantic_spec(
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
    sem = dm.summarize_semantic(doc)
    assert sem["node_count"] == 3
    assert sem["edge_count"] == 4


def test_compile_semantic_spec_returns_actionable_problems():
    with pytest.raises(dm.DiagramProblems) as exc_info:
        dm.compile_semantic_spec(
            title="Bad Diagram",
            nodes=[{"id": "a", "type": "rectangle", "label": "A", "frameId": "missing_frame"}],
            edges=[{"from": "a", "to": "missing_node"}],
        )
    joined = " | ".join(exc_info.value.problems)
    assert "missing_frame" in joined
    assert "missing_node" in joined


def test_apply_patch_preserves_human_freedraw_reroutes_arrows_and_fixes_m14():
    v1 = dm.compile_semantic_spec(
        title="Co-edit Canvas",
        nodes=[
            {"id": "z1", "type": "frame", "label": "Zone 1"},
            {"id": "a", "type": "rectangle", "label": "Intake", "x": 100, "y": 100, "width": 160, "height": 70, "frameId": "z1"},
            {"id": "b", "type": "rectangle", "label": "Review", "x": 400, "y": 100, "width": 160, "height": 70},
        ],
        edges=[{"id": "e1", "from": "a", "to": "b", "label": "Next"}],
    )
    # Simulate a human drawing a freehand highlight stroke directly in Excalidraw.
    human_stroke = {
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
    v1["elements"].append(human_stroke)
    old_arrow_x = next(e["x"] for e in v1["elements"] if e["id"] == "e1")

    # M14: Add node to frame z1 -> frame refits; remove+re-add ID replaces in place; update_edges reconnects `to`
    v2 = dm.apply_patch(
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
    # Frame z1 refitted around newly added child a2
    assert by_id["z1"]["x"] + by_id["z1"]["width"] >= by_id["a2"]["x"] + by_id["a2"]["width"]

    # M14: Removing and re-adding same id produces single non-deleted element (no duplicate IDs)
    v3 = dm.apply_patch(
        v2,
        remove_ids=["c"],
        add_nodes=[{"id": "c", "type": "ellipse", "label": "Reborn Approved", "color": "blue"}],
        update_edges=[{"id": "e1", "from": "a", "to": "c", "label": "Direct"}],
    )
    c_matches = [e for e in v3["elements"] if e["id"] == "c"]
    assert len(c_matches) == 1 and not c_matches[0]["isDeleted"]
    e1_after = next(e for e in v3["elements"] if e["id"] == "e1")
    assert e1_after["endBinding"]["elementId"] == "c"

    # M14: update_nodes on an arrow is rejected
    with pytest.raises(dm.DiagramProblems) as exc_arrow:
        dm.apply_patch(v3, update_nodes=[{"id": "e1", "width": 500}])
    assert "update_edges" in str(exc_arrow.value)

    # M14: add_nodes with unknown frameId is rejected
    with pytest.raises(dm.DiagramProblems) as exc_frame:
        dm.apply_patch(v3, add_nodes=[{"id": "x1", "type": "rectangle", "label": "X", "frameId": "no_such_frame"}])
    assert "no_such_frame" in str(exc_frame.value)

    # M14: update_edges with unsupported key is rejected
    with pytest.raises(dm.DiagramProblems) as exc_key:
        dm.apply_patch(v3, update_edges=[{"id": "e1", "bogus_field": 123}])
    assert "bogus_field" in str(exc_key.value)


def test_reconcile_elements_excalidraw_tie_break_order_independence_version_clamp_and_link_policy():
    """Verifies M5 (link policy), M8 (lower versionNonce wins ties), L2 (version clamping), and M12 (tombstones)."""
    # M8: Higher version wins; equal version keeps LOWER versionNonce (matches Excalidraw 0.18.1)
    el_a = {"id": "n1", "type": "rectangle", "x": 10, "y": 10, "width": 100, "height": 50, "version": 2, "versionNonce": 50}
    el_b = {"id": "n1", "type": "rectangle", "x": 90, "y": 40, "width": 100, "height": 50, "version": 2, "versionNonce": 10}
    m_ab, _ = dm.reconcile_elements([el_a], [el_b])
    m_ba, _ = dm.reconcile_elements([el_b], [el_a])
    assert m_ab[0]["x"] == 90 and m_ba[0]["x"] == 90

    # L2 + N3: Hostile version=2_000_000_000 is clamped and returned in `sync_back`; legitimate duplicate v87 is NOT clamped!
    dup_v87 = {"id": "dup_el", "type": "rectangle", "x": 10, "y": 10, "width": 80, "height": 40, "version": 87, "versionNonce": 11}
    m_dup, ch_dup, sb_dup = dm.reconcile_elements_with_sync([el_a], [dup_v87], clamp_version_jumps=True)
    assert len(ch_dup) == 1 and m_dup[-1]["version"] == 87 and sb_dup == []

    poison = {"id": "n1", "type": "rectangle", "x": 500, "y": 500, "width": 100, "height": 50, "version": 2_000_000_000, "versionNonce": 1}
    m_poison, _, sb_poison = dm.reconcile_elements_with_sync([el_a], [poison], clamp_version_jumps=True)
    assert m_poison[0]["version"] == 2 + dm.MAX_VERSION_JUMP_EXISTING
    assert len(sb_poison) == 1 and sb_poison[0]["version"] == 2 + dm.MAX_VERSION_JUMP_EXISTING

    # N6: Incoming tombstone for an element not present on server is ignored (never marks live state dirty)
    _, ch_ghost, _ = dm.reconcile_elements_with_sync([el_a], [{"id": "ghost_del", "type": "rectangle", "isDeleted": True}])
    assert ch_ghost == []

    # N5: assign_missing_indices preserves human z-order ("Send to back" with lower fractional index appended at end)
    z_els = [
        {"id": "front", "type": "rectangle", "index": "a5"},
        {"id": "back", "type": "rectangle", "index": "a0"},
        {"id": "new_no_idx", "type": "rectangle"},
    ]
    dm.assign_missing_indices(z_els)
    assert [e["id"] for e in z_els] == ["back", "front", "new_no_idx"]
    assert z_els[0]["index"] < z_els[1]["index"] < z_els[2]["index"]

    # H1 residual: split secret with a decoy element in between is STILL caught by dlp_scan_corpus
    corpus = dm.dlp_scan_corpus(
        elements=[
            {"id": "t1", "type": "text", "text": "AKIAIOSFOD"},
            {"id": "decoy", "type": "text", "text": "totally benign decoy box"},
            {"id": "t2", "type": "text", "text": "NN7EXAMPLE"},
        ]
    )
    assert any("AKIAIOSFODNN7EXAMPLE" in s for s in corpus)

    # M5: Backslash, control chars, protocol-relative, and absolute links are stripped; valid relative path kept
    for bad_link in ("javascript:alert(1)", "https://evil.example", "//evil.example", "/\\evil.example", "/\t/evil.example"):
        san = dm.sanitize_raw_element({"id": "lk", "type": "rectangle", "link": bad_link})
        assert san is not None and san["link"] is None, f"failed to strip {bad_link!r}"
    good = dm.sanitize_raw_element({"id": "lk", "type": "rectangle", "link": "/diagrams/art_123?tab=1"})
    assert good is not None and good["link"] == "/diagrams/art_123?tab=1"

    # H1: Unknown/customData keys dropped strictly by allow-list
    dirty_el = {
        "id": "x1",
        "type": "rectangle",
        "strokeColor": "AKIAIOSFODNN7EXAMPLE",
        "customData": {"secret": "AKIAIOSFODNN7EXAMPLE"},
        "unknownKey": "boom",
    }
    san_dirty = dm.sanitize_raw_element(dirty_el)
    assert san_dirty is not None
    assert "customData" not in san_dirty and "unknownKey" not in san_dirty
    assert san_dirty["strokeColor"] == "#1e293b"

    # M12 & M15: normalize_document strips tombstones on persist and returns warnings for dropped types
    doc, warnings = dm.normalize_document(
        {
            "title": "Clean",
            "elements": [
                {"id": "live1", "type": "rectangle", "x": 0, "y": 0, "width": 80, "height": 40, "isDeleted": False},
                {"id": "dead1", "type": "rectangle", "x": 0, "y": 0, "width": 80, "height": 40, "isDeleted": True},
                {"id": "img1", "type": "image", "x": 0, "y": 0, "width": 80, "height": 40},
            ],
        },
        strip_deleted=True,
    )
    assert [e["id"] for e in doc["elements"]] == ["live1"]
    assert warnings and "image" in warnings[0]


def test_reserved_connector_id_and_pointer_sanitization_c3_m16(apps):
    """M16: 'diagrams' is reserved; C3: malformed pointers never raise in sanitize_pointer or DiagramLiveHub."""
    from session_svc import config_common
    from session_svc.diagram_live import DiagramLiveHub, sanitize_pointer

    assert "diagrams" in config_common._RESERVED_CONNECTOR_IDS
    for bad_ptr in (None, "abc", [1, 2], {"x": "abc", "y": 1}, {"x": float("nan"), "y": 0}, {"x": 10**400, "y": 0}, {"x": True, "y": 0}):
        assert sanitize_pointer(bad_ptr) is None
    assert sanitize_pointer({"x": 12.345, "y": -50, "tool": "laser"}) == {"x": 12.35, "y": -50.0, "tool": "laser"}

    local_hub = DiagramLiveHub()
    # Must never crash even if a corrupted PG notify frame reaches apply_pg_event
    local_hub.apply_pg_event(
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


def test_diagram_live_stream_delivers_out_of_order_events_n4(apps, world):
    """N4: Out-of-order cross-pod events (`seq+2` arriving before `seq+1`) must both be delivered, never dropped."""
    import asyncio

    from session_svc.diagram_live import DiagramLiveHub, diagram_hub

    s = apps["session"]
    v1 = s.post(
        f"/v1/spaces/{world['room']}/diagrams",
        json={"created_by": world["ana"], "title": "Out of order N4 test"},
    ).json()
    dg_id = v1["diagram_id"]
    series_id = v1["series_id"]

    # Stream from Core, then inject seq=3 BEFORE seq=2 via diagram_hub._apply_local_op (simulating cross-pod reorder)
    received: list[dict] = []
    with s.stream("GET", f"/v1/diagrams/{dg_id}/live-stream", params={"viewer": world["ana"]}) as resp:
        assert resp.status_code == 200
        it = resp.iter_lines()
        snap = json.loads(next(line[6:] for line in it if line.startswith("data: ")))
        base_seq = int(snap["seq"])

        diagram_hub.apply_pg_event(
            {
                "type": "diagram_op",
                "space_id": world["room"],
                "series_id": series_id,
                "op": "elements",
                "seq": base_seq + 2,
                "client_id": "c_other",
                "principal_id": world["ben"],
                "display_name": "Ben",
                "elements": [{"id": "el_seq2", "type": "rectangle"}],
                "_vis_epoch": 1,
                "_vis_labels": [],
            }
        )
        diagram_hub.apply_pg_event(
            {
                "type": "diagram_op",
                "space_id": world["room"],
                "series_id": series_id,
                "op": "elements",
                "seq": base_seq + 1,
                "client_id": "c_other",
                "principal_id": world["ben"],
                "display_name": "Ben",
                "elements": [{"id": "el_seq1", "type": "rectangle"}],
                "_vis_epoch": 1,
                "_vis_labels": [],
            }
        )

        for line in it:
            if line.startswith("data: "):
                received.append(json.loads(line[6:]))
                if len(received) == 2:
                    break

    assert [ev["seq"] for ev in received] == [base_seq + 2, base_seq + 1]

    # Also verify queue overflow triggers `_resync_needed` sentinel instead of silently dropping events (H3/N4).
    async def _check_overflow() -> dict:
        h = DiagramLiveHub()
        q, unsub = h.subscribe("ser_ovf")
        try:
            for i in range(q.maxsize):
                q.put_nowait({"type": "diagram_elements", "seq": i + 1})
            h._fanout(list(h._subs["ser_ovf"]), {"type": "diagram_elements", "seq": 999})
            await asyncio.sleep(0.02)
            return q.get_nowait()
        finally:
            unsub()

    sentinel = asyncio.run(_check_overflow())
    assert sentinel == {"type": "_resync_needed"}


# ------------------------------------------------------------------ Full Postgres integration tests


@pytest.fixture(scope="module")
def world(apps):
    s = apps["session"]
    tag = uuid.uuid4().hex[:6]
    g_credit = f"dg_cred_{tag}"
    g_secret = f"dg_sec_{tag}"
    for gid in (g_credit, g_secret):
        s.post("/v1/groups", json={"group_id": gid, "display_name": gid}).raise_for_status()

    people = {n: f"{n}_{tag}" for n in ("ana", "ben", "cy", "late", "bob")}
    groups_by = {
        "ana": [g_credit, g_secret],
        "ben": [g_credit],
        "cy": [g_credit, g_secret],
        "late": [g_credit, g_secret],
        "bob": [g_credit, g_secret],
    }
    for n, pid in people.items():
        s.post(
            "/v1/principals",
            json={"principal_id": pid, "display_name": n.title(), "groups": groups_by[n]},
        ).raise_for_status()
    dg_role = f"dg_lead_{tag}"
    s.post(
        "/v1/agent-definitions",
        json={
            "role": dg_role,
            "version": 1,
            "tools": [
                "store1.*",
                "docs.*",
                "room_files.*",
                "artifacts.*",
                "diagrams.list",
                "diagrams.create",
                "diagrams.read",
                "diagrams.update",
            ],
            "description": "lead with diagrams",
        },
    ).raise_for_status()

    room = s.post(
        "/v1/spaces",
        json={
            "kind": "private",
            "name": "Diagram Deal Room",
            "created_by": people["ana"],
            "members": [people["ana"], people["ben"]],
        },
    ).json()["space_id"]
    solo = s.post(
        "/v1/spaces",
        json={"kind": "private", "name": "Ana Solo Whiteboard", "created_by": people["ana"], "members": [people["ana"]]},
    ).json()["space_id"]
    mixed = s.post(
        "/v1/spaces",
        json={
            "kind": "private",
            "name": f"Mixed Clearance Room {tag}",
            "created_by": people["ana"],
            "members": [people["ana"], people["bob"]],
        },
    ).json()["space_id"]

    lbl_credit = apps["policy"].post("/v1/labels:intern", json={"all_of": [g_credit], "any_of": []}).json()["label_id"]
    lbl_secret = apps["policy"].post("/v1/labels:intern", json={"all_of": [g_secret], "any_of": []}).json()["label_id"]

    return {
        **people,
        "role": dg_role,
        "room": room,
        "solo": solo,
        "mixed": mixed,
        "g_credit": g_credit,
        "g_secret": g_secret,
        "lbl_credit": lbl_credit,
        "lbl_secret": lbl_secret,
    }


def _read_first_sse(client, url: str, params: dict) -> dict:
    with client.stream("GET", url, params=params) as resp:
        assert resp.status_code == 200, resp.text
        for line in resp.iter_lines():
            if line.startswith("data: "):
                return json.loads(line[6:])
    raise AssertionError("no SSE event received")


def test_human_crud_optimistic_concurrency_dlp_large_diagrams_and_search(apps, world):
    s = apps["session"]
    # Templates available
    tpls = s.get("/v1/diagrams/templates")
    assert tpls.status_code == 200
    assert len(tpls.json()) >= 4

    # Ana creates diagram from template
    r = s.post(
        f"/v1/spaces/{world['room']}/diagrams",
        json={"created_by": world["ana"], "template_id": "system-architecture", "title": "Falcon Mesh Architecture"},
    )
    assert r.status_code == 201, r.text
    v1 = r.json()
    assert v1["version"] == 1
    assert v1["summary"]["node_count"] == 6

    # M2: Absent diagram and hidden diagram (non-member Cy) return IDENTICAL 404 detail
    r_absent = s.get("/v1/diagrams/art_does_not_exist_999", params={"viewer": world["cy"]})
    r_hidden = s.get(f"/v1/diagrams/{v1['diagram_id']}", params={"viewer": world["cy"]})
    assert r_absent.status_code == 404 and r_hidden.status_code == 404
    assert r_absent.json()["detail"] == r_hidden.json()["detail"] == "diagram not found"

    # L5: Stored artifact meta includes compact schematic `preview`
    art_list = s.get(f"/v1/spaces/{world['room']}/artifacts", params={"viewer": world["ben"]}).json()
    v1_row = next(a for a in art_list if a["artifact_id"] == v1["diagram_id"])
    assert isinstance(v1_row["meta"].get("preview"), list) and len(v1_row["meta"]["preview"]) >= 6

    # Ben saves v2
    els_v2 = [
        *v1["document"]["elements"],
        {
            "id": "ben_note",
            "type": "text",
            "x": 100,
            "y": 500,
            "width": 200,
            "height": 30,
            "text": "Quantum Settlement Checkpoint",
            "fontSize": 18,
            "version": 1,
            "versionNonce": 42,
        },
    ]
    r2 = s.post(
        f"/v1/diagrams/{v1['diagram_id']}/versions",
        json={"saved_by": world["ben"], "elements": els_v2, "note": "Added settlement note", "base_version": 1},
    )
    assert r2.status_code == 201, r2.text
    v2 = r2.json()
    assert v2["version"] == 2

    # Ana trying to save against stale base_version=1 gets 409 newer_version conflict
    r_conflict = s.post(
        f"/v1/diagrams/{v1['diagram_id']}/versions",
        json={"saved_by": world["ana"], "elements": v1["document"]["elements"], "base_version": 1},
    )
    assert r_conflict.status_code == 409
    assert r_conflict.json()["detail"]["code"] == "newer_version"
    assert r_conflict.json()["detail"]["version"] == 2

    # H1: DLP blocks credentials in live text, tombstoned text, customData, AND secrets split across two elements!
    for label, payload_els in [
        ("live_text", [{"id": "l1", "type": "text", "text": "AWS key AKIAIOSFODNN7EXAMPLE"}]),
        ("tombstone", [{"id": "l2", "type": "text", "text": "AKIAIOSFODNN7EXAMPLE", "isDeleted": True}]),
        ("customData", [{"id": "l3", "type": "rectangle", "customData": {"k": "AKIAIOSFODNN7EXAMPLE"}}]),
        (
            "split_elements",
            [
                {"id": "s1", "type": "text", "text": "AKIAIOSFOD"},
                {"id": "s2", "type": "text", "text": "NN7EXAMPLE"},
            ],
        ),
    ]:
        r_save = s.post(
            f"/v1/diagrams/{v2['diagram_id']}/versions",
            json={"saved_by": world["ana"], "elements": payload_els, "overwrite_newer": True},
        )
        assert r_save.status_code == 400, f"DLP failed on save ({label}): {r_save.status_code} {r_save.text}"
        r_live = s.post(
            f"/v1/diagrams/{v2['diagram_id']}/live-op",
            json={"principal_id": world["ana"], "client_id": "c_dlp", "op": "elements", "elements": payload_els},
        )
        assert r_live.status_code == 400, f"DLP failed on live-op ({label}): {r_live.status_code} {r_live.text}"

    # H5: Mid-sized diagram (1,000 elements) AND long freehand stroke (5,000 points) save cleanly!
    many_els = [
        {"id": f"box_{i}", "type": "rectangle", "x": (i % 40) * 60, "y": (i // 40) * 50, "width": 40, "height": 30}
        for i in range(1000)
    ]
    r_big = s.post(
        f"/v1/spaces/{world['room']}/diagrams",
        json={"created_by": world["ana"], "title": "1000 Element Board", "document": {"elements": many_els}},
    )
    assert r_big.status_code == 201, r_big.text
    assert r_big.json()["summary"]["element_count"] == 1000

    long_stroke = {
        "id": "stroke_5000",
        "type": "freedraw",
        "x": 0,
        "y": 0,
        "width": 500,
        "height": 200,
        "points": [[i * 0.1, (i % 20) * 0.5] for i in range(5000)],
        "pressures": [0.5] * 5000,
    }
    r_stroke = s.post(
        f"/v1/diagrams/{r_big.json()['diagram_id']}/versions",
        json={"saved_by": world["ana"], "elements": [long_stroke], "base_version": 1},
    )
    assert r_stroke.status_code == 201, r_stroke.text
    saved_stroke = r_stroke.json()["document"]["elements"][0]
    assert len(saved_stroke["points"]) == 5000 and len(saved_stroke["pressures"]) == 5000

    # C3: Malformed pointer rejected with 422
    r_bad_ptr = s.post(
        f"/v1/diagrams/{v2['diagram_id']}/live-op",
        json={"principal_id": world["ana"], "client_id": "c_ptr", "op": "cursor", "pointer": {"x": "abc", "y": 10}},
    )
    assert r_bad_ptr.status_code == 422

    # M4: Unauthorized leave returns 404; client_id hijacking by another member returns 403
    assert (
        s.post(
            f"/v1/diagrams/{v2['diagram_id']}/live-op",
            json={"principal_id": world["cy"], "client_id": "c_ana", "op": "leave"},
        ).status_code
        == 404
    )
    s.post(
        f"/v1/diagrams/{v2['diagram_id']}/live-op",
        json={"principal_id": world["ana"], "client_id": "c_ana_owned", "op": "join"},
    ).raise_for_status()
    r_hijack = s.post(
        f"/v1/diagrams/{v2['diagram_id']}/live-op",
        json={"principal_id": world["ben"], "client_id": "c_ana_owned", "op": "cursor", "pointer": {"x": 1, "y": 2}},
    )
    assert r_hijack.status_code == 403

    # H6: Cross-kind upload onto a diagram series is rejected cleanly
    r_cross = s.post(
        f"/v1/spaces/{world['room']}/artifacts/{v2['diagram_id']}/versions",
        json={
            "uploaded_by": world["ana"],
            "name": "evil.txt",
            "title": "Evil",
            "kind": "text",
            "mime_type": "text/plain",
            "size_bytes": 4,
            "content_sha256": "0" * 64,
            "uri": "inline://test/evil",
            "inline_content": "oops",
        },
    )
    assert r_cross.status_code == 400

    # Global search finds diagram by node text (`type:diagram`) for Ben, NOT for non-member Cy
    sr_ben = s.post("/v1/search", params={"viewer": world["ben"]}, json={"q": "type:diagram Quantum Settlement"})
    assert sr_ben.status_code == 200, sr_ben.text
    dg_hits = [h for g in sr_ben.json()["groups"] if g["kind"] == "diagram" for h in g["items"]]
    assert any(h["id"] == v2["diagram_id"] for h in dg_hits)

    sr_cy = s.post("/v1/search", params={"viewer": world["cy"]}, json={"q": "type:diagram Quantum Settlement"})
    assert sr_cy.status_code == 200
    assert not any(h["id"] == v2["diagram_id"] for g in sr_cy.json()["groups"] for h in g["items"])


def test_c1_c2_m3_m6_l7_l11_live_isolation_laundering_prevention_and_opaque_conflicts(apps, world):
    """End-to-end security tests for C1, C2, M3, M6, L7, and L11."""
    s = apps["session"]
    # 1. Ana creates v1 (unlabelled, readable by all members) in mixed room where both Ana & Bob initially hold g_secret
    r_v1 = s.post(
        f"/v1/spaces/{world['mixed']}/diagrams",
        json={
            "created_by": world["ana"],
            "title": "Confidentiality Test Board",
            "document": {
                "elements": [{"id": "pub_node", "type": "rectangle", "x": 10, "y": 10, "width": 120, "height": 50}]
            },
        },
    )
    assert r_v1.status_code == 201, r_v1.text
    v1 = r_v1.json()
    v1_id = v1["diagram_id"]

    # 2. Ana starts a task tainted with lbl_secret and updates the diagram to v2 (`{lbl_secret}`)
    t_sec = s.post(
        "/v1/tasks",
        json={"space_id": world["mixed"], "requested_by": world["ana"], "agent_role": world["role"], "prompt": "Add secret node"},
    ).json()["task_id"]
    s.post(
        f"/v1/tasks/{t_sec}/reads",
        json={"server": "store1", "items": [{"object_ref": "sec-c1", "label_id": world["lbl_secret"], "evidence": {}}]},
    ).raise_for_status()

    # L11: Pure no-op agent update must be rejected with 422
    r_noop = s.post(f"/v1/tasks/{t_sec}/diagrams/{v1_id}/update", json={"note": "nothing changed"})
    assert r_noop.status_code == 422

    r_v2 = s.post(
        f"/v1/tasks/{t_sec}/diagrams/{v1_id}/update",
        json={"add_nodes": [{"id": "secret_node", "type": "rectangle", "label": "TOP SECRET MERGER"}]},
    )
    assert r_v2.status_code == 201, r_v2.text
    v2 = r_v2.json()
    assert v2["version"] == 2 and world["lbl_secret"] in v2["label_ids"]

    # 3. Now Bob's g_secret clearance is revoked (Bob remains a room member who can read v1, NOT v2!)
    s.post(
        "/v1/principals",
        json={"principal_id": world["bob"], "display_name": "Bob", "groups": [world["g_credit"]]},
    ).raise_for_status()
    assert s.get(f"/v1/diagrams/{v1_id}", params={"viewer": world["bob"]}).status_code == 200
    assert s.get(f"/v1/diagrams/{v2['diagram_id']}", params={"viewer": world["bob"]}).status_code == 404

    # Ana also adds an unsaved live edit on top of v2
    s.post(
        f"/v1/diagrams/{v2['diagram_id']}/live-op",
        json={
            "principal_id": world["ana"],
            "client_id": "ana_sec_client",
            "op": "elements",
            "elements": [{"id": "secret_live_el", "type": "rectangle", "x": 200, "y": 200, "width": 80, "height": 40}],
        },
    ).raise_for_status()

    # C1: Bob (cleared ONLY for credit, NOT secret) opens live-stream on v1 -> gets ONLY v1 persisted elements with live=False!
    bob_snap = _read_first_sse(s, f"/v1/diagrams/{v1_id}/live-stream", {"viewer": world["bob"]})
    assert bob_snap["type"] == "diagram_snapshot"
    assert bob_snap["live"] is False
    bob_el_ids = {e["id"] for e in bob_snap["elements"]}
    assert "pub_node" in bob_el_ids
    assert "secret_node" not in bob_el_ids
    assert "secret_live_el" not in bob_el_ids

    # C2: Bob CANNOT inject live elements into v1 once v2 exists (409)
    r_bob_live = s.post(
        f"/v1/diagrams/{v1_id}/live-op",
        json={
            "principal_id": world["bob"],
            "client_id": "bob_c1",
            "op": "elements",
            "elements": [{"id": "secret_node", "type": "rectangle", "version": 999999}],
        },
    )
    assert r_bob_live.status_code == 409

    # C2 + M3: Bob saving from v1 (even with overwrite_newer=True or restore_version=True) gets OPAQUE 409 (no version/saver/time/id leak!)
    for extra in ({}, {"overwrite_newer": True}, {"restore_version": True}):
        r_bob_save = s.post(
            f"/v1/diagrams/{v1_id}/versions",
            json={"saved_by": world["bob"], "elements": v1["document"]["elements"], "base_version": 1, **extra},
        )
        assert r_bob_save.status_code == 409, f"expected 409 for {extra}, got {r_bob_save.status_code}"
        detail = r_bob_save.json()["detail"]
        assert detail["code"] == "newer_version"
        assert "version" not in detail and "saved_by" not in detail and "diagram_id" not in detail

    # M6: Bob's agent task (no secret clearance) CANNOT overwrite restricted v2 via diagrams.update (gets opaque 409)
    t_bob = s.post(
        "/v1/tasks",
        json={"space_id": world["mixed"], "requested_by": world["bob"], "agent_role": world["role"], "prompt": "Edit board"},
    ).json()["task_id"]
    r_bob_agent_upd = s.post(
        f"/v1/tasks/{t_bob}/diagrams/{v1_id}/update",
        json={"add_nodes": [{"id": "bob_agent_n", "type": "rectangle", "label": "Bob Node"}]},
    )
    assert r_bob_agent_upd.status_code == 409
    assert "version" not in r_bob_agent_upd.json()["detail"]

    # C2: Cleared Ana saving from v1 with overwrite_newer=True MUST inherit v2's lbl_secret monotonically (no laundering!)
    r_ana_over = s.post(
        f"/v1/diagrams/{v1_id}/versions",
        json={
            "saved_by": world["ana"],
            "elements": [{"id": "laundered_attempt", "type": "rectangle", "x": 1, "y": 1, "width": 50, "height": 50}],
            "base_version": 1,
            "overwrite_newer": True,
        },
    )
    assert r_ana_over.status_code == 201, r_ana_over.text
    v3_id = r_ana_over.json()["diagram_id"]
    # Bob STILL cannot read v3 because v3 monotonically inherited v2's lbl_secret!
    assert s.get(f"/v1/diagrams/{v3_id}", params={"viewer": world["bob"]}).status_code == 404

    # C2 + N1: Explicit restore_version=True by cleared Ana copies ONLY persisted v1 elements (ignores injected payload)
    # AND monotonically preserves v2/v3's lbl_secret so a peer resending live v2 content onto v4 CANNOT launder it to Bob!
    r_restore = s.post(
        f"/v1/diagrams/{v1_id}/versions",
        json={
            "saved_by": world["ana"],
            "elements": [{"id": "injected_secret_payload", "type": "rectangle", "x": 0, "y": 0, "width": 50, "height": 50}],
            "restore_version": True,
        },
    )
    assert r_restore.status_code == 201, r_restore.text
    v4 = r_restore.json()
    v4_ids = {e["id"] for e in v4["document"]["elements"]}
    assert v4_ids == {"pub_node"}  # injected payload completely ignored!
    assert "injected_secret_payload" not in v4_ids
    # N1: Bob STILL cannot read restored v4 (monotonic series labels prevent restore+resend laundering!)
    assert s.get(f"/v1/diagrams/{v4['diagram_id']}", params={"viewer": world["bob"]}).status_code == 404

    # L7: Bob viewing v1 never sees hidden v2/v3/v4 in versions list
    v1_bob = s.get(f"/v1/diagrams/{v1_id}", params={"viewer": world["bob"]}).json()
    bob_vers = {v["version"] for v in v1_bob["versions"]}
    assert bob_vers == {1}


def test_agent_tools_shared_pg_live_merge_m1_list_taint_and_m6_series_resolution(apps, world):
    """Verifies H3 (shared PG live state survives pod/hub wipe), M1 (diagrams.list taint), M6 (series_id resolves to latest)."""
    s = apps["session"]
    t1 = s.post(
        "/v1/tasks",
        json={"space_id": world["solo"], "requested_by": world["ana"], "agent_role": world["role"], "prompt": "Draw secret deal flow"},
    ).json()
    task1_id = t1["task_id"]
    s.post(
        f"/v1/tasks/{task1_id}/reads",
        json={"server": "store1", "items": [{"object_ref": "sec-1", "label_id": world["lbl_secret"], "evidence": {}}]},
    ).raise_for_status()

    # Agent creates v1 diagram -> inherits lbl_secret taint
    cr = s.post(
        f"/v1/tasks/{task1_id}/diagrams",
        json={
            "title": "Project Falcon Deal Flow",
            "layout": "lr",
            "nodes": [
                {"id": "sponsor", "type": "rectangle", "label": "Sponsor", "color": "blue"},
                {"id": "spv", "type": "rectangle", "label": "Falcon SPV", "color": "amber"},
            ],
            "edges": [{"id": "e_spv", "from": "sponsor", "to": "spv", "label": "Equity"}],
        },
    )
    assert cr.status_code == 201, cr.text
    d1 = cr.json()
    assert world["lbl_secret"] in d1["label_ids"]

    # Human Ana draws an unsaved live stroke on the collaborative canvas
    s.post(
        f"/v1/diagrams/{d1['diagram_id']}/live-op",
        json={"principal_id": world["ana"], "client_id": "ana-browser-1", "op": "join"},
    ).raise_for_status()
    live_stroke = {
        "id": "ana_live_box",
        "type": "rectangle",
        "x": 60,
        "y": 320,
        "width": 160,
        "height": 60,
        "backgroundColor": "#fee2e2",
        "strokeColor": "#b91c1c",
        "version": 2,
        "versionNonce": 77,
        "isDeleted": False,
    }
    op_res = s.post(
        f"/v1/diagrams/{d1['diagram_id']}/live-op",
        json={"principal_id": world["ana"], "client_id": "ana-browser-1", "op": "elements", "elements": [live_stroke]},
    )
    assert op_res.status_code == 200 and op_res.json()["seq"] >= 1

    # H3: Simulate another EKS pod with empty in-memory diagram_hub! Live edits MUST still load from Postgres!
    from session_svc.diagram_live import diagram_hub

    diagram_hub._rooms.clear()

    # Second task (fresh, no secret read yet) lists -> M1: must return label_ids AND taint the task!
    t2 = s.post(
        "/v1/tasks",
        json={"space_id": world["solo"], "requested_by": world["ana"], "agent_role": world["role"], "prompt": "Add lender node"},
    ).json()
    task2_id = t2["task_id"]

    lst = s.get(f"/v1/tasks/{task2_id}/diagrams").json()
    assert any(item["diagram_id"] == d1["diagram_id"] for item in lst["diagrams"])
    assert world["lbl_secret"] in lst["label_ids"]

    # Read from "cold pod" still sees Ana's unsaved live edit via Postgres `diagram_live_state`!
    rd = s.get(f"/v1/tasks/{task2_id}/diagrams/{d1['diagram_id']}").json()
    assert rd["has_unsaved_live_edits"] is True
    assert any(n["id"] == "ana_live_box" for n in rd["summary"]["nodes"])

    # Invalid update returns 422 with actionable problems
    bad_upd = s.post(
        f"/v1/tasks/{task2_id}/diagrams/{d1['diagram_id']}/update",
        json={"add_edges": [{"from": "spv", "to": "nonexistent_node"}]},
    )
    assert bad_upd.status_code == 422
    assert any("nonexistent_node" in p for p in bad_upd.json()["detail"]["problems"])

    # Valid surgical update preserves Ana's live unsaved box AND inherits parent lbl_secret taint monotonically!
    upd = s.post(
        f"/v1/tasks/{task2_id}/diagrams/{d1['diagram_id']}/update",
        json={
            "add_nodes": [{"id": "lender", "type": "ellipse", "label": "Senior Lender", "color": "green"}],
            "add_edges": [{"from": "lender", "to": "spv", "label": "Term Loan"}],
            "expected_version": 1,
            "note": "Added Senior Lender",
        },
    )
    assert upd.status_code == 201, upd.text
    d2 = upd.json()
    assert d2["version"] == 2
    assert world["lbl_secret"] in d2["label_ids"]
    node_ids = {n["id"] for n in d2["summary"]["nodes"]}
    assert {"sponsor", "spv", "ana_live_box", "lender"}.issubset(node_ids)

    # M6: Passing `series_id` (which equals v1's artifact_id!) resolves to v2, NOT stale v1!
    rd_via_series = s.get(f"/v1/tasks/{task2_id}/diagrams/{d1['series_id']}").json()
    assert rd_via_series["version"] == 2
    assert rd_via_series["diagram_id"] == d2["diagram_id"]
    assert rd_via_series["has_unsaved_live_edits"] is False

    # M6: Stale expected_version=1 returns 409 version_conflict
    r_ver_conflict = s.post(
        f"/v1/tasks/{task2_id}/diagrams/{d1['series_id']}/update",
        json={"add_nodes": [{"id": "x_conflict", "type": "rectangle", "label": "Conflict"}], "expected_version": 1},
    )
    assert r_ver_conflict.status_code == 409
    assert r_ver_conflict.json()["detail"]["code"] == "version_conflict"

    # Private-room late joiner cannot see pre-join diagrams
    late_r = s.post(
        f"/v1/spaces/{world['room']}/diagrams",
        json={"created_by": world["ana"], "title": "Pre-Join Room Board"},
    )
    assert late_r.status_code == 201
    pre_id = late_r.json()["diagram_id"]
    s.post(
        f"/v1/spaces/{world['room']}/members",
        json={"added_by": world["ana"], "principal_id": world["late"]},
    ).raise_for_status()
    assert s.get(f"/v1/diagrams/{pre_id}", params={"viewer": world["late"]}).status_code == 404
