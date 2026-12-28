"""Core unit + integration tests for collaborative Excalidraw diagrams: model, auto-layout, live sync, agent tools, IFC, DLP, and search."""

from __future__ import annotations

import asyncio
import json

import pytest
from conftest import CoreFactory, ok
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
    assert doc["type"] == "excalidraw" and doc["version"] == 2
    by_id = {e["id"]: e for e in doc["elements"]}

    # M7: Every compiled element carries a valid, strictly increasing fractional index
    indices = [e.get("index") for e in doc["elements"]]
    assert all(isinstance(i, str) and len(i) >= 2 for i in indices)
    assert indices == sorted(indices) and len(set(indices)) == len(indices)

    # Nodes placed left-to-right in strict topological order (client.x < api.x < ledger.x)
    assert by_id["client"]["x"] < by_id["api"]["x"] < by_id["ledger"]["x"]

    # Bound labels attached to shapes and arrows; arrow bindings point to exact endpoints
    assert {"text", "arrow"} <= {b["type"] for b in by_id["api"]["boundElements"]}
    assert by_id["e1"]["startBinding"]["elementId"] == "client"
    assert by_id["e1"]["endBinding"]["elementId"] == "api"

    # Frame automatically encompasses both api and ledger
    fr = by_id["core_zone"]
    assert fr["x"] < by_id["api"]["x"]
    assert fr["x"] + fr["width"] > by_id["ledger"]["x"] + by_id["ledger"]["width"]

    sem = dm.summarize_semantic(doc)
    assert (sem["frame_count"], sem["node_count"], sem["edge_count"]) == (1, 3, 2)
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
    assert (sem["node_count"], sem["edge_count"]) == (3, 4)


def test_compile_semantic_spec_returns_actionable_problems():
    with pytest.raises(dm.DiagramProblems) as exc_info:
        dm.compile_semantic_spec(
            title="Bad Diagram",
            nodes=[{"id": "a", "type": "rectangle", "label": "A", "frameId": "missing_frame"}],
            edges=[{"from": "a", "to": "missing_node"}],
        )
    joined = " | ".join(exc_info.value.problems)
    assert "missing_frame" in joined and "missing_node" in joined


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
    v1["elements"].append(
        {
            "id": "human_sketch_1", "type": "freedraw", "x": 50, "y": 300, "width": 120, "height": 40,
            "points": [[0, 0], [40, 10], [120, 40]], "strokeColor": "#dc2626", "version": 3, "versionNonce": 999, "isDeleted": False,
        }
    )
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
    assert next(e for e in v3["elements"] if e["id"] == "e1")["endBinding"]["elementId"] == "c"

    for kw, expected in (
        ({"update_nodes": [{"id": "e1", "width": 500}]}, "update_edges"),
        ({"add_nodes": [{"id": "x1", "type": "rectangle", "label": "X", "frameId": "no_such_frame"}]}, "no_such_frame"),
        ({"update_edges": [{"id": "e1", "bogus_field": 123}]}, "bogus_field"),
    ):
        with pytest.raises(dm.DiagramProblems) as exc:
            dm.apply_patch(v3, **kw)
        assert expected in str(exc.value)


def _rect(eid: str, x: int = 10, y: int = 10, w: int = 80, h: int = 40, **kw) -> dict:
    return {"id": eid, "type": "rectangle", "x": x, "y": y, "width": w, "height": h, **kw}


def test_reconcile_elements_excalidraw_tie_break_order_independence_version_clamp_and_link_policy():
    """Verifies M5 (link policy), M8 (lower versionNonce wins ties), L2 (version clamping), and M12 (tombstones)."""
    # M8: Higher version wins; equal version keeps LOWER versionNonce (matches Excalidraw 0.18.1)
    el_a = _rect("n1", 10, 10, 100, 50, version=2, versionNonce=50)
    el_b = _rect("n1", 90, 40, 100, 50, version=2, versionNonce=10)
    assert dm.reconcile_elements([el_a], [el_b])[0][0]["x"] == 90
    assert dm.reconcile_elements([el_b], [el_a])[0][0]["x"] == 90

    # L2 + N3: Hostile version=2_000_000_000 is clamped and returned in `sync_back`; legitimate duplicate v87 is NOT clamped!
    m_dup, ch_dup, sb_dup = dm.reconcile_elements_with_sync(
        [el_a], [_rect("dup_el", version=87, versionNonce=11)], clamp_version_jumps=True
    )
    assert len(ch_dup) == 1 and m_dup[-1]["version"] == 87 and sb_dup == []

    m_poison, _, sb_poison = dm.reconcile_elements_with_sync(
        [el_a], [_rect("n1", 500, 500, 100, 50, version=2_000_000_000, versionNonce=1)], clamp_version_jumps=True
    )
    clamped = 2 + dm.MAX_VERSION_JUMP_EXISTING
    assert m_poison[0]["version"] == clamped and len(sb_poison) == 1 and sb_poison[0]["version"] == clamped

    # N6: Incoming tombstone for an element not present on server is ignored (never marks live state dirty)
    assert dm.reconcile_elements_with_sync([el_a], [{"id": "ghost_del", "type": "rectangle", "isDeleted": True}])[1] == []

    # N5: assign_missing_indices preserves human z-order ("Send to back" with lower fractional index appended at end)
    z_els = [{"id": "front", "type": "rectangle", "index": "a5"}, {"id": "back", "type": "rectangle", "index": "a0"}, {"id": "new_no_idx", "type": "rectangle"}]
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
    san_dirty = dm.sanitize_raw_element(
        {"id": "x1", "type": "rectangle", "strokeColor": "AKIAIOSFODNN7EXAMPLE", "customData": {"secret": "AKIAIOSFODNN7EXAMPLE"}, "unknownKey": "boom"}
    )
    assert san_dirty is not None and "customData" not in san_dirty and "unknownKey" not in san_dirty
    assert san_dirty["strokeColor"] == "#1e293b"

    # M12 & M15: normalize_document strips tombstones on persist and returns warnings for dropped types
    doc, warnings = dm.normalize_document(
        {
            "title": "Clean",
            "elements": [_rect("live1", 0, 0, isDeleted=False), _rect("dead1", 0, 0, isDeleted=True), {"id": "img1", "type": "image", "x": 0, "y": 0, "width": 80, "height": 40}],
        },
        strip_deleted=True,
    )
    assert [e["id"] for e in doc["elements"]] == ["live1"] and warnings and "image" in warnings[0]


def test_reserved_connector_id_and_pointer_sanitization_c3_m16(apps):
    """M16: 'diagrams' is reserved; C3: malformed pointers never raise in sanitize_pointer or DiagramLiveHub."""
    from session_svc import config_common
    from session_svc.diagram_live import DiagramLiveHub, sanitize_pointer

    assert "diagrams" in config_common._RESERVED_CONNECTOR_IDS
    for bad_ptr in (None, "abc", [1, 2], {"x": "abc", "y": 1}, {"x": float("nan"), "y": 0}, {"x": 10**400, "y": 0}, {"x": True, "y": 0}):
        assert sanitize_pointer(bad_ptr) is None
    assert sanitize_pointer({"x": 12.345, "y": -50, "tool": "laser"}) == {"x": 12.35, "y": -50.0, "tool": "laser"}

    DiagramLiveHub().apply_pg_event(
        {"type": "diagram_op", "space_id": "sp1", "series_id": "ser1", "op": "cursor", "client_id": "c1", "principal_id": "ana", "pointer": {"x": "not-a-number", "y": 10**400}}
    )


# ------------------------------------------------------------------ Full Postgres integration tests


@pytest.fixture(scope="module")
def world(apps):
    f = CoreFactory(apps)
    g_credit, g_secret = f.group("dg_cred"), f.group("dg_sec")
    people = {
        n: f.principal(n, n.title(), groups=[g_credit] if n == "ben" else [g_credit, g_secret])
        for n in ("ana", "ben", "cy", "late", "bob")
    }
    dg_role = f.uid("dg_lead")
    ok(
        f.s.post(
            "/v1/agent-definitions",
            json={
                "role": dg_role,
                "version": 1,
                "tools": ["store1.*", "docs.*", "room_files.*", "artifacts.*", "diagrams.list", "diagrams.create", "diagrams.read", "diagrams.update"],
                "description": "lead with diagrams",
            },
        )
    )
    return {
        **people,
        "role": dg_role,
        "room": f.space(people["ana"], [people["ben"]], name="Diagram Deal Room"),
        "solo": f.space(people["ana"], name="Ana Solo Whiteboard"),
        "mixed": f.space(people["ana"], [people["bob"]], name=f"Mixed Clearance Room {f.tag}"),
        "g_credit": g_credit,
        "g_secret": g_secret,
        "lbl_credit": f.label([g_credit]),
        "lbl_secret": f.label([g_secret]),
    }


def _live_op(s, dg_id: str, who: str, client_id: str, op: str, **kw):
    return s.post(f"/v1/diagrams/{dg_id}/live-op", json={"principal_id": who, "client_id": client_id, "op": op, **kw})


def _save_ver(s, dg_id: str, who: str, **kw):
    return s.post(f"/v1/diagrams/{dg_id}/versions", json={"saved_by": who, **kw})


def _read_first_sse(client, url: str, params: dict) -> dict:
    with client.stream("GET", url, params=params) as resp:
        assert resp.status_code == 200, resp.text
        for line in resp.iter_lines():
            if line.startswith("data: "):
                return json.loads(line[6:])
    raise AssertionError("no SSE event received")


def test_diagram_live_stream_delivers_out_of_order_events_n4(apps, world):
    """N4: Out-of-order cross-pod events (`seq+2` arriving before `seq+1`) must both be delivered, never dropped."""
    from session_svc.diagram_live import DiagramLiveHub, diagram_hub

    s = apps["session"]
    v1 = s.post(f"/v1/spaces/{world['room']}/diagrams", json={"created_by": world["ana"], "title": "Out of order N4 test"}).json()
    dg_id, series_id = v1["diagram_id"], v1["series_id"]

    received: list[dict] = []
    with s.stream("GET", f"/v1/diagrams/{dg_id}/live-stream", params={"viewer": world["ana"]}) as resp:
        assert resp.status_code == 200
        it = resp.iter_lines()
        base_seq = int(json.loads(next(line[6:] for line in it if line.startswith("data: ")))["seq"])

        for offset, el_id in ((2, "el_seq2"), (1, "el_seq1")):
            diagram_hub.apply_pg_event(
                {
                    "type": "diagram_op", "space_id": world["room"], "series_id": series_id, "op": "elements",
                    "seq": base_seq + offset, "client_id": "c_other", "principal_id": world["ben"], "display_name": "Ben",
                    "elements": [{"id": el_id, "type": "rectangle"}], "_vis_epoch": 1, "_vis_labels": [],
                }
            )
        for line in it:
            if line.startswith("data: "):
                received.append(json.loads(line[6:]))
                if len(received) == 2:
                    break

    assert [ev["seq"] for ev in received] == [base_seq + 2, base_seq + 1]

    # Queue overflow triggers `_resync_needed` sentinel instead of silently dropping events (H3/N4).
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

    assert asyncio.run(_check_overflow()) == {"type": "_resync_needed"}


def test_human_crud_optimistic_concurrency_dlp_large_diagrams_and_search(apps, world):
    s = apps["session"]
    assert len(ok(s.get("/v1/diagrams/templates"), 200)) >= 4

    v1 = ok(
        s.post(f"/v1/spaces/{world['room']}/diagrams", json={"created_by": world["ana"], "template_id": "system-architecture", "title": "Falcon Mesh Architecture"}),
        201,
    )
    assert v1["version"] == 1 and v1["summary"]["node_count"] == 6

    # M2: Absent diagram and hidden diagram (non-member Cy) return IDENTICAL 404 detail
    r_absent = s.get("/v1/diagrams/art_does_not_exist_999", params={"viewer": world["cy"]})
    r_hidden = s.get(f"/v1/diagrams/{v1['diagram_id']}", params={"viewer": world["cy"]})
    assert r_absent.status_code == 404 and r_hidden.status_code == 404
    assert r_absent.json()["detail"] == r_hidden.json()["detail"] == "diagram not found"

    # L5: Stored artifact meta includes compact schematic `preview`
    art_list = s.get(f"/v1/spaces/{world['room']}/artifacts", params={"viewer": world["ben"]}).json()
    v1_row = next(a for a in art_list if a["artifact_id"] == v1["diagram_id"])
    assert isinstance(v1_row["meta"].get("preview"), list) and len(v1_row["meta"]["preview"]) >= 6

    # Ben saves v2; Ana with stale base_version=1 gets 409 newer_version conflict
    els_v2 = [
        *v1["document"]["elements"],
        {"id": "ben_note", "type": "text", "x": 100, "y": 500, "width": 200, "height": 30, "text": "Quantum Settlement Checkpoint", "fontSize": 18, "version": 1, "versionNonce": 42},
    ]
    v2 = ok(_save_ver(s, v1["diagram_id"], world["ben"], elements=els_v2, note="Added settlement note", base_version=1), 201)
    assert v2["version"] == 2

    r_conflict = _save_ver(s, v1["diagram_id"], world["ana"], elements=v1["document"]["elements"], base_version=1)
    assert r_conflict.status_code == 409
    assert r_conflict.json()["detail"]["code"] == "newer_version" and r_conflict.json()["detail"]["version"] == 2

    # H1: DLP blocks credentials in live text, tombstoned text, customData, AND secrets split across two elements!
    for label, payload_els in [
        ("live_text", [{"id": "l1", "type": "text", "text": "AWS key AKIAIOSFODNN7EXAMPLE"}]),
        ("tombstone", [{"id": "l2", "type": "text", "text": "AKIAIOSFODNN7EXAMPLE", "isDeleted": True}]),
        ("customData", [{"id": "l3", "type": "rectangle", "customData": {"k": "AKIAIOSFODNN7EXAMPLE"}}]),
        ("split_elements", [{"id": "s1", "type": "text", "text": "AKIAIOSFOD"}, {"id": "s2", "type": "text", "text": "NN7EXAMPLE"}]),
    ]:
        r_save = _save_ver(s, v2["diagram_id"], world["ana"], elements=payload_els, overwrite_newer=True)
        assert r_save.status_code == 400, f"DLP failed on save ({label}): {r_save.status_code} {r_save.text}"
        r_live = _live_op(s, v2["diagram_id"], world["ana"], "c_dlp", "elements", elements=payload_els)
        assert r_live.status_code == 400, f"DLP failed on live-op ({label}): {r_live.status_code} {r_live.text}"

    # H5: Mid-sized diagram (1,000 elements) AND long freehand stroke (5,000 points) save cleanly!
    many_els = [_rect(f"box_{i}", (i % 40) * 60, (i // 40) * 50, 40, 30) for i in range(1000)]
    big = ok(s.post(f"/v1/spaces/{world['room']}/diagrams", json={"created_by": world["ana"], "title": "1000 Element Board", "document": {"elements": many_els}}), 201)
    assert big["summary"]["element_count"] == 1000

    long_stroke = {
        "id": "stroke_5000", "type": "freedraw", "x": 0, "y": 0, "width": 500, "height": 200,
        "points": [[i * 0.1, (i % 20) * 0.5] for i in range(5000)], "pressures": [0.5] * 5000,
    }
    saved_stroke = ok(_save_ver(s, big["diagram_id"], world["ana"], elements=[long_stroke], base_version=1), 201)["document"]["elements"][0]
    assert len(saved_stroke["points"]) == 5000 and len(saved_stroke["pressures"]) == 5000

    # C3: Malformed pointer rejected with 422; M4: unauthorized leave 404 & client_id hijack 403
    assert _live_op(s, v2["diagram_id"], world["ana"], "c_ptr", "cursor", pointer={"x": "abc", "y": 10}).status_code == 422
    assert _live_op(s, v2["diagram_id"], world["cy"], "c_ana", "leave").status_code == 404
    ok(_live_op(s, v2["diagram_id"], world["ana"], "c_ana_owned", "join"))
    assert _live_op(s, v2["diagram_id"], world["ben"], "c_ana_owned", "cursor", pointer={"x": 1, "y": 2}).status_code == 403

    # H6: Cross-kind upload onto a diagram series is rejected cleanly
    assert (
        s.post(
            f"/v1/spaces/{world['room']}/artifacts/{v2['diagram_id']}/versions",
            json={
                "uploaded_by": world["ana"], "name": "evil.txt", "title": "Evil", "kind": "text", "mime_type": "text/plain",
                "size_bytes": 4, "content_sha256": "0" * 64, "uri": "inline://test/evil", "inline_content": "oops",
            },
        ).status_code
        == 400
    )

    # Global search finds diagram by node text (`type:diagram`) for Ben, NOT for non-member Cy
    sr_ben = ok(s.post("/v1/search", params={"viewer": world["ben"]}, json={"q": "type:diagram Quantum Settlement"}), 200)
    dg_hits = [h for g in sr_ben["groups"] if g["kind"] == "diagram" for h in g["items"]]
    assert any(h["id"] == v2["diagram_id"] for h in dg_hits)
    sr_cy = ok(s.post("/v1/search", params={"viewer": world["cy"]}, json={"q": "type:diagram Quantum Settlement"}), 200)
    assert not any(h["id"] == v2["diagram_id"] for g in sr_cy["groups"] for h in g["items"])


def test_c1_c2_m3_m6_l7_l11_live_isolation_laundering_prevention_and_opaque_conflicts(cf, world):
    """End-to-end security tests for C1, C2, M3, M6, L7, and L11."""
    s = cf.s
    v1 = ok(
        s.post(
            f"/v1/spaces/{world['mixed']}/diagrams",
            json={"created_by": world["ana"], "title": "Confidentiality Test Board", "document": {"elements": [_rect("pub_node", 10, 10, 120, 50)]}},
        ),
        201,
    )
    v1_id = v1["diagram_id"]

    # Ana starts a task tainted with lbl_secret and updates the diagram to v2 (`{lbl_secret}`)
    t_sec = cf.task(world["mixed"], world["ana"], role=world["role"])["task_id"]
    ok(s.post(f"/v1/tasks/{t_sec}/reads", json={"server": "store1", "items": [{"object_ref": "sec-c1", "label_id": world["lbl_secret"], "evidence": {}}]}))

    # L11: Pure no-op agent update must be rejected with 422
    assert s.post(f"/v1/tasks/{t_sec}/diagrams/{v1_id}/update", json={"note": "nothing changed"}).status_code == 422
    v2 = ok(s.post(f"/v1/tasks/{t_sec}/diagrams/{v1_id}/update", json={"add_nodes": [{"id": "secret_node", "type": "rectangle", "label": "TOP SECRET MERGER"}]}), 201)
    assert v2["version"] == 2 and world["lbl_secret"] in v2["label_ids"]

    # Revoke Bob's g_secret clearance (Bob can read v1, NOT v2!)
    cf.principal(world["bob"], "Bob", groups=[world["g_credit"]], raw=True)
    assert s.get(f"/v1/diagrams/{v1_id}", params={"viewer": world["bob"]}).status_code == 200
    assert s.get(f"/v1/diagrams/{v2['diagram_id']}", params={"viewer": world["bob"]}).status_code == 404

    ok(_live_op(s, v2["diagram_id"], world["ana"], "ana_sec_client", "elements", elements=[_rect("secret_live_el", 200, 200)]))

    # C1: Bob opens live-stream on v1 -> gets ONLY v1 persisted elements with live=False!
    bob_snap = _read_first_sse(s, f"/v1/diagrams/{v1_id}/live-stream", {"viewer": world["bob"]})
    assert bob_snap["type"] == "diagram_snapshot" and bob_snap["live"] is False
    bob_el_ids = {e["id"] for e in bob_snap["elements"]}
    assert "pub_node" in bob_el_ids and "secret_node" not in bob_el_ids and "secret_live_el" not in bob_el_ids

    # C2: Bob CANNOT inject live elements into v1 once v2 exists (409)
    assert _live_op(s, v1_id, world["bob"], "bob_c1", "elements", elements=[{"id": "secret_node", "type": "rectangle", "version": 999999}]).status_code == 409

    # C2 + M3: Bob saving from v1 gets OPAQUE 409 (no version/saver/time/id leak!)
    for extra in ({}, {"overwrite_newer": True}, {"restore_version": True}):
        r_bob_save = _save_ver(s, v1_id, world["bob"], elements=v1["document"]["elements"], base_version=1, **extra)
        assert r_bob_save.status_code == 409, f"expected 409 for {extra}, got {r_bob_save.status_code}"
        detail = r_bob_save.json()["detail"]
        assert detail["code"] == "newer_version"
        assert "version" not in detail and "saved_by" not in detail and "diagram_id" not in detail

    # M6: Bob's agent task CANNOT overwrite restricted v2 via diagrams.update (opaque 409)
    t_bob = cf.task(world["mixed"], world["bob"], role=world["role"])["task_id"]
    r_bob_agent_upd = s.post(f"/v1/tasks/{t_bob}/diagrams/{v1_id}/update", json={"add_nodes": [{"id": "bob_agent_n", "type": "rectangle", "label": "Bob Node"}]})
    assert r_bob_agent_upd.status_code == 409 and "version" not in r_bob_agent_upd.json()["detail"]

    # C2: Cleared Ana saving from v1 with overwrite_newer=True MUST inherit v2's lbl_secret monotonically (no laundering!)
    v3_id = ok(_save_ver(s, v1_id, world["ana"], elements=[_rect("laundered_attempt", 1, 1, 50, 50)], base_version=1, overwrite_newer=True), 201)["diagram_id"]
    assert s.get(f"/v1/diagrams/{v3_id}", params={"viewer": world["bob"]}).status_code == 404

    # C2 + N1: restore_version=True copies ONLY persisted v1 elements AND monotonically preserves v2/v3's lbl_secret!
    v4 = ok(_save_ver(s, v1_id, world["ana"], elements=[_rect("injected_secret_payload", 0, 0, 50, 50)], restore_version=True), 201)
    v4_ids = {e["id"] for e in v4["document"]["elements"]}
    assert v4_ids == {"pub_node"} and "injected_secret_payload" not in v4_ids
    assert s.get(f"/v1/diagrams/{v4['diagram_id']}", params={"viewer": world["bob"]}).status_code == 404

    # L7: Bob viewing v1 never sees hidden v2/v3/v4 in versions list
    assert {v["version"] for v in s.get(f"/v1/diagrams/{v1_id}", params={"viewer": world["bob"]}).json()["versions"]} == {1}


def test_agent_tools_shared_pg_live_merge_m1_list_taint_and_m6_series_resolution(cf, world):
    """Verifies H3 (shared PG live state survives pod/hub wipe), M1 (diagrams.list taint), M6 (series_id resolves to latest)."""
    from session_svc.diagram_live import diagram_hub

    s = cf.s
    task1_id = cf.task(world["solo"], world["ana"], role=world["role"])["task_id"]
    ok(s.post(f"/v1/tasks/{task1_id}/reads", json={"server": "store1", "items": [{"object_ref": "sec-1", "label_id": world["lbl_secret"], "evidence": {}}]}))

    d1 = ok(
        s.post(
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
        ),
        201,
    )
    assert world["lbl_secret"] in d1["label_ids"]

    # Human Ana draws an unsaved live stroke on the collaborative canvas
    ok(_live_op(s, d1["diagram_id"], world["ana"], "ana-browser-1", "join"))
    live_stroke = _rect("ana_live_box", 60, 320, 160, 60, backgroundColor="#fee2e2", strokeColor="#b91c1c", version=2, versionNonce=77, isDeleted=False)
    assert ok(_live_op(s, d1["diagram_id"], world["ana"], "ana-browser-1", "elements", elements=[live_stroke]), 200)["seq"] >= 1

    # H3: Simulate another EKS pod with empty in-memory diagram_hub! Live edits MUST still load from Postgres!
    diagram_hub._rooms.clear()

    task2_id = cf.task(world["solo"], world["ana"], role=world["role"])["task_id"]
    lst = s.get(f"/v1/tasks/{task2_id}/diagrams").json()
    assert any(item["diagram_id"] == d1["diagram_id"] for item in lst["diagrams"]) and world["lbl_secret"] in lst["label_ids"]

    rd = s.get(f"/v1/tasks/{task2_id}/diagrams/{d1['diagram_id']}").json()
    assert rd["has_unsaved_live_edits"] is True and any(n["id"] == "ana_live_box" for n in rd["summary"]["nodes"])

    # Invalid update returns 422 with actionable problems
    bad_upd = s.post(f"/v1/tasks/{task2_id}/diagrams/{d1['diagram_id']}/update", json={"add_edges": [{"from": "spv", "to": "nonexistent_node"}]})
    assert bad_upd.status_code == 422 and any("nonexistent_node" in p for p in bad_upd.json()["detail"]["problems"])

    # Valid surgical update preserves Ana's live unsaved box AND inherits parent lbl_secret taint monotonically!
    d2 = ok(
        s.post(
            f"/v1/tasks/{task2_id}/diagrams/{d1['diagram_id']}/update",
            json={
                "add_nodes": [{"id": "lender", "type": "ellipse", "label": "Senior Lender", "color": "green"}],
                "add_edges": [{"from": "lender", "to": "spv", "label": "Term Loan"}],
                "expected_version": 1,
                "note": "Added Senior Lender",
            },
        ),
        201,
    )
    assert d2["version"] == 2 and world["lbl_secret"] in d2["label_ids"]
    assert {"sponsor", "spv", "ana_live_box", "lender"}.issubset({n["id"] for n in d2["summary"]["nodes"]})

    # M6: Passing `series_id` resolves to v2; stale expected_version=1 returns 409 version_conflict
    rd_via_series = s.get(f"/v1/tasks/{task2_id}/diagrams/{d1['series_id']}").json()
    assert (rd_via_series["version"], rd_via_series["diagram_id"], rd_via_series["has_unsaved_live_edits"]) == (2, d2["diagram_id"], False)

    r_ver_conflict = s.post(
        f"/v1/tasks/{task2_id}/diagrams/{d1['series_id']}/update",
        json={"add_nodes": [{"id": "x_conflict", "type": "rectangle", "label": "Conflict"}], "expected_version": 1},
    )
    assert r_ver_conflict.status_code == 409 and r_ver_conflict.json()["detail"]["code"] == "version_conflict"

    # Private-room late joiner cannot see pre-join diagrams
    pre_id = ok(s.post(f"/v1/spaces/{world['room']}/diagrams", json={"created_by": world["ana"], "title": "Pre-Join Room Board"}), 201)["diagram_id"]
    ok(s.post(f"/v1/spaces/{world['room']}/members", json={"added_by": world["ana"], "principal_id": world["late"]}))
    assert s.get(f"/v1/diagrams/{pre_id}", params={"viewer": world["late"]}).status_code == 404


def test_audit_c4_revise_check_preflight_taint_survives_live_reset_and_rejects_epoch_shrink(apps, world):
    """C4 regression: source_taint_label_ids from revise-check is stamped atomically on create_task even if
    diagram_live_state is saved/reset between revise-check and create_task."""
    s = apps["session"]
    # Create a public v1 diagram in world['solo'] (Ana holds g_credit + g_secret).
    cr = s.post(
        f"/v1/spaces/{world['solo']}/diagrams",
        json={"created_by": world["ana"], "title": "C4 TOCTOU Board"},
    )
    assert cr.status_code == 201, cr.text
    d1_id = cr.json()["diagram_id"]

    # Simulate dirty live state carrying lbl_secret on top of public v1.
    from session_svc.app import db

    with db.tx() as conn:
        conn.execute(
            """insert into diagram_live_state (
                 series_id, space_id, base_artifact_id, base_version,
                 vis_epoch, vis_labels, seq, elements, dirty, dirty_by, updated_at
               ) values (%s, %s, %s, 1, 1, %s, 2, %s::jsonb, true, %s, now())
               on conflict (series_id) do update set
                 vis_labels = excluded.vis_labels, dirty = true, elements = excluded.elements, seq = diagram_live_state.seq + 1""",
            (
                d1_id,
                world["solo"],
                d1_id,
                [world["lbl_secret"]],
                '[{"id":"sec_box","type":"rectangle","x":10,"y":10,"width":80,"height":40}]',
                world["ana"],
            ),
        )

    # Preflight revise-check injects diagram_scene and reports lbl_secret in taint_label_ids.
    pf = s.post(
        f"/v1/spaces/{world['solo']}/artifacts/{d1_id}/revise-check",
        json={"viewer": world["ana"], "include_open_comments": False},
    )
    assert pf.status_code == 200, pf.text
    preflight = pf.json()
    assert preflight["diagram_scene"]["has_unsaved_live_edits"] is True
    assert world["lbl_secret"] in preflight["taint_label_ids"]

    # Now simulate a concurrent reset/save clearing dirty live state BEFORE create_task runs!
    with db.tx() as conn:
        conn.execute(
            "update diagram_live_state set dirty = false, vis_labels = '{}', elements = '[]'::jsonb where series_id = %s",
            (d1_id,),
        )

    # create_task with source_taint_label_ids from preflight MUST still stamp lbl_secret onto the task,
    # even when a blank artifact id precedes the real one (Low 7).
    t = s.post(
        "/v1/tasks",
        json={
            "space_id": world["solo"],
            "requested_by": world["ana"],
            "agent_role": world["role"],
            "source_artifact_ids": ["", d1_id],
            "source_taint_label_ids": preflight["taint_label_ids"],
        },
    )
    assert t.status_code == 200, t.text
    tid = t.json()["task_id"]
    ls = s.get(f"/v1/tasks/{tid}/label-set").json()
    assert world["lbl_secret"] in ls["label_ids"]

    # source_taint_label_ids without any valid source_artifact_ids still mark the run: they are never dropped (Low 7).
    no_art = s.post(
        "/v1/tasks",
        json={
            "space_id": world["solo"],
            "requested_by": world["ana"],
            "agent_role": world["role"],
            "source_artifact_ids": [],
            "source_taint_label_ids": preflight["taint_label_ids"],
        },
    )
    assert no_art.status_code == 200, no_art.text
    ls = s.get(f"/v1/tasks/{no_art.json()['task_id']}/label-set").json()
    assert world["lbl_secret"] in ls["label_ids"]

    # source_taint_label_ids on a child task is rejected with 422 rather than silently dropped (L2).
    child_taint = s.post(
        "/v1/tasks",
        json={
            "space_id": world["solo"],
            "requested_by": world["ana"],
            "agent_role": world["role"],
            "parent_task_id": tid,
            "source_artifact_ids": [d1_id],
            "source_taint_label_ids": preflight["taint_label_ids"],
        },
    )
    assert child_taint.status_code == 422, child_taint.text

    # Epoch shrink: in a room whose epoch does NOT permit lbl_secret, create_task refuses preflight taint with 403 (Low 8).
    d_room_id = ok(
        s.post(f"/v1/spaces/{world['room']}/diagrams", json={"created_by": world["ana"], "title": "Epoch Shrink Board"}),
        201,
    )["diagram_id"]
    shrunk = s.post(
        "/v1/tasks",
        json={
            "space_id": world["room"],
            "requested_by": world["ana"],
            "agent_role": world["role"],
            "source_artifact_ids": [d_room_id],
            "source_taint_label_ids": [world["lbl_secret"]],
        },
    )
    assert shrunk.status_code == 403, shrunk.text
