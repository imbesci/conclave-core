from __future__ import annotations

import asyncio
import time

from tests.conftest import ok


def _upload(
    s, room: str, who: str, name: str, chunks: list[dict], *, kind: str = "pdf", size: int = 1024, **kw
) -> str:
    body = {
        "uploaded_by": who,
        "uri": f"file:///tmp/{name}",
        "name": name,
        "kind": kind,
        "size_bytes": size,
        "chunks": chunks,
        **kw,
    }
    return ok(s.post(f"/v1/spaces/{room}/uploads", json=body), (200, 201))["artifact_id"]


def _diff_files(s, room: str, left_id: str, right_id: str, viewer: str):
    return s.get(
        f"/v1/spaces/{room}/diff/files", params={"left_id": left_id, "right_id": right_id, "viewer": viewer}
    )


def test_leverage_regex_and_pin_diff_exclusions():
    """H3, H7, and zero-baseline regression checks for scheduler diff engine."""
    from session_svc.automation.scheduler.metrics import extract_metrics
    from session_svc.automation.scheduler.run_diff import compute_run_diff

    m1 = extract_metrics("Max Leverage: 4.0x\nTotal Leverage: 4.5x\nNet Leverage: 4.0x\nNew Metric: 0")
    m2 = extract_metrics("Max Leverage: 4.8x\nTotal Leverage: 5.25x\nNet Leverage: 3.5x\nNew Metric: 5")
    by_m = {nd["metric"]: nd for nd in compute_run_diff(m1, m2, threshold_pct=0.0)["numeric_deltas"]}
    assert (
        by_m["max leverage (x)"]["before"],
        by_m["max leverage (x)"]["after"],
        by_m["max leverage (x)"]["pct_change"],
    ) == (4.0, 4.8, 20.0)
    assert (
        by_m["total leverage (x)"]["before"],
        by_m["total leverage (x)"]["after"],
        by_m["total leverage (x)"]["pct_change"],
    ) == (4.5, 5.25, 16.67)
    assert (
        by_m["net leverage (x)"]["before"],
        by_m["net leverage (x)"]["after"],
        by_m["net leverage (x)"]["pct_change"],
    ) == (4.0, 3.5, 12.5)
    assert by_m["new metric"]["pct_change"] is None

    sp_by_m = {
        nd["metric"]: nd
        for nd in compute_run_diff(
            extract_metrics("Facility Commitment: $900 million"),
            extract_metrics("Facility Commitment: $1.1 billion"),
            threshold_pct=0.0,
        )["numeric_deltas"]
    }
    fc = sp_by_m["facility commitment"]
    assert (fc["before"], fc["after"], fc["pct_change"]) == (900_000_000.0, 1_100_000_000.0, 22.22)

    b1 = extract_metrics("- Exposure stable: $100M", [{"server": "store1", "object_ref": "pos-1"}])
    b2 = extract_metrics(
        "- Exposure stable: $100M",
        [
            {"server": "store1", "object_ref": "pos-1"},
            {"server": "memory", "object_ref": "mem_abc123"},
            {"server": "skills", "object_ref": "skl_builtin_ic_memo"},
        ],
    )
    diff_pin = compute_run_diff(b1, b2, threshold_pct=5.0)
    assert diff_pin["material"] is False and diff_pin["added_sources"] == []


def test_livehub_multitab_presence_expiry_and_no_memory_leak():
    """M9, M10, M11 regression checks for LiveHub."""
    from session_svc.live.hub.live_hub import LiveHub

    h = LiveHub()

    h.update_presence("sp1", "zoe_v", "Zoe Vance", online=True, client_id="tab-1")
    h.update_presence("sp1", "zoe_v", "Zoe Vance", online=True, client_id="tab-2")
    assert any(
        v["principal_id"] == "zoe_v"
        for v in h.update_presence("sp1", "zoe_v", "Zoe Vance", online=False, client_id="tab-1")
    )
    assert h.update_presence("sp1", "zoe_v", "Zoe Vance", online=False, client_id="tab-2") == []

    for i in range(100):
        h.update_presence(f"ghost_{i}", "zoe_v", "Zoe", online=False, client_id="t1")
        h.update_typing(f"ghost_{i}", "zoe_v", "Zoe", typing=False)
    assert len(h._presence) == 0 and len(h._typing) == 0

    async def _check_expiry():
        q, unsub = h.subscribe("sp_exp")
        try:
            h.update_presence("sp_exp", "zoe_v", "Zoe", online=True, client_id="t1")
            ev1 = await asyncio.wait_for(q.get(), timeout=1.0)
            assert ev1["type"] == "presence" and len(ev1["viewers"]) == 1
            h._presence["sp_exp"]["zoe_v"].clients["t1"] = time.monotonic() - 100.0
            assert h.active_presence("sp_exp") == []
            ev2 = await asyncio.wait_for(q.get(), timeout=1.0)
            assert ev2["type"] == "presence" and ev2["viewers"] == []
        finally:
            unsub()

    asyncio.run(_check_expiry())


def test_document_diff_truncated_no_text_playbook_diff_and_presence(collab_world, credit_desk):
    f, s = collab_world, collab_world.s
    room = f.space("zoe_v", ["sam_p"], name="Redline Room")

    assert (
        s.post(f"/v1/spaces/{room}/presence", json={"principal_id": "uma_c", "online": True}).status_code
        == 404
    )
    for cid in ("c1", "c2"):
        ok(
            s.post(
                f"/v1/spaces/{room}/presence",
                json={"principal_id": "zoe_v", "online": True, "client_id": cid},
            ),
            200,
        )
    assert any(
        v["principal_id"] == "zoe_v"
        for v in s.post(
            f"/v1/spaces/{room}/presence", json={"principal_id": "zoe_v", "online": False, "client_id": "c1"}
        ).json()["viewers"]
    )
    assert not any(
        v["principal_id"] == "zoe_v"
        for v in s.post(
            f"/v1/spaces/{room}/presence", json={"principal_id": "zoe_v", "online": False, "client_id": "c2"}
        ).json()["viewers"]
    )

    v1 = _upload(
        s,
        room,
        "zoe_v",
        "Credit_Agreement_v1.pdf",
        [
            {
                "page": 1,
                "ord": 0,
                "heading": "Page 1",
                "text": "Borrower: Northwind\nMax Leverage: 4.5x\nFacility Size: $100M",
            },
            {
                "page": 2,
                "ord": 1,
                "heading": "Page 2",
                "text": "- Standard reporting covenant\n- Restricted payments cap: $15M",
            },
        ],
        page_count=2,
    )
    v2 = _upload(
        s,
        room,
        "sam_p",
        "Credit_Agreement_v2.pdf",
        [
            {
                "page": 1,
                "ord": 0,
                "heading": "Page 1",
                "text": "Borrower: Northwind\nMax Leverage: 5.25x\nFacility Size: $125M",
            },
            {
                "page": 2,
                "ord": 1,
                "heading": "Page 2",
                "text": "- Standard reporting covenant\n- Restricted payments cap: $25M\n- New accordion basket added",
            },
        ],
        size=1200,
        page_count=2,
    )

    body = ok(_diff_files(s, room, v1, v2, "sam_p"), 200)
    assert body["identical"] is False and body["truncated"] is False and body["no_text"] is False
    assert body["hunks"] and body["stats"]["changed"] >= 1
    deltas = {d["metric"]: d for d in body["metric_diff"]["numeric_deltas"]}
    assert "max leverage (x)" in deltas
    assert (
        deltas["max leverage (x)"]["before"],
        deltas["max leverage (x)"]["after"],
        deltas["max leverage (x)"]["pct_change"],
    ) == (4.5, 5.25, 16.67)
    assert any("facility size" in k for k in deltas)

    chunk_100 = "\n".join(f"Line {i:03d} identical clause text" for i in range(100))
    base_chunks = [{"page": i + 1, "ord": i, "heading": f"S{i + 1}", "text": chunk_100} for i in range(15)]
    big1 = _upload(
        s,
        room,
        "zoe_v",
        "Big_v1.txt",
        [*base_chunks, {"page": 16, "ord": 15, "heading": "S16", "text": chunk_100 + "\nTail clause A"}],
        kind="txt",
        size=50000,
    )
    big2 = _upload(
        s,
        room,
        "zoe_v",
        "Big_v2.txt",
        [
            *base_chunks,
            {"page": 16, "ord": 15, "heading": "S16", "text": chunk_100 + "\nTail clause B CHANGED"},
        ],
        kind="txt",
        size=50000,
    )
    big_diff = _diff_files(s, room, big1, big2, "zoe_v").json()
    assert big_diff["truncated"] is True and big_diff["identical"] is False

    scan1 = _upload(s, room, "zoe_v", "Scan_v1.pdf", [], size=500)
    scan2 = _upload(s, room, "zoe_v", "Scan_v2.pdf", [], size=600)
    scan_diff = _diff_files(s, room, scan1, scan2, "zoe_v").json()
    assert scan_diff["no_text"] is True and scan_diff["identical"] is False

    assert any(
        ch["page"] == 2
        for ch in s.get(f"/v1/spaces/{room}/uploads/{v1}", params={"viewer": "zoe_v", "page": 2}).json()[
            "chunks"
        ]
    )
    assert _diff_files(s, room, v1, v2, "uma_c").status_code == 404
    ok(s.post(f"/v1/spaces/{room}/members", json={"principal_id": "uma_c", "added_by": "zoe_v"}))
    assert _diff_files(s, room, v1, v2, "uma_c").status_code == 404

    pb_id = ok(
        s.post(
            "/v1/playbooks",
            json={
                "actor": "zoe_v",
                "division_id": "colcredit",
                "slug": "weekly-exposure-diff",
                "name": "Weekly Exposure",
                "space_id": "div-col-mem",
                "prompt_template": "Check exposure for {input}",
                "role": "lead",
                "diff_threshold_pct": 0.0,
            },
        ),
        (200, 201),
    )["playbook_id"]
    runs = []
    for amt in ("$100M", "$102M"):
        tr = s.post(
            f"/v1/playbooks/{pb_id}/trigger",
            json={"trigger_kind": "manual", "triggered_by": "zoe_v", "input": "Northwind"},
        ).json()
        ok(
            s.post(
                f"/v1/tasks/{tr['task_id']}/deliver",
                json={"body": {"text": f"- Northwind Exposure: {amt}\n- Status: Stable"}},
            )
        )
        runs.append(tr["run_id"])

    pbody = ok(
        s.get(
            f"/v1/playbooks/{pb_id}/diff",
            params={"left_run_id": runs[0], "right_run_id": runs[1], "viewer": "sam_p"},
        ),
        200,
    )
    assert pbody["identical"] is False and any(
        "exposure" in d["metric"] for d in pbody["metric_diff"]["numeric_deltas"]
    )
    assert (
        s.get(
            f"/v1/playbooks/{pb_id}/diff",
            params={"left_run_id": runs[0], "right_run_id": runs[1], "viewer": "uma_c"},
        ).status_code
        == 404
    )


def test_scim_text_booleans_bridge_removal_and_raw_hash_diff(collab_world):
    """Pass 2 regression checks: SCIM Entra string booleans (H6), bridge disabled on member removal (H7),
    and raw_sha256 / upload truncation in file diffs (H3)."""
    f, s = collab_world, collab_world.s

    def _scim_active(val: str):
        return s.patch(
            "/scim/v2/Users/entra_u1",
            json={"Operations": [{"op": "replace", "path": "active", "value": val}]},
        )

    assert (
        ok(
            s.post(
                "/scim/v2/Users", json={"userName": "entra_u1", "displayName": "Entra User", "active": "True"}
            ),
            201,
        )["active"]
        is True
    )
    assert s.get("/scim/v2/Users/entra_u1").status_code == 200
    assert _scim_active("maybe").status_code == 400
    assert ok(_scim_active("False"), 200)["active"] is False
    react = ok(_scim_active("True"), 200)
    assert (
        react["active"] is True
        and react["urn:conclave:params:scim:schemas:extension:1.0:User"]["canAct"] is False
    )
    assert s.delete("/scim/v2/Users/entra_u1").status_code == 204
    assert s.get("/scim/v2/Users/entra_u1").json()["active"] is False

    br_room = f.space("zoe_v", ["sam_p"], name="Bridge Guard Room")
    bid = ok(
        s.post(
            "/v1/channel-bindings",
            json={
                "actor": "sam_p",
                "space_id": br_room,
                "provider": "teams",
                "external_channel_id": "C_PASS2_TEST",
                "external_channel_name": "#pass2",
                "allowed_external_users": {"U_SAM": "sam_p"},
                "post_agent_answers": True,
            },
        ),
        (200, 201),
    )["binding_id"]
    ok(s.delete(f"/v1/spaces/{br_room}/members/sam_p"))
    t_after = f.task(br_room, "zoe_v", role="skill_lead")["task_id"]
    ok(s.post(f"/v1/tasks/{t_after}/deliver", json={"body": {"text": "Post-removal private answer"}}))
    assert ok(s.get(f"/v1/channel-bindings/{bid}/deliveries", params={"viewer": "zoe_v"}), 200) == []

    same_chunk = [{"page": 1, "ord": 0, "heading": "Page 1", "text": "Same first 150 pages"}]
    f1 = _upload(
        s,
        br_room,
        "zoe_v",
        "Long_v1.pdf",
        same_chunk,
        size=2000,
        page_count=165,
        meta={"raw_sha256": "sha256:aaa", "truncated": True},
    )
    f2 = _upload(
        s,
        br_room,
        "zoe_v",
        "Long_v2.pdf",
        same_chunk,
        size=2010,
        page_count=165,
        meta={"raw_sha256": "sha256:bbb", "truncated": True},
    )
    df = _diff_files(s, br_room, f1, f2, "zoe_v").json()
    assert df["identical"] is False and df["truncated"] is True

    pol = ok(
        s.post(
            "/v1/approval-policies",
            json={
                "actor": "rex_l",
                "name": "Pass3 Div Stage On Private Room",
                "owner_tier": "platform",
                "tool_pattern": "sandbox.pass3_gate",
                "stages": [{"role": "division_admin", "division_id": "colcredit"}],
                "enabled": True,
            },
        ),
        (200, 201),
    )
    try:
        p3_room = f.space("sam_p", ["uma_c"], name="Pass3 Inbox Room")
        priv_task = f.task(p3_room, "sam_p")["task_id"]
        gate = ok(
            s.post(
                "/v1/tasks/check-tool-approval",
                json={
                    "task_id": priv_task,
                    "tool": "sandbox.pass3_gate",
                    "args": {"x": 1},
                    "summary": "Test explicit stage div",
                },
            ),
            200,
        )
        assert gate["status"] == "approval_required"
        apr_id = gate["approval_id"]
        inbox = s.get("/v1/inbox", params={"principal_id": "zoe_v"}).json()
        assert any(a["approval_id"] == apr_id for a in inbox["approvals"]), (
            f"Pass3-M2 regression: division_admin inbox missed explicit-division private-room approval! {inbox['approvals']}"
        )
    finally:
        s.patch(f"/v1/approval-policies/{pol['policy_id']}", json={"actor": "rex_l", "enabled": False})
