"""Core integration tests for scenario models: templates, agent CRUD, human versions, Excel plans, and governance."""

from __future__ import annotations

import uuid

import pytest


@pytest.fixture(scope="module")
def world(apps):
    s = apps["session"]
    tag = uuid.uuid4().hex[:6]
    g_credit = f"cred_{tag}"
    g_secret = f"sec_{tag}"
    for gid in (g_credit, g_secret):
        s.post("/v1/groups", json={"group_id": gid, "display_name": gid}).raise_for_status()

    people = {n: f"{n}_{tag}" for n in ("ana", "ben", "cy", "late", "admin")}
    groups_by = {
        "ana": [g_credit, g_secret],
        "ben": [g_credit],
        "cy": [g_credit, g_secret],
        "late": [g_credit, g_secret],
        "admin": [g_credit, g_secret],
    }
    for n, pid in people.items():
        s.post(
            "/v1/principals",
            json={
                "principal_id": pid,
                "display_name": n.title(),
                "groups": groups_by[n],
                "is_compliance": n == "admin",
            },
        ).raise_for_status()
    s.post(
        "/v1/roles",
        json={"principal_id": people["admin"], "role": "compliance_admin", "scope_id": "*"},
    ).raise_for_status()
    s.post(
        "/v1/agent-definitions",
        json={
            "role": "lead",
            "version": 10,
            "tools": [
                "store1.*",
                "docs.*",
                "room_files.*",
                "artifacts.*",
                "scenarios.create",
                "scenarios.read",
                "scenarios.update",
            ],
            "description": "lead with scenarios",
        },
    ).raise_for_status()

    room = s.post(
        "/v1/spaces",
        json={
            "kind": "private",
            "name": "Credit Deal Room",
            "created_by": people["ana"],
            "members": [people["ana"], people["ben"]],
        },
    ).json()["space_id"]
    solo = s.post(
        "/v1/spaces",
        json={"kind": "private", "name": "Ana Solo Deal", "created_by": people["ana"], "members": [people["ana"]]},
    ).json()["space_id"]

    lbl_credit = apps["policy"].post("/v1/labels:intern", json={"all_of": [g_credit], "any_of": []}).json()["label_id"]
    lbl_secret = apps["policy"].post("/v1/labels:intern", json={"all_of": [g_secret], "any_of": []}).json()["label_id"]

    return {
        **people,
        "room": room,
        "solo": solo,
        "g_credit": g_credit,
        "g_secret": g_secret,
        "lbl_credit": lbl_credit,
        "lbl_secret": lbl_secret,
    }


def _simple_doc(title: str = "Northwind Rate Shock", source: dict | None = None) -> dict:
    return {
        "title": title,
        "description": "Tests interest coverage under benchmark rate moves.",
        "inputs": [
            {
                "name": "ebitda",
                "label": "Annual EBITDA",
                "type": "currency",
                "unit": "$m",
                "default": 80,
                "min": 20,
                "max": 200,
                **({"source": source} if source else {}),
            },
            {"name": "debt", "label": "Floating debt", "type": "currency", "unit": "$m", "default": 300, "min": 50, "max": 600},
            {"name": "rate", "label": "All-in rate", "type": "percent", "default": 7.5, "min": 2, "max": 15},
            {"name": "shock", "label": "Rate shock", "type": "bps", "default": 0, "min": -200, "max": 400},
        ],
        "formulas": [
            {"name": "interest", "label": "Annual interest", "formula": "debt * (rate + shock)", "format": "currency", "unit": "$m"},
            {"name": "cover", "label": "Interest cover", "formula": "ebitda / interest", "format": "multiple", "decimals": 2},
        ],
        "outputs": [
            {"name": "cover", "label": "Interest cover", "format": "multiple", "decimals": 2, "good": ">= 3", "bad": "< 2", "headline": True},
            {"name": "interest", "label": "Annual interest", "format": "currency", "unit": "$m", "headline": True},
        ],
        "sensitivity": {
            "output": "cover",
            "rows": {"input": "shock", "values": [-100, 0, 100, 200]},
            "columns": {"input": "ebitda", "values": [60, 80, 100]},
        },
        "cases": [{"name": "Downside", "values": {"shock": 200, "ebitda": 70}, "note": "+200 bps and lower EBITDA"}],
    }


def test_templates_are_valid_and_human_can_create_and_save_versions(apps, world):
    s = apps["session"]
    tpls = s.get("/v1/scenarios/templates").json()
    ids = {t["template_id"] for t in tpls}
    assert ids == {"rate-shock", "buyout-irr", "covenant-headroom", "bond-price-duration"}
    for t in tpls:
        assert t["headline"] and t["document"]["inputs"] and t["document"]["outputs"]

    # Create from template in room
    created = s.post(
        f"/v1/spaces/{world['room']}/scenarios",
        json={"created_by": world["ana"], "template_id": "rate-shock", "title": "Northwind Rate Shock"},
    )
    assert created.status_code == 201, created.text
    v1 = created.json()
    assert v1["version"] == 1
    assert v1["title"] == "Northwind Rate Shock"
    assert v1["working"] and all("parts" in w and "plain" in w for w in v1["working"])
    assert len(v1["versions"]) == 1

    # Room listing finds it and supports title search
    listed = s.get(f"/v1/spaces/{world['room']}/scenarios", params={"viewer": world["ben"], "q": "northwind"}).json()
    assert any(x["scenario_id"] == v1["scenario_id"] for x in listed)
    assert s.get(f"/v1/spaces/{world['room']}/scenarios", params={"viewer": world["ben"], "q": "nonexistent"}).json() == []

    # Ben saves a named case and tweaks an input default -> creates v2 recording who
    saved = s.post(
        f"/v1/scenarios/{v1['scenario_id']}/versions",
        json={
            "saved_by": world["ben"],
            "defaults": {"rate_shock": 150},
            "cases": [*v1["document"]["cases"], {"name": "Committee stress", "values": {"rate_shock": 250, "ebitda": 75}}],
            "note": "Added committee stress case",
        },
    )
    assert saved.status_code == 201, saved.text
    v2 = saved.json()
    assert v2["version"] == 2
    assert v2["series_id"] == v1["series_id"]
    assert v2["saved_by"] == world["ben"]
    assert v2["save_note"] == "Added committee stress case"
    assert len(v2["versions"]) == 2
    shock_in = next(i for i in v2["document"]["inputs"] if i["name"] == "rate_shock")
    assert shock_in["default"] == 150 and shock_in["set_by"]["id"] == world["ben"]
    added_case = next(c for c in v2["document"]["cases"] if c["name"] == "Committee stress")
    assert added_case["by"]["id"] == world["ben"]

    # Workbook plan builds cleanly with slider overrides
    plan = s.post(
        f"/v1/scenarios/{v2['scenario_id']}/workbook-plan",
        json={"viewer": world["ana"], "values": {"rate_shock": 200}},
    )
    assert plan.status_code == 200, plan.text
    payload = plan.json()
    assert payload["filename"].endswith(".xlsx")
    assert [sh["name"] for sh in payload["plan"]["sheets"]][:3] == ["Summary", "Inputs", "Workings"]


def test_agent_create_read_update_validates_formulas_and_verifies_sources(apps, world):
    s = apps["session"]
    task_id = s.post(
        "/v1/tasks",
        json={"space_id": world["room"], "requested_by": world["ana"], "agent_role": "lead"},
    ).json()["task_id"]

    # Record a warehouse read in read_log for this run
    s.post(
        f"/v1/tasks/{task_id}/reads",
        json={
            "server": "store1",
            "items": [
                {
                    "label_id": world["lbl_credit"],
                    "object_ref": "exp-northwind",
                    "evidence": {"kind": "sql_row", "title": "Northwind", "fields": {"ebitda": "80m", "exposure": 182000000}},
                }
            ],
        },
    ).raise_for_status()

    # 1. Typo in formula returns actionable 422 suggestion so the agent can self-correct
    bad = _simple_doc("Typo Model")
    bad["formulas"][1]["formula"] = "ebitdaa / interest"
    r_bad = s.post(f"/v1/tasks/{task_id}/scenarios", json={"document": bad})
    assert r_bad.status_code == 422
    assert "did you mean `ebitda`" in str(r_bad.json())

    # 2. Fabricated citation (not in read_log) is refused
    fake_src = {"server": "store1", "object_ref": "exp-never-read", "quote": "EBITDA $80m"}
    r_fake = s.post(f"/v1/tasks/{task_id}/scenarios", json={"document": _simple_doc("Fake Cite", source=fake_src)})
    assert r_fake.status_code == 422
    assert "did not read" in str(r_fake.json())

    # 3. Real citation from read_log succeeds and inherits task's credit label
    good_src = {"server": "store1", "object_ref": "exp-northwind", "quote": "80m"}
    r_ok = s.post(f"/v1/tasks/{task_id}/scenarios", json={"document": _simple_doc("Northwind Stress", source=good_src)})
    assert r_ok.status_code == 201, r_ok.text
    created = r_ok.json()
    assert created["version"] == 1
    assert world["lbl_credit"] in created["label_ids"]
    assert created["results"][0]["name"] == "cover"

    # 4. Agent reads scenario back and updates it (partial update adding a case -> v2, monotonic labels)
    read = s.get(f"/v1/tasks/{task_id}/scenarios/{created['scenario_id']}")
    assert read.status_code == 200
    assert read.json()["document"]["inputs"][0]["source"]["task_id"] == task_id

    upd = s.post(
        f"/v1/tasks/{task_id}/scenarios/{created['scenario_id']}/update",
        json={"add_cases": [{"name": "Severe", "values": {"shock": 350}}], "note": "Add severe rate shock"},
    )
    assert upd.status_code == 201, upd.text
    v2 = upd.json()
    assert v2["version"] == 2
    assert v2["series_id"] == created["series_id"]
    assert world["lbl_credit"] in v2["label_ids"]


def test_governance_membership_late_joiner_revoked_label_and_excel_export_labels(apps, world):
    s = apps["session"]
    # Create a scenario tainted with g_secret inside ana's solo room, then invite ben later and test boundaries.
    task_id = s.post(
        "/v1/tasks",
        json={"space_id": world["solo"], "requested_by": world["ana"], "agent_role": "lead"},
    ).json()["task_id"]
    s.post(
        f"/v1/tasks/{task_id}/reads",
        json={
            "server": "store1",
            "items": [
                {
                    "label_id": world["lbl_secret"],
                    "object_ref": "exp-secret",
                    "evidence": {"kind": "sql_row", "title": "Secret", "fields": {"ebitda": 80}},
                }
            ],
        },
    ).raise_for_status()
    sc = s.post(f"/v1/tasks/{task_id}/scenarios", json={"document": _simple_doc("Secret Deal Model")}).json()
    sc_id = sc["scenario_id"]
    assert world["lbl_secret"] in sc["label_ids"]

    # Non-member (even holding g_secret and compliance_admin!) gets 404, never 403
    for outsider in (world["cy"], world["admin"]):
        assert s.get(f"/v1/scenarios/{sc_id}", params={"viewer": outsider}).status_code == 404
        assert s.get(f"/v1/spaces/{world['solo']}/scenarios", params={"viewer": outsider}).status_code == 404
        assert s.post(f"/v1/scenarios/{sc_id}/workbook-plan", json={"viewer": outsider}).status_code == 404

    # Export to Excel via core endpoint before anyone else joins inherits `lbl_secret` automatically!
    exp = s.post(
        f"/v1/scenarios/{sc_id}/export-excel",
        json={
            "saved_by": world["ana"],
            "file": {
                "uri": "file:///tmp/secret-model.xlsx",
                "name": "Secret Deal Model.xlsx",
                "kind": "xlsx",
                "size_bytes": 123,
                "meta": {"raw_sha256": "deadbeef"},
                "chunks": [{"text": "Interest cover 3.56x", "page": 1, "heading": "Summary"}],
            },
            "post_message": True,
        },
    )
    assert exp.status_code == 201, exp.text
    exp_art = exp.json()
    assert world["lbl_secret"] in exp_art["label_ids"]

    # Late joiner (`late`) joins private room at epoch 2 -> cannot see epoch 1 scenario.
    # Saving an Excel export into the room is still refused (409, "download it instead"),
    # while saving a new version of the calculator keeps epoch 1 so Ana sees v2 and `late` still sees nothing!
    s.post(
        f"/v1/spaces/{world['solo']}/members",
        json={"principal_id": world["late"], "added_by": world["ana"]},
    ).raise_for_status()
    assert s.get(f"/v1/scenarios/{sc_id}", params={"viewer": world["late"]}).status_code == 404
    assert s.get(f"/v1/spaces/{world['solo']}/scenarios", params={"viewer": world["late"]}).json() == []
    exp_blocked = s.post(
        f"/v1/scenarios/{sc_id}/export-excel",
        json={
            "saved_by": world["ana"],
            "file": {
                "uri": "file:///tmp/secret-model-2.xlsx",
                "name": "Secret Deal Model.xlsx",
                "kind": "xlsx",
                "size_bytes": 123,
                "chunks": [{"text": "Interest cover 3.56x"}],
            },
            "post_message": True,
        },
    )
    assert exp_blocked.status_code == 409
    assert "download it instead" in exp_blocked.json()["detail"].lower()

    v2_resp = s.post(
        f"/v1/scenarios/{sc_id}/versions",
        json={
            "saved_by": world["ana"],
            "defaults": {"ebitda": 150},
            "note": "Updated after late join",
            "post_message": True,
        },
    )
    assert v2_resp.status_code == 201, v2_resp.text
    v2 = v2_resp.json()
    assert v2["version"] == 2 and v2["latest_scenario_id"] == v2["scenario_id"]
    assert s.get(f"/v1/scenarios/{v2['scenario_id']}", params={"viewer": world["ana"]}).status_code == 200
    assert s.get(f"/v1/spaces/{world['solo']}/scenarios", params={"viewer": world["ana"]}).json()[0]["scenario_id"] == v2["scenario_id"]
    # Late joiner sees NOTHING of v2: 404 on scenario, empty list, no chat message, no search hit!
    assert s.get(f"/v1/scenarios/{v2['scenario_id']}", params={"viewer": world["late"]}).status_code == 404
    assert s.get(f"/v1/spaces/{world['solo']}/scenarios", params={"viewer": world["late"]}).json() == []
    assert [m for m in s.get(f"/v1/spaces/{world['solo']}/messages", params={"viewer": world["late"]}).json() if m["kind"] == "chat"] == []
    late_srch = s.post("/v1/search", params={"viewer": world["late"]}, json={"q": "Secret Deal Model"}).json()
    assert all(not g["items"] for g in late_srch["groups"])
    ana_srch = s.post("/v1/search", params={"viewer": world["ana"]}, json={"q": "Secret Deal Model"}).json()
    assert any(h["id"] == v2["scenario_id"] for g in ana_srch["groups"] for h in g["items"])

    # Create a credit-only scenario in `room` (where both ana and ben are members), then revoke ben's `g_credit`!
    t2 = s.post(
        "/v1/tasks",
        json={"space_id": world["room"], "requested_by": world["ana"], "agent_role": "lead"},
    ).json()["task_id"]
    s.post(
        f"/v1/tasks/{t2}/reads",
        json={"server": "store1", "items": [{"label_id": world["lbl_credit"], "object_ref": "exp-c", "evidence": {}}]},
    ).raise_for_status()
    sc2 = s.post(f"/v1/tasks/{t2}/scenarios", json={"document": _simple_doc("Credit Model")}).json()
    assert s.get(f"/v1/scenarios/{sc2['scenario_id']}", params={"viewer": world["ben"]}).status_code == 200

    # Revoke ben's g_credit entitlement -> live read check immediately hides the scenario with 404!
    s.post(
        "/v1/entitlements/events",
        json={"principal_id": world["ben"], "group_id": world["g_credit"], "op": "remove"},
    ).raise_for_status()
    try:
        assert s.get(f"/v1/scenarios/{sc2['scenario_id']}", params={"viewer": world["ben"]}).status_code == 404
        room_list = s.get(f"/v1/spaces/{world['room']}/scenarios", params={"viewer": world["ben"]}).json()
        assert all(x["scenario_id"] != sc2["scenario_id"] for x in room_list)
    finally:
        s.post(
            "/v1/entitlements/events",
            json={"principal_id": world["ben"], "group_id": world["g_credit"], "op": "add"},
        ).raise_for_status()


def test_dlp_and_nul_bytes_blocked(apps, world):
    s = apps["session"]
    doc = _simple_doc("AWS Key Leak")
    doc["description"] = "AKIAIOSFODNN7EXAMPLE"
    r = s.post(f"/v1/spaces/{world['room']}/scenarios", json={"created_by": world["ana"], "document": doc})
    assert r.status_code == 400 and "data loss prevention" in r.text.lower()

    nul_doc = _simple_doc("Bad\x00Title")
    r_nul = s.post(f"/v1/spaces/{world['room']}/scenarios", json={"created_by": world["ana"], "document": nul_doc})
    assert r_nul.status_code == 400


def test_agent_prejoin_isolation_and_failed_update_commits_taint(apps, world):
    s = apps["session"]
    # In `solo`, `late` joined at epoch 2. Create a scenario in `solo` at epoch 2, verify failed update commits taint.
    t_epoch2 = s.post(
        "/v1/tasks",
        json={"space_id": world["solo"], "requested_by": world["ana"], "agent_role": "lead"},
    ).json()["task_id"]
    # Find the epoch 1 scenario in `solo` (created in previous test or create a fresh room for clean isolation)
    room2 = s.post(
        "/v1/spaces",
        json={"kind": "private", "name": "Prejoin Check", "created_by": world["ana"], "members": [world["ana"]]},
    ).json()["space_id"]
    t1 = s.post("/v1/tasks", json={"space_id": room2, "requested_by": world["ana"], "agent_role": "lead"}).json()["task_id"]
    s.post(
        f"/v1/tasks/{t1}/reads",
        json={"server": "store1", "items": [{"label_id": world["lbl_credit"], "object_ref": "r1", "evidence": {}}]},
    ).raise_for_status()
    ep1_sc = s.post(f"/v1/tasks/{t1}/scenarios", json={"document": _simple_doc("Epoch 1 Model")}).json()["scenario_id"]

    # Invite `ben` -> room2 moves to epoch 2, min_epoch for agents becomes 2 -> agent cannot read or update epoch 1 scenario!
    s.post(f"/v1/spaces/{room2}/members", json={"principal_id": world["ben"], "added_by": world["ana"]}).raise_for_status()
    t2 = s.post("/v1/tasks", json={"space_id": room2, "requested_by": world["ana"], "agent_role": "lead"}).json()["task_id"]
    assert s.get(f"/v1/tasks/{t2}/scenarios/{ep1_sc}").status_code == 404
    assert s.post(f"/v1/tasks/{t2}/scenarios/{ep1_sc}/update", json={"title": "Hijack"}).status_code == 404

    # Create an epoch 2 scenario tainted with lbl_credit, then in a fresh task attempt a broken update -> taint must still be recorded!
    s.post(
        f"/v1/tasks/{t2}/reads",
        json={"server": "store1", "items": [{"label_id": world["lbl_credit"], "object_ref": "r2", "evidence": {}}]},
    ).raise_for_status()
    ep2_sc = s.post(f"/v1/tasks/{t2}/scenarios", json={"document": _simple_doc("Epoch 2 Model")}).json()["scenario_id"]

    t3 = s.post("/v1/tasks", json={"space_id": room2, "requested_by": world["ben"], "agent_role": "lead"}).json()["task_id"]
    assert s.get(f"/v1/tasks/{t3}/label-set").json()["label_ids"] == []
    bad_upd = s.post(
        f"/v1/tasks/{t3}/scenarios/{ep2_sc}/update",
        json={"formulas": [{"name": "cover", "formula": "unknown_var + 1"}]},
    )
    assert bad_upd.status_code == 422
    assert world["lbl_credit"] in s.get(f"/v1/tasks/{t3}/label-set").json()["label_ids"]
    assert t_epoch2  # keep fixture usage clear


def test_unlabeled_scenario_reads_and_sources_record_read_log_for_untrusted_taint(apps, world):
    from session_svc.app import db

    s = apps["session"]
    # Create an unlabeled scenario in private `room` (label_ids == [])
    sc = s.post(
        f"/v1/spaces/{world['room']}/scenarios",
        json={"created_by": world["ben"], "template_id": "rate-shock", "title": "Untrusted Calculator"},
    )
    sc.raise_for_status()
    sc_id = sc.json()["scenario_id"]

    # 1. scenarios.read logs a read_log row even when label_ids == []
    t_read = s.post("/v1/tasks", json={"space_id": world["room"], "requested_by": world["ana"], "agent_role": "lead"}).json()["task_id"]
    s.get(f"/v1/tasks/{t_read}/scenarios/{sc_id}").raise_for_status()
    with db.tx() as conn:
        n_read = conn.execute("select count(*)::int as n from read_log where root_task_id = %s", (t_read,)).fetchone()["n"]
    assert n_read >= 1

    # 2. scenarios.update logs a read_log row even when parent label_ids == [] (even if update fails validation)
    t_upd = s.post("/v1/tasks", json={"space_id": world["room"], "requested_by": world["ana"], "agent_role": "lead"}).json()["task_id"]
    bad = s.post(f"/v1/tasks/{t_upd}/scenarios/{sc_id}/update", json={"formulas": [{"name": "x", "formula": "no_such + 1"}]})
    assert bad.status_code == 422
    with db.tx() as conn:
        n_upd = conn.execute("select count(*)::int as n from read_log where root_task_id = %s", (t_upd,)).fetchone()["n"]
    assert n_upd >= 1

    # 3. scenarios.create citing an unlabeled room file logs a read_log row too
    art = s.post(
        f"/v1/spaces/{world['room']}/uploads",
        json={
            "uploaded_by": world["ben"], "uri": "file:///tmp/unlabeled.txt", "name": "unlabeled.txt",
            "kind": "text", "size_bytes": 10, "chunks": [{"ord": 0, "text": "EBITDA is $80m"}],
        },
    ).json()["artifact_id"]
    t_create = s.post("/v1/tasks", json={"space_id": world["room"], "requested_by": world["ana"], "agent_role": "lead"}).json()["task_id"]
    doc = _simple_doc("Sourced Unlabeled")
    doc["inputs"][0]["source"] = {"server": "room_files", "object_ref": f"{art}#0", "artifact_id": art, "quote": "EBITDA is $80m"}
    s.post(f"/v1/tasks/{t_create}/scenarios", json={"document": doc}).raise_for_status()
    with db.tx() as conn:
        n_src = conn.execute("select count(*)::int as n from read_log where root_task_id = %s", (t_create,)).fetchone()["n"]
    assert n_src >= 1


def test_excel_export_plan_reason_access_checks_audit_and_archived_rooms(apps, world):
    """Download-only calculator exports enforce the same access checks and write WORM audit entries,
    surface the plain reason before clicking, and work in both late-joiner private rooms and archived rooms."""
    from session_svc.app import db

    s = apps["session"]
    tag = uuid.uuid4().hex[:6]
    # 1. Private room with Ana -> create tainted scenario -> check pre-click state, audit, and late joiner.
    priv = s.post(
        "/v1/spaces",
        json={"kind": "private", "name": f"Export Priv {tag}", "created_by": world["ana"], "members": [world["ana"]]},
    ).json()["space_id"]
    tid = s.post("/v1/tasks", json={"space_id": priv, "requested_by": world["ana"], "agent_role": "lead"}).json()["task_id"]
    s.post(
        f"/v1/tasks/{tid}/reads",
        json={
            "server": "store1",
            "items": [{"label_id": world["lbl_secret"], "object_ref": f"exp-aud-{tag}", "evidence": {}}],
        },
    ).raise_for_status()
    sc = s.post(f"/v1/tasks/{tid}/scenarios", json={"document": _simple_doc(f"SECRET_CALC_TITLE_{tag}")}).json()
    sc_id = sc["scenario_id"]

    before = s.get(f"/v1/scenarios/{sc_id}", params={"viewer": world["ana"]}).json()
    assert before["archived"] is False and before["can_edit"] is True
    assert before["can_save_export"] is True and before["export_save_reason"] == ""

    # Late joiner joins at epoch 2
    s.post(f"/v1/spaces/{priv}/members", json={"principal_id": world["late"], "added_by": world["ana"]}).raise_for_status()

    after_join = s.get(f"/v1/scenarios/{sc_id}", params={"viewer": world["ana"]}).json()
    assert after_join["can_save_export"] is False
    assert after_join["export_save_reason"] == (
        "Someone joined this room after this calculator was created, so the Excel file can't be saved in the room."
    )

    # Late joiner and outsider get 404 on workbook-plan and leave no audit record
    for denied in (world["late"], world["cy"]):
        assert s.post(f"/v1/scenarios/{sc_id}/workbook-plan", json={"viewer": denied}).status_code == 404

    plan_r = s.post(f"/v1/scenarios/{sc_id}/workbook-plan", json={"viewer": world["ana"]})
    assert plan_r.status_code == 200, plan_r.text
    plan = plan_r.json()
    assert plan["can_save"] is False
    assert plan["save_reason"] == after_join["export_save_reason"]
    assert plan["export_id"].startswith("scx_")

    with db.tx() as conn:
        rows = conn.execute(
            "select op, record from audit_event where stream = 'scenario_export' and record_id = %s",
            (plan["export_id"],),
        ).fetchall()
    assert len(rows) == 1
    assert rows[0]["op"] == "insert"
    rec = rows[0]["record"]
    assert rec["scenario_id"] == sc_id
    assert rec["space_id"] == priv
    assert rec["exported_by"] == world["ana"]
    assert rec["artifact_id"] is None
    assert world["lbl_secret"] in rec["label_ids"]

    # Compliance audit query returns redacted structural metadata only — never the private calculator title
    ev = s.get("/v1/audit/events", params={"actor": world["admin"], "stream": "scenario_export", "record_id": plan["export_id"]}).json()
    assert len(ev["events"]) == 1
    assert ev["events"][0]["record"]["exported_by"] == world["ana"]
    assert ev["events"][0]["record"]["_redacted"] is True
    assert f"SECRET_CALC_TITLE_{tag}" not in str(ev)

    # Deactivated user is refused with 403 on workbook-plan (same access check as saving)
    with db.tx() as conn:
        conn.execute("update principal set active = false where principal_id = %s", (world["ana"],))
    try:
        assert s.post(f"/v1/scenarios/{sc_id}/workbook-plan", json={"viewer": world["ana"]}).status_code == 403
    finally:
        with db.tx() as conn:
            conn.execute("update principal set active = true where principal_id = %s", (world["ana"],))

    # 2. Archived personal room: pre-click reason, download plan works + audited, room save refused with 409.
    p1 = s.post(
        "/v1/spaces",
        json={"kind": "personal", "name": f"Active Personal {tag}", "created_by": world["ana"]},
    ).json()["space_id"]
    p2 = s.post(
        "/v1/spaces",
        json={"kind": "personal", "name": f"Archive Personal {tag}", "created_by": world["ana"]},
    ).json()["space_id"]
    assert p1 != p2
    sc_arch = s.post(
        f"/v1/spaces/{p2}/scenarios",
        json={"created_by": world["ana"], "template_id": "rate-shock", "title": f"Archived Calc {tag}"},
    ).json()["scenario_id"]
    s.patch(f"/v1/spaces/{p2}", json={"actor": world["ana"], "archived": True}).raise_for_status()

    got_arch = s.get(f"/v1/scenarios/{sc_arch}", params={"viewer": world["ana"]})
    assert got_arch.status_code == 200, got_arch.text
    arch_d = got_arch.json()
    assert arch_d["archived"] is True and arch_d["can_edit"] is False
    assert arch_d["can_save_export"] is False
    assert arch_d["export_save_reason"] == "This room is archived, so the Excel file can't be saved in the room."

    arch_plan = s.post(f"/v1/scenarios/{sc_arch}/workbook-plan", json={"viewer": world["ana"]})
    assert arch_plan.status_code == 200, arch_plan.text
    ap = arch_plan.json()
    assert ap["can_save"] is False and ap["save_reason"] == arch_d["export_save_reason"]
    with db.tx() as conn:
        cnt = conn.execute(
            "select count(*)::int as n from audit_event where stream = 'scenario_export' and record_id = %s",
            (ap["export_id"],),
        ).fetchone()["n"]
    assert cnt == 1

    arch_save = s.post(
        f"/v1/scenarios/{sc_arch}/export-excel",
        json={
            "saved_by": world["ana"],
            "file": {"uri": "file:///tmp/a.xlsx", "name": "a.xlsx", "kind": "xlsx", "size_bytes": 10, "chunks": []},
        },
    )
    assert arch_save.status_code == 409


def test_scenario_save_conflict_base_version_overwrite_and_concurrency(apps, world):
    import threading
    from contextlib import contextmanager
    from datetime import datetime

    from fastapi.testclient import TestClient
    from session_svc import app as session_app_mod

    s = apps["session"]
    tag = uuid.uuid4().hex[:6]
    v1 = s.post(
        f"/v1/spaces/{world['room']}/scenarios",
        json={"created_by": world["ana"], "template_id": "rate-shock", "title": f"Conflict Model {tag}"},
    ).json()
    assert v1["version"] == 1

    # 1. Saving with current base_version=1 succeeds as v2.
    r2 = s.post(
        f"/v1/scenarios/{v1['scenario_id']}/versions",
        json={"saved_by": world["ben"], "defaults": {"rate_shock": 100}, "base_version": 1},
    )
    assert r2.status_code == 201, r2.text
    v2 = r2.json()
    assert v2["version"] == 2

    # 2. Stale base_version=1 returns 409 with exact structured contract and saves nothing.
    r_conflict = s.post(
        f"/v1/scenarios/{v1['scenario_id']}/versions",
        json={"saved_by": world["ana"], "defaults": {"rate_shock": 200}, "base_version": 1},
    )
    assert r_conflict.status_code == 409, r_conflict.text
    detail = r_conflict.json()["detail"]
    assert detail["code"] == "newer_version"
    assert detail["version"] == 2
    assert detail["saved_by"] == "Ben"
    assert detail["message"] == "Ben saved version 2 while you were editing."
    datetime.fromisoformat(detail["saved_at"])
    # Confirm nothing was saved.
    cur = s.get(f"/v1/scenarios/{v2['scenario_id']}", params={"viewer": world["ana"]}).json()
    assert len(cur["versions"]) == 2

    # 3. overwrite_newer=True saves anyway as v3.
    r3 = s.post(
        f"/v1/scenarios/{v1['scenario_id']}/versions",
        json={"saved_by": world["ana"], "defaults": {"rate_shock": 200}, "base_version": 1, "overwrite_newer": True},
    )
    assert r3.status_code == 201, r3.text
    v3 = r3.json()
    assert v3["version"] == 3

    # 4. Missing base_version keeps working as before (v4).
    r4 = s.post(
        f"/v1/scenarios/{v1['scenario_id']}/versions",
        json={"saved_by": world["ben"], "defaults": {"rate_shock": 250}},
    )
    assert r4.status_code == 201, r4.text
    v4 = r4.json()
    assert v4["version"] == 4

    # 5. Two concurrent saves both starting from base_version=4: exactly one wins (v5), the other gets 409.
    headers = {"Authorization": "Bearer test-token", "X-Conclave-Service": "tests"}
    start_gate = threading.Barrier(2, timeout=5)
    tx_gate = threading.Barrier(2, timeout=1.0)
    orig_tx = session_app_mod.db.tx

    @contextmanager
    def _barrier_tx():
        with orig_tx() as conn:
            yield conn
            try:
                tx_gate.wait()
            except threading.BrokenBarrierError:
                pass

    results: list[tuple[int, dict]] = []
    lock = threading.Lock()
    session_app_mod.db.tx = _barrier_tx
    try:
        def _save(who: str, shock: int):
            with TestClient(session_app_mod.app, headers=headers) as cli:
                start_gate.wait()
                r = cli.post(
                    f"/v1/scenarios/{v4['scenario_id']}/versions",
                    json={"saved_by": who, "defaults": {"rate_shock": shock}, "base_version": 4},
                )
                with lock:
                    results.append((r.status_code, r.json()))

        t1 = threading.Thread(target=_save, args=(world["ana"], 300))
        t2 = threading.Thread(target=_save, args=(world["ben"], 350))
        t1.start()
        t2.start()
        t1.join(timeout=15)
        t2.join(timeout=15)
    finally:
        session_app_mod.db.tx = orig_tx

    codes = sorted(code for code, _ in results)
    assert codes == [201, 409], f"Expected one 201 and one 409, got {results}"
    win = next(body for code, body in results if code == 201)
    lose = next(body for code, body in results if code == 409)
    assert win["version"] == 5
    assert lose["detail"]["code"] == "newer_version"
    assert lose["detail"]["version"] == 5
    latest = s.get(f"/v1/scenarios/{win['scenario_id']}", params={"viewer": world["ana"]}).json()
    assert len(latest["versions"]) == 5

    # 6. A newer version hidden from Ben by a label he lacks must not be disclosed in a 409.
    task_id = s.post(
        "/v1/tasks", json={"space_id": world["room"], "requested_by": world["ana"], "agent_role": "lead"}
    ).json()["task_id"]
    s.post(
        f"/v1/tasks/{task_id}/reads",
        json={"server": "store1", "items": [{"label_id": world["lbl_credit"], "object_ref": f"cred-{tag}", "evidence": {}}]},
    ).raise_for_status()
    v6_labeled = s.post(
        f"/v1/tasks/{task_id}/scenarios/{win['scenario_id']}/update",
        json={"note": "credit labeled update"},
    )
    assert v6_labeled.status_code == 201 and v6_labeled.json()["version"] == 6
    s.post(
        "/v1/entitlements/events",
        json={"principal_id": world["ben"], "group_id": world["g_credit"], "op": "remove"},
    ).raise_for_status()
    try:
        # Ben can only see up to v5 (unlabeled); saving with base_version=5 must NOT reveal v6 exists.
        r_ben = s.post(
            f"/v1/scenarios/{win['scenario_id']}/versions",
            json={"saved_by": world["ben"], "defaults": {"rate_shock": 125}, "base_version": 5},
        )
        assert r_ben.status_code == 201 and r_ben.json()["version"] == 7
    finally:
        s.post(
            "/v1/entitlements/events",
            json={"principal_id": world["ben"], "group_id": world["g_credit"], "op": "add"},
        ).raise_for_status()


def test_scenario_attribution_and_sources_are_server_controlled(apps, world):
    from copy import deepcopy
    from datetime import datetime

    s = apps["session"]
    tag = uuid.uuid4().hex[:6]

    # 1. Human create with raw document: forged set_by, forged case.by, forged timestamps, and unverified sources are stripped/replaced.
    raw = _simple_doc(f"Human Forgery {tag}")
    raw["inputs"][0]["set_by"] = {"id": world["ana"], "name": "Ana", "at": "1999-01-01T00:00:00+00:00"}
    raw["inputs"][0]["source"] = {"server": "store1", "object_ref": "forged-ref", "quote": "80m"}
    raw["tables"] = [
        {
            "name": "pricing",
            "label": "Pricing grid",
            "keys": [2, 4],
            "values": [200, 350],
            "type": "bps",
            "source": {"server": "store1", "object_ref": "forged-tbl", "quote": "200 bps"},
        }
    ]
    raw["cases"][0]["by"] = {"id": world["ana"], "name": "Ana", "at": "1999-01-01T00:00:00+00:00"}
    r_hc = s.post(
        f"/v1/spaces/{world['room']}/scenarios",
        json={"created_by": world["ben"], "document": raw},
    )
    assert r_hc.status_code == 201, r_hc.text
    hc_doc = r_hc.json()["document"]
    assert "source" not in hc_doc["inputs"][0]
    assert "source" not in hc_doc["tables"][0]
    assert hc_doc["inputs"][0]["set_by"]["id"] == world["ben"]
    assert hc_doc["inputs"][0]["set_by"]["name"] == "Ben"
    assert hc_doc["inputs"][0]["set_by"]["at"] != "1999-01-01T00:00:00+00:00"
    datetime.fromisoformat(hc_doc["inputs"][0]["set_by"]["at"])
    assert hc_doc["cases"][0]["by"]["id"] == world["ben"]
    assert hc_doc["cases"][0]["by"]["at"] != "1999-01-01T00:00:00+00:00"
    datetime.fromisoformat(hc_doc["cases"][0]["by"]["at"])

    # 2. Agent create: forged set_by and forged case.by are stripped; verified sources on input and table are kept.
    t1 = s.post(
        "/v1/tasks", json={"space_id": world["room"], "requested_by": world["ana"], "agent_role": "lead"}
    ).json()["task_id"]
    s.post(
        f"/v1/tasks/{t1}/reads",
        json={
            "server": "store1",
            "items": [
                {
                    "label_id": world["lbl_credit"],
                    "object_ref": f"exp-a15-{tag}",
                    "evidence": {"kind": "sql_row", "title": "Deal", "fields": {"ebitda": "80m", "debt": "300m", "grid": "200 bps, 350 bps"}},
                }
            ],
        },
    ).raise_for_status()
    agent_doc = _simple_doc(
        f"Agent Attribution {tag}",
        source={"server": "store1", "object_ref": f"exp-a15-{tag}", "quote": "80m"},
    )
    agent_doc["inputs"][1]["source"] = {"server": "store1", "object_ref": f"exp-a15-{tag}", "quote": "300m"}
    agent_doc["inputs"][0]["set_by"] = {"id": world["ana"], "name": "Ana", "at": "1999-01-01T00:00:00+00:00"}
    agent_doc["cases"][0]["by"] = {"id": world["ana"], "name": "Ana", "at": "1999-01-01T00:00:00+00:00"}
    agent_doc["tables"] = [
        {
            "name": "pricing",
            "label": "Pricing grid",
            "keys": [2, 4],
            "values": [200, 350],
            "type": "bps",
            "source": {"server": "store1", "object_ref": f"exp-a15-{tag}", "quote": "200 bps, 350 bps"},
        }
    ]
    v1_r = s.post(f"/v1/tasks/{t1}/scenarios", json={"document": agent_doc})
    assert v1_r.status_code == 201, v1_r.text
    v1 = s.get(f"/v1/scenarios/{v1_r.json()['scenario_id']}", params={"viewer": world["ana"]}).json()
    assert "set_by" not in v1["document"]["inputs"][0]
    assert "by" not in v1["document"]["cases"][0]
    assert v1["document"]["inputs"][0]["source"]["task_id"] == t1
    assert v1["document"]["tables"][0]["source"]["task_id"] == t1

    # 3. Human save (Ana): changes ebitda default and adds Ana Case -> server stamps Ana + at, drops ebitda source; debt keeps source.
    v2 = s.post(
        f"/v1/scenarios/{v1['scenario_id']}/versions",
        json={
            "saved_by": world["ana"],
            "defaults": {"ebitda": 95},
            "cases": [*v1["document"]["cases"], {"name": "Ana Case", "values": {"shock": 150}}],
        },
    ).json()
    v2_ebitda = next(i for i in v2["document"]["inputs"] if i["name"] == "ebitda")
    v2_debt = next(i for i in v2["document"]["inputs"] if i["name"] == "debt")
    v2_ana_case = next(c for c in v2["document"]["cases"] if c["name"] == "Ana Case")
    assert v2_ebitda["set_by"]["id"] == world["ana"] and "at" in v2_ebitda["set_by"]
    assert "source" not in v2_ebitda
    assert v2_debt["source"]["object_ref"] == f"exp-a15-{tag}"
    assert v2_ana_case["by"]["id"] == world["ana"] and "at" in v2_ana_case["by"]
    ana_ebitda_at = v2_ebitda["set_by"]["at"]
    ana_case_at = v2_ana_case["by"]["at"]

    # 4. Human save with full `document` (Ben): tries to forge set_by/by/source on unchanged & changed items and tables.
    forged = deepcopy(v2["document"])
    # Try forging set_by on unchanged `rate` (which had no set_by) and forged source on unchanged `rate`
    rate_in = next(i for i in forged["inputs"] if i["name"] == "rate")
    rate_in["set_by"] = {"id": world["ana"], "name": "Ana", "at": "2001-01-01T00:00:00+00:00"}
    rate_in["source"] = {"server": "store1", "object_ref": "fake-rate", "quote": "7.5%"}
    # Try forging set_by=Ana and new source on changed `shock`
    shock_in = next(i for i in forged["inputs"] if i["name"] == "shock")
    shock_in["default"] = 50
    shock_in["set_by"] = {"id": world["ana"], "name": "Ana", "at": "2001-01-01T00:00:00+00:00"}
    shock_in["source"] = {"server": "store1", "object_ref": "fake-shock", "quote": "50 bps"}
    # Try forging case.by on unchanged Downside (which had no by)
    downside = next(c for c in forged["cases"] if c["name"] == "Downside")
    downside["by"] = {"id": world["ana"], "name": "Ana", "at": "2001-01-01T00:00:00+00:00"}
    # Change table values while leaving parent source intact -> source must be dropped
    forged["tables"][0]["values"] = [250, 400]

    v3 = s.post(
        f"/v1/scenarios/{v2['scenario_id']}/versions",
        json={"saved_by": world["ben"], "document": forged},
    ).json()
    v3_doc = v3["document"]
    v3_ebitda = next(i for i in v3_doc["inputs"] if i["name"] == "ebitda")
    v3_debt = next(i for i in v3_doc["inputs"] if i["name"] == "debt")
    v3_rate = next(i for i in v3_doc["inputs"] if i["name"] == "rate")
    v3_shock = next(i for i in v3_doc["inputs"] if i["name"] == "shock")
    v3_down = next(c for c in v3_doc["cases"] if c["name"] == "Downside")
    v3_ana_c = next(c for c in v3_doc["cases"] if c["name"] == "Ana Case")
    assert v3_ebitda["set_by"] == {"id": world["ana"], "name": "Ana", "at": ana_ebitda_at}
    assert v3_debt["source"]["object_ref"] == f"exp-a15-{tag}"
    assert "set_by" not in v3_rate and "source" not in v3_rate
    assert v3_shock["set_by"]["id"] == world["ben"] and v3_shock["set_by"]["at"] != "2001-01-01T00:00:00+00:00"
    assert "source" not in v3_shock
    assert "by" not in v3_down
    assert v3_ana_c["by"] == {"id": world["ana"], "name": "Ana", "at": ana_case_at}
    assert "source" not in v3_doc["tables"][0]

    # 5. Agent update in a fresh task t2:
    #    - changing ebitda default while leaving set_by=Ana MUST strip set_by
    #    - changing debt default while leaving parent source unchanged MUST drop source
    #    - changing Ana Case values while leaving by=Ana MUST strip by
    #    - leaving Ben's shock unchanged MUST keep Ben's set_by (with original at)
    t2 = s.post(
        "/v1/tasks", json={"space_id": world["room"], "requested_by": world["ana"], "agent_role": "lead"}
    ).json()["task_id"]
    upd_inputs = deepcopy(v3_doc["inputs"])
    next(i for i in upd_inputs if i["name"] == "ebitda")["default"] = 120  # keeps set_by=Ana in payload
    next(i for i in upd_inputs if i["name"] == "debt")["default"] = 350    # keeps parent source in payload
    upd_cases = deepcopy(v3_doc["cases"])
    next(c for c in upd_cases if c["name"] == "Ana Case")["values"] = {"shock": 300}  # keeps by=Ana in payload

    v4_r = s.post(
        f"/v1/tasks/{t2}/scenarios/{v3['scenario_id']}/update",
        json={"inputs": upd_inputs, "cases": upd_cases},
    )
    assert v4_r.status_code == 201, v4_r.text
    v4 = s.get(f"/v1/scenarios/{v4_r.json()['scenario_id']}", params={"viewer": world["ana"]}).json()
    v4_doc = v4["document"]
    v4_ebitda = next(i for i in v4_doc["inputs"] if i["name"] == "ebitda")
    v4_debt = next(i for i in v4_doc["inputs"] if i["name"] == "debt")
    v4_shock = next(i for i in v4_doc["inputs"] if i["name"] == "shock")
    v4_ana_c = next(c for c in v4_doc["cases"] if c["name"] == "Ana Case")
    assert "set_by" not in v4_ebitda
    assert "source" not in v4_debt
    assert v4_shock["set_by"] == v3_shock["set_by"]
    assert "by" not in v4_ana_c

    # 6. Agent update cannot smuggle another task's task_id to bypass read_log verification on a new/changed figure.
    smuggle_inputs = deepcopy(v4_doc["inputs"])
    d_in = next(i for i in smuggle_inputs if i["name"] == "debt")
    d_in["default"] = 375
    d_in["source"] = {"server": "store1", "object_ref": f"exp-a15-{tag}", "quote": "300m", "task_id": t1}
    r_smuggle = s.post(
        f"/v1/tasks/{t2}/scenarios/{v4['scenario_id']}/update",
        json={"inputs": smuggle_inputs},
    )
    assert r_smuggle.status_code == 422
    assert "did not read" in str(r_smuggle.json())

    # 7. After t2 reads a fresh source, re-citing it on a changed figure succeeds and stamps task_id=t2.
    s.post(
        f"/v1/tasks/{t2}/reads",
        json={
            "server": "store1",
            "items": [
                {
                    "label_id": world["lbl_credit"],
                    "object_ref": f"exp-a15-new-{tag}",
                    "evidence": {"kind": "sql_row", "title": "Deal Updated", "fields": {"debt": "375m"}},
                }
            ],
        },
    ).raise_for_status()
    d_in["source"] = {"server": "store1", "object_ref": f"exp-a15-new-{tag}", "quote": "375m"}
    v5_r = s.post(
        f"/v1/tasks/{t2}/scenarios/{v4['scenario_id']}/update",
        json={"inputs": smuggle_inputs},
    )
    assert v5_r.status_code == 201, v5_r.text
    v5 = s.get(f"/v1/scenarios/{v5_r.json()['scenario_id']}", params={"viewer": world["ana"]}).json()
    v5_debt = next(i for i in v5["document"]["inputs"] if i["name"] == "debt")
    assert v5_debt["source"]["task_id"] == t2
    assert v5_debt["source"]["object_ref"] == f"exp-a15-new-{tag}"
