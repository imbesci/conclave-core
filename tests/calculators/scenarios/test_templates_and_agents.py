from __future__ import annotations

from tests.calculators.scenarios.helpers import _add_member, _by_name, _read, _revoked, _save, _simple_doc
from tests.conftest import ok


def test_templates_are_valid_and_human_can_create_and_save_versions(apps, world):
    s = apps["session"]
    tpls = s.get("/v1/scenarios/templates").json()
    assert {t["template_id"] for t in tpls} == {
        "rate-shock",
        "buyout-irr",
        "covenant-headroom",
        "bond-price-duration",
    }
    for t in tpls:
        assert t["headline"] and t["document"]["inputs"] and t["document"]["outputs"]

    v1 = ok(
        s.post(
            f"/v1/spaces/{world['room']}/scenarios",
            json={"created_by": world["ana"], "template_id": "rate-shock", "title": "Northwind Rate Shock"},
        ),
        201,
    )
    assert v1["version"] == 1 and v1["title"] == "Northwind Rate Shock" and len(v1["versions"]) == 1
    assert v1["working"] and all("parts" in w and "plain" in w for w in v1["working"])

    listed = s.get(
        f"/v1/spaces/{world['room']}/scenarios", params={"viewer": world["ben"], "q": "northwind"}
    ).json()
    assert any(x["scenario_id"] == v1["scenario_id"] for x in listed)
    assert (
        s.get(
            f"/v1/spaces/{world['room']}/scenarios", params={"viewer": world["ben"], "q": "nonexistent"}
        ).json()
        == []
    )

    v2 = ok(
        _save(
            s,
            v1["scenario_id"],
            world["ben"],
            defaults={"rate_shock": 150},
            cases=[
                *v1["document"]["cases"],
                {"name": "Committee stress", "values": {"rate_shock": 250, "ebitda": 75}},
            ],
            note="Added committee stress case",
        ),
        201,
    )
    assert (v2["version"], v2["series_id"], v2["saved_by"], v2["save_note"], len(v2["versions"])) == (
        2,
        v1["series_id"],
        world["ben"],
        "Added committee stress case",
        2,
    )
    shock_in = _by_name(v2["document"]["inputs"], "rate_shock")
    assert shock_in["default"] == 150 and shock_in["set_by"]["id"] == world["ben"]
    assert _by_name(v2["document"]["cases"], "Committee stress")["by"]["id"] == world["ben"]

    payload = ok(
        s.post(
            f"/v1/scenarios/{v2['scenario_id']}/workbook-plan",
            json={"viewer": world["ana"], "values": {"rate_shock": 200}},
        ),
        200,
    )
    assert payload["filename"].endswith(".xlsx")
    assert [sh["name"] for sh in payload["plan"]["sheets"]][:3] == ["Summary", "Inputs", "Workings"]


def test_agent_create_read_update_validates_formulas_and_verifies_sources(cf, world):
    s = cf.s
    task_id = cf.task(world["room"], world["ana"])["task_id"]
    _read(
        s,
        task_id,
        "exp-northwind",
        world["lbl_credit"],
        {"kind": "sql_row", "title": "Northwind", "fields": {"ebitda": "80m", "exposure": 182000000}},
    )

    bad = _simple_doc("Typo Model")
    bad["formulas"][1]["formula"] = "ebitdaa / interest"
    r_bad = s.post(f"/v1/tasks/{task_id}/scenarios", json={"document": bad})
    assert r_bad.status_code == 422 and "did you mean `ebitda`" in str(r_bad.json())

    fake_src = {"server": "store1", "object_ref": "exp-never-read", "quote": "EBITDA $80m"}
    r_fake = s.post(
        f"/v1/tasks/{task_id}/scenarios", json={"document": _simple_doc("Fake Cite", source=fake_src)}
    )
    assert r_fake.status_code == 422 and "did not read" in str(r_fake.json())

    good_src = {"server": "store1", "object_ref": "exp-northwind", "quote": "80m"}
    created = ok(
        s.post(
            f"/v1/tasks/{task_id}/scenarios",
            json={"document": _simple_doc("Northwind Stress", source=good_src)},
        ),
        201,
    )
    assert (
        created["version"] == 1
        and world["lbl_credit"] in created["label_ids"]
        and created["results"][0]["name"] == "cover"
    )

    read = ok(s.get(f"/v1/tasks/{task_id}/scenarios/{created['scenario_id']}"), 200)
    assert read["document"]["inputs"][0]["source"]["task_id"] == task_id

    v2 = ok(
        s.post(
            f"/v1/tasks/{task_id}/scenarios/{created['scenario_id']}/update",
            json={
                "add_cases": [{"name": "Severe", "values": {"shock": 350}}],
                "note": "Add severe rate shock",
            },
        ),
        201,
    )
    assert (
        v2["version"] == 2
        and v2["series_id"] == created["series_id"]
        and world["lbl_credit"] in v2["label_ids"]
    )


def test_governance_membership_late_joiner_revoked_label_and_excel_export_labels(cf, world):
    s = cf.s
    task_id = cf.task(world["solo"], world["ana"])["task_id"]
    _read(
        s,
        task_id,
        "exp-secret",
        world["lbl_secret"],
        {"kind": "sql_row", "title": "Secret", "fields": {"ebitda": 80}},
    )
    sc = s.post(f"/v1/tasks/{task_id}/scenarios", json={"document": _simple_doc("Secret Deal Model")}).json()
    sc_id = sc["scenario_id"]
    assert world["lbl_secret"] in sc["label_ids"]

    for outsider in (world["cy"], world["admin"]):
        assert s.get(f"/v1/scenarios/{sc_id}", params={"viewer": outsider}).status_code == 404
        assert s.get(f"/v1/spaces/{world['solo']}/scenarios", params={"viewer": outsider}).status_code == 404
        assert s.post(f"/v1/scenarios/{sc_id}/workbook-plan", json={"viewer": outsider}).status_code == 404

    exp_art = ok(
        s.post(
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
        ),
        201,
    )
    assert world["lbl_secret"] in exp_art["label_ids"]

    _add_member(s, world["solo"], world["late"], world["ana"])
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
    assert exp_blocked.status_code == 409 and "download it instead" in exp_blocked.json()["detail"].lower()

    v2 = ok(
        _save(
            s,
            sc_id,
            world["ana"],
            defaults={"ebitda": 150},
            note="Updated after late join",
            post_message=True,
        ),
        201,
    )
    assert v2["version"] == 2 and v2["latest_scenario_id"] == v2["scenario_id"]
    assert s.get(f"/v1/scenarios/{v2['scenario_id']}", params={"viewer": world["ana"]}).status_code == 200
    assert (
        s.get(f"/v1/spaces/{world['solo']}/scenarios", params={"viewer": world["ana"]}).json()[0][
            "scenario_id"
        ]
        == v2["scenario_id"]
    )
    assert s.get(f"/v1/scenarios/{v2['scenario_id']}", params={"viewer": world["late"]}).status_code == 404
    assert s.get(f"/v1/spaces/{world['solo']}/scenarios", params={"viewer": world["late"]}).json() == []
    assert [
        m
        for m in s.get(f"/v1/spaces/{world['solo']}/messages", params={"viewer": world["late"]}).json()
        if m["kind"] == "chat"
    ] == []
    late_srch = s.post("/v1/search", params={"viewer": world["late"]}, json={"q": "Secret Deal Model"}).json()
    assert all(not g["items"] for g in late_srch["groups"])
    ana_srch = s.post("/v1/search", params={"viewer": world["ana"]}, json={"q": "Secret Deal Model"}).json()
    assert any(h["id"] == v2["scenario_id"] for g in ana_srch["groups"] for h in g["items"])

    t2 = cf.task(world["room"], world["ana"])["task_id"]
    _read(s, t2, "exp-c", world["lbl_credit"])
    sc2 = s.post(f"/v1/tasks/{t2}/scenarios", json={"document": _simple_doc("Credit Model")}).json()
    assert s.get(f"/v1/scenarios/{sc2['scenario_id']}", params={"viewer": world["ben"]}).status_code == 200

    with _revoked(s, world["ben"], world["g_credit"]):
        assert (
            s.get(f"/v1/scenarios/{sc2['scenario_id']}", params={"viewer": world["ben"]}).status_code == 404
        )
        room_list = s.get(f"/v1/spaces/{world['room']}/scenarios", params={"viewer": world["ben"]}).json()
        assert all(x["scenario_id"] != sc2["scenario_id"] for x in room_list)
