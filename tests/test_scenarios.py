"""Core integration tests for scenario models: templates, agent CRUD, human versions, Excel plans, and governance."""

from __future__ import annotations

import threading
from contextlib import contextmanager
from copy import deepcopy
from datetime import datetime

import pytest
from conftest import CoreFactory, ok


@pytest.fixture(scope="module")
def world(apps):
    f = CoreFactory(apps)
    g_credit, g_secret = f.group("cred"), f.group("sec")
    people = {
        n: f.principal(n, n.title(), groups=[g_credit] if n == "ben" else [g_credit, g_secret], is_compliance=n == "admin")
        for n in ("ana", "ben", "cy", "late", "admin")
    }
    f.role(people["admin"], "compliance_admin")
    ok(
        f.s.post(
            "/v1/agent-definitions",
            json={
                "role": "lead",
                "version": 10,
                "tools": [
                    "store1.*", "docs.*", "room_files.*", "artifacts.*",
                    "scenarios.create", "scenarios.read", "scenarios.update",
                ],
                "description": "lead with scenarios",
            },
        )
    )
    return {
        **people,
        "room": f.space(people["ana"], [people["ben"]], name="Credit Deal Room"),
        "solo": f.space(people["ana"], name="Ana Solo Deal"),
        "g_credit": g_credit,
        "g_secret": g_secret,
        "lbl_credit": f.label([g_credit]),
        "lbl_secret": f.label([g_secret]),
    }


def _simple_doc(title: str = "Northwind Rate Shock", source: dict | None = None) -> dict:
    return {
        "title": title,
        "description": "Tests interest coverage under benchmark rate moves.",
        "inputs": [
            {
                "name": "ebitda", "label": "Annual EBITDA", "type": "currency", "unit": "$m",
                "default": 80, "min": 20, "max": 200, **({"source": source} if source else {}),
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


def _read(s, tid: str, ref: str, label_id: int, evidence: dict | None = None, server: str = "store1") -> None:
    ok(s.post(f"/v1/tasks/{tid}/reads", json={"server": server, "items": [{"label_id": label_id, "object_ref": ref, "evidence": evidence or {}}]}))


def _save(s, sc_id: str, who: str, **kw):
    return s.post(f"/v1/scenarios/{sc_id}/versions", json={"saved_by": who, **kw})


def _get(s, sc_id: str, viewer: str) -> dict:
    return ok(s.get(f"/v1/scenarios/{sc_id}", params={"viewer": viewer}), 200)


def _add_member(s, space_id: str, pid: str, by: str) -> None:
    ok(s.post(f"/v1/spaces/{space_id}/members", json={"principal_id": pid, "added_by": by}))


def _by_name(items: list[dict], name: str) -> dict:
    return next(x for x in items if x["name"] == name)


@contextmanager
def _revoked(s, pid: str, gid: str):
    ok(s.post("/v1/entitlements/events", json={"principal_id": pid, "group_id": gid, "op": "remove"}))
    try:
        yield
    finally:
        ok(s.post("/v1/entitlements/events", json={"principal_id": pid, "group_id": gid, "op": "add"}))


def test_templates_are_valid_and_human_can_create_and_save_versions(apps, world):
    s = apps["session"]
    tpls = s.get("/v1/scenarios/templates").json()
    assert {t["template_id"] for t in tpls} == {"rate-shock", "buyout-irr", "covenant-headroom", "bond-price-duration"}
    for t in tpls:
        assert t["headline"] and t["document"]["inputs"] and t["document"]["outputs"]

    v1 = ok(
        s.post(f"/v1/spaces/{world['room']}/scenarios", json={"created_by": world["ana"], "template_id": "rate-shock", "title": "Northwind Rate Shock"}),
        201,
    )
    assert v1["version"] == 1 and v1["title"] == "Northwind Rate Shock" and len(v1["versions"]) == 1
    assert v1["working"] and all("parts" in w and "plain" in w for w in v1["working"])

    # Room listing finds it and supports title search
    listed = s.get(f"/v1/spaces/{world['room']}/scenarios", params={"viewer": world["ben"], "q": "northwind"}).json()
    assert any(x["scenario_id"] == v1["scenario_id"] for x in listed)
    assert s.get(f"/v1/spaces/{world['room']}/scenarios", params={"viewer": world["ben"], "q": "nonexistent"}).json() == []

    # Ben saves a named case and tweaks an input default -> creates v2 recording who
    v2 = ok(
        _save(
            s,
            v1["scenario_id"],
            world["ben"],
            defaults={"rate_shock": 150},
            cases=[*v1["document"]["cases"], {"name": "Committee stress", "values": {"rate_shock": 250, "ebitda": 75}}],
            note="Added committee stress case",
        ),
        201,
    )
    assert (v2["version"], v2["series_id"], v2["saved_by"], v2["save_note"], len(v2["versions"])) == (
        2, v1["series_id"], world["ben"], "Added committee stress case", 2,
    )
    shock_in = _by_name(v2["document"]["inputs"], "rate_shock")
    assert shock_in["default"] == 150 and shock_in["set_by"]["id"] == world["ben"]
    assert _by_name(v2["document"]["cases"], "Committee stress")["by"]["id"] == world["ben"]

    # Workbook plan builds cleanly with slider overrides
    payload = ok(s.post(f"/v1/scenarios/{v2['scenario_id']}/workbook-plan", json={"viewer": world["ana"], "values": {"rate_shock": 200}}), 200)
    assert payload["filename"].endswith(".xlsx")
    assert [sh["name"] for sh in payload["plan"]["sheets"]][:3] == ["Summary", "Inputs", "Workings"]


def test_agent_create_read_update_validates_formulas_and_verifies_sources(cf, world):
    s = cf.s
    task_id = cf.task(world["room"], world["ana"])["task_id"]
    _read(s, task_id, "exp-northwind", world["lbl_credit"], {"kind": "sql_row", "title": "Northwind", "fields": {"ebitda": "80m", "exposure": 182000000}})

    # 1. Typo in formula returns actionable 422 suggestion so the agent can self-correct
    bad = _simple_doc("Typo Model")
    bad["formulas"][1]["formula"] = "ebitdaa / interest"
    r_bad = s.post(f"/v1/tasks/{task_id}/scenarios", json={"document": bad})
    assert r_bad.status_code == 422 and "did you mean `ebitda`" in str(r_bad.json())

    # 2. Fabricated citation (not in read_log) is refused
    fake_src = {"server": "store1", "object_ref": "exp-never-read", "quote": "EBITDA $80m"}
    r_fake = s.post(f"/v1/tasks/{task_id}/scenarios", json={"document": _simple_doc("Fake Cite", source=fake_src)})
    assert r_fake.status_code == 422 and "did not read" in str(r_fake.json())

    # 3. Real citation from read_log succeeds and inherits task's credit label
    good_src = {"server": "store1", "object_ref": "exp-northwind", "quote": "80m"}
    created = ok(s.post(f"/v1/tasks/{task_id}/scenarios", json={"document": _simple_doc("Northwind Stress", source=good_src)}), 201)
    assert created["version"] == 1 and world["lbl_credit"] in created["label_ids"] and created["results"][0]["name"] == "cover"

    # 4. Agent reads scenario back and updates it (partial update adding a case -> v2, monotonic labels)
    read = ok(s.get(f"/v1/tasks/{task_id}/scenarios/{created['scenario_id']}"), 200)
    assert read["document"]["inputs"][0]["source"]["task_id"] == task_id

    v2 = ok(
        s.post(
            f"/v1/tasks/{task_id}/scenarios/{created['scenario_id']}/update",
            json={"add_cases": [{"name": "Severe", "values": {"shock": 350}}], "note": "Add severe rate shock"},
        ),
        201,
    )
    assert v2["version"] == 2 and v2["series_id"] == created["series_id"] and world["lbl_credit"] in v2["label_ids"]


def test_governance_membership_late_joiner_revoked_label_and_excel_export_labels(cf, world):
    s = cf.s
    task_id = cf.task(world["solo"], world["ana"])["task_id"]
    _read(s, task_id, "exp-secret", world["lbl_secret"], {"kind": "sql_row", "title": "Secret", "fields": {"ebitda": 80}})
    sc = s.post(f"/v1/tasks/{task_id}/scenarios", json={"document": _simple_doc("Secret Deal Model")}).json()
    sc_id = sc["scenario_id"]
    assert world["lbl_secret"] in sc["label_ids"]

    # Non-member (even holding g_secret and compliance_admin!) gets 404, never 403
    for outsider in (world["cy"], world["admin"]):
        assert s.get(f"/v1/scenarios/{sc_id}", params={"viewer": outsider}).status_code == 404
        assert s.get(f"/v1/spaces/{world['solo']}/scenarios", params={"viewer": outsider}).status_code == 404
        assert s.post(f"/v1/scenarios/{sc_id}/workbook-plan", json={"viewer": outsider}).status_code == 404

    # Export to Excel via core endpoint before anyone else joins inherits `lbl_secret` automatically!
    exp_art = ok(
        s.post(
            f"/v1/scenarios/{sc_id}/export-excel",
            json={
                "saved_by": world["ana"],
                "file": {
                    "uri": "file:///tmp/secret-model.xlsx", "name": "Secret Deal Model.xlsx", "kind": "xlsx",
                    "size_bytes": 123, "meta": {"raw_sha256": "deadbeef"},
                    "chunks": [{"text": "Interest cover 3.56x", "page": 1, "heading": "Summary"}],
                },
                "post_message": True,
            },
        ),
        201,
    )
    assert world["lbl_secret"] in exp_art["label_ids"]

    # Late joiner (`late`) joins private room at epoch 2 -> cannot see epoch 1 scenario.
    _add_member(s, world["solo"], world["late"], world["ana"])
    assert s.get(f"/v1/scenarios/{sc_id}", params={"viewer": world["late"]}).status_code == 404
    assert s.get(f"/v1/spaces/{world['solo']}/scenarios", params={"viewer": world["late"]}).json() == []
    exp_blocked = s.post(
        f"/v1/scenarios/{sc_id}/export-excel",
        json={
            "saved_by": world["ana"],
            "file": {"uri": "file:///tmp/secret-model-2.xlsx", "name": "Secret Deal Model.xlsx", "kind": "xlsx", "size_bytes": 123, "chunks": [{"text": "Interest cover 3.56x"}]},
            "post_message": True,
        },
    )
    assert exp_blocked.status_code == 409 and "download it instead" in exp_blocked.json()["detail"].lower()

    v2 = ok(_save(s, sc_id, world["ana"], defaults={"ebitda": 150}, note="Updated after late join", post_message=True), 201)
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

    # Credit-only scenario in `room`, then revoke ben's `g_credit` -> live read check hides it with 404!
    t2 = cf.task(world["room"], world["ana"])["task_id"]
    _read(s, t2, "exp-c", world["lbl_credit"])
    sc2 = s.post(f"/v1/tasks/{t2}/scenarios", json={"document": _simple_doc("Credit Model")}).json()
    assert s.get(f"/v1/scenarios/{sc2['scenario_id']}", params={"viewer": world["ben"]}).status_code == 200

    with _revoked(s, world["ben"], world["g_credit"]):
        assert s.get(f"/v1/scenarios/{sc2['scenario_id']}", params={"viewer": world["ben"]}).status_code == 404
        room_list = s.get(f"/v1/spaces/{world['room']}/scenarios", params={"viewer": world["ben"]}).json()
        assert all(x["scenario_id"] != sc2["scenario_id"] for x in room_list)


def test_dlp_and_nul_bytes_blocked(apps, world):
    s = apps["session"]
    doc = _simple_doc("AWS Key Leak")
    doc["description"] = "AKIAIOSFODNN7EXAMPLE"
    r = s.post(f"/v1/spaces/{world['room']}/scenarios", json={"created_by": world["ana"], "document": doc})
    assert r.status_code == 400 and "data loss prevention" in r.text.lower()
    assert s.post(f"/v1/spaces/{world['room']}/scenarios", json={"created_by": world["ana"], "document": _simple_doc("Bad\x00Title")}).status_code == 400


def test_agent_prejoin_isolation_and_failed_update_commits_taint(cf, world):
    s = cf.s
    t_epoch2 = cf.task(world["solo"], world["ana"])["task_id"]
    room2 = cf.space(world["ana"], name="Prejoin Check")
    t1 = cf.task(room2, world["ana"])["task_id"]
    _read(s, t1, "r1", world["lbl_credit"])
    ep1_sc = s.post(f"/v1/tasks/{t1}/scenarios", json={"document": _simple_doc("Epoch 1 Model")}).json()["scenario_id"]

    # Invite `ben` -> room2 moves to epoch 2, min_epoch for agents becomes 2 -> agent cannot read or update epoch 1 scenario!
    _add_member(s, room2, world["ben"], world["ana"])
    t2 = cf.task(room2, world["ana"])["task_id"]
    assert s.get(f"/v1/tasks/{t2}/scenarios/{ep1_sc}").status_code == 404
    assert s.post(f"/v1/tasks/{t2}/scenarios/{ep1_sc}/update", json={"title": "Hijack"}).status_code == 404

    # Epoch 2 tainted scenario -> failed update in fresh task must still record taint!
    _read(s, t2, "r2", world["lbl_credit"])
    ep2_sc = s.post(f"/v1/tasks/{t2}/scenarios", json={"document": _simple_doc("Epoch 2 Model")}).json()["scenario_id"]

    t3 = cf.task(room2, world["ben"])["task_id"]
    assert s.get(f"/v1/tasks/{t3}/label-set").json()["label_ids"] == []
    assert s.post(f"/v1/tasks/{t3}/scenarios/{ep2_sc}/update", json={"formulas": [{"name": "cover", "formula": "unknown_var + 1"}]}).status_code == 422
    assert world["lbl_credit"] in s.get(f"/v1/tasks/{t3}/label-set").json()["label_ids"]
    assert t_epoch2


def test_unlabeled_scenario_reads_and_sources_record_read_log_for_untrusted_taint(cf, world):
    s = cf.s
    sc_id = ok(s.post(f"/v1/spaces/{world['room']}/scenarios", json={"created_by": world["ben"], "template_id": "rate-shock", "title": "Untrusted Calculator"}))["scenario_id"]

    # 1. scenarios.read logs a read_log row even when label_ids == []
    t_read = cf.task(world["room"], world["ana"])["task_id"]
    ok(s.get(f"/v1/tasks/{t_read}/scenarios/{sc_id}"))
    assert cf.sql("select count(*)::int as n from read_log where root_task_id = %s", t_read)[0]["n"] >= 1

    # 2. scenarios.update logs a read_log row even when parent label_ids == [] (even if update fails validation)
    t_upd = cf.task(world["room"], world["ana"])["task_id"]
    assert s.post(f"/v1/tasks/{t_upd}/scenarios/{sc_id}/update", json={"formulas": [{"name": "x", "formula": "no_such + 1"}]}).status_code == 422
    assert cf.sql("select count(*)::int as n from read_log where root_task_id = %s", t_upd)[0]["n"] >= 1

    # 3. scenarios.create citing an unlabeled room file logs a read_log row too
    art = cf.upload(world["room"], world["ben"], "unlabeled.txt", kind="text", text="EBITDA is $80m")
    t_create = cf.task(world["room"], world["ana"])["task_id"]
    doc = _simple_doc("Sourced Unlabeled")
    doc["inputs"][0]["source"] = {"server": "room_files", "object_ref": f"{art}#0", "artifact_id": art, "quote": "EBITDA is $80m"}
    ok(s.post(f"/v1/tasks/{t_create}/scenarios", json={"document": doc}))
    assert cf.sql("select count(*)::int as n from read_log where root_task_id = %s", t_create)[0]["n"] >= 1


def test_excel_export_plan_reason_access_checks_audit_and_archived_rooms(cf, world):
    """Download-only calculator exports enforce the same access checks and write WORM audit entries,
    surface the plain reason before clicking, and work in both late-joiner private rooms and archived rooms."""
    s, tag = cf.s, cf.tag

    # 1. Private room with Ana -> tainted scenario -> check pre-click state, audit, and late joiner.
    priv = cf.space(world["ana"], name=f"Export Priv {tag}")
    tid = cf.task(priv, world["ana"])["task_id"]
    _read(s, tid, f"exp-aud-{tag}", world["lbl_secret"])
    sc_id = s.post(f"/v1/tasks/{tid}/scenarios", json={"document": _simple_doc(f"SECRET_CALC_TITLE_{tag}")}).json()["scenario_id"]

    before = _get(s, sc_id, world["ana"])
    assert before["archived"] is False and before["can_edit"] is True
    assert before["can_save_export"] is True and before["export_save_reason"] == ""

    _add_member(s, priv, world["late"], world["ana"])
    after_join = _get(s, sc_id, world["ana"])
    assert after_join["can_save_export"] is False
    assert after_join["export_save_reason"] == (
        "Someone joined this room after this calculator was created, so the Excel file can't be saved in the room."
    )

    # Late joiner and outsider get 404 on workbook-plan and leave no audit record
    for denied in (world["late"], world["cy"]):
        assert s.post(f"/v1/scenarios/{sc_id}/workbook-plan", json={"viewer": denied}).status_code == 404

    plan = ok(s.post(f"/v1/scenarios/{sc_id}/workbook-plan", json={"viewer": world["ana"]}), 200)
    assert plan["can_save"] is False and plan["save_reason"] == after_join["export_save_reason"] and plan["export_id"].startswith("scx_")

    audit_rows = cf.sql("select op, record from audit_event where stream = 'scenario_export' and record_id = %s", plan["export_id"])
    assert len(audit_rows) == 1 and audit_rows[0]["op"] == "insert"
    rec = audit_rows[0]["record"]
    assert (rec["scenario_id"], rec["space_id"], rec["exported_by"], rec["artifact_id"]) == (sc_id, priv, world["ana"], None)
    assert world["lbl_secret"] in rec["label_ids"]

    # Compliance audit query returns redacted structural metadata only — never the private calculator title
    ev = s.get("/v1/audit/events", params={"actor": world["admin"], "stream": "scenario_export", "record_id": plan["export_id"]}).json()
    assert len(ev["events"]) == 1
    assert ev["events"][0]["record"]["exported_by"] == world["ana"] and ev["events"][0]["record"]["_redacted"] is True
    assert f"SECRET_CALC_TITLE_{tag}" not in str(ev)

    # Deactivated user is refused with 403 on workbook-plan (same access check as saving)
    cf.sql("update principal set active = false where principal_id = %s", world["ana"])
    try:
        assert s.post(f"/v1/scenarios/{sc_id}/workbook-plan", json={"viewer": world["ana"]}).status_code == 403
    finally:
        cf.sql("update principal set active = true where principal_id = %s", world["ana"])

    # 2. Archived personal room: pre-click reason, download plan works + audited, room save refused with 409.
    p1 = cf.space(world["ana"], name=f"Active Personal {tag}", kind="personal")
    p2 = cf.space(world["ana"], name=f"Archive Personal {tag}", kind="personal")
    assert p1 != p2
    sc_arch = s.post(f"/v1/spaces/{p2}/scenarios", json={"created_by": world["ana"], "template_id": "rate-shock", "title": f"Archived Calc {tag}"}).json()["scenario_id"]
    ok(s.patch(f"/v1/spaces/{p2}", json={"actor": world["ana"], "archived": True}))

    arch_d = _get(s, sc_arch, world["ana"])
    assert arch_d["archived"] is True and arch_d["can_edit"] is False and arch_d["can_save_export"] is False
    assert arch_d["export_save_reason"] == "This room is archived, so the Excel file can't be saved in the room."

    ap = ok(s.post(f"/v1/scenarios/{sc_arch}/workbook-plan", json={"viewer": world["ana"]}), 200)
    assert ap["can_save"] is False and ap["save_reason"] == arch_d["export_save_reason"]
    assert cf.sql("select count(*)::int as n from audit_event where stream = 'scenario_export' and record_id = %s", ap["export_id"])[0]["n"] == 1

    assert (
        s.post(
            f"/v1/scenarios/{sc_arch}/export-excel",
            json={"saved_by": world["ana"], "file": {"uri": "file:///tmp/a.xlsx", "name": "a.xlsx", "kind": "xlsx", "size_bytes": 10, "chunks": []}},
        ).status_code
        == 409
    )


def test_scenario_save_conflict_base_version_overwrite_and_concurrency(cf, world):
    from fastapi.testclient import TestClient
    from session_svc import app as session_app_mod

    s, tag = cf.s, cf.tag
    v1 = s.post(f"/v1/spaces/{world['room']}/scenarios", json={"created_by": world["ana"], "template_id": "rate-shock", "title": f"Conflict Model {tag}"}).json()
    assert v1["version"] == 1

    # 1. Saving with current base_version=1 succeeds as v2.
    v2 = ok(_save(s, v1["scenario_id"], world["ben"], defaults={"rate_shock": 100}, base_version=1), 201)
    assert v2["version"] == 2

    # 2. Stale base_version=1 returns 409 with exact structured contract and saves nothing.
    r_conflict = _save(s, v1["scenario_id"], world["ana"], defaults={"rate_shock": 200}, base_version=1)
    assert r_conflict.status_code == 409, r_conflict.text
    detail = r_conflict.json()["detail"]
    assert (detail["code"], detail["version"], detail["saved_by"], detail["message"]) == (
        "newer_version", 2, "Ben", "Ben saved version 2 while you were editing.",
    )
    datetime.fromisoformat(detail["saved_at"])
    assert len(_get(s, v2["scenario_id"], world["ana"])["versions"]) == 2

    # 3-4. overwrite_newer=True saves v3; missing base_version saves v4.
    assert ok(_save(s, v1["scenario_id"], world["ana"], defaults={"rate_shock": 200}, base_version=1, overwrite_newer=True), 201)["version"] == 3
    v4 = ok(_save(s, v1["scenario_id"], world["ben"], defaults={"rate_shock": 250}), 201)
    assert v4["version"] == 4

    # 5. Two concurrent saves both starting from base_version=4: exactly one wins (v5), the other gets 409.
    headers = {"Authorization": "Bearer test-token", "X-Conclave-Service": "tests"}
    start_gate, tx_gate = threading.Barrier(2, timeout=5), threading.Barrier(2, timeout=1.0)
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
        def _save_t(who: str, shock: int):
            with TestClient(session_app_mod.app, headers=headers) as cli:
                start_gate.wait()
                r = _save(cli, v4["scenario_id"], who, defaults={"rate_shock": shock}, base_version=4)
                with lock:
                    results.append((r.status_code, r.json()))

        threads = [threading.Thread(target=_save_t, args=(world["ana"], 300)), threading.Thread(target=_save_t, args=(world["ben"], 350))]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=15)
    finally:
        session_app_mod.db.tx = orig_tx

    assert sorted(code for code, _ in results) == [201, 409], f"Expected one 201 and one 409, got {results}"
    win = next(body for code, body in results if code == 201)
    lose = next(body for code, body in results if code == 409)
    assert win["version"] == 5 and lose["detail"]["code"] == "newer_version" and lose["detail"]["version"] == 5
    assert len(_get(s, win["scenario_id"], world["ana"])["versions"]) == 5

    # 6. A newer version hidden from Ben by a label he lacks must not be disclosed in a 409.
    task_id = cf.task(world["room"], world["ana"])["task_id"]
    _read(s, task_id, f"cred-{tag}", world["lbl_credit"])
    assert ok(s.post(f"/v1/tasks/{task_id}/scenarios/{win['scenario_id']}/update", json={"note": "credit labeled update"}), 201)["version"] == 6
    with _revoked(s, world["ben"], world["g_credit"]):
        assert ok(_save(s, win["scenario_id"], world["ben"], defaults={"rate_shock": 125}, base_version=5), 201)["version"] == 7


def test_scenario_attribution_and_sources_are_server_controlled(cf, world):
    s, tag = cf.s, cf.tag
    forged_ana = {"id": world["ana"], "name": "Ana", "at": "1999-01-01T00:00:00+00:00"}

    # 1. Human create with raw document: forged set_by, forged case.by, forged timestamps, and unverified sources are stripped/replaced.
    raw = _simple_doc(f"Human Forgery {tag}")
    raw["inputs"][0]["set_by"] = forged_ana
    raw["inputs"][0]["source"] = {"server": "store1", "object_ref": "forged-ref", "quote": "80m"}
    raw["tables"] = [
        {"name": "pricing", "label": "Pricing grid", "keys": [2, 4], "values": [200, 350], "type": "bps", "source": {"server": "store1", "object_ref": "forged-tbl", "quote": "200 bps"}}
    ]
    raw["cases"][0]["by"] = forged_ana
    hc_doc = ok(s.post(f"/v1/spaces/{world['room']}/scenarios", json={"created_by": world["ben"], "document": raw}), 201)["document"]
    assert "source" not in hc_doc["inputs"][0] and "source" not in hc_doc["tables"][0]
    assert hc_doc["inputs"][0]["set_by"]["id"] == world["ben"] and hc_doc["inputs"][0]["set_by"]["name"] == "Ben"
    assert hc_doc["inputs"][0]["set_by"]["at"] != forged_ana["at"]
    datetime.fromisoformat(hc_doc["inputs"][0]["set_by"]["at"])
    assert hc_doc["cases"][0]["by"]["id"] == world["ben"] and hc_doc["cases"][0]["by"]["at"] != forged_ana["at"]
    datetime.fromisoformat(hc_doc["cases"][0]["by"]["at"])

    # 2. Agent create: forged set_by and forged case.by are stripped; verified sources on input and table are kept.
    t1 = cf.task(world["room"], world["ana"])["task_id"]
    _read(s, t1, f"exp-a15-{tag}", world["lbl_credit"], {"kind": "sql_row", "title": "Deal", "fields": {"ebitda": "80m", "debt": "300m", "grid": "200 bps, 350 bps"}})
    agent_doc = _simple_doc(f"Agent Attribution {tag}", source={"server": "store1", "object_ref": f"exp-a15-{tag}", "quote": "80m"})
    agent_doc["inputs"][1]["source"] = {"server": "store1", "object_ref": f"exp-a15-{tag}", "quote": "300m"}
    agent_doc["inputs"][0]["set_by"] = forged_ana
    agent_doc["cases"][0]["by"] = forged_ana
    agent_doc["tables"] = [
        {"name": "pricing", "label": "Pricing grid", "keys": [2, 4], "values": [200, 350], "type": "bps", "source": {"server": "store1", "object_ref": f"exp-a15-{tag}", "quote": "200 bps, 350 bps"}}
    ]
    v1_id = ok(s.post(f"/v1/tasks/{t1}/scenarios", json={"document": agent_doc}), 201)["scenario_id"]
    v1 = _get(s, v1_id, world["ana"])
    assert "set_by" not in v1["document"]["inputs"][0] and "by" not in v1["document"]["cases"][0]
    assert v1["document"]["inputs"][0]["source"]["task_id"] == t1 and v1["document"]["tables"][0]["source"]["task_id"] == t1

    # 3. Human save (Ana): changes ebitda default and adds Ana Case -> server stamps Ana + at, drops ebitda source; debt keeps source.
    v2 = _save(
        s, v1["scenario_id"], world["ana"],
        defaults={"ebitda": 95}, cases=[*v1["document"]["cases"], {"name": "Ana Case", "values": {"shock": 150}}],
    ).json()
    v2_ebitda = _by_name(v2["document"]["inputs"], "ebitda")
    v2_ana_case = _by_name(v2["document"]["cases"], "Ana Case")
    assert v2_ebitda["set_by"]["id"] == world["ana"] and "at" in v2_ebitda["set_by"] and "source" not in v2_ebitda
    assert _by_name(v2["document"]["inputs"], "debt")["source"]["object_ref"] == f"exp-a15-{tag}"
    assert v2_ana_case["by"]["id"] == world["ana"] and "at" in v2_ana_case["by"]
    ana_ebitda_at, ana_case_at = v2_ebitda["set_by"]["at"], v2_ana_case["by"]["at"]

    # 4. Human save with full `document` (Ben): tries to forge set_by/by/source on unchanged & changed items and tables.
    forged = deepcopy(v2["document"])
    forged_2001 = {"id": world["ana"], "name": "Ana", "at": "2001-01-01T00:00:00+00:00"}
    rate_in = _by_name(forged["inputs"], "rate")
    rate_in["set_by"], rate_in["source"] = forged_2001, {"server": "store1", "object_ref": "fake-rate", "quote": "7.5%"}
    shock_in = _by_name(forged["inputs"], "shock")
    shock_in["default"], shock_in["set_by"], shock_in["source"] = 50, forged_2001, {"server": "store1", "object_ref": "fake-shock", "quote": "50 bps"}
    _by_name(forged["cases"], "Downside")["by"] = forged_2001
    forged["tables"][0]["values"] = [250, 400]

    v3 = _save(s, v2["scenario_id"], world["ben"], document=forged).json()
    v3_doc = v3["document"]
    v3_shock = _by_name(v3_doc["inputs"], "shock")
    assert _by_name(v3_doc["inputs"], "ebitda")["set_by"] == {"id": world["ana"], "name": "Ana", "at": ana_ebitda_at}
    assert _by_name(v3_doc["inputs"], "debt")["source"]["object_ref"] == f"exp-a15-{tag}"
    assert "set_by" not in _by_name(v3_doc["inputs"], "rate") and "source" not in _by_name(v3_doc["inputs"], "rate")
    assert v3_shock["set_by"]["id"] == world["ben"] and v3_shock["set_by"]["at"] != forged_2001["at"] and "source" not in v3_shock
    assert "by" not in _by_name(v3_doc["cases"], "Downside")
    assert _by_name(v3_doc["cases"], "Ana Case")["by"] == {"id": world["ana"], "name": "Ana", "at": ana_case_at}
    assert "source" not in v3_doc["tables"][0]

    # 5. Agent update in a fresh task t2 strips stale set_by/source/by on changed items while keeping unchanged Ben's set_by.
    t2 = cf.task(world["room"], world["ana"])["task_id"]
    upd_inputs, upd_cases = deepcopy(v3_doc["inputs"]), deepcopy(v3_doc["cases"])
    _by_name(upd_inputs, "ebitda")["default"] = 120
    _by_name(upd_inputs, "debt")["default"] = 350
    _by_name(upd_cases, "Ana Case")["values"] = {"shock": 300}

    v4_id = ok(s.post(f"/v1/tasks/{t2}/scenarios/{v3['scenario_id']}/update", json={"inputs": upd_inputs, "cases": upd_cases}), 201)["scenario_id"]
    v4 = _get(s, v4_id, world["ana"])
    v4_doc = v4["document"]
    assert "set_by" not in _by_name(v4_doc["inputs"], "ebitda")
    assert "source" not in _by_name(v4_doc["inputs"], "debt")
    assert _by_name(v4_doc["inputs"], "shock")["set_by"] == v3_shock["set_by"]
    assert "by" not in _by_name(v4_doc["cases"], "Ana Case")

    # 6. Agent update cannot smuggle another task's task_id to bypass read_log verification on a new/changed figure.
    smuggle_inputs = deepcopy(v4_doc["inputs"])
    d_in = _by_name(smuggle_inputs, "debt")
    d_in["default"] = 375
    d_in["source"] = {"server": "store1", "object_ref": f"exp-a15-{tag}", "quote": "300m", "task_id": t1}
    r_smuggle = s.post(f"/v1/tasks/{t2}/scenarios/{v4['scenario_id']}/update", json={"inputs": smuggle_inputs})
    assert r_smuggle.status_code == 422 and "did not read" in str(r_smuggle.json())

    # 7. After t2 reads a fresh source, re-citing it on a changed figure succeeds and stamps task_id=t2.
    _read(s, t2, f"exp-a15-new-{tag}", world["lbl_credit"], {"kind": "sql_row", "title": "Deal Updated", "fields": {"debt": "375m"}})
    d_in["source"] = {"server": "store1", "object_ref": f"exp-a15-new-{tag}", "quote": "375m"}
    v5_id = ok(s.post(f"/v1/tasks/{t2}/scenarios/{v4['scenario_id']}/update", json={"inputs": smuggle_inputs}), 201)["scenario_id"]
    v5_debt = _by_name(_get(s, v5_id, world["ana"])["document"]["inputs"], "debt")
    assert v5_debt["source"]["task_id"] == t2 and v5_debt["source"]["object_ref"] == f"exp-a15-new-{tag}"


@pytest.mark.parametrize("what", ["scenarios", "diagrams"])
def test_one_list_across_rooms_shows_what_each_rooms_own_list_does(cf, what):
    s = cf.s
    group = cf.group("lists")
    ana, late = cf.principal("lana", groups=[group]), cf.principal("llate", groups=[group])
    label = cf.label([group])
    solo, shared, archived, others = (cf.space(ana, name=n) for n in ("Solo", "Shared", "Old", "Not hers"))
    hers = cf.space(late, name="Late's own")
    id_key = what[:-1] + "_id"

    def make(room, title, who=ana):
        template = s.get(f"/v1/{what}/templates").json()[0]
        body = {"template_id": template.get("id") or template["template_id"], "title": title, "created_by": who}
        return ok(s.post(f"/v1/spaces/{room}/{what}", json=body), 201)[id_key]

    def rooms_own(viewer, **params):
        found = []
        for room in (solo, shared, archived, others, hers):
            r = s.get(f"/v1/spaces/{room}/{what}", params={"viewer": viewer, **params})
            found += r.json() if r.status_code == 200 and room != archived else []
        return sorted(found, key=lambda x: x["created_at"], reverse=True)

    def across(viewer, **params):
        return ok(s.get(f"/v1/{what}", params={"viewer": viewer, **params}))

    early = make(shared, "Before the late one joined")
    labelled = make(solo, "Labelled Plan")
    make(others, "Leverage")
    make(archived, "Archived")
    cf.sql("update space set archived_at = now() where space_id = %s", archived)
    _add_member(s, shared, late, ana)
    seen = make(shared, "After they joined")
    make(hers, "Their own", late)
    cf.sql("update artifact set label_ids = %s where artifact_id = %s", [label], labelled)

    for viewer in (ana, late):
        assert across(viewer) == rooms_own(viewer)
        assert across(viewer, q="PLAN") == rooms_own(viewer, q="PLAN")
    assert len(across(ana)) == 4 and len(across(ana, limit=2)) == 2
    ids = {x[id_key] for x in across(late)}
    assert seen in ids and early not in ids
    assert [x[id_key] for x in across(ana, q="labelled")] == [labelled]
    with _revoked(s, ana, group):
        assert labelled not in {x[id_key] for x in across(ana)} and across(ana) == rooms_own(ana)
    assert s.get(f"/v1/{what}", params={"viewer": "nobody"}).status_code == 404

    if what == "scenarios":  # which a room can have switched off
        cf.sql(
            """insert into feature_flag_rule (rule_id, feature_key, scope_kind, scope_id, effect)
               values ('r-lists', 'calculators', 'space', %s, 'deny')""",
            shared,
        )
        try:
            assert s.get(f"/v1/spaces/{shared}/{what}", params={"viewer": ana}).status_code == 403
            assert across(ana) == rooms_own(ana) and seen not in {x[id_key] for x in across(ana)}
        finally:
            cf.sql("delete from feature_flag_rule where rule_id = 'r-lists'")


def test_remove_room_calculator_blocks_all_agent_and_human_surfaces_and_enforces_permissions(cf, world):
    """Removing a linked room calculator hides it from humans and revokes every agent discovery/run/read/search path."""
    s = cf.s
    # Register a role with full scenarios.* + room_files.* + artifacts.* access
    ok(
        s.post(
            "/v1/agent-definitions",
            json={
                "role": "calc_tester",
                "version": 1,
                "tools": ["room_files.*", "artifacts.*", "scenarios.*"],
                "description": "calculator removal test role",
            },
        )
    )

    room = cf.space(world["ana"], [world["ben"]], name="Removal Deal Room")
    v1 = ok(
        s.post(
            f"/v1/spaces/{room}/scenarios",
            json={"created_by": world["ana"], "template_id": "rate-shock", "title": "Removable Rate Model"},
        ),
        201,
    )
    v2 = ok(
        _save(
            s,
            v1["scenario_id"],
            world["ben"],
            defaults={"rate_shock": 125},
            note="Ben adjusted shock",
        ),
        201,
    )
    sid = v1["series_id"]

    # Before removal: can_remove is True for creator/room-owner Ana, False for non-creator peer Ben.
    assert _get(s, v2["scenario_id"], world["ana"])["can_remove"] is True
    assert _get(s, v2["scenario_id"], world["ben"])["can_remove"] is False
    ana_arts = ok(s.get(f"/v1/spaces/{room}/artifacts", params={"viewer": world["ana"]}), 200)
    ben_arts = ok(s.get(f"/v1/spaces/{room}/artifacts", params={"viewer": world["ben"]}), 200)
    assert any(a["artifact_id"] == v2["scenario_id"] and a["can_remove"] is True for a in ana_arts)
    assert any(a["artifact_id"] == v2["scenario_id"] and a["can_remove"] is False for a in ben_arts)
    assert any(x["scenario_id"] == v2["scenario_id"] and x["can_remove"] is True for x in ok(s.get(f"/v1/spaces/{room}/scenarios", params={"viewer": world["ana"]}), 200))
    assert any(x["scenario_id"] == v2["scenario_id"] and x["can_remove"] is False for x in ok(s.get(f"/v1/spaces/{room}/scenarios", params={"viewer": world["ben"]}), 200))

    # Before removal: active agent task sees, lists, runs, reads, and searches the room calculator.
    tid = cf.task(room, world["ana"], role="calc_tester")["task_id"]
    prompt_calcs = ok(s.get(f"/v1/tasks/{tid}/calculators"), 200)
    assert any(c.get("scenario_id") == v2["scenario_id"] for c in prompt_calcs)
    listed = ok(s.post(f"/v1/tasks/{tid}/scenarios/list", json={"scope": "room"}), 200)
    assert any(c.get("scenario_id") == v2["scenario_id"] for c in listed["calculators"])
    assert s.post(f"/v1/tasks/{tid}/scenarios/run", json={"scenario_id": v2["scenario_id"], "inputs": {}}).status_code == 200
    assert s.get(f"/v1/tasks/{tid}/scenarios/{v2['scenario_id']}").status_code == 200
    assert s.get(f"/v1/tasks/{tid}/artifacts/{v2['scenario_id']}").status_code == 200
    assert s.post(f"/v1/tasks/{tid}/room-files/read", json={"artifact_id": v2["scenario_id"]}).status_code == 200
    rf_hits = ok(s.post(f"/v1/tasks/{tid}/room-files/search", json={"query": "Removable Rate Model"}), 200)["items"]
    assert any(h["artifact_id"] in (v1["scenario_id"], v2["scenario_id"]) for h in rf_hits)

    # Permissions: outsider gets 404 (no leak); non-creator peer in private room gets 403.
    assert s.delete(f"/v1/scenarios/{v2['scenario_id']}", params={"actor": world["cy"]}).status_code == 404
    assert s.delete(f"/v1/scenarios/{v2['scenario_id']}", params={"actor": world["ben"]}).status_code == 403

    # Room owner Ana removes the calculator -> all versions in series are soft-deleted.
    removed = ok(s.delete(f"/v1/scenarios/{v2['scenario_id']}", params={"actor": world["ana"]}), 200)
    assert removed == {
        "removed": True,
        "scenario_id": v2["scenario_id"],
        "series_id": sid,
        "versions_removed": 2,
    }
    # Removing again returns 404.
    assert s.delete(f"/v1/scenarios/{v2['scenario_id']}", params={"actor": world["ana"]}).status_code == 404

    # After removal: EVERY agent surface denies access to v1, v2, and series_id.
    prompt_after = ok(s.get(f"/v1/tasks/{tid}/calculators"), 200)
    assert not any(c.get("series_id") == sid or c.get("scenario_id") in (v1["scenario_id"], v2["scenario_id"]) for c in prompt_after)
    listed_after = ok(s.post(f"/v1/tasks/{tid}/scenarios/list", json={"scope": "room"}), 200)
    assert not any(c.get("series_id") == sid for c in listed_after["calculators"])
    for ref in (v1["scenario_id"], v2["scenario_id"], sid):
        assert s.post(f"/v1/tasks/{tid}/scenarios/run", json={"scenario_id": ref, "inputs": {}}).status_code == 404
        assert s.get(f"/v1/tasks/{tid}/scenarios/{ref}").status_code == 404
        assert s.post(f"/v1/tasks/{tid}/scenarios/{ref}/update", json={"title": "Resurrected"}).status_code == 404
    for aid in (v1["scenario_id"], v2["scenario_id"]):
        assert s.get(f"/v1/tasks/{tid}/artifacts/{aid}").status_code == 404
        assert s.post(f"/v1/tasks/{tid}/room-files/read", json={"artifact_id": aid}).status_code == 404
        assert s.get(f"/v1/artifacts/{aid}", params={"task_id": tid}).status_code == 404
    rf_after = ok(s.post(f"/v1/tasks/{tid}/room-files/search", json={"query": "Removable Rate Model"}), 200)["items"]
    assert not any(h["artifact_id"] in (v1["scenario_id"], v2["scenario_id"]) for h in rf_after)

    # M1: Agents cannot cite a removed calculator as a source when creating a new calculator.
    cite_removed = _simple_doc(
        "Citing Removed Calc",
        source={"server": "room_files", "object_ref": v2["scenario_id"], "artifact_id": v2["scenario_id"], "quote": "80"},
    )
    r_cite = s.post(f"/v1/tasks/{tid}/scenarios", json={"document": cite_removed})
    assert r_cite.status_code == 422 and "not an accessible file" in str(r_cite.json())

    # M2 & M6 (agent answer body.artifacts): Task details exclude removed agent-created calculators,
    # and delivered agent answers annotate removed scenario IDs in body.artifacts with removed=True.
    ag_calc = ok(s.post(f"/v1/tasks/{tid}/scenarios", json={"document": _simple_doc("Agent Made Calc")}), 201)
    assert any(a["artifact_id"] == ag_calc["scenario_id"] for a in ok(s.get(f"/v1/tasks/{tid}/details", params={"viewer": world["ana"]}), 200)["artifacts"])
    ok(
        s.post(
            f"/v1/tasks/{tid}/deliver",
            json={"body": {"text": "Built Agent Made Calc.", "artifacts": [ag_calc["scenario_id"]], "sources": []}},
        ),
        200,
    )
    ok(s.delete(f"/v1/scenarios/{ag_calc['scenario_id']}", params={"actor": world["ana"]}), 200)
    assert not any(a["artifact_id"] == ag_calc["scenario_id"] for a in ok(s.get(f"/v1/tasks/{tid}/details", params={"viewer": world["ana"]}), 200)["artifacts"])
    ag_msgs = ok(s.get(f"/v1/spaces/{room}/messages", params={"viewer": world["ana"]}), 200)
    ag_art_entries = [
        item
        for m in ag_msgs
        if m.get("kind") == "agent" and m.get("task_id") == tid
        for item in ((m.get("body") or {}).get("artifacts") or [])
    ]
    assert ag_art_entries and isinstance(ag_art_entries[0], dict)
    assert ag_art_entries[0]["artifact_id"] == ag_calc["scenario_id"]
    assert ag_art_entries[0]["kind"] == "scenario" and ag_art_entries[0]["removed"] is True
    assert ag_art_entries[0]["title"] == "Agent Made Calc"

    # M6 & L5: Chat messages mark removed scenario cards as removed=True, and task history omits removed card posts.
    msgs_after = ok(s.get(f"/v1/spaces/{room}/messages", params={"viewer": world["ana"]}), 200)
    card_atts = [
        att
        for m in msgs_after
        for att in ((m.get("body") or {}).get("attachments") or [])
        if isinstance(att, dict) and att.get("artifact_id") == v1["scenario_id"]
    ]
    assert card_atts and all(att.get("removed") is True for att in card_atts)
    hist_tid = cf.task(room, world["ana"], role="calc_tester")["task_id"]
    hist_turns = ok(s.get(f"/v1/tasks/{hist_tid}/history"), 200)["turns"]
    assert not any("Removable Rate Model" in t.get("text", "") for t in hist_turns)

    # After removal: human lists, detail, artifacts, and search all omit it.
    assert s.get(f"/v1/scenarios/{v1['scenario_id']}", params={"viewer": world["ana"]}).status_code == 404
    assert s.get(f"/v1/scenarios/{v2['scenario_id']}", params={"viewer": world["ana"]}).status_code == 404
    assert not any(x["series_id"] == sid for x in ok(s.get(f"/v1/spaces/{room}/scenarios", params={"viewer": world["ana"]}), 200))
    assert not any(x["series_id"] == sid for x in ok(s.get("/v1/scenarios", params={"viewer": world["ana"]}), 200))
    assert not any(a["series_id"] == sid for a in ok(s.get(f"/v1/spaces/{room}/artifacts", params={"viewer": world["ana"]}), 200))
    search_res = ok(
        s.post("/v1/search", params={"viewer": world["ana"]}, json={"q": "Removable Rate Model", "kinds": ["scenario"]}),
        200,
    )
    assert not any(
        h["id"] in (v1["scenario_id"], v2["scenario_id"])
        for grp in (search_res.get("groups") or {}).values()
        for h in (grp.get("items") or [])
    )

    # Compliance / WORM audit preserved: DB rows remain with deleted_at + deleted_by, and search_entry was purged.
    db_rows = cf.sql("select artifact_id, deleted_at, deleted_by from artifact where series_id = %s", sid)
    assert len(db_rows) == 2 and all(r["deleted_at"] is not None and r["deleted_by"] == world["ana"] for r in db_rows)
    se_rows = cf.sql("select 1 from search_entry where parent_id = any(%s)", [v1["scenario_id"], v2["scenario_id"]])
    assert se_rows == []

    # In a private room, Ben can remove a calculator Ben created, and room owner Ana can also remove Ben's calculator.
    ben_calc = ok(
        s.post(
            f"/v1/spaces/{room}/scenarios",
            json={"created_by": world["ben"], "template_id": "rate-shock", "title": "Ben's Model"},
        ),
        201,
    )
    assert _get(s, ben_calc["scenario_id"], world["ben"])["can_remove"] is True
    assert _get(s, ben_calc["scenario_id"], world["ana"])["can_remove"] is True
    assert ok(s.delete(f"/v1/scenarios/{ben_calc['scenario_id']}", params={"actor": world["ana"]}), 200)["removed"] is True

    # M4: When the authorized creator removes a series that also has a higher-label version v2,
    # ALL active versions in the series are soft-deleted (so no agent can still run v2), while
    # versions_removed reports only Ben's visible version count (zero hidden-version disclosure).
    ifc_v1 = ok(
        s.post(
            f"/v1/spaces/{room}/scenarios",
            json={"created_by": world["ben"], "template_id": "rate-shock", "title": "IFC Series"},
        ),
        201,
    )
    ifc_v2 = ok(_save(s, ifc_v1["scenario_id"], world["ana"], defaults={"rate_shock": 75}), 201)
    cf.sql("update artifact set label_ids = %s where artifact_id = %s", [world["lbl_secret"]], ifc_v2["scenario_id"])
    ifc_rm = ok(s.delete(f"/v1/scenarios/{ifc_v1['scenario_id']}", params={"actor": world["ben"]}), 200)
    assert ifc_rm["versions_removed"] == 1
    assert s.get(f"/v1/scenarios/{ifc_v1['scenario_id']}", params={"viewer": world["ben"]}).status_code == 404
    assert s.get(f"/v1/scenarios/{ifc_v2['scenario_id']}", params={"viewer": world["ana"]}).status_code == 404

    # M3: Canonical series creator comes from v1 of the full series, not earliest version visible to caller.
    m3_room = cf.space(world["ana"], [world["cy"], world["ben"]], name="M3 Creator Room")
    m3_v1 = ok(
        s.post(
            f"/v1/spaces/{m3_room}/scenarios",
            json={"created_by": world["cy"], "template_id": "rate-shock", "title": "Cy Original"},
        ),
        201,
    )
    m3_v2 = ok(_save(s, m3_v1["scenario_id"], world["ben"], defaults={"rate_shock": 50}), 201)
    # Remove and re-add Ben so v1 is pre-join, then promote only v2 into current epoch.
    ok(s.delete(f"/v1/spaces/{m3_room}/members/{world['ben']}", params={"removed_by": world["ana"]}), 200)
    _add_member(s, m3_room, world["ben"], world["ana"])
    ok(s.post(f"/v1/spaces/{m3_room}/promote", json={"actor": world["ana"], "kind": "artifact", "item_id": m3_v2["scenario_id"]}), 200)
    # Ben sees only v2 (which Ben saved), yet Cy is still canonical creator -> Ben cannot remove!
    assert _get(s, m3_v2["scenario_id"], world["ben"])["can_remove"] is False
    assert s.delete(f"/v1/scenarios/{m3_v2['scenario_id']}", params={"actor": world["ben"]}).status_code == 403
    assert _get(s, m3_v2["scenario_id"], world["cy"])["can_remove"] is True

    # Archived/closed room refuses removal via API (409) AND direct DB update (CL001 trigger, L8).
    arch_room = cf.space(world["ana"], name="Archived Calc Room")
    arch_sc = ok(
        s.post(
            f"/v1/spaces/{arch_room}/scenarios",
            json={"created_by": world["ana"], "template_id": "rate-shock", "title": "Frozen Model"},
        ),
        201,
    )
    ok(s.post(f"/v1/spaces/{arch_room}/close", json={"actor": world["ana"]}), 200)
    assert _get(s, arch_sc["scenario_id"], world["ana"])["can_remove"] is False
    assert s.delete(f"/v1/scenarios/{arch_sc['scenario_id']}", params={"actor": world["ana"]}).status_code == 409
    import psycopg
    with pytest.raises(psycopg.DatabaseError, match="closed"):
        cf.sql("update artifact set deleted_at = now() where artifact_id = %s", arch_sc["scenario_id"])

    # Division room: creator and division moderator/calculator manager can remove; other member gets 403.
    div_id = f"div_calc_rm_{cf.tag}"
    ok(
        s.post(
            "/v1/divisions",
            json={"actor": "system", "division_id": div_id, "display_name": "Calc Removal Div", "group_ids": [world["g_credit"]]},
        )
    )
    div_admin = cf.principal("divmod", "Div Mod", groups=[world["g_credit"]])
    cf.role(div_admin, "division_admin", div_id)
    div_space = cf.space(
        world["ana"],
        [world["ben"], div_admin],
        name="Calc Removal Div",
        kind="division",
        division_id=div_id,
        admission=[[world["g_credit"]]],
    )
    div_sc = ok(
        s.post(
            f"/v1/spaces/{div_space}/scenarios",
            json={"created_by": world["ana"], "template_id": "rate-shock", "title": "Div Model"},
        ),
        201,
    )
    assert _get(s, div_sc["scenario_id"], world["ben"])["can_remove"] is False
    assert _get(s, div_sc["scenario_id"], div_admin)["can_remove"] is True
    assert s.delete(f"/v1/scenarios/{div_sc['scenario_id']}", params={"actor": world["ben"]}).status_code == 403
    assert ok(s.delete(f"/v1/scenarios/{div_sc['scenario_id']}", params={"actor": div_admin}), 200)["removed"] is True


def test_promote_message_and_thread_with_removed_calculator_attachment(cf, world):
    """H3: Promoting a pre-join message or thread that had a removed calculator card succeeds,
    strips the stale card, leaves the calculator removed, and preserves its IFC labels."""
    s = cf.s
    room = cf.space(world["ana"], name="Promote Removed Calc Room")
    sc = ok(
        s.post(
            f"/v1/spaces/{room}/scenarios",
            json={"created_by": world["ana"], "template_id": "rate-shock", "title": "Pre-join Calc", "post_message": True},
        ),
        201,
    )
    msgs = ok(s.get(f"/v1/spaces/{room}/messages", params={"viewer": world["ana"]}), 200)
    card_msg = next(
        m
        for m in msgs
        if any(a.get("artifact_id") == sc["scenario_id"] for a in ((m.get("body") or {}).get("attachments") or []))
    )
    # Remove the calculator, then add Ben (advancing epoch).
    ok(s.delete(f"/v1/scenarios/{sc['scenario_id']}", params={"actor": world["ana"]}), 200)
    _add_member(s, room, world["ben"], world["ana"])

    # Promoting the message succeeds, drops the stale removed attachment card, and preserves L5 history suppression.
    res = ok(
        s.post(
            f"/v1/spaces/{room}/promote",
            json={"actor": world["ana"], "kind": "message", "item_id": card_msg["message_id"]},
        ),
        200,
    )
    assert res["promoted"] is True and sc["scenario_id"] not in res.get("promoted_ids", [])
    ben_msg = ok(s.get(f"/v1/spaces/{room}/messages/{card_msg['message_id']}", params={"viewer": world["ben"]}), 200)
    assert not (ben_msg.get("body") or {}).get("attachments")
    # Removed calculator stays soft-deleted and still stays out of task history after promotion.
    assert s.get(f"/v1/scenarios/{sc['scenario_id']}", params={"viewer": world["ben"]}).status_code == 404
    prom_tid = cf.task(room, world["ben"])["task_id"]
    prom_hist = ok(s.get(f"/v1/tasks/{prom_tid}/history"), 200)["turns"]
    assert not any("Pre-join Calc" in t.get("text", "") for t in prom_hist)

    # IFC preservation: if a removed attachment carried lbl_secret (which Ben lacks), promoting the message is STILL blocked!
    room2 = cf.space(world["ana"], name="Promote Secret Removed Calc Room")
    sc2 = ok(
        s.post(
            f"/v1/spaces/{room2}/scenarios",
            json={"created_by": world["ana"], "template_id": "rate-shock", "title": "Secret Pre-join Calc", "post_message": True},
        ),
        201,
    )
    msgs2 = ok(s.get(f"/v1/spaces/{room2}/messages", params={"viewer": world["ana"]}), 200)
    card_msg2 = next(
        m
        for m in msgs2
        if any(a.get("artifact_id") == sc2["scenario_id"] for a in ((m.get("body") or {}).get("attachments") or []))
    )
    cf.sql("update artifact set label_ids = %s where artifact_id = %s", [world["lbl_secret"]], sc2["scenario_id"])
    ok(s.delete(f"/v1/scenarios/{sc2['scenario_id']}", params={"actor": world["ana"]}), 200)
    _add_member(s, room2, world["ben"], world["ana"])
    r_blocked = s.post(
        f"/v1/spaces/{room2}/promote",
        json={"actor": world["ana"], "kind": "message", "item_id": card_msg2["message_id"]},
    )
    assert r_blocked.status_code == 403


def test_concurrent_save_and_remove_never_resurrects_calculator(cf, world):
    """H1: Concurrent human saves or agent updates racing remove_scenario never leave a live version behind."""
    s = cf.s
    room = cf.space(world["ana"], [world["ben"]], name="Race Calc Room")
    ok(
        s.post(
            "/v1/agent-definitions",
            json={"role": "calc_race", "version": 1, "tools": ["scenarios.*"], "description": "race test"},
        )
    )

    race_series_ids: set[str] = set()
    for iteration in range(6):
        sc = ok(
            s.post(
                f"/v1/spaces/{room}/scenarios",
                json={"created_by": world["ana"], "template_id": "rate-shock", "title": f"Race Calc {iteration}"},
            ),
            201,
        )
        sid = sc["series_id"]
        race_series_ids.add(sid)
        barrier = threading.Barrier(2)
        results: dict[str, int] = {}

        def do_save(sc_id: str = sc["scenario_id"], it: int = iteration, b: threading.Barrier = barrier, res: dict[str, int] = results):
            b.wait()
            r = _save(s, sc_id, world["ben"], defaults={"rate_shock": 100 + it})
            res["save"] = r.status_code

        def do_remove(sc_id: str = sc["scenario_id"], b: threading.Barrier = barrier, res: dict[str, int] = results):
            b.wait()
            r = s.delete(f"/v1/scenarios/{sc_id}", params={"actor": world["ana"]})
            res["remove"] = r.status_code

        t1 = threading.Thread(target=do_save)
        t2 = threading.Thread(target=do_remove)
        t1.start()
        t2.start()
        t1.join(timeout=15)
        t2.join(timeout=15)

        assert results["remove"] == 200
        assert results["save"] in (201, 404)
        # In BOTH commit orders, zero live rows may remain in the series!
        live = cf.sql("select artifact_id from artifact where series_id = %s and deleted_at is null", sid)
        assert live == [], f"iteration {iteration}: results={results}, live={live}"

    # Same race check with agent scenarios.update vs remove_scenario
    tid = cf.task(room, world["ana"], role="calc_race")["task_id"]
    for iteration in range(4):
        sc = ok(
            s.post(
                f"/v1/spaces/{room}/scenarios",
                json={"created_by": world["ana"], "template_id": "rate-shock", "title": f"Agent Race Calc {iteration}"},
            ),
            201,
        )
        sid = sc["series_id"]
        race_series_ids.add(sid)
        barrier = threading.Barrier(2)
        results = {}

        def do_agent_update(sc_id: str = sc["scenario_id"], it: int = iteration, b: threading.Barrier = barrier, res: dict[str, int] = results):
            b.wait()
            r = s.post(
                f"/v1/tasks/{tid}/scenarios/{sc_id}/update",
                json={"title": f"Agent Race Updated {it}"},
            )
            res["update"] = r.status_code

        def do_remove_agent(sc_id: str = sc["scenario_id"], b: threading.Barrier = barrier, res: dict[str, int] = results):
            b.wait()
            r = s.delete(f"/v1/scenarios/{sc_id}", params={"actor": world["ana"]})
            res["remove"] = r.status_code

        t1 = threading.Thread(target=do_agent_update)
        t2 = threading.Thread(target=do_remove_agent)
        t1.start()
        t2.start()
        t1.join(timeout=15)
        t2.join(timeout=15)

        assert results["remove"] == 200
        assert results["update"] in (201, 404)
        live = cf.sql("select artifact_id from artifact where series_id = %s and deleted_at is null", sid)
        assert live == [], f"agent iteration {iteration}: results={results}, live={live}"
    task_calcs = ok(s.get(f"/v1/tasks/{tid}/calculators"), 200)
    assert not any(c.get("series_id") in race_series_ids for c in task_calcs)
