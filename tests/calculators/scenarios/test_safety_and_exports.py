from __future__ import annotations

from tests.calculators.scenarios.helpers import _add_member, _get, _read, _simple_doc
from tests.conftest import ok


def test_dlp_and_nul_bytes_blocked(apps, world):
    s = apps["session"]
    doc = _simple_doc("AWS Key Leak")
    doc["description"] = "AKIAIOSFODNN7EXAMPLE"
    r = s.post(f"/v1/spaces/{world['room']}/scenarios", json={"created_by": world["ana"], "document": doc})
    assert r.status_code == 400 and "data loss prevention" in r.text.lower()
    assert (
        s.post(
            f"/v1/spaces/{world['room']}/scenarios",
            json={"created_by": world["ana"], "document": _simple_doc("Bad\x00Title")},
        ).status_code
        == 400
    )


def test_agent_prejoin_isolation_and_failed_update_commits_taint(cf, world):
    s = cf.s
    t_epoch2 = cf.task(world["solo"], world["ana"])["task_id"]
    room2 = cf.space(world["ana"], name="Prejoin Check")
    t1 = cf.task(room2, world["ana"])["task_id"]
    _read(s, t1, "r1", world["lbl_credit"])
    ep1_sc = s.post(f"/v1/tasks/{t1}/scenarios", json={"document": _simple_doc("Epoch 1 Model")}).json()[
        "scenario_id"
    ]

    _add_member(s, room2, world["ben"], world["ana"])
    t2 = cf.task(room2, world["ana"])["task_id"]
    assert s.get(f"/v1/tasks/{t2}/scenarios/{ep1_sc}").status_code == 404
    assert s.post(f"/v1/tasks/{t2}/scenarios/{ep1_sc}/update", json={"title": "Hijack"}).status_code == 404

    _read(s, t2, "r2", world["lbl_credit"])
    ep2_sc = s.post(f"/v1/tasks/{t2}/scenarios", json={"document": _simple_doc("Epoch 2 Model")}).json()[
        "scenario_id"
    ]

    t3 = cf.task(room2, world["ben"])["task_id"]
    assert s.get(f"/v1/tasks/{t3}/label-set").json()["label_ids"] == []
    assert (
        s.post(
            f"/v1/tasks/{t3}/scenarios/{ep2_sc}/update",
            json={"formulas": [{"name": "cover", "formula": "unknown_var + 1"}]},
        ).status_code
        == 422
    )
    assert world["lbl_credit"] in s.get(f"/v1/tasks/{t3}/label-set").json()["label_ids"]
    assert t_epoch2


def test_unlabeled_scenario_reads_and_sources_record_read_log_for_untrusted_taint(cf, world):
    s = cf.s
    sc_id = ok(
        s.post(
            f"/v1/spaces/{world['room']}/scenarios",
            json={"created_by": world["ben"], "template_id": "rate-shock", "title": "Untrusted Calculator"},
        )
    )["scenario_id"]

    t_read = cf.task(world["room"], world["ana"])["task_id"]
    ok(s.get(f"/v1/tasks/{t_read}/scenarios/{sc_id}"))
    assert cf.sql("select count(*)::int as n from read_log where root_task_id = %s", t_read)[0]["n"] >= 1

    t_upd = cf.task(world["room"], world["ana"])["task_id"]
    assert (
        s.post(
            f"/v1/tasks/{t_upd}/scenarios/{sc_id}/update",
            json={"formulas": [{"name": "x", "formula": "no_such + 1"}]},
        ).status_code
        == 422
    )
    assert cf.sql("select count(*)::int as n from read_log where root_task_id = %s", t_upd)[0]["n"] >= 1

    art = cf.upload(world["room"], world["ben"], "unlabeled.txt", kind="text", text="EBITDA is $80m")
    t_create = cf.task(world["room"], world["ana"])["task_id"]
    doc = _simple_doc("Sourced Unlabeled")
    doc["inputs"][0]["source"] = {
        "server": "room_files",
        "object_ref": f"{art}#0",
        "artifact_id": art,
        "quote": "EBITDA is $80m",
    }
    ok(s.post(f"/v1/tasks/{t_create}/scenarios", json={"document": doc}))
    assert cf.sql("select count(*)::int as n from read_log where root_task_id = %s", t_create)[0]["n"] >= 1


def test_excel_export_plan_reason_access_checks_audit_and_archived_rooms(cf, world):
    """Download-only calculator exports enforce the same access checks and write WORM audit entries,
    surface the plain reason before clicking, and work in both late-joiner private rooms and archived rooms."""
    s, tag = cf.s, cf.tag

    priv = cf.space(world["ana"], name=f"Export Priv {tag}")
    tid = cf.task(priv, world["ana"])["task_id"]
    _read(s, tid, f"exp-aud-{tag}", world["lbl_secret"])
    sc_id = s.post(
        f"/v1/tasks/{tid}/scenarios", json={"document": _simple_doc(f"SECRET_CALC_TITLE_{tag}")}
    ).json()["scenario_id"]

    before = _get(s, sc_id, world["ana"])
    assert before["archived"] is False and before["can_edit"] is True
    assert before["can_save_export"] is True and before["export_save_reason"] == ""

    _add_member(s, priv, world["late"], world["ana"])
    after_join = _get(s, sc_id, world["ana"])
    assert after_join["can_save_export"] is False
    assert after_join["export_save_reason"] == (
        "Someone joined this room after this calculator was created, so the Excel file can't be saved in the room."
    )

    for denied in (world["late"], world["cy"]):
        assert s.post(f"/v1/scenarios/{sc_id}/workbook-plan", json={"viewer": denied}).status_code == 404

    plan = ok(s.post(f"/v1/scenarios/{sc_id}/workbook-plan", json={"viewer": world["ana"]}), 200)
    assert (
        plan["can_save"] is False
        and plan["save_reason"] == after_join["export_save_reason"]
        and plan["export_id"].startswith("scx_")
    )

    audit_rows = cf.sql(
        "select op, record from audit_event where stream = 'scenario_export' and record_id = %s",
        plan["export_id"],
    )
    assert len(audit_rows) == 1 and audit_rows[0]["op"] == "insert"
    rec = audit_rows[0]["record"]
    assert (rec["scenario_id"], rec["space_id"], rec["exported_by"], rec["artifact_id"]) == (
        sc_id,
        priv,
        world["ana"],
        None,
    )
    assert world["lbl_secret"] in rec["label_ids"]

    ev = s.get(
        "/v1/audit/events",
        params={"actor": world["admin"], "stream": "scenario_export", "record_id": plan["export_id"]},
    ).json()
    assert len(ev["events"]) == 1
    assert (
        ev["events"][0]["record"]["exported_by"] == world["ana"]
        and ev["events"][0]["record"]["_redacted"] is True
    )
    assert f"SECRET_CALC_TITLE_{tag}" not in str(ev)

    cf.sql("update principal set active = false where principal_id = %s", world["ana"])
    try:
        assert (
            s.post(f"/v1/scenarios/{sc_id}/workbook-plan", json={"viewer": world["ana"]}).status_code == 403
        )
    finally:
        cf.sql("update principal set active = true where principal_id = %s", world["ana"])

    p1 = cf.space(world["ana"], name=f"Active Personal {tag}", kind="personal")
    p2 = cf.space(world["ana"], name=f"Archive Personal {tag}", kind="personal")
    assert p1 != p2
    sc_arch = s.post(
        f"/v1/spaces/{p2}/scenarios",
        json={"created_by": world["ana"], "template_id": "rate-shock", "title": f"Archived Calc {tag}"},
    ).json()["scenario_id"]
    ok(s.patch(f"/v1/spaces/{p2}", json={"actor": world["ana"], "archived": True}))

    arch_d = _get(s, sc_arch, world["ana"])
    assert arch_d["archived"] is True and arch_d["can_edit"] is False and arch_d["can_save_export"] is False
    assert (
        arch_d["export_save_reason"] == "This room is archived, so the Excel file can't be saved in the room."
    )

    ap = ok(s.post(f"/v1/scenarios/{sc_arch}/workbook-plan", json={"viewer": world["ana"]}), 200)
    assert ap["can_save"] is False and ap["save_reason"] == arch_d["export_save_reason"]
    assert (
        cf.sql(
            "select count(*)::int as n from audit_event where stream = 'scenario_export' and record_id = %s",
            ap["export_id"],
        )[0]["n"]
        == 1
    )

    assert (
        s.post(
            f"/v1/scenarios/{sc_arch}/export-excel",
            json={
                "saved_by": world["ana"],
                "file": {
                    "uri": "file:///tmp/a.xlsx",
                    "name": "a.xlsx",
                    "kind": "xlsx",
                    "size_bytes": 10,
                    "chunks": [],
                },
            },
        ).status_code
        == 409
    )
