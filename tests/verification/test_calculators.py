from __future__ import annotations

import json

from tests.conftest import ok


def test_stage1_uses_visible_library_calculators_for_arbitrary_domains(v, world):
    """Stage-1 Strategy A identities come strictly from active, scope-visible Library Calculators — never a
    hardcoded finance allowlist — and respect division/scope boundaries."""
    room = v.room(world["ada"], mode="on")
    claim_text = (
        "Defects were 12 and units produced were 200, giving defect rate of 6% (12 / 200) (`ops-log#0`)."
    )
    src_text = "Defects were 12 and units produced were 200."

    def _deliver():
        t = v.task(room, world["ada"])
        v.read(t, text=src_text, ref="ops-log#0")
        return ok(v.s.post(f"/v1/tasks/{t}/deliver", json={"body": {"text": claim_text}}))["message_id"]

    mid_before = _deliver()
    v.run("verify-new-answers", "verify-run")
    st_before = v.state(mid_before, world["ada"]).json()
    assert st_before["status"] == "checking"
    for c in v.s.post("/v1/launches/claim", json={"limit": 20}).json():
        v.s.post(f"/v1/tasks/{c['task_id']}/result", json={"result": {"claims": []}})
    v.run("launch-outcomes")

    calc_doc = {
        "title": "Manufacturing Quality",
        "inputs": [
            {"name": "defects", "label": "Defects", "type": "number", "default": 10},
            {"name": "units_produced", "label": "Units produced", "type": "number", "default": 100},
        ],
        "formulas": [
            {
                "name": "defect_rate",
                "label": "Defect rate",
                "formula": "defects / units_produced",
                "format": "percent",
            },
        ],
    }
    other_div = world["f"].uid("div_ops")
    clc_div = world["f"].uid("clc_div")
    clc_glb = world["f"].uid("clc_glb")
    v.sql(
        "insert into division (division_id, display_name, group_ids) values (%s, 'OpsOnly', '{}')", other_div
    )
    v.sql(
        """insert into calculator_def (calc_id, slug, scope, division_id, title, status, active_version, created_by, updated_by)
           values (%s, %s, 'division', %s, 'Div Ops', 'active', 1, %s, %s)""",
        clc_div,
        f"ops-div-{clc_div}",
        other_div,
        world["ada"],
        world["ada"],
    )
    v.sql(
        """insert into calculator_def_version (calc_version_id, calc_id, version, document, document_sha256, created_by)
           values (%s, %s, 1, %s::jsonb, 'sha-ops-div', %s)""",
        world["f"].uid("clv_div"),
        clc_div,
        json.dumps(calc_doc),
        world["ada"],
    )
    mid_div = _deliver()
    v.run("verify-new-answers", "verify-run")
    assert v.state(mid_div, world["ada"]).json()["status"] == "checking"
    for c in v.s.post("/v1/launches/claim", json={"limit": 20}).json():
        v.s.post(f"/v1/tasks/{c['task_id']}/result", json={"result": {"claims": []}})
    v.run("launch-outcomes")

    glb_slug = f"ops-quality-{clc_glb}"
    v.sql(
        """insert into calculator_def (calc_id, slug, scope, title, status, active_version, created_by, updated_by)
           values (%s, %s, 'global', 'Manufacturing Quality', 'active', 1, %s, %s)""",
        clc_glb,
        glb_slug,
        world["ada"],
        world["ada"],
    )
    v.sql(
        """insert into calculator_def_version (calc_version_id, calc_id, version, document, document_sha256, created_by)
           values (%s, %s, 1, %s::jsonb, 'sha-ops-global', %s)""",
        world["f"].uid("clv_glb"),
        clc_glb,
        json.dumps(calc_doc),
        world["ada"],
    )
    mid_after = _deliver()
    v.run("verify-new-answers", "verify-run")
    st_after = v.state(mid_after, world["ada"]).json()
    assert st_after["status"] == "done"
    assert len(st_after["claims"]) == 1
    assert st_after["claims"][0]["verdict"] == "calculated"
    assert st_after["claims"][0]["method"] == "rule"
    assert st_after["claims"][0]["calculations"][0]["calculator"] == glb_slug
    assert v.s.post("/v1/launches/claim", json={"limit": 20}).json() == []


def test_outbound_calculator_isolation_and_label_propagation(v, world):
    """Opus 5.6 v7 H6 & M1:
    - Outbound approvals/releases NEVER use non-global (`group`/`space`/`division`/`personal`) calculators or
      calculators whose `label_ids` the recipient / target room cannot read.
    - When a labeled global calculator settles a Stage-1 check, its `label_ids` are propagated onto `content_check`
      so subsequent label revocation hides the check and calculator slug."""
    claim_text = (
        "Yield loss was 15 and batch total was 300, giving scrap rate of 5% (15 / 300) (`mfg-log#0`)."
    )
    src_text = "Yield loss was 15 and batch total was 300."
    calc_doc = {
        "title": "Yield Quality",
        "inputs": [
            {"name": "yield_loss", "label": "Yield loss", "type": "number", "default": 10},
            {"name": "batch_total", "label": "Batch total", "type": "number", "default": 100},
        ],
        "formulas": [
            {
                "name": "scrap_rate",
                "label": "Scrap rate",
                "formula": "yield_loss / batch_total",
                "format": "percent",
            },
        ],
    }

    grp_id = world["f"].group("grp_calc", "CalcOnly")
    v.sql("insert into principal_group (principal_id, group_id) values (%s, %s)", world["ada"], grp_id)
    clc_grp = world["f"].uid("clc_grp")
    v.sql(
        """insert into calculator_def (calc_id, slug, scope, group_id, title, status, active_version, created_by, updated_by)
           values (%s, %s, 'group', %s, 'Group Yield', 'active', 1, %s, %s)""",
        clc_grp,
        f"grp-yield-{clc_grp}",
        grp_id,
        world["ada"],
        world["ada"],
    )
    v.sql(
        """insert into calculator_def_version (calc_version_id, calc_id, version, document, document_sha256, created_by)
           values (%s, %s, 1, %s::jsonb, 'sha-grp', %s)""",
        world["f"].uid("clv_grp"),
        clc_grp,
        json.dumps(calc_doc),
        world["ada"],
    )

    room_req = v.room(world["ada"], mode="required")
    wide = v.room(world["ada"], world["bo"])

    t_out_bo = v.task(room_req, world["ada"])
    v.read(t_out_bo, text=src_text, ref="mfg-log#0")
    _, apr_bo = v.email(room_req, world["ada"], claim_text, task=t_out_bo, to=[world["bo"]])
    v.run("verify-run")
    g_bo = v.gate(apr_bo, world["ada"]).json()
    assert g_bo["state"] != "passed" and g_bo["check"]["status"] == "checking"
    v.drain_launches()

    t_out_ext = v.task(room_req, world["ada"])
    v.read(t_out_ext, text=src_text, ref="mfg-log#0")
    _, apr_ext = v.email(room_req, world["ada"], claim_text, task=t_out_ext, to=["external@client.example"])
    v.run("verify-run")
    g_ext = v.gate(apr_ext, world["ada"]).json()
    assert g_ext["state"] != "passed" and g_ext["check"]["status"] == "checking"
    v.drain_launches()

    t_rel = v.task(room_req, world["ada"])
    v.read(t_rel, text=src_text, ref="mfg-log#0")
    src_mid = ok(v.s.post(f"/v1/tasks/{t_rel}/deliver", json={"body": {"text": src_text}}))["message_id"]
    v.run("verify-new-answers", "verify-run")
    rel = v.release(src_mid, wide, claim_text, "Release to wider team")
    v.run("verify-run")
    g_rel = v.gate(rel, world["ada"], "release").json()
    assert g_rel["state"] != "passed" and g_rel["check"]["status"] == "checking"
    v.drain_launches()

    sec_grp = world["f"].group("grp_lbl", "SecretCalcReaders")
    v.sql(
        "insert into principal_group (principal_id, group_id) values (%s, %s), (%s, %s)",
        world["ada"],
        sec_grp,
        world["bo"],
        sec_grp,
    )
    sec_lbl = world["f"].label(all_of=[sec_grp])
    clc_lbl = world["f"].uid("clc_lbl")
    lbl_slug = f"secret-yield-{clc_lbl}"
    v.sql(
        """insert into calculator_def (calc_id, slug, scope, title, status, active_version, label_ids, created_by, updated_by)
           values (%s, %s, 'global', 'Labeled Yield', 'active', 1, %s, %s, %s)""",
        clc_lbl,
        lbl_slug,
        [sec_lbl],
        world["ada"],
        world["ada"],
    )
    v.sql(
        """insert into calculator_def_version (calc_version_id, calc_id, version, document, document_sha256, created_by)
           values (%s, %s, 1, %s::jsonb, 'sha-lbl', %s)""",
        world["f"].uid("clv_lbl"),
        clc_lbl,
        json.dumps(calc_doc),
        world["ada"],
    )
    room_ab = v.room(world["ada"], world["bo"], mode="on")
    t_ab = v.task(room_ab, world["ada"])
    v.read(t_ab, text=src_text, ref="mfg-log#0")
    mid_ab = ok(v.s.post(f"/v1/tasks/{t_ab}/deliver", json={"body": {"text": claim_text}}))["message_id"]
    v.run("verify-new-answers", "verify-run")
    st_ab = v.state(mid_ab, world["bo"]).json()
    assert st_ab["status"] == "done"
    assert st_ab["claims"][0]["verdict"] == "calculated"
    assert st_ab["claims"][0]["calculations"][0]["calculator"] == lbl_slug
    chk_labels = v.sql("select label_ids from content_check where subject_id = %s and current", mid_ab)[0][
        "label_ids"
    ]
    assert sec_lbl in chk_labels

    v.sql("delete from principal_group where principal_id = %s and group_id = %s", world["bo"], sec_grp)
    st_revoked = v.state(mid_ab, world["bo"]).json()
    assert st_revoked["status"] == "none" and st_revoked["claims"] == []
    assert lbl_slug not in json.dumps(st_revoked)


def test_group_calculator_revocation_hides_check_and_cross_sheet_blocked(v, world):
    """Opus 5.6 v8 M-6 & H-1 end-to-end DB tests:
    - M-6: Revoking a viewer from the group owning a group-scoped calculator immediately hides the check & slug.
    - H-1: Two sheets (`US` and `EU`) of one workbook MUST NOT combine in Stage-1 to certify growth."""
    calc_doc = {
        "title": "Yield Quality",
        "inputs": [
            {"name": "yield_loss", "label": "Yield loss", "type": "number", "default": 10},
            {"name": "batch_total", "label": "Batch total", "type": "number", "default": 100},
        ],
        "formulas": [
            {
                "name": "scrap_rate",
                "label": "Scrap rate",
                "formula": "yield_loss / batch_total",
                "format": "percent",
            },
        ],
    }
    grp_id = world["f"].group("grp_v8_rev", "GroupV8Calc")
    v.sql(
        "insert into principal_group (principal_id, group_id) values (%s, %s), (%s, %s)",
        world["ada"],
        grp_id,
        world["bo"],
        grp_id,
    )
    clc_id = world["f"].uid("clc_v8_grp")
    slug = f"grp-v8-yield-{clc_id}"
    v.sql(
        """insert into calculator_def (calc_id, slug, scope, group_id, title, status, active_version, created_by, updated_by)
           values (%s, %s, 'group', %s, 'Group V8 Yield', 'active', 1, %s, %s)""",
        clc_id,
        slug,
        grp_id,
        world["ada"],
        world["ada"],
    )
    v.sql(
        """insert into calculator_def_version (calc_version_id, calc_id, version, document, document_sha256, created_by)
           values (%s, %s, 1, %s::jsonb, 'sha-v8-grp', %s)""",
        world["f"].uid("clv_v8_grp"),
        clc_id,
        json.dumps(calc_doc),
        world["ada"],
    )

    room = v.room(world["ada"], world["bo"], mode="on")
    t1 = v.task(room, world["ada"])
    v.read(t1, text="Yield loss was 15 and batch total was 300.", ref="mfg-v8#0")
    claim = "Yield loss was 15 and batch total was 300, giving scrap rate of 5% (15 / 300) (`mfg-v8#0`)."
    mid = ok(v.s.post(f"/v1/tasks/{t1}/deliver", json={"body": {"text": claim}}))["message_id"]
    v.run("verify-new-answers", "verify-run")
    st_before = v.state(mid, world["bo"]).json()
    assert st_before["status"] == "done"
    assert st_before["claims"][0]["verdict"] == "calculated"
    assert st_before["claims"][0]["calculations"][0]["calculator"] == slug

    r_ada = v.s.post(
        "/v1/citation-reports",
        json={
            "message_id": mid,
            "principal_id": world["ada"],
            "claim_n": 1,
            "reason": "double check numerator",
        },
    )
    assert r_ada.status_code == 201 and len(r_ada.json()["reports"]) == 1

    v.sql("delete from principal_group where principal_id = %s and group_id = %s", world["bo"], grp_id)
    st_after = v.state(mid, world["bo"]).json()
    assert st_after["status"] == "none" and st_after["claims"] == []
    assert st_after.get("reports", []) == []
    assert slug not in json.dumps(st_after)
    r_bo_revoked = v.s.post(
        "/v1/citation-reports",
        json={
            "message_id": mid,
            "principal_id": world["bo"],
            "claim_n": 1,
            "reason": "trying to report hidden claim",
        },
    )
    assert r_bo_revoked.status_code == 404

    t2 = v.task(room, world["ada"])
    v.read(t2, text="| Metric | FY2023 |\n| --- | --- |\n| Revenue | $200M |", ref="wb-acme#sheet=US")
    v.read(t2, text="| Metric | FY2024 |\n| --- | --- |\n| Revenue | $250M |", ref="wb-acme#sheet=EU")
    mid2 = ok(
        v.s.post(
            f"/v1/tasks/{t2}/deliver",
            json={"body": {"text": "Revenue was $200M in FY2023 and $250M in FY2024, up 25%."}},
        )
    )["message_id"]
    t3 = v.task(room, world["ada"])
    v.read(
        t3,
        text="**Fund 1**\nRevenue was $200M in FY2023.\n\n**Fund 2**\nRevenue was $250M in FY2024.",
        ref="funds-v9#0",
    )
    mid3 = ok(
        v.s.post(
            f"/v1/tasks/{t3}/deliver",
            json={"body": {"text": "Revenue was $200M in FY2023 and $250M in FY2024, up 25%."}},
        )
    )["message_id"]
    t4 = v.task(room, world["ada"])
    v.read(
        t4,
        text="Thirteen weeks ended June 29\n| Metric | FY2023 | FY2024 |\n| --- | --- | --- |\n| Revenue | $200M | $250M |",
        ref="q-v9#0",
    )
    mid4 = ok(
        v.s.post(
            f"/v1/tasks/{t4}/deliver",
            json={"body": {"text": "Revenue was $200M in FY2023 and $250M in FY2024, up 25%."}},
        )
    )["message_id"]
    v.run("verify-new-answers", "verify-run")
    for m_check in (mid2, mid3, mid4):
        st_m = v.state(m_check, world["ada"]).json()
        assert st_m["status"] == "checking"
        assert all(c["verdict"] != "calculated" for c in st_m["claims"])
    v.drain_launches()
