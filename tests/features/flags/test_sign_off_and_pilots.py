import os

import psycopg
from psycopg.rows import dict_row

from tests.features.flags.helpers import P, _sql


def test_bridge_verification_sign_off_tracked_changes_and_pilots(core):
    """Regression coverage for Claude 5.6 audit findings H3, H4, H6, H7, H8."""
    sp = core.post(
        "/v1/spaces",
        json={
            "kind": "private",
            "name": "Audit Fix Room",
            "created_by": P + "ana",
            "members": [P + "ana", P + "ben"],
        },
    ).json()["space_id"]

    core.post(
        "/v1/agent-definitions",
        json={
            "role": "ff_verif_lead",
            "version": 1,
            "tools": ["docs.search"],
            "model": "m",
            "description": "d",
        },
    ).raise_for_status()
    task_id = core.post(
        "/v1/tasks",
        json={"space_id": sp, "requested_by": P + "ana", "agent_role": "ff_verif_lead"},
    ).json()["task_id"]
    art = core.post(
        f"/v1/spaces/{sp}/uploads",
        json={
            "name": "memo.docx",
            "kind": "docx",
            "mime_type": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
            "uploaded_by": P + "ana",
            "uri": "s3://test/memo_v1.docx",
            "content_sha256": "a" * 64,
            "size_bytes": 128,
        },
    ).json()
    msg = core.post(
        f"/v1/spaces/{sp}/messages",
        json={
            "kind": "agent",
            "author": "agent",
            "task_id": task_id,
            "body": {"text": "Revenue rose 14% to $42M."},
        },
    ).json()

    try:
        from session_svc.teams.bridge.deliveries import _check_bridge_egress

        core.post(
            "/v1/features/microsoft_teams/kill", json={"actor": P + "plat", "killed": True}
        ).raise_for_status()
        with psycopg.connect(os.environ["CONCLAVE_APP_DB_URL"], row_factory=dict_row) as conn:
            sp_row = conn.execute("select * from space where space_id = %s", (sp,)).fetchone()
            reason = _check_bridge_egress(
                conn,
                binding={"allowed_external_users": {}, "created_by": P + "ana"},
                space=sp_row,
                label_ids=[],
                permitted_label_ids=[],
            )
            assert reason is not None
            assert "disabled" in reason.lower()
        core.post(
            "/v1/features/microsoft_teams/kill", json={"actor": P + "plat", "killed": False}
        ).raise_for_status()

        _sql("update space set verification_mode = 'required' where space_id = %s", sp)
        core.post(
            "/v1/features/verification/kill", json={"actor": P + "plat", "killed": True}
        ).raise_for_status()
        from session_svc.verification.checks.settings import room_modes
        from session_svc.verification.checks.starting import wants_check

        with psycopg.connect(os.environ["CONCLAVE_APP_DB_URL"], row_factory=dict_row) as conn:
            assert room_modes(conn, sp)["effective"] == "off"
            t_row = conn.execute("select * from task where task_id = %s", (task_id,)).fetchone()
            assert wants_check(conn, t_row) is False

        verif_only_off = core.get(
            f"/v1/messages/{msg['message_id']}/verification", params={"viewer": P + "ben"}
        ).json()
        assert verif_only_off["can_check"] is False
        assert verif_only_off["status"] == "none"
        assert verif_only_off["can_approve"] is True

        core.post(
            "/v1/features/desk_signoff/kill", json={"actor": P + "plat", "killed": True}
        ).raise_for_status()
        signoff_off = core.get(
            f"/v1/messages/{msg['message_id']}/verification", params={"viewer": P + "ben"}
        ).json()
        assert signoff_off["can_approve"] is False
        assert signoff_off["approvals"] == []
        core.post(
            "/v1/features/desk_signoff/kill", json={"actor": P + "plat", "killed": False}
        ).raise_for_status()
        core.post(
            "/v1/features/verification/kill", json={"actor": P + "plat", "killed": False}
        ).raise_for_status()

        core.post(
            "/v1/features/in_browser_editing/kill", json={"actor": P + "plat", "killed": True}
        ).raise_for_status()
        r_ed = core.post(
            f"/v1/spaces/{sp}/artifacts/{art['artifact_id']}/versions",
            json={
                "uploaded_by": P + "ana",
                "name": "memo.docx",
                "kind": "docx",
                "uri": "s3://test/memo_v2_ed.docx",
                "content_sha256": "b" * 64,
                "size_bytes": 130,
                "source": "editor",
            },
        )
        assert r_ed.status_code == 403
        r_tc = core.post(
            f"/v1/spaces/{sp}/artifacts/{art['artifact_id']}/versions",
            json={
                "uploaded_by": P + "ana",
                "name": "memo.docx",
                "kind": "docx",
                "uri": "s3://test/memo_v2_tc.docx",
                "content_sha256": "c" * 64,
                "size_bytes": 132,
                "source": "tracked_changes",
            },
        )
        assert r_tc.status_code == 201
        core.post(
            "/v1/features/in_browser_editing/kill", json={"actor": P + "plat", "killed": False}
        ).raise_for_status()

        _sql("update feature_flag set default_enabled = false where feature_key = 'diagrams'")
        _sql(
            """insert into feature_flag_rule (rule_id, feature_key, scope_kind, scope_id, effect, created_by)
               values ('ffr_pilot_sp', 'diagrams', 'space', %s, 'allow', 'admin')""",
            sp,
        )
        eff = core.get("/v1/features/effective", params={"principal_id": P + "ana"}).json()
        assert eff["features"]["diagrams"] is False
        assert "diagrams" in eff["scoped_pilots"]
        eff_sp = core.get("/v1/features/effective", params={"principal_id": P + "ana", "space_id": sp}).json()
        assert eff_sp["features"]["diagrams"] is True

        _sql(
            """insert into feature_flag_rule (rule_id, feature_key, scope_kind, scope_id, effect, created_by)
               values ('ffr_deny_ana_diag', 'diagrams', 'user', %s, 'deny', 'admin')""",
            P + "ana",
        )
        eff_denied = core.get("/v1/features/effective", params={"principal_id": P + "ana"}).json()
        assert "diagrams" not in eff_denied["scoped_pilots"]
        assert (
            core.get("/v1/features/effective", params={"principal_id": P + "ana", "space_id": sp}).json()[
                "features"
            ]["diagrams"]
            is False
        )
        _sql("delete from feature_flag_rule where rule_id = 'ffr_deny_ana_diag'")

        _sql("update space set verification_mode = 'required' where space_id = %s", sp)
        _sql(
            """insert into feature_flag_rule (rule_id, feature_key, scope_kind, scope_id, effect, created_by)
               values ('ffr_deny_ana_verif', 'verification', 'user', %s, 'deny', 'admin')""",
            P + "ana",
        )
        from session_svc.verification.send_gate.requesting import _required

        with psycopg.connect(os.environ["CONCLAVE_APP_DB_URL"], row_factory=dict_row) as conn:
            assert _required(conn, "approval", "apr_fake", sp, principal_id=P + "ana") is False
            assert _required(conn, "approval", "apr_fake", sp, principal_id=P + "ben") is True
        _sql("delete from feature_flag_rule where rule_id = 'ffr_deny_ana_verif'")
    finally:
        _sql(
            "delete from feature_flag_rule where rule_id in ('ffr_pilot_sp', 'ffr_deny_ana_diag', 'ffr_deny_ana_verif')"
        )
        _sql("update feature_flag set default_enabled = true, kill_switched = false")


def test_migration_0073_differential_zero_leaks_and_subfeature_escalations():
    """Differential before/after access check on 0073 (cross-scope zero-leak invariant, H1 default-off/deny escalation, High #3 timed revert safety)."""
    import os
    import random
    from importlib import resources

    import psycopg
    from psycopg.rows import dict_row
    from session_svc.features.evaluation import evaluate_features

    base = os.environ.get("CONCLAVE_TEST_PG", "postgresql://postgres@localhost:5432")
    tpl_db = "conclave_core_test_0073_diff_tpl"
    work_db = "conclave_core_test_0073_diff_work"
    files = sorted(
        (
            f
            for f in resources.files("conclave_db").joinpath("migrations").iterdir()
            if f.name.endswith(".sql")
        ),
        key=lambda f: f.name,
    )
    mig_0073 = next(f for f in files if f.name.startswith("0076_")).read_text()

    with psycopg.connect(f"{base}/postgres", autocommit=True) as adm:
        adm.execute(f"drop database if exists {work_db} with (force)")
        adm.execute(f"drop database if exists {tpl_db} with (force)")
        adm.execute(f"create database {tpl_db}")

    try:
        with psycopg.connect(f"{base}/{tpl_db}", autocommit=True) as c:
            for f in files:
                if f.name[:4] > "0075":
                    break
                sql_text = f.read_text()
                if "-- migrate: no-transaction" in sql_text:
                    for st in sql_text.split(";"):
                        if st.strip():
                            c.execute(st)
                else:
                    with c.transaction():
                        c.execute(sql_text)
            for p in ("admin", "u1", "u2", "u3"):
                c.execute(
                    "insert into principal(principal_id,display_name) values(%s,%s) on conflict do nothing",
                    (p, p),
                )
            c.execute("insert into acg_group(group_id,display_name) values('g1','g1')")
            c.execute("insert into principal_group(principal_id,group_id) values('u1','g1'),('u2','g1')")
            c.execute(
                "insert into division(division_id,display_name,group_ids) values('d1','d1',array['g1'])"
            )
            c.execute(
                "insert into space(space_id,kind,name,created_by,division_id) values('s1','division','s1','admin','d1')"
            )
            c.execute("insert into space(space_id,kind,name,created_by) values('s2','private','s2','admin')")

        mapping = {
            "monitors": ["automations.monitors"],
            "workflows": ["automations.workflows"],
            "playbooks": ["automations.playbooks"],
            "skills": ["automations.skills"],
            "sandbox_python": ["sandbox.python"],
            "office_deliverables": ["sandbox.office_deliverables"],
            "microsoft_teams": ["chat_bridges"],
            "memory": ["pinned_memory", "autonomous_memory"],
        }
        keys = [
            "automations",
            "automations.monitors",
            "automations.workflows",
            "sandbox",
            "sandbox.python",
            "chat_bridges",
            "pinned_memory",
            "autonomous_memory",
        ]
        scopes = [
            ("global", "*"),
            ("division", "d1"),
            ("group", "g1"),
            ("space", "s1"),
            ("space", "s2"),
            ("user", "u1"),
            ("user", "u3"),
        ]
        contexts = [(u, s) for u in ("u1", "u2", "u3") for s in (None, "s1", "s2")]

        def _check_zero_leaks(seedrules, defaults):
            with psycopg.connect(f"{base}/postgres", autocommit=True) as adm:
                adm.execute(f"drop database if exists {work_db} with (force)")
                adm.execute(f"create database {work_db} template {tpl_db}")
            with psycopg.connect(f"{base}/{work_db}", autocommit=True, row_factory=dict_row) as c:
                for k, v in defaults.items():
                    c.execute("update feature_flag set default_enabled=%s where feature_key=%s", (v, k))
                for i, (k, sk, si, e) in enumerate(seedrules):
                    c.execute(
                        "insert into feature_flag_rule(rule_id,feature_key,scope_kind,scope_id,effect) values(%s,%s,%s,%s,%s)",
                        (f"r{i}", k, sk, si, e),
                    )
                old = {ctx: evaluate_features(c, ctx[0], space_id=ctx[1]) for ctx in contexts}
                with c.transaction():
                    c.execute(mig_0073)
                new = {ctx: evaluate_features(c, ctx[0], space_id=ctx[1]) for ctx in contexts}
            for ctx in contexts:
                for new_k, old_ks in mapping.items():
                    was_on = all(old[ctx][ok] for ok in old_ks)
                    is_on = new[ctx][new_k]
                    assert not (is_on and not was_on), (
                        f"LEAK on {new_k} for {ctx}: defaults={defaults}, rules={seedrules}"
                    )

        for rules, defaults in (
            ([("automations", "space", "s1", "deny"), ("automations.monitors", "user", "u1", "allow")], {}),
            ([("automations", "group", "g1", "deny"), ("automations.workflows", "space", "s1", "allow")], {}),
            (
                [("sandbox", "user", "u1", "allow"), ("sandbox.python", "division", "d1", "deny")],
                {"sandbox": False},
            ),
            ([("autonomous_memory", "global", "*", "deny"), ("pinned_memory", "space", "s1", "allow")], {}),
            ([("autonomous_memory", "division", "d1", "deny"), ("pinned_memory", "user", "u1", "allow")], {}),
        ):
            _check_zero_leaks(rules, defaults)

        rng = random.Random(42)
        for _ in range(30):
            defs = {k: rng.random() > 0.25 for k in keys}
            rules = [
                (k, *s, rng.choice(["allow", "deny"])) for k in keys for s in scopes if rng.random() < 0.14
            ]
            _check_zero_leaks(rules, defs)

        with psycopg.connect(f"{base}/postgres", autocommit=True) as adm:
            adm.execute(f"drop database if exists {work_db} with (force)")
            adm.execute(f"create database {work_db} template {tpl_db}")
        with psycopg.connect(f"{base}/{work_db}", autocommit=True, row_factory=dict_row) as c:
            c.execute(
                """
                insert into feature_flag (feature_key, parent_key, category, display_name, default_enabled)
                values
                  ('calculators', null, 'workspaces', 'Calculators', true),
                  ('calculators.agents', 'calculators', 'workspaces', 'Calc agents', false),
                  ('platform_tools', null, 'ai_controls', 'Platform tools', true),
                  ('platform_tools.post_to_room', 'platform_tools', 'ai_controls', 'Post to room', true)
                on conflict (feature_key) do update set default_enabled = excluded.default_enabled
                """
            )
            c.execute(
                "insert into feature_flag_rule(rule_id,feature_key,scope_kind,scope_id,effect) values('r_pt','platform_tools.post_to_room','global','*','deny')"
            )
            c.execute(
                "insert into feature_flag_rule(rule_id,feature_key,scope_kind,scope_id,effect) values('r_calc_allow','calculators','user','u1','allow')"
            )
            c.execute(
                "update feature_flag set default_enabled = false where feature_key in ('automations', 'automations.monitors', 'pinned_memory', 'autonomous_memory')"
            )
            c.execute(
                """
                insert into feature_change_request
                  (request_id, feature_key, action, desired_state, prior_state, reason, requested_by, status,
                   expires_at, applied_at, applied_flag_version)
                values
                  ('fcr_auto_tmp', 'automations', 'disable', '{}'::jsonb, '{"default_enabled":true}'::jsonb,
                   'temp', 'admin', 'applied', now() + interval '1 hour', now(), 1),
                  ('fcr_amem_tmp', 'autonomous_memory', 'disable', '{}'::jsonb, '{"default_enabled":true}'::jsonb,
                   'temp', 'admin', 'applied', now() + interval '1 hour', now(), 1),
                  ('fcr_calc_tmp', 'calculators', 'disable', '{}'::jsonb, '{"default_enabled":true}'::jsonb,
                   'temp', 'admin', 'applied', now() + interval '1 hour', now(), 1)
                """
            )
            with c.transaction():
                c.execute(mig_0073)
            ev = evaluate_features(c, "u1")
            assert ev["calculators"] is False
            assert ev["platform_tools"] is False
            for fk in ("monitors", "memory", "calculators"):
                live = c.execute(
                    "select 1 from feature_change_request where feature_key = %s and action = 'disable' and status = 'applied' and reverted_at is null",
                    (fk,),
                ).fetchone()
                assert live is None, f"unexpected live timed disable on {fk}"
    finally:
        with psycopg.connect(f"{base}/postgres", autocommit=True) as adm:
            adm.execute(f"drop database if exists {work_db} with (force)")
            adm.execute(f"drop database if exists {tpl_db} with (force)")
