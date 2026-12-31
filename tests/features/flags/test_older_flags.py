import os

import psycopg
from psycopg.rows import dict_row


def test_migration_0073_preserves_denies_pilots_kills_and_timed_requests():
    """Verify migration 0073 against C1-C4 and H1-H2 on a seeded pre-0073 database."""
    import os
    from importlib import resources

    import psycopg
    from psycopg.rows import dict_row
    from session_svc.features.evaluation import evaluate_features

    base = os.environ.get("CONCLAVE_TEST_PG", "postgresql://postgres@localhost:5432")
    scratch_db = "conclave_core_test_0073_audit"
    url = f"{base}/{scratch_db}"

    with psycopg.connect(f"{base}/postgres", autocommit=True) as admin:
        admin.execute(f"drop database if exists {scratch_db} with (force)")
        admin.execute(f"create database {scratch_db}")

    try:
        files = sorted(
            (
                f
                for f in resources.files("conclave_db").joinpath("migrations").iterdir()
                if f.name.endswith(".sql")
            ),
            key=lambda f: f.name,
        )
        with psycopg.connect(url, autocommit=True) as conn:
            conn.execute(
                "create table if not exists schema_migration (name text primary key, applied_at timestamptz default now())"
            )
            for f in files:
                if f.name[:4] > "0075":
                    break
                sql_text = f.read_text()
                if "-- migrate: no-transaction" in sql_text:
                    for stmt in sql_text.split(";"):
                        if stmt.strip():
                            conn.execute(stmt)
                    conn.execute("insert into schema_migration (name) values (%s)", (f.name,))
                else:
                    with conn.transaction():
                        conn.execute(sql_text)
                        conn.execute("insert into schema_migration (name) values (%s)", (f.name,))

        with psycopg.connect(url, row_factory=dict_row) as conn:
            for pid in ("admin", "u_denied", "u_pilot", "u_stale_child_allow", "u_mem_conflict", "u_normal"):
                conn.execute(
                    "insert into principal (principal_id, display_name) values (%s, %s) on conflict do nothing",
                    (pid, pid),
                )

            legacy_flags = [
                ("automations", None, "automations", "Automations", False, False, 3),
                ("automations.workflows", "automations", "automations", "Workflows", True, False, 2),
                ("automations.monitors", "automations", "automations", "Monitors", True, True, 4),
                ("automations.playbooks", "automations", "automations", "Playbooks", True, False, 2),
                ("automations.skills", "automations", "automations", "Skills", True, False, 2),
                ("sandbox", None, "room_tools", "Sandbox", True, False, 2),
                ("sandbox.python", "sandbox", "room_tools", "Python", True, False, 2),
                ("sandbox.office_deliverables", "sandbox", "room_tools", "Office", True, False, 2),
                ("pinned_memory", None, "workspaces", "Pinned memory", True, False, 5),
                ("autonomous_memory", None, "workspaces", "Autonomous memory", True, False, 7),
                ("calculators", None, "workspaces", "Calculators", True, False, 1),
                ("calculators.agents", "calculators", "workspaces", "Calc agents", True, True, 2),
                ("platform_tools", None, "ai_controls", "Platform tools", True, False, 1),
                ("platform_tools.find_work", "platform_tools", "ai_controls", "Find work", True, True, 2),
                ("monitors", None, "automations", "Monitors", True, False, 1),
            ]
            for fk, pk, cat, dn, de, ks, ver in legacy_flags:
                conn.execute(
                    """
                    insert into feature_flag (feature_key, parent_key, category, display_name, default_enabled, kill_switched, kill_reason, version)
                    values (%s, %s, %s, %s, %s, %s, %s, %s)
                    on conflict (feature_key) do update
                      set parent_key = excluded.parent_key,
                          default_enabled = excluded.default_enabled,
                          kill_switched = excluded.kill_switched,
                          kill_reason = excluded.kill_reason,
                          version = excluded.version
                    """,
                    (fk, pk, cat, dn, de, ks, "killed" if ks else "", ver),
                )

            conn.execute(
                """
                insert into feature_flag_rule (rule_id, feature_key, scope_kind, scope_id, effect, created_by)
                values
                  ('r_par_allow', 'automations', 'user', 'u_pilot', 'allow', 'admin'),
                  ('r_par_deny', 'automations', 'user', 'u_denied', 'deny', 'admin'),
                  ('r_child_allow', 'automations.workflows', 'user', 'u_stale_child_allow', 'allow', 'admin'),
                  ('r_sbx_gdeny', 'sandbox', 'global', '*', 'deny', 'admin'),
                  ('r_mem_deny', 'autonomous_memory', 'user', 'u_mem_conflict', 'deny', 'admin'),
                  ('r_mem_allow', 'pinned_memory', 'user', 'u_mem_conflict', 'allow', 'admin')
                """
            )
            conn.execute(
                """
                insert into feature_change_request
                  (request_id, feature_key, action, desired_state, prior_state, reason, requested_by, status,
                   expires_at, applied_at, applied_flag_version)
                values
                  ('fcr_mem_timed', 'autonomous_memory', 'set_rule',
                   '{"scope_kind":"user","scope_id":"u_normal","effect":"deny"}'::jsonb,
                   '{"rule":null}'::jsonb, 'timed mem', 'admin', 'applied',
                   now() + interval '1 hour', now(), 7),
                  ('fcr_auto_timed', 'automations', 'disable',
                   '{}'::jsonb, '{"default_enabled":true}'::jsonb, 'timed auto', 'admin', 'applied',
                   now() + interval '1 hour', now(), 3)
                """
            )
            conn.commit()

        mig_0073 = next(f for f in files if f.name.startswith("0076_"))
        with psycopg.connect(url, autocommit=True) as conn, conn.transaction():
            conn.execute(mig_0073.read_text())
            conn.execute("insert into schema_migration (name) values (%s)", (mig_0073.name,))

        with psycopg.connect(url, row_factory=dict_row) as conn:
            norm = evaluate_features(conn, "u_normal")
            assert norm["sandbox_python"] is False
            assert norm["office_deliverables"] is False

            denied = evaluate_features(conn, "u_denied")
            assert denied["workflows"] is False
            assert denied["playbooks"] is False

            stale = evaluate_features(conn, "u_stale_child_allow")
            assert stale["workflows"] is False
            pilot = evaluate_features(conn, "u_pilot")
            assert pilot["workflows"] is True
            assert pilot["playbooks"] is True

            mem_conflict = evaluate_features(conn, "u_mem_conflict")
            assert mem_conflict["memory"] is False

            mon_row = conn.execute(
                "select kill_switched from feature_flag where feature_key = 'monitors'"
            ).fetchone()
            assert mon_row["kill_switched"] is True
            assert evaluate_features(conn, "u_pilot")["monitors"] is False

            calc_row = conn.execute(
                "select kill_switched from feature_flag where feature_key = 'calculators'"
            ).fetchone()
            pt_row = conn.execute(
                "select kill_switched from feature_flag where feature_key = 'platform_tools'"
            ).fetchone()
            assert calc_row["kill_switched"] is True
            assert pt_row["kill_switched"] is True

            mem_ver = conn.execute(
                "select version from feature_flag where feature_key = 'memory'"
            ).fetchone()["version"]
            mem_req = conn.execute(
                "select feature_key, applied_flag_version from feature_change_request where request_id = 'fcr_mem_timed'"
            ).fetchone()
            assert mem_req["feature_key"] == "memory"
            assert mem_req["applied_flag_version"] == mem_ver

            wf_ver = conn.execute(
                "select version from feature_flag where feature_key = 'workflows'"
            ).fetchone()["version"]
            wf_req = conn.execute(
                "select applied_flag_version from feature_change_request where feature_key = 'workflows' and reverted_at is null"
            ).fetchone()
            assert wf_req is not None
            assert wf_req["applied_flag_version"] == wf_ver
    finally:
        with psycopg.connect(f"{base}/postgres", autocommit=True) as admin:
            admin.execute(f"drop database if exists {scratch_db} with (force)")
