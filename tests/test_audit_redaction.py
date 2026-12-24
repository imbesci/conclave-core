"""Fail-closed allow-list redaction and zero-oracle search on GET /v1/audit/events.

Personal workspaces, private rooms, unscoped personal items, and future tables added later must expose
only allow-listed structural metadata to compliance_admin, while non-personal/non-private (division)
rooms and firm governance streams remain fully inspectable.
"""

from __future__ import annotations

import json
import uuid


def _tag() -> str:
    return uuid.uuid4().hex[:6]


def _tx():
    from session_svc.app import db

    return db.tx()


def _seed_user(s, pid: str, name: str, *, groups: list[str] | None = None, is_compliance: bool = False) -> None:
    s.post(
        "/v1/principals",
        json={
            "principal_id": pid,
            "display_name": name,
            "groups": groups or [],
            "barrier": "public",
            "is_compliance": is_compliance,
        },
    ).raise_for_status()


def test_audit_events_redacts_personal_and_private_tables_and_blocks_q_oracle(apps):
    s = apps["session"]
    t = _tag()
    alice, comp = f"alice_c1_{t}", f"comp_c1_{t}"
    _seed_user(s, alice, "Alice")
    _seed_user(s, comp, "Compliance Officer", is_compliance=True)
    s.post("/v1/roles", json={"principal_id": comp, "role": "compliance_admin", "scope_id": "*"}).raise_for_status()
    s.post(
        "/v1/agent-definitions",
        json={"role": f"lead_c1_{t}", "version": 1, "tools": ["room_files.*"], "description": "test"},
    ).raise_for_status()

    # Alice's personal space (compliance_admin is NOT a member and must never see content).
    ps = s.post(
        "/v1/spaces",
        json={"kind": "personal", "name": f"SECRET_PERSONAL_TITLE_{t}", "created_by": alice},
    ).json()["space_id"]

    # 1a. Personal question set & personal skill
    qs_secret = f"SECRET_QS_QUESTION_{t}"
    s.post(
        "/v1/question-sets",
        json={
            "actor": alice,
            "name": f"SECRET_QS_NAME_{t}",
            "description": f"SECRET_QS_DESC_{t}",
            "questions": [{"title": "Lev", "question": qs_secret, "answer_type": "text"}],
        },
    ).raise_for_status()

    skill_secret = f"SECRET_SKILL_INSTR_{t}"
    s.post(
        "/v1/skills",
        json={
            "actor": alice,
            "slug": f"priv-skill-{t}",
            "scope": "personal",
            "name": f"SECRET_SKILL_NAME_{t}",
            "description": "personal desc",
            "instructions": skill_secret,
        },
    ).raise_for_status()

    # 1b. Upload artifact (with sensitive meta) + grid + column + answer
    meta_secret = f"SECRET_ART_META_{t}"
    art = s.post(
        f"/v1/spaces/{ps}/uploads",
        json={
            "uploaded_by": alice,
            "uri": f"file:///tmp/{t}.txt",
            "name": f"SECRET_FILENAME_{t}.md",
            "kind": "markdown",
            "size_bytes": 100,
            "meta": {"headline": meta_secret},
            "chunks": [{"ord": 0, "page": 1, "text": "Leverage is 4.7x."}],
        },
    ).json()["artifact_id"]

    grid_secret = f"SECRET_GRID_COL_{t}"
    grid_id = s.post(
        f"/v1/spaces/{ps}/grids",
        json={
            "created_by": alice,
            "title": f"SECRET_GRID_TITLE_{t}",
            "questions": [{"title": "Leverage", "question": grid_secret, "answer_type": "text"}],
            "artifact_ids": [art],
        },
    ).json()["grid_id"]
    s.post(f"/v1/grids/{grid_id}/stop", json={"actor": alice}).raise_for_status()

    grid = s.get(f"/v1/grids/{grid_id}", params={"viewer": alice}).json()
    rows = s.get(f"/v1/grids/{grid_id}/rows", params={"viewer": alice}).json()["rows"]
    row_id, col_id = rows[0]["row_id"], grid["columns"][0]["column_id"]
    ans_secret = f"SECRET_GRID_ANS_{t}"
    s.post(
        f"/v1/grids/{grid_id}/cells/{row_id}/{col_id}",
        json={"actor": alice, "action": "correct", "value": ans_secret, "reason": f"SECRET_ANS_REASON_{t}"},
    ).raise_for_status()

    # 1c. Artifact comment + review
    comment_secret = f"SECRET_COMMENT_BODY_{t}"
    cid = s.post(
        f"/v1/spaces/{ps}/artifacts/{art}/comments",
        json={"author": alice, "body": comment_secret},
    ).json()["comment_id"]

    review_secret = f"SECRET_REVIEW_INSTR_{t}"
    s.post(
        f"/v1/spaces/{ps}/artifacts/{art}/reviews",
        json={
            "actor": alice,
            "comment_ids": [cid],
            "instruction": review_secret,
            "content": "Leverage is 4.7x.",
        },
    ).raise_for_status()

    # 1d. Verification claim, claim_acceptance, desk_approval, citation_report, approval, read_log, and a future table
    claim_secret = f"SECRET_CLAIM_VALUATION_{t}"
    quote_secret = f"SECRET_EVIDENCE_QUOTE_{t}"
    accept_secret = f"SECRET_ACCEPT_NOTE_{t}"
    desk_secret = f"SECRET_DESK_NOTE_{t}"
    report_secret = f"SECRET_REPORT_REASON_{t}"
    draft_email_secret = f"SECRET_APPROVAL_BODY_{t}"
    read_ev_secret = f"SECRET_READLOG_EVIDENCE_{t}"
    future_secret = f"SECRET_FUTURE_TABLE_{t}"

    task_id = s.post(
        "/v1/tasks",
        json={"space_id": ps, "requested_by": alice, "agent_role": f"lead_c1_{t}"},
    ).json()["task_id"]
    msg_id = s.post(
        f"/v1/spaces/{ps}/messages",
        json={"author": alice, "kind": "agent", "body": {"text": claim_secret}, "task_id": task_id},
    ).json()["message_id"]

    with _tx() as conn:
        conn.execute("select set_config('conclave.actor', %s, true)", (alice,))
        chk_id = f"chk_{t}"
        conn.execute(
            """insert into content_check
                 (check_id, subject_kind, subject_id, space_id, epoch, label_ids, content_sha256, status, claims_total, claims_passed, findings, current)
               values (%s, 'message', %s, %s, 1, '{}', 'sha256:abc', 'done', 1, 0, %s, true)""",
            (chk_id, msg_id, ps, json.dumps([f"SECRET_FINDING_{t}"])),
        )
        conn.execute(
            """insert into content_claim
                 (check_id, n, start_at, end_at, kind, text, context, verdict, method, evidence, calculations, note)
               values (%s, 1, 0, 10, 'figure', %s, 'ctx', 'unsupported', 'rule', %s, '[]', 'note')""",
            (chk_id, claim_secret, json.dumps([{"server": "room_files", "object_ref": art, "quote": quote_secret}])),
        )
        conn.execute(
            """insert into claim_acceptance (acceptance_id, check_id, n, accepted_by, reason)
               values (%s, %s, 1, %s, %s)""",
            (f"acc_{t}", chk_id, alice, accept_secret),
        )
        conn.execute(
            """insert into desk_approval (desk_approval_id, subject_kind, subject_id, space_id, epoch, label_ids, approved_by, note)
               values (%s, 'message', %s, %s, 1, '{}', %s, %s)""",
            (f"dap_{t}", msg_id, ps, alice, desk_secret),
        )
        conn.execute(
            """insert into citation_report
                 (report_id, message_id, space_id, epoch, label_ids, claim_n, quote, reason, reported_by)
               values (%s, %s, %s, 1, '{}', 1, %s, %s, %s)""",
            (f"crp_{t}", msg_id, ps, quote_secret, report_secret, alice),
        )
        conn.execute(
            """insert into approval
                 (approval_id, task_id, approver, tool, args_digest, summary, status, stages, current_stage)
               values (%s, %s, %s, 'actions.email_send', %s, %s, 'pending', '[]', 0)""",
            (f"apr_c1_{t}", task_id, alice, f"dig_{t}", json.dumps({"body": draft_email_secret})),
        )
        lbl = conn.execute("select label_id from label where all_of = '{}' and any_of = '{}' limit 1").fetchone()
        if not lbl:
            lbl = conn.execute("insert into label (all_of, any_of) values ('{}', '{}') returning label_id").fetchone()
        conn.execute(
            """insert into read_log (task_id, root_task_id, label_id, server, object_ref, evidence)
               values (%s, %s, %s, 'room_files', %s, %s)""",
            (task_id, task_id, lbl["label_id"], f"doc_{t}", json.dumps({"quote": read_ev_secret})),
        )
        # Simulate a future audited table not yet listed in _SAFE_FIELDS: must fail closed!
        conn.execute(
            """insert into audit_event (stream, record_id, op, record)
               values ('future_private_feature', %s, 'INSERT', %s)""",
            (f"fut_{t}", json.dumps({"space_id": ps, "status": "ok", "secret_payload": future_secret})),
        )
        # And a future unscoped table with no space_id at all: must also fail closed!
        conn.execute(
            """insert into audit_event (stream, record_id, op, record)
               values ('future_unscoped_feature', %s, 'INSERT', %s)""",
            (f"futu_{t}", json.dumps({"status": "ok", "notes": f"UNSCOPED_{future_secret}"})),
        )
        # Stop review launch if any so shared queue stays clean
        conn.execute("update agent_launch set status = 'cancelled' where space_id = %s and status = 'queued'", (ps,))

    audit = s.get("/v1/audit/events", params={"actor": comp, "limit": 250}).json()
    dumped = json.dumps(audit["events"])
    secrets = (
        f"SECRET_PERSONAL_TITLE_{t}",
        qs_secret,
        f"SECRET_QS_NAME_{t}",
        skill_secret,
        meta_secret,
        f"SECRET_FILENAME_{t}",
        grid_secret,
        f"SECRET_GRID_TITLE_{t}",
        ans_secret,
        comment_secret,
        review_secret,
        claim_secret,
        quote_secret,
        accept_secret,
        desk_secret,
        report_secret,
        draft_email_secret,
        read_ev_secret,
        future_secret,
    )
    leaked = [sec for sec in secrets if sec in dumped]
    assert not leaked, f"Leaked personal secrets in /v1/audit/events: {leaked}"

    # Verify `?q=` cannot act as a search oracle on ANY of those secrets (including indirect & future tables)
    for probe in (qs_secret, grid_secret, ans_secret, claim_secret, quote_secret, draft_email_secret, read_ev_secret, future_secret, f"UNSCOPED_{future_secret}"):
        hits = s.get("/v1/audit/events", params={"actor": comp, "q": probe}).json()["events"]
        assert hits == [], f"?q={probe!r} confirmed hidden content: {hits}"

    # Structural metadata for the future table still appears cleanly with _redacted=True
    fut_rows = s.get("/v1/audit/events", params={"actor": comp, "record_id": f"fut_{t}"}).json()["events"]
    assert len(fut_rows) == 1
    assert fut_rows[0]["record"] == {"space_id": ps, "status": "ok", "_redacted": True}


def test_audit_events_keeps_division_rooms_fully_inspectable_for_compliance(apps):
    s = apps["session"]
    t = _tag()
    gid = f"divg_{t}"
    s.post("/v1/groups", json={"group_id": gid, "display_name": gid, "allow_release": True}).raise_for_status()
    alice, comp = f"alice_div_{t}", f"comp_div_{t}"
    _seed_user(s, alice, "Alice", groups=[gid])
    _seed_user(s, comp, "Compliance", is_compliance=True)
    s.post("/v1/roles", json={"principal_id": comp, "role": "compliance_admin", "scope_id": "*"}).raise_for_status()

    div_space = s.post(
        "/v1/spaces",
        json={"kind": "division", "name": f"Credit Desk {t}", "created_by": alice, "admission": [[gid]], "members": [alice]},
    ).json()["space_id"]

    div_phrase = f"DIVISION_PUBLIC_CLAIM_{t}"
    msg_id = s.post(
        f"/v1/spaces/{div_space}/messages",
        json={"author": alice, "kind": "chat", "body": {"text": div_phrase}},
    ).json()["message_id"]

    chk_id = f"chk_div_{t}"
    with _tx() as conn:
        conn.execute(
            """insert into content_check
                 (check_id, subject_kind, subject_id, space_id, epoch, label_ids, content_sha256, status, claims_total, claims_passed, current)
               values (%s, 'message', %s, %s, 1, '{}', 'sha256:div', 'done', 1, 1, true)""",
            (chk_id, msg_id, div_space),
        )
        conn.execute(
            """insert into content_claim
                 (check_id, n, start_at, end_at, kind, text, context, verdict, method, evidence, calculations, note)
               values (%s, 1, 0, 10, 'figure', %s, '', 'supported', 'rule', '[]', '[]', '')""",
            (chk_id, f"DIV_CLAIM_TEXT_{t}"),
        )

    # Division messages and division content_claims stay fully visible and searchable by ?q=
    msg_hits = s.get("/v1/audit/events", params={"actor": comp, "stream": "message", "q": div_phrase}).json()["events"]
    assert any(e["record_id"] == msg_id and div_phrase in json.dumps(e["record"]) for e in msg_hits)

    claim_hits = s.get(
        "/v1/audit/events", params={"actor": comp, "stream": "content_claim", "q": f"DIV_CLAIM_TEXT_{t}"}
    ).json()["events"]
    assert any(e["record_id"] == chk_id and f"DIV_CLAIM_TEXT_{t}" in json.dumps(e["record"]) for e in claim_hits)
