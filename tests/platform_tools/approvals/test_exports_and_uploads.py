from __future__ import annotations

from tests.conftest import CoreFactory, ok


def test_exports_uploads_and_attachments_keep_their_labels_and_checks(apps, tmp_path):
    """Comprehensive regression suite for all 13 Pass 3 audit findings (#1-#13)."""
    import hashlib
    import io
    import json
    import zipfile

    import jwt as pyjwt

    f = CoreFactory(apps, prefix="p3h")
    s, b = apps["session"], apps["broker"]
    role = f.uid("p3_lead")
    ok(
        s.post(
            "/v1/agent-definitions",
            json={
                "role": role,
                "version": 1,
                "tools": [
                    "artifacts.*",
                    "grids.*",
                    "scenarios.*",
                    "diagrams.*",
                    "monitors.*",
                    "question_sets.*",
                    "workflows.*",
                    "workflow_state.*",
                    "digest.*",
                    "events.*",
                    "pages.*",
                    "docs.*",
                    "actions.*",
                    "compliance.*",
                ],
                "description": "Pass 3 test lead",
            },
        )
    )

    grp_sec = f.group("p3_sec", "P3 Secret")
    admin = f.principal("admin", "Admin")
    comp = f.principal("comp", "Compliance", is_compliance=True)
    alice = f.principal("alice", "Alice", groups=[grp_sec])
    bob = f.principal("bob", "Bob")
    f.role(admin, "platform_admin")
    f.role(comp, "compliance_admin")

    sec_lid = f.label([grp_sec])
    alice_ps = f.space(alice, kind="personal", name="Alice P3")
    shared = f.space(alice, [bob], kind="private", name="Alice Bob P3")
    secret_priv = f.space(alice, kind="private", name="Secret Priv P3")
    comp_ps = f.space(comp, kind="personal", name="Comp P3")

    tid = f.task(alice_ps, alice, role=role)["task_id"]
    stid = f.task(shared, alice, role=role)["task_id"]
    ctid = f.task(comp_ps, comp, role=role)["task_id"]

    up_g = ok(
        s.post(
            f"/v1/spaces/{alice_ps}/uploads",
            json={
                "uploaded_by": alice,
                "uri": f"file:///tmp/{f.uid('ge')}.pdf",
                "name": "ge_doc.pdf",
                "kind": "pdf",
                "size_bytes": 24,
                "post_message": False,
                "label_groups": [grp_sec],
                "chunks": [{"page": 1, "text": "Issuer is Northwind."}],
                "page_count": 1,
                "meta": {"raw_sha256": f.uid("gsha")},
            },
        )
    )
    grid = ok(
        s.post(
            f"/v1/spaces/{alice_ps}/grids",
            json={
                "created_by": alice,
                "title": "Exportable Grid",
                "questions": [{"title": "Issuer", "question": "Who is the issuer?"}],
                "artifact_ids": [up_g["artifact_id"]],
            },
        )
    )
    gexp = ok(s.post(f"/v1/tasks/{tid}/grids/{grid['grid_id']}/export-excel"))
    assert gexp["export_id"] and sec_lid in (gexp["label_ids"] or [])

    sc_doc = {
        "title": "Rate Check",
        "inputs": [{"name": "rate", "label": "Rate", "type": "percent", "default": 5.0}],
        "formulas": [{"name": "doubled", "label": "Doubled", "formula": "rate * 2", "format": "percent"}],
        "outputs": [{"name": "doubled", "label": "Doubled", "format": "percent", "headline": True}],
    }
    sc = ok(s.post(f"/v1/tasks/{tid}/scenarios", json={"document": sc_doc}))
    sexp = ok(s.post(f"/v1/tasks/{tid}/scenarios/{sc['artifact_id']}/export-excel"))
    assert sexp["scenario_id"] == sc["artifact_id"] and sexp["sheets"]

    ok(
        s.post(
            "/v1/tool-approvals/batch",
            json={
                "actor": admin,
                "changes": [
                    {"tool": "digest.publish", "mode": "required"},
                    {"tool": "digest.feedback", "mode": "required"},
                    {"tool": "events.emit", "mode": "required"},
                    {"tool": "artifacts.read", "mode": "required"},
                    {"tool": "artifacts.create", "mode": "required"},
                    {"tool": "artifacts.revise", "mode": "required"},
                    {"tool": "diagrams.list", "mode": "required"},
                    {"tool": "artifacts.list", "mode": "required"},
                    {"tool": "monitors.create", "mode": "required"},
                    {"tool": "question_sets.save", "mode": "required"},
                    {"tool": "docs.search", "mode": "required"},
                ],
            },
        )
    )
    try:
        assert (
            s.post(
                f"/v1/tasks/{tid}/digest",
                json={"title": "Test Digest", "summary": "Summary", "relevance_score": 50},
            ).status_code
            == 403
        )
        assert s.get(f"/v1/tasks/{tid}/digest/feedback").status_code == 403
        assert (
            s.post("/v1/bus-events/emit", json={"task_id": tid, "event_type": "deal.updated"}).status_code
            == 403
        )

        art_a = ok(
            s.post(
                "/v1/artifacts",
                json={
                    "space_id": alice_ps,
                    "epoch": 1,
                    "task_id": tid,
                    "label_ids": [],
                    "uri": "inline://a",
                    "inline_content": "# Alpha Memo",
                    "title": "Alpha",
                    "name": "alpha.md",
                    "kind": "markdown",
                    "render_mode": "markdown",
                    "size_bytes": 12,
                },
            )
        )
        art_b = ok(
            s.post(
                "/v1/artifacts",
                json={
                    "space_id": alice_ps,
                    "epoch": 1,
                    "task_id": tid,
                    "label_ids": [],
                    "uri": "inline://b",
                    "inline_content": "# Beta Secret",
                    "title": "Beta",
                    "name": "beta.md",
                    "kind": "markdown",
                    "render_mode": "markdown",
                    "size_bytes": 13,
                },
            )
        )
        chk_ra = ok(
            s.post(
                "/v1/tasks/check-tool-approval",
                json={
                    "task_id": tid,
                    "tool": "artifacts.read",
                    "args": {"artifact_id": art_a["artifact_id"]},
                    "call_id": "ra_1",
                },
            )
        )
        ok(
            s.post(
                f"/v1/approvals/{chk_ra['approval_id']}/decide", json={"allow": True, "principal_id": alice}
            )
        )
        assert (
            s.get(
                f"/v1/tasks/{tid}/artifacts/{art_b['artifact_id']}",
                params={"artifact_id": art_a["artifact_id"]},
                headers={"X-Conclave-Approval-Id": chk_ra["approval_id"], "X-Conclave-Call-Id": "ra_1"},
            ).status_code
            == 403
        )
        ok(
            s.get(
                f"/v1/tasks/{tid}/artifacts/{art_a['artifact_id']}",
                headers={"X-Conclave-Approval-Id": chk_ra["approval_id"], "X-Conclave-Call-Id": "ra_1"},
            )
        )
        assert (
            s.get(
                f"/v1/tasks/{tid}/artifacts/{art_a['artifact_id']}",
                headers={"X-Conclave-Approval-Id": chk_ra["approval_id"], "X-Conclave-Call-Id": "ra_1"},
            ).status_code
            == 403
        )

        qs_args = {"name": "Once Set", "questions": [{"title": "Q1", "question": "What?"}]}
        chk_qs = ok(
            s.post(
                "/v1/tasks/check-tool-approval",
                json={"task_id": tid, "tool": "question_sets.save", "args": qs_args, "call_id": "qs_1"},
            )
        )
        ok(
            s.post(
                f"/v1/approvals/{chk_qs['approval_id']}/decide", json={"allow": True, "principal_id": alice}
            )
        )
        ok(
            s.post(
                f"/v1/tasks/{tid}/question-sets",
                json=qs_args,
                headers={"X-Conclave-Approval-Id": chk_qs["approval_id"], "X-Conclave-Call-Id": "qs_1"},
            ),
            201,
        )
        assert (
            s.post(
                f"/v1/tasks/{tid}/question-sets",
                json=qs_args,
                headers={"X-Conclave-Approval-Id": chk_qs["approval_id"], "X-Conclave-Call-Id": "qs_1"},
            ).status_code
            == 403
        )

        chk_old = ok(
            s.post(
                "/v1/tasks/check-tool-approval",
                json={"task_id": tid, "tool": "question_sets.save", "args": qs_args, "call_id": "qs_old"},
            )
        )
        ok(
            s.post(
                f"/v1/approvals/{chk_old['approval_id']}/decide", json={"allow": True, "principal_id": alice}
            )
        )
        f.sql(
            "update approval set decided_at = now() - interval '90 days' where approval_id = %s",
            chk_old["approval_id"],
        )
        assert (
            s.post(
                f"/v1/tasks/{tid}/question-sets",
                json=qs_args,
                headers={"X-Conclave-Approval-Id": chk_old["approval_id"], "X-Conclave-Call-Id": "qs_old"},
            ).status_code
            == 403
        )

        chk_ds = ok(
            s.post(
                "/v1/tasks/check-tool-approval",
                json={"task_id": tid, "tool": "docs.search", "args": {"query": "Acme"}, "call_id": "ds_1"},
            )
        )
        ok(
            s.post(
                f"/v1/approvals/{chk_ds['approval_id']}/decide", json={"allow": True, "principal_id": alice}
            )
        )
        tok_res = ok(
            b.post(
                "/v1/task-tokens",
                json={
                    "task_id": tid,
                    "tool": "docs.search",
                    "approval_id": chk_ds["approval_id"],
                    "call_id": "ds_1",
                    "args": {"query": "Acme"},
                },
            )
        )
        unverified_claims = pyjwt.decode(tok_res["token"], options={"verify_signature": False})
        assert unverified_claims.get("args_digest") and unverified_claims.get("call_id") == "ds_1"
        assert (
            b.post(
                "/v1/task-tokens",
                json={
                    "task_id": tid,
                    "tool": "docs.search",
                    "approval_id": chk_ds["approval_id"],
                    "call_id": "ds_1",
                    "args": {"query": "Acme"},
                },
            ).status_code
            == 403
        )

        chk_e = ok(
            s.post(
                "/v1/tasks/check-tool-approval",
                json={"task_id": tid, "tool": "question_sets.save", "args": {}, "call_id": "qs_empty"},
            )
        )
        ok(
            s.post(
                f"/v1/approvals/{chk_e['approval_id']}/decide", json={"allow": True, "principal_id": alice}
            )
        )
        padded_body = (b" " * 2_000_100) + json.dumps(qs_args).encode("utf-8")
        assert (
            s.post(
                f"/v1/tasks/{tid}/question-sets",
                content=padded_body,
                headers={
                    "Content-Type": "application/json",
                    "X-Conclave-Approval-Id": chk_e["approval_id"],
                    "X-Conclave-Call-Id": "qs_empty",
                },
            ).status_code
            == 403
        )
        utf16_body = json.dumps(qs_args).encode("utf-16")
        assert (
            s.post(
                f"/v1/tasks/{tid}/question-sets",
                content=utf16_body,
                headers={
                    "Content-Type": "application/json",
                    "X-Conclave-Approval-Id": chk_e["approval_id"],
                    "X-Conclave-Call-Id": "qs_empty",
                },
            ).status_code
            == 403
        )

        body_md = "# Hello Promoted Artifact"
        ac_gate = {
            "render_mode": "markdown",
            "title": "Promoted Doc",
            "content_sha256": "sha256:" + hashlib.sha256(body_md.encode("utf-8")).hexdigest(),
            "size_bytes": len(body_md.encode("utf-8")),
        }
        chk_ac = ok(
            s.post(
                "/v1/tasks/check-tool-approval",
                json={"task_id": tid, "tool": "artifacts.create", "args": ac_gate, "call_id": "ac_1"},
            )
        )
        ok(
            s.post(
                f"/v1/approvals/{chk_ac['approval_id']}/decide", json={"allow": True, "principal_id": alice}
            )
        )
        created_art = ok(
            s.post(
                f"/v1/tasks/{tid}/artifacts",
                json={"render_mode": "markdown", "title": "Promoted Doc", "content": body_md},
                headers={"X-Conclave-Approval-Id": chk_ac["approval_id"], "X-Conclave-Call-Id": "ac_1"},
            ),
            201,
        )
        edits = [{"find": "Hello", "replace": "Updated"}]
        edits_json = json.dumps(edits, sort_keys=True, separators=(",", ":"))
        ar_gate = {
            "artifact_id": created_art["artifact_id"],
            "content_sha256": "sha256:" + hashlib.sha256(edits_json.encode("utf-8")).hexdigest(),
            "size_bytes": len(edits_json.encode("utf-8")),
        }
        chk_ar = ok(
            s.post(
                "/v1/tasks/check-tool-approval",
                json={"task_id": tid, "tool": "artifacts.revise", "args": ar_gate, "call_id": "ar_1"},
            )
        )
        ok(
            s.post(
                f"/v1/approvals/{chk_ar['approval_id']}/decide", json={"allow": True, "principal_id": alice}
            )
        )
        ok(
            s.post(
                f"/v1/tasks/{tid}/artifacts/{created_art['artifact_id']}/revise",
                json={"edits": edits},
                headers={"X-Conclave-Approval-Id": chk_ar["approval_id"], "X-Conclave-Call-Id": "ar_1"},
            ),
            201,
        )
        chk_dl = ok(
            s.post(
                "/v1/tasks/check-tool-approval",
                json={"task_id": tid, "tool": "diagrams.list", "args": {"query": "flow"}, "call_id": "dl_1"},
            )
        )
        ok(
            s.post(
                f"/v1/approvals/{chk_dl['approval_id']}/decide", json={"allow": True, "principal_id": alice}
            )
        )
        ok(
            s.get(
                f"/v1/tasks/{tid}/diagrams",
                params={"q": "flow"},
                headers={"X-Conclave-Approval-Id": chk_dl["approval_id"], "X-Conclave-Call-Id": "dl_1"},
            )
        )
        chk_al = ok(
            s.post(
                "/v1/tasks/check-tool-approval",
                json={"task_id": tid, "tool": "artifacts.list", "args": {}, "call_id": "al_1"},
            )
        )
        ok(
            s.post(
                f"/v1/approvals/{chk_al['approval_id']}/decide", json={"allow": True, "principal_id": alice}
            )
        )
        ok(
            s.get(
                f"/v1/tasks/{tid}/artifacts",
                params={"limit": "50"},
                headers={"X-Conclave-Approval-Id": chk_al["approval_id"], "X-Conclave-Call-Id": "al_1"},
            )
        )
        mc_raw = {
            "name": "Promoted Watch",
            "subjects": ["Acme"],
            "figures": [{"name": "Headroom"}],
            "conditions": [{"type": "below", "limit": "10%"}],
        }
        chk_mc = ok(
            s.post(
                "/v1/tasks/check-tool-approval",
                json={"task_id": tid, "tool": "monitors.create", "args": mc_raw, "call_id": "mc_1"},
            )
        )
        ok(
            s.post(
                f"/v1/approvals/{chk_mc['approval_id']}/decide", json={"allow": True, "principal_id": alice}
            )
        )
        ok(
            s.post(
                f"/v1/tasks/{tid}/monitors",
                json={
                    **mc_raw,
                    "schedule": {"every": "weekday"},
                    "on_changes": ["files", "documents", "data"],
                    "call_id": "mc_1",
                },
                headers={"X-Conclave-Approval-Id": chk_mc["approval_id"], "X-Conclave-Call-Id": "mc_1"},
            ),
            201,
        )
    finally:
        ok(
            s.post(
                "/v1/tool-approvals/batch",
                json={
                    "actor": admin,
                    "changes": [
                        {"tool": t, "mode": "default"}
                        for t in (
                            "digest.publish",
                            "digest.feedback",
                            "events.emit",
                            "artifacts.read",
                            "artifacts.create",
                            "artifacts.revise",
                            "diagrams.list",
                            "artifacts.list",
                            "monitors.create",
                            "question_sets.save",
                            "docs.search",
                        )
                    ],
                },
            )
        )

    ok(s.post("/v1/features/digest/kill", json={"actor": admin, "reason": "test kill"}))
    ok(s.post("/v1/features/workflows/kill", json={"actor": admin, "reason": "test kill"}))
    try:
        assert (
            s.post(
                f"/v1/tasks/{tid}/digest",
                json={"title": "Test Digest", "summary": "Summary", "relevance_score": 50},
            ).status_code
            == 403
        )
        assert s.get(f"/v1/tasks/{tid}/digest/feedback").status_code == 403
        assert (
            s.post("/v1/bus-events/emit", json={"task_id": tid, "event_type": "deal.updated"}).status_code
            == 403
        )
    finally:
        ok(s.post("/v1/features/digest/kill", json={"actor": admin, "killed": False, "reason": "restore"}))
        ok(s.post("/v1/features/workflows/kill", json={"actor": admin, "killed": False, "reason": "restore"}))

    wf_id = f.uid("wfsec")
    f.sql(
        """insert into workflow_agent (workflow_id, slug, name, description, scope, space_id, owner_principal_id, instructions, label_ids, created_by)
           values (%s, %s, 'Secret Deal Workflow', 'Classified', 'space', %s, %s, 'Run', %s, %s)""",
        wf_id,
        wf_id,
        shared,
        alice,
        [sec_lid],
        alice,
    )
    wfs_shared = ok(s.get(f"/v1/tasks/{stid}/workflows"))
    assert all(w["workflow_id"] != wf_id for w in wfs_shared["workflows"])

    tid_clean = f.task(alice_ps, alice, role=role)["task_id"]
    inl_art = ok(
        s.post(
            f"/v1/tasks/{tid_clean}/artifacts",
            json={
                "render_mode": "markdown",
                "title": "Clean Board Memo",
                "content": "# Clean Board Memo\nEverything looks healthy.",
            },
        ),
        201,
    )
    chk_inl = ok(
        s.post(
            "/v1/tasks/check-tool-approval",
            json={
                "task_id": tid_clean,
                "tool": "actions.email_send",
                "args": {
                    "to": [bob],
                    "subject": "Memo",
                    "body": "See attached",
                    "attachments": [inl_art["artifact_id"]],
                },
            },
        )
    )
    assert chk_inl["status"] == "approval_required", chk_inl
    apr_inl = ok(s.get(f"/v1/approvals/{chk_inl['approval_id']}"))
    assert apr_inl["summary"]["attachments"][0]["sha256"]

    p_split = tmp_path / "split.docx"
    with zipfile.ZipFile(p_split, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(
            "word/document.xml",
            "<w:document><w:p><w:r><w:t>AKIAIOSFODN</w:t></w:r><w:r><w:t>N7EXAMPLE</w:t></w:r></w:p></w:document>",
        )
    p_u16 = tmp_path / "utf16.txt"
    p_u16.write_bytes("Secret AWS key AKIAIOSFODNN7EXAMPLE here".encode("utf-16"))
    inner_buf = io.BytesIO()
    with zipfile.ZipFile(inner_buf, "w", compression=zipfile.ZIP_DEFLATED) as izf:
        izf.writestr("xl/sharedStrings.xml", "<sst><si><t>AKIAIOSFODNN7EXAMPLE</t></si></sst>")
    p_emb = tmp_path / "embedded.docx"
    with zipfile.ZipFile(p_emb, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("word/document.xml", "<w:document><w:p>Clean cover</w:p></w:document>")
        zf.writestr("word/embeddings/Microsoft_Excel_Worksheet1.xlsx", inner_buf.getvalue())
    p_big = tmp_path / "big11mb.txt"
    p_big.write_bytes((b"a" * (10_500_000)) + b"\nAKIAIOSFODNN7EXAMPLE\n")

    for tag, fpath, kind in (
        ("split", p_split, "docx"),
        ("u16", p_u16, "text"),
        ("emb", p_emb, "docx"),
        ("big", p_big, "text"),
    ):
        a_dlp = ok(
            s.post(
                "/v1/artifacts",
                json={
                    "space_id": alice_ps,
                    "epoch": 1,
                    "task_id": tid,
                    "label_ids": [],
                    "uri": f"file://{fpath}",
                    "title": fpath.name,
                    "name": fpath.name,
                    "kind": kind,
                    "render_mode": "file",
                    "size_bytes": fpath.stat().st_size,
                },
            )
        )
        chk_dlp = ok(
            s.post(
                "/v1/tasks/check-tool-approval",
                json={
                    "task_id": tid,
                    "tool": "actions.email_send",
                    "args": {
                        "to": [bob],
                        "subject": f"DLP {tag}",
                        "body": "Clean",
                        "attachments": [a_dlp["artifact_id"]],
                    },
                },
            )
        )
        assert chk_dlp["status"] == "declined", f"DLP bypass not caught for {tag}: {chk_dlp}"

    idem = f"task_p3:{f.uid('call')}"
    u1 = ok(
        s.post(
            f"/v1/spaces/{alice_ps}/uploads",
            json={
                "uploaded_by": alice,
                "uri": f"file:///tmp/{f.uid('id1')}.txt",
                "name": "labelled_import.txt",
                "kind": "text",
                "size_bytes": 10,
                "post_message": False,
                "label_groups": [grp_sec],
                "idempotency_key": idem,
                "chunks": [{"page": 1, "text": "hello world"}],
                "meta": {"raw_sha256": f.uid("isha1")},
            },
        ),
        201,
    )
    u2 = ok(
        s.post(
            f"/v1/spaces/{alice_ps}/uploads",
            json={
                "uploaded_by": alice,
                "uri": f"file:///tmp/{f.uid('id2')}.txt",
                "name": "labelled_import.txt",
                "kind": "text",
                "size_bytes": 10,
                "post_message": False,
                "label_groups": [grp_sec],
                "idempotency_key": idem,
                "chunks": [{"page": 1, "text": "hello world"}],
                "meta": {"raw_sha256": f.uid("isha2")},
            },
        ),
        201,
    )
    assert u2["artifact_id"] == u1["artifact_id"] and u2.get("already_here") is True

    for cid_tag, target_sp in (("wc_real", secret_priv), ("wc_fake", "sp_does_not_exist_999")):
        wc_args = {
            "kind": "wall_crossing",
            "principal_id": bob,
            "space_id": target_sp,
            "purpose": "Conflict review",
            "duration_hours": 12,
        }
        chk_w = ok(
            s.post(
                "/v1/tasks/check-tool-approval",
                json={
                    "task_id": ctid,
                    "tool": "compliance.propose_request",
                    "args": wc_args,
                    "call_id": cid_tag,
                },
            )
        )
        ok(s.post(f"/v1/approvals/{chk_w['approval_id']}/decide", json={"allow": True, "principal_id": comp}))
        res_w = ok(
            s.post(
                f"/v1/tasks/{ctid}/compliance/propose-request",
                json={**wc_args, "call_id": cid_tag},
            )
        )
        assert res_w["kind"] == "wall_crossing" and res_w["status"] == "pending"
