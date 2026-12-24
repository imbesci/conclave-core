"""Tests for versioned interactive artifacts (charts, HTML/SVG/Mermaid/Markdown), surgical revisions,
anchored review comments, human save-back versions, DLP enforcement, and IFC/epoch isolation."""

from __future__ import annotations

import json

import pytest


@pytest.fixture(scope="module")
def art_world(apps):
    s, p = apps["session"], apps["policy"]
    for gid in ("art-credit", "art-falcon", "art-eq"):
        s.post("/v1/groups", json={"group_id": gid, "display_name": gid}).raise_for_status()
    for pid, name, gs in [
        ("art_nina", "Art Nina", ["art-credit", "art-falcon"]),
        ("art_leo", "Art Leo", ["art-credit"]),
        ("art_maya", "Art Maya", ["art-eq"]),
        ("art_omar", "Art Omar", ["art-credit"]),
    ]:
        s.post(
            "/v1/principals",
            json={"principal_id": pid, "display_name": name, "barrier": "public", "groups": gs},
        ).raise_for_status()
    s.post(
        "/v1/divisions",
        json={
            "division_id": "artcredit",
            "display_name": "Art Credit",
            "group_ids": ["art-credit"],
            "enabled_tools": ["store1.*", "sandbox.*", "room_files.*", "skills.load", "artifacts.*"],
        },
    ).raise_for_status()
    s.post(
        "/v1/roles", json={"principal_id": "art_omar", "role": "platform_admin", "scope_id": "*"}
    ).raise_for_status()
    s.post(
        "/v1/agent-definitions",
        json={
            "role": "art_lead",
            "version": 1,
            "tools": ["store1.*", "sandbox.*", "room_files.*", "artifacts.read", "artifacts.create", "artifacts.revise"],
        },
    ).raise_for_status()
    return s, p


def test_interactive_chart_lifecycle_taint_revision_diff_comments_and_dlp(art_world):
    s, p = art_world
    falcon_lid = p.post("/v1/labels:intern", json={"all_of": ["art-falcon"]}).json()["label_id"]
    credit_lid = p.post("/v1/labels:intern", json={"all_of": ["art-credit"]}).json()["label_id"]

    # 1. Create a private room (Nina + Leo) and a chart artifact with valid schema
    room = s.post(
        "/v1/spaces",
        json={"kind": "private", "name": "Artifact Room", "created_by": "art_nina", "members": ["art_leo"]},
    ).json()["space_id"]
    t1 = s.post(
        "/v1/tasks", json={"space_id": room, "requested_by": "art_nina", "agent_role": "art_lead"}
    ).json()["task_id"]
    s.post(
        f"/v1/tasks/{t1}/reads",
        json={"server": "store1", "items": [{"label_id": credit_lid, "object_ref": "nw-1"}]},
    ).raise_for_status()

    # Reject NaN / invalid chart JSON and credentials (DLP!)
    bad_nan = s.post(
        f"/v1/tasks/{t1}/artifacts",
        json={
            "render_mode": "chart",
            "title": "Bad NaN",
            "content": '{"type":"bar","series":[{"key":"v","label":"V"}],"data":[{"label":"Q1","v":NaN}]}',
        },
    )
    assert bad_nan.status_code == 400
    bad_dlp = s.post(
        f"/v1/tasks/{t1}/artifacts",
        json={
            "render_mode": "html",
            "title": "Leaked Key",
            "content": "<div>AKIAIOSFODNN7EXAMPLE</div>",
        },
    )
    assert bad_dlp.status_code == 403

    chart_v1 = {
        "type": "waterfall",
        "title": "Northwind Leverage Bridge",
        "xKey": "stage",
        "valueSuffix": "x",
        "series": [{"key": "val", "label": "Leverage"}],
        "data": [
            {"stage": "Opening", "val": 3.5},
            {"stage": "Add-on Debt", "val": 0.9},
            {"stage": "Closing", "val": 4.4, "isTotal": True},
        ],
    }
    cr = s.post(
        f"/v1/tasks/{t1}/artifacts",
        json={"render_mode": "chart", "title": "Northwind Leverage Bridge", "content": json.dumps(chart_v1)},
    )
    assert cr.status_code == 201, cr.text
    v1 = cr.json()
    assert v1["version"] == 1 and v1["series_id"] == v1["artifact_id"]
    assert credit_lid in v1["label_ids"]

    # 2. Surgical revision v1 -> v2 with find/replace edits!
    rev = s.post(
        f"/v1/tasks/{t1}/artifacts/{v1['artifact_id']}/revise",
        json={
            "edits": [{"find": '"val":4.4', "replace": '"val":4.8'}, {"find": '"val":0.9', "replace": '"val":1.3'}],
            "summary": "Updated add-on tranche stress",
        },
    )
    assert rev.status_code == 201, rev.text
    v2 = rev.json()
    assert v2["version"] == 2 and v2["series_id"] == v1["series_id"]
    assert v2["parent_artifact_id"] == v1["artifact_id"]
    assert credit_lid in v2["label_ids"]

    # 3. Detail view returns versions [v2, v1], inline_content, and supports artifact diffing!
    det = s.get(f"/v1/spaces/{room}/artifacts/{v2['artifact_id']}/detail", params={"viewer": "art_leo"})
    assert det.status_code == 200, det.text
    d = det.json()
    assert [x["version"] for x in d["versions"]] == [2, 1]
    assert "4.8" in d["artifact"]["inline_content"]

    diff = s.get(
        f"/v1/spaces/{room}/diff/artifacts",
        params={"left_id": v1["artifact_id"], "right_id": v2["artifact_id"], "viewer": "art_leo"},
    )
    assert diff.status_code == 200 and diff.json()["identical"] is False and diff.json()["hunks"]

    # 4. Anchored review comments inherit artifact labels and respect resolve/reopen!
    cmt = s.post(
        f"/v1/spaces/{room}/artifacts/{v2['artifact_id']}/comments",
        json={
            "author": "art_leo",
            "body": "Please double-check the +1.3x add-on tranche against Term Sheet p.4",
            "anchor": {"kind": "chart", "series": "Leverage", "point": "Add-on Debt"},
        },
    )
    assert cmt.status_code == 201, cmt.text
    cid = cmt.json()["comment_id"]
    resolved = s.patch(
        f"/v1/spaces/{room}/artifacts/{v2['artifact_id']}/comments/{cid}",
        json={"actor": "art_nina", "status": "resolved"},
    )
    assert resolved.status_code == 200 and resolved.json()["status"] == "resolved"

    # 5. Human save-back version (v3) preserves series_id and monotonic labels!
    v3_res = s.post(
        f"/v1/spaces/{room}/artifacts/{v2['artifact_id']}/versions",
        json={
            "uploaded_by": "art_leo",
            "uri": "file:///tmp/model_v3.xlsx",
            "name": "model_v3.xlsx",
            "kind": "xlsx",
            "size_bytes": 1024,
            "meta": {"raw_sha256": "sha256:v3hash"},
            "note": "Edited sensitivity assumptions in viewer",
        },
    )
    assert v3_res.status_code == 201, v3_res.text
    assert v3_res.json()["version"] == 3 and v3_res.json()["series_id"] == v1["series_id"]

    # 6. Private-room joined_epoch isolation: Maya joins at epoch 2 -> CANNOT see v1/v2/v3 or comments!
    s.post(
        f"/v1/spaces/{room}/members", json={"principal_id": "art_maya", "added_by": "art_nina"}
    ).raise_for_status()
    assert (
        s.get(f"/v1/spaces/{room}/artifacts/{v2['artifact_id']}/detail", params={"viewer": "art_maya"}).status_code
        == 404
    )

    # 7. Monotonic label preservation in personal space: revising a Falcon-tainted artifact NEVER strips Falcon label!
    t_p1 = s.post(
        "/v1/tasks", json={"space_id": "personal_art_nina", "requested_by": "art_nina", "agent_role": "art_lead"}
    ).json()["task_id"]
    s.post(
        f"/v1/tasks/{t_p1}/reads",
        json={"server": "store1", "items": [{"label_id": falcon_lid, "object_ref": "falcon-1"}]},
    ).raise_for_status()
    pf1 = s.post(
        f"/v1/tasks/{t_p1}/artifacts",
        json={"render_mode": "markdown", "title": "Falcon Brief", "content": "# Falcon\nInitial notes."},
    ).json()
    assert falcon_lid in pf1["label_ids"]
    t_p2 = s.post(
        "/v1/tasks", json={"space_id": "personal_art_nina", "requested_by": "art_nina", "agent_role": "art_lead"}
    ).json()["task_id"]
    pf2 = s.post(
        f"/v1/tasks/{t_p2}/artifacts/{pf1['artifact_id']}/revise",
        json={"edits": [{"find": "Initial notes.", "replace": "Sanitized summary."}]},
    ).json()
    assert falcon_lid in pf2["label_ids"], "revising a tainted artifact must NEVER strip parent taint labels!"
    # And art_omar (platform_admin) has ZERO access to personal_art_nina artifacts!
    assert (
        s.get(
            f"/v1/spaces/personal_art_nina/artifacts/{pf2['artifact_id']}/detail",
            params={"viewer": "art_omar"},
        ).status_code
        == 404
    )

    # 8. Platform kill-switch disabled_tools=["artifacts.*"] blocks artifacts.create!
    s.post(
        "/v1/config/platform",
        json={"actor": "art_omar", "reason": "test artifacts kill-switch", "disabled_tools": ["artifacts.*"]},
    ).raise_for_status()
    try:
        blk = s.post(
            f"/v1/tasks/{t_p2}/artifacts",
            json={"render_mode": "markdown", "title": "Blocked", "content": "Nope"},
        )
        assert blk.status_code == 403
    finally:
        s.post(
            "/v1/config/platform",
            json={"actor": "art_omar", "reason": "restore tools", "disabled_tools": []},
        ).raise_for_status()


def test_opus56_audit_regressions_core(art_world):
    """Regression suite covering Opus 5.6 audit findings H4, H5, H7, M1-M7, M12, C1/C2, and LOWs."""
    s, p = art_world
    falcon_lid = p.post("/v1/labels:intern", json={"all_of": ["art-falcon"]}).json()["label_id"]
    credit_lid = p.post("/v1/labels:intern", json={"all_of": ["art-credit"]}).json()["label_id"]

    # H5: DLP parity on metadata (title, description, summary), HTML entities, split tags, prefixed keys,
    # newlines in chart notes, and non-ASCII export_deny_regex inside chart JSON.
    t_dlp = s.post(
        "/v1/tasks", json={"space_id": "personal_art_nina", "requested_by": "art_nina", "agent_role": "art_lead"}
    ).json()["task_id"]
    for bad_payload in [
        {"render_mode": "markdown", "title": "AKIAIOSFODNN7EXAMPLE", "content": "clean body"},
        {"render_mode": "markdown", "title": "Clean", "description": "ghp_" + "a" * 30, "content": "clean"},
        {"render_mode": "html", "title": "Entity", "content": "<p>&#65;KIAIOSFODNN7EXAMPLE</p>"},
        {"render_mode": "html", "title": "SplitTag", "content": "<p>AKIA<b></b>IOSFODNN7EXAMPLE</p>"},
        {"render_mode": "markdown", "title": "Prefixed", "content": "kAKIAIOSFODNN7EXAMPLE"},
        {
            "render_mode": "chart",
            "title": "Newline Note",
            "content": json.dumps(
                {
                    "type": "bar",
                    "notes": "line1\nAKIAIOSFODNN7EXAMPLE",
                    "series": [{"key": "v", "label": "V"}],
                    "data": [{"stage": "Q1", "v": 1}],
                }
            ),
        },
    ]:
        r = s.post(f"/v1/tasks/{t_dlp}/artifacts", json=bad_payload)
        assert r.status_code == 403, f"expected DLP 403 for {bad_payload['title']}, got {r.status_code}: {r.text}"

    # Non-ASCII export_deny_regex inside chart JSON must also be caught (ensure_ascii=False)!
    s.post(
        "/v1/config/platform",
        json={"actor": "art_omar", "reason": "non-ascii deny test", "export_deny_regex": "café-secret"},
    ).raise_for_status()
    try:
        r_nonascii = s.post(
            f"/v1/tasks/{t_dlp}/artifacts",
            json={
                "render_mode": "chart",
                "title": "Non-ASCII",
                "content": json.dumps(
                    {
                        "type": "bar",
                        "title": "café-secret metrics",
                        "series": [{"key": "v", "label": "V"}],
                        "data": [{"stage": "Q1", "v": 1}],
                    }
                ),
            },
        )
        assert r_nonascii.status_code == 403
    finally:
        s.post(
            "/v1/config/platform",
            json={"actor": "art_omar", "reason": "clear deny regex", "export_deny_regex": ""},
        ).raise_for_status()

    # M4: Deeply nested JSON, 400-digit integer, and NUL byte all return 400 (NEVER 500)!
    deep_json = "[" * 2000 + "1" + "]" * 2000
    assert (
        s.post(
            f"/v1/tasks/{t_dlp}/artifacts",
            json={"render_mode": "chart", "title": "Deep", "content": deep_json},
        ).status_code
        == 400
    )
    huge_int_chart = '{"type":"bar","series":[{"key":"v","label":"V"}],"data":[{"stage":"Q1","v":' + ("9" * 400) + "}]}"
    assert (
        s.post(
            f"/v1/tasks/{t_dlp}/artifacts",
            json={"render_mode": "chart", "title": "HugeInt", "content": huge_int_chart},
        ).status_code
        == 400
    )
    assert (
        s.post(
            f"/v1/tasks/{t_dlp}/artifacts",
            json={"render_mode": "markdown", "title": "Nul\x00Title", "content": "hello"},
        ).status_code
        == 400
    )

    # M7 & M6: Omitting xKey infers label column cleanly; series_id + summary on create bumps version!
    inferred = s.post(
        f"/v1/tasks/{t_dlp}/artifacts",
        json={
            "render_mode": "chart",
            "title": "Inferred XKey",
            "summary": "Initial draft",
            "content": json.dumps(
                {
                    "type": "bar",
                    "series": [{"key": "rev", "label": "Revenue"}],
                    "data": [{"quarter": "Q1", "rev": 10}, {"quarter": "Q2", "rev": 12}],
                }
            ),
        },
    )
    assert inferred.status_code == 201, inferred.text
    inf_id = inferred.json()["artifact_id"]
    det_inf = s.get(f"/v1/spaces/personal_art_nina/artifacts/{inf_id}/detail", params={"viewer": "art_nina"}).json()
    spec_inf = json.loads(det_inf["artifact"]["inline_content"])
    assert spec_inf["xKey"] == "quarter" and spec_inf["data"][0]["quarter"] == "Q1"

    v2_by_series = s.post(
        f"/v1/tasks/{t_dlp}/artifacts",
        json={
            "render_mode": "chart",
            "title": "Inferred XKey v2",
            "series_id": inf_id,
            "summary": "Bumped via series_id",
            "content": det_inf["artifact"]["inline_content"],
        },
    )
    assert v2_by_series.status_code == 201 and v2_by_series.json()["version"] == 2

    # M3: Failed surgical revise commits read_log taint BEFORE returning 400 (zero untainted content probing!).
    t_fal = s.post(
        "/v1/tasks", json={"space_id": "personal_art_nina", "requested_by": "art_nina", "agent_role": "art_lead"}
    ).json()["task_id"]
    s.post(
        f"/v1/tasks/{t_fal}/reads",
        json={"server": "store1", "items": [{"label_id": falcon_lid, "object_ref": "fal-m3"}]},
    ).raise_for_status()
    fal_art = s.post(
        f"/v1/tasks/{t_fal}/artifacts",
        json={"render_mode": "markdown", "title": "Falcon Secret", "content": "Secret Deal X"},
    ).json()["artifact_id"]

    t_probe = s.post(
        "/v1/tasks", json={"space_id": "personal_art_nina", "requested_by": "art_nina", "agent_role": "art_lead"}
    ).json()["task_id"]
    miss = s.post(
        f"/v1/tasks/{t_probe}/artifacts/{fal_art}/revise",
        json={"edits": [{"find": "DOES_NOT_EXIST", "replace": "NOPE"}]},
    )
    assert miss.status_code == 400
    probe_labels = s.get(f"/v1/tasks/{t_probe}/label-set").json()["label_ids"]
    assert falcon_lid in probe_labels, "M3 regression: failed revise rolled back parent taint!"

    # M5: Citation inspection accepts server='artifacts' cleanly!
    m_rev = s.post(f"/v1/tasks/{t_probe}/deliver", json={"body": {"text": "Checked artifact"}}).json()
    cite = s.get(
        "/v1/citations",
        params={"server": "artifacts", "object_ref": fal_art, "message_id": m_rev["message_id"], "viewer": "art_nina"},
    )
    assert cite.status_code == 200, cite.text

    # H4 & C2: Private room pre-join comment & parent_artifact_id MUST NOT leak via newer v2!
    pr = s.post(
        "/v1/spaces",
        json={"kind": "private", "name": "H4 PreJoin Room", "created_by": "art_nina", "members": ["art_leo"]},
    ).json()["space_id"]
    t_e1 = s.post("/v1/tasks", json={"space_id": pr, "requested_by": "art_nina", "agent_role": "art_lead"}).json()[
        "task_id"
    ]
    a_v1 = s.post(
        f"/v1/tasks/{t_e1}/artifacts",
        json={"render_mode": "markdown", "title": "Epoch1 Note", "content": "Epoch 1 body"},
    ).json()["artifact_id"]
    # Add comment on v1 at epoch 1
    s.post(
        f"/v1/spaces/{pr}/artifacts/{a_v1}/comments",
        json={"author": "art_nina", "body": "PREJOIN-SECRET-COMMENT"},
    ).raise_for_status()
    # Maya joins -> advances to epoch 2!
    s.post(f"/v1/spaces/{pr}/members", json={"principal_id": "art_maya", "added_by": "art_nina"}).raise_for_status()
    # C2: revise-check on pre-join v1 MUST fail with 403!
    assert (
        s.post(
            f"/v1/spaces/{pr}/artifacts/{a_v1}/revise-check",
            json={"viewer": "art_nina", "include_open_comments": True},
        ).status_code
        == 403
    )
    # Create v2 via human save-back on pre-join v1 -> keeps v1's epoch (1) so existing members (Nina/Leo) keep working
    # without exposing v2 to late joiner Maya!
    a_v2 = s.post(
        f"/v1/spaces/{pr}/artifacts/{a_v1}/versions",
        json={
            "uploaded_by": "art_nina",
            "uri": "file:///tmp/e2.csv",
            "name": "data_e2.csv",
            "kind": "csv",
            "size_bytes": 42,
            "note": "Epoch 2 CSV",
        },
    ).json()
    assert a_v2["render_mode"] == "csv"  # M12!
    assert a_v2["epoch"] == 1
    assert s.get(f"/v1/spaces/{pr}/artifacts/{a_v2['artifact_id']}/detail", params={"viewer": "art_maya"}).status_code == 404
    assert s.get(f"/v1/spaces/{pr}/artifacts/{a_v2['artifact_id']}/detail", params={"viewer": "art_leo"}).status_code == 200
    # H4 defense-in-depth: even if a legacy epoch-2 artifact references a pre-join epoch-1 parent/series,
    # Maya MUST NOT see v1's comment or parent_artifact_id!
    from session_svc.app import db as _db

    legacy_e2_id = f"art_legacy_e2_{a_v1[-8:]}"
    with _db.tx() as conn:
        conn.execute(
            """insert into artifact
                 (artifact_id, space_id, epoch, label_ids, uri, kind, name, size_bytes,
                  series_id, version, parent_artifact_id, title, mime_type, content_sha256, render_mode, meta)
               values (%s, %s, 2, '{}', 'file:///tmp/legacy_e2.csv', 'csv', 'legacy_e2.csv', 42,
                       %s, 3, %s, 'legacy_e2.csv', 'text/csv', '', 'csv', '{}'::jsonb)""",
            (legacy_e2_id, pr, a_v1, a_v1),
        )
    det_maya = s.get(f"/v1/spaces/{pr}/artifacts/{legacy_e2_id}/detail", params={"viewer": "art_maya"})
    assert det_maya.status_code == 200, det_maya.text
    dm = det_maya.json()
    assert dm["artifact"]["parent_artifact_id"] is None, "H4: parent_artifact_id leaked pre-join v1!"
    assert all("PREJOIN-SECRET-COMMENT" not in c["body"] for c in dm["comments"]), "H4: pre-join comment leaked!"

    # C1: source_artifact_ids on POST /v1/tasks atomically taints read_log with Falcon label!
    t_src = s.post(
        "/v1/tasks",
        json={
            "space_id": "personal_art_nina",
            "requested_by": "art_nina",
            "agent_role": "art_lead",
            "source_artifact_ids": [fal_art],
        },
    ).json()["task_id"]
    assert falcon_lid in s.get(f"/v1/tasks/{t_src}/label-set").json()["label_ids"]

    # LOW: /v1/artifacts rejects foreign parent_artifact_id and forged series_id with 404 (not 500)!
    assert (
        s.post(
            "/v1/artifacts",
            json={
                "space_id": pr,
                "epoch": 2,
                "label_ids": [credit_lid],
                "uri": "file:///tmp/x.pdf",
                "kind": "pdf",
                "name": "x.pdf",
                "parent_artifact_id": fal_art,
            },
        ).status_code
        == 404
    )
    assert (
        s.post(
            "/v1/artifacts",
            json={
                "space_id": pr,
                "epoch": 2,
                "label_ids": [credit_lid],
                "uri": "file:///tmp/x.pdf",
                "kind": "pdf",
                "name": "x.pdf",
                "series_id": "art_forged_nonexistent",
            },
        ).status_code
        == 404
    )

    # HIGH 5: GET /v1/tasks/{task_id}/artifacts/{artifact_id} returns inline_content AND stamps read_log taint!
    t_rd = s.post(
        "/v1/tasks", json={"space_id": "personal_art_nina", "requested_by": "art_nina", "agent_role": "art_lead"}
    ).json()["task_id"]
    rd_art = s.get(f"/v1/tasks/{t_rd}/artifacts/{fal_art}")
    assert rd_art.status_code == 200 and "Secret Deal X" in rd_art.json()["inline_content"]
    assert falcon_lid in s.get(f"/v1/tasks/{t_rd}/label-set").json()["label_ids"]

    # HIGH 6: room_files/read on a Falcon-labeled inline artifact (0 chunks!) STILL stamps Falcon taint!
    t_rf = s.post(
        "/v1/tasks", json={"space_id": "personal_art_nina", "requested_by": "art_nina", "agent_role": "art_lead"}
    ).json()["task_id"]
    rf_res = s.post(f"/v1/tasks/{t_rf}/room-files/read", json={"artifact_id": fal_art})
    assert rf_res.status_code == 200
    assert falcon_lid in s.get(f"/v1/tasks/{t_rf}/label-set").json()["label_ids"], "HIGH 6: room_files.read laundered label!"

    # M13: Lone surrogates and NUL bytes in series_id/parent_artifact_id/anchors/version meta return 400 (never 500)!
    assert (
        s.post(
            f"/v1/tasks/{t_dlp}/artifacts",
            content=json.dumps({"render_mode": "markdown", "title": "Surrogate \ud800", "content": "hi"}).encode("ascii"),
            headers={"content-type": "application/json"},
        ).status_code
        == 400
    )
    assert (
        s.post(
            f"/v1/tasks/{t_dlp}/artifacts",
            content=json.dumps(
                {
                    "render_mode": "chart",
                    "title": "Clean Chart",
                    "content": json.dumps(
                        {
                            "type": "bar",
                            "title": "Bad \ud800 Title",
                            "series": [{"key": "v", "label": "V"}],
                            "data": [{"stage": "Q1", "v": 1}],
                        }
                    ),
                }
            ).encode("ascii"),
            headers={"content-type": "application/json"},
        ).status_code
        == 400
    )
    assert (
        s.post(
            f"/v1/tasks/{t_dlp}/artifacts",
            json={"render_mode": "markdown", "title": "Clean", "series_id": "art_1\x00", "content": "hi"},
        ).status_code
        == 400
    )
    assert (
        s.post(
            f"/v1/spaces/personal_art_nina/artifacts/{inf_id}/comments",
            content=json.dumps({"author": "art_nina", "body": "ok", "anchor": {"k": "bad\ud800val"}}).encode("ascii"),
            headers={"content-type": "application/json"},
        ).status_code
        == 400
    )
    assert (
        s.post(
            f"/v1/spaces/personal_art_nina/artifacts/{inf_id}/versions",
            json={
                "uploaded_by": "art_nina",
                "uri": "file:///tmp/x.csv",
                "name": "x.csv",
                "kind": "csv",
                "size_bytes": 10,
                "meta": {"bad": "nul\x00byte"},
            },
        ).status_code
        == 400
    )

    # L14: list_artifacts and get_artifact hide pre-join-epoch a_v2 AND null out pre-join parent_artifact_id on legacy epoch-2 rows for Maya!
    maya_list = s.get(f"/v1/spaces/{pr}/artifacts", params={"viewer": "art_maya"}).json()
    assert all(x["artifact_id"] != a_v2["artifact_id"] for x in maya_list)
    assert s.get(f"/v1/artifacts/{a_v2['artifact_id']}", params={"viewer": "art_maya"}).status_code == 404
    v2_in_list = next(x for x in maya_list if x["artifact_id"] == legacy_e2_id)
    assert v2_in_list["parent_artifact_id"] is None
    v2_get = s.get(f"/v1/artifacts/{legacy_e2_id}", params={"viewer": "art_maya"}).json()
    assert v2_get["parent_artifact_id"] is None

    # L16: DLP catches keys split across quoted '>' attributes (`<b title=">">`), HTML comments (`<!-- > -->`),
    # prose containing '<' + apostrophes (`EBITDA < 5 isn't met ...`), AND >4096-char tags with stray quotes!
    for tricky in [
        '<b title=">"></b>AKIA<b title=">"></b>IOSFODNN7EXAMPLE',
        "AKIA<!-- > -->IOSFODNN7EXAMPLE",
        "EBITDA < 5 isn't met: AKIA<b></b>IOSFODNN7EXAMPLE",
        "AKIA<div data-x=\"'\" data-pad=\"" + ("a" * 5000) + "\">IOSFODNN7EXAMPLE",
    ]:
        assert (
            s.post(
                f"/v1/tasks/{t_dlp}/artifacts",
                json={"render_mode": "html", "title": "Tricky Split", "content": tricky},
            ).status_code
            == 403
        )

    # L17: Whitespace-only, zero-width, Hangul/Braille filler, AND variation-selector/combining-only titles & comments -> 400!
    for blank in ("   \t  ", "\u200b\ufeff\u00ad", "\u3164\u2800", "\ufe0f", "\u034f"):
        assert (
            s.post(
                f"/v1/tasks/{t_dlp}/artifacts",
                json={"render_mode": "markdown", "title": blank, "content": "ok"},
            ).status_code
            == 400
        )
        assert (
            s.post(
                f"/v1/spaces/personal_art_nina/artifacts/{inf_id}/comments",
                json={"author": "art_nina", "body": blank},
            ).status_code
            == 400
        )

    # Pass5-M & Pass6-Fix 2: Linear O(N) DLP handles 190 KB of '<' AND 190 KB of 'eyJ' + '&amp;' + '<b>' in < 1s
    # while still blocking real JWTs with 403!
    import time

    t_lin = time.monotonic()
    r_lin = s.post(
        f"/v1/tasks/{t_dlp}/artifacts",
        json={"render_mode": "markdown", "title": "Linear Angle Brackets", "content": "<" * 190_000},
    )
    assert r_lin.status_code == 201 and (time.monotonic() - t_lin) < 1.0

    t_jwt = time.monotonic()
    r_jwt_dos = s.post(
        f"/v1/tasks/{t_dlp}/artifacts",
        json={"render_mode": "html", "title": "Linear JWT Scan", "content": ("eyJ" * 63_000) + "&amp;<b>ok</b>"},
    )
    assert r_jwt_dos.status_code == 201 and (time.monotonic() - t_jwt) < 1.0

    fake_jwt = "eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiJhbmEiLCJleHAiOjF9.sig_0123456789abcdef"
    assert (
        s.post(
            f"/v1/tasks/{t_dlp}/artifacts",
            json={"render_mode": "markdown", "title": "JWT Leak", "content": f"token={fake_jwt}"},
        ).status_code
        == 403
    )

    # Pass5-LOW: Percent-encoded %00 in query string returns 400 (never 500)!
    assert s.get("/v1/principals", params={"q": "\x00"}).status_code == 400

    # B3 / MEDIUM-4: Deeply nested (260-level) or non-scalar comment anchors, NaN/Infinity, and NUL in path/body return 400!
    nested_anchor = '{"a":' * 260 + '1' + '}' * 260
    assert (
        s.post(
            f"/v1/spaces/personal_art_nina/artifacts/{inf_id}/comments",
            content=('{"author":"art_nina","body":"ok","anchor":' + nested_anchor + "}").encode(),
            headers={"content-type": "application/json"},
        ).status_code
        == 400
    )
    assert (
        s.post(
            f"/v1/spaces/personal_art_nina/artifacts/{inf_id}/comments",
            json={"author": "art_nina", "body": "ok", "anchor": {"nested": {"k": "v"}}},
        ).status_code
        == 400
    )
    assert (
        s.post(
            f"/v1/spaces/personal_art_nina/artifacts/{inf_id}/comments",
            content=b'{"author":"art_nina","body":"ok","anchor":{"x":NaN}}',
            headers={"content-type": "application/json"},
        ).status_code
        == 400
    )
    assert (
        s.post(
            f"/v1/spaces/personal_art_nina/artifacts/{inf_id}/versions",
            content=b'{"uploaded_by":"art_nina","uri":"file:///tmp/x.csv","name":"x.csv","kind":"csv","size_bytes":10,"meta":{"v":NaN}}',
            headers={"content-type": "application/json"},
        ).status_code
        == 400
    )
    assert (
        s.post(
            f"/v1/spaces/{pr}/messages",
            json={"author": "art_nina", "kind": "chat", "body": {"text": "hello\x00world"}},
        ).status_code
        == 400
    )
