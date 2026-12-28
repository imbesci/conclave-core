"""Tests for versioned interactive artifacts (charts, HTML/SVG/Mermaid/Markdown), surgical revisions,
anchored review comments, human save-back versions, DLP enforcement, and IFC/epoch isolation."""

from __future__ import annotations

import json
import time
from contextlib import contextmanager

import pytest
from conftest import CoreFactory, ok


@pytest.fixture(scope="module")
def art_world(apps) -> CoreFactory:
    f = CoreFactory(apps)
    for gid in ("art-credit", "art-falcon", "art-eq"):
        f.group(gid, raw=True)
    for pid, name, gs in (
        ("art_nina", "Art Nina", ["art-credit", "art-falcon"]),
        ("art_leo", "Art Leo", ["art-credit"]),
        ("art_maya", "Art Maya", ["art-eq"]),
        ("art_omar", "Art Omar", ["art-credit"]),
    ):
        f.principal(pid, name, groups=gs, barrier="public", raw=True)
    ok(f.s.post("/v1/divisions", json={
        "division_id": "artcredit",
        "display_name": "Art Credit",
        "group_ids": ["art-credit"],
        "enabled_tools": ["store1.*", "sandbox.*", "room_files.*", "skills.load", "artifacts.*"],
    }))
    f.role("art_omar", "platform_admin")
    ok(f.s.post("/v1/agent-definitions", json={
        "role": "art_lead",
        "version": 1,
        "tools": ["store1.*", "sandbox.*", "room_files.*", "artifacts.read", "artifacts.create", "artifacts.revise"],
    }))
    return f


def _taint(s, tid: str, lid: int, ref: str) -> None:
    ok(s.post(f"/v1/tasks/{tid}/reads", json={"server": "store1", "items": [{"label_id": lid, "object_ref": ref}]}))


def _art(s, tid: str, **body):
    return s.post(f"/v1/tasks/{tid}/artifacts", json=body)


def _post_raw(s, path: str, payload: bytes | dict):
    raw = payload if isinstance(payload, bytes) else json.dumps(payload).encode("ascii")
    return s.post(path, content=raw, headers={"content-type": "application/json"})


def _detail(s, sid: str, aid: str, viewer: str):
    return s.get(f"/v1/spaces/{sid}/artifacts/{aid}/detail", params={"viewer": viewer})


def _comment(s, sid: str, aid: str, author: str = "art_nina", body: str = "ok", **kw):
    return s.post(f"/v1/spaces/{sid}/artifacts/{aid}/comments", json={"author": author, "body": body, **kw})


def _version(s, sid: str, aid: str, uploaded_by: str, name: str, kind: str, **kw):
    return s.post(
        f"/v1/spaces/{sid}/artifacts/{aid}/versions",
        json={"uploaded_by": uploaded_by, "uri": f"file:///tmp/{name}", "name": name, "kind": kind, "size_bytes": 10, **kw},
    )


def _labels(s, tid: str) -> list[int]:
    return ok(s.get(f"/v1/tasks/{tid}/label-set"))["label_ids"]


@contextmanager
def _platform_override(s, reason: str, reset: dict, **kw):
    ok(s.post("/v1/config/platform", json={"actor": "art_omar", "reason": reason, **kw}))
    try:
        yield
    finally:
        ok(s.post("/v1/config/platform", json={"actor": "art_omar", "reason": f"restore {reason}", **reset}))


def test_interactive_chart_lifecycle_taint_revision_diff_comments_and_dlp(art_world):
    f, s = art_world, art_world.s
    falcon_lid, credit_lid = f.label(["art-falcon"]), f.label(["art-credit"])

    # 1. Create a private room (Nina + Leo) and a chart artifact with valid schema
    room = f.space("art_nina", ["art_leo"], name="Artifact Room")
    t1 = f.task(room, "art_nina", role="art_lead")["task_id"]
    _taint(s, t1, credit_lid, "nw-1")

    # Reject NaN / invalid chart JSON and credentials (DLP!)
    assert _art(s, t1, render_mode="chart", title="Bad NaN", content='{"type":"bar","series":[{"key":"v","label":"V"}],"data":[{"label":"Q1","v":NaN}]}').status_code == 400
    assert _art(s, t1, render_mode="html", title="Leaked Key", content="<div>AKIAIOSFODNN7EXAMPLE</div>").status_code == 403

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
    v1 = ok(_art(s, t1, render_mode="chart", title="Northwind Leverage Bridge", content=json.dumps(chart_v1)), 201)
    assert v1["version"] == 1 and v1["series_id"] == v1["artifact_id"] and credit_lid in v1["label_ids"]

    # 2. Surgical revision v1 -> v2 with find/replace edits!
    v2 = ok(
        s.post(
            f"/v1/tasks/{t1}/artifacts/{v1['artifact_id']}/revise",
            json={
                "edits": [{"find": '"val":4.4', "replace": '"val":4.8'}, {"find": '"val":0.9', "replace": '"val":1.3'}],
                "summary": "Updated add-on tranche stress",
            },
        ),
        201,
    )
    assert v2["version"] == 2 and v2["series_id"] == v1["series_id"]
    assert v2["parent_artifact_id"] == v1["artifact_id"] and credit_lid in v2["label_ids"]

    # 3. Detail view returns versions [v2, v1], inline_content, and supports artifact diffing!
    d = ok(_detail(s, room, v2["artifact_id"], "art_leo"), 200)
    assert [x["version"] for x in d["versions"]] == [2, 1] and "4.8" in d["artifact"]["inline_content"]

    diff = ok(s.get(f"/v1/spaces/{room}/diff/artifacts", params={"left_id": v1["artifact_id"], "right_id": v2["artifact_id"], "viewer": "art_leo"}), 200)
    assert diff["identical"] is False and diff["hunks"]

    # 4. Anchored review comments inherit artifact labels and respect resolve/reopen!
    cid = ok(
        _comment(
            s, room, v2["artifact_id"], "art_leo",
            "Please double-check the +1.3x add-on tranche against Term Sheet p.4",
            anchor={"kind": "chart", "series": "Leverage", "point": "Add-on Debt"},
        ),
        201,
    )["comment_id"]
    resolved = ok(s.patch(f"/v1/spaces/{room}/artifacts/{v2['artifact_id']}/comments/{cid}", json={"actor": "art_nina", "status": "resolved"}), 200)
    assert resolved["status"] == "resolved"

    # 5. Human save-back version (v3) preserves series_id and monotonic labels!
    v3 = ok(
        _version(
            s, room, v2["artifact_id"], "art_leo", "model_v3.xlsx", "xlsx",
            size_bytes=1024, meta={"raw_sha256": "sha256:v3hash"}, note="Edited sensitivity assumptions in viewer",
        ),
        201,
    )
    assert v3["version"] == 3 and v3["series_id"] == v1["series_id"]

    # 6. Private-room joined_epoch isolation: Maya joins at epoch 2 -> CANNOT see v1/v2/v3 or comments!
    ok(s.post(f"/v1/spaces/{room}/members", json={"principal_id": "art_maya", "added_by": "art_nina"}))
    assert _detail(s, room, v2["artifact_id"], "art_maya").status_code == 404

    # 7. Monotonic label preservation in personal space: revising a Falcon-tainted artifact NEVER strips Falcon label!
    t_p1 = f.task("personal_art_nina", "art_nina", role="art_lead")["task_id"]
    _taint(s, t_p1, falcon_lid, "falcon-1")
    pf1 = ok(_art(s, t_p1, render_mode="markdown", title="Falcon Brief", content="# Falcon\nInitial notes."))
    assert falcon_lid in pf1["label_ids"]
    t_p2 = f.task("personal_art_nina", "art_nina", role="art_lead")["task_id"]
    pf2 = ok(s.post(f"/v1/tasks/{t_p2}/artifacts/{pf1['artifact_id']}/revise", json={"edits": [{"find": "Initial notes.", "replace": "Sanitized summary."}]}))
    assert falcon_lid in pf2["label_ids"], "revising a tainted artifact must NEVER strip parent taint labels!"
    # And art_omar (platform_admin) has ZERO access to personal_art_nina artifacts!
    assert _detail(s, "personal_art_nina", pf2["artifact_id"], "art_omar").status_code == 404

    # 8. Platform kill-switch disabled_tools=["artifacts.*"] blocks artifacts.create!
    with _platform_override(s, "test artifacts kill-switch", {"disabled_tools": []}, disabled_tools=["artifacts.*"]):
        assert _art(s, t_p2, render_mode="markdown", title="Blocked", content="Nope").status_code == 403


def test_an_agent_never_saves_over_a_newer_version(art_world):
    """CC-1: a revision of an older version became the newest one without what had been saved in between."""
    f, s = art_world, art_world.s
    room = f.space("art_nina", ["art_leo"], name="Newer Version Room")
    tid = f.task(room, "art_nina", role="art_lead")["task_id"]

    def revise(aid: str, task: str = tid, **body):
        return s.post(f"/v1/tasks/{task}/artifacts/{aid}/revise", json=body)

    def versions(aid: str) -> list[int]:
        return [v["version"] for v in ok(_detail(s, room, aid, "art_nina"), 200)["versions"]]

    v1 = ok(_art(s, tid, render_mode="markdown", title="Note", content="Leverage 3.5x.\n\nOutlook stable."))["artifact_id"]
    v2 = ok(s.post(f"/v1/spaces/{room}/artifacts/{v1}/edits", json={"actor": "art_leo", "content": "Leverage 3.5x.\n\nOutlook negative."}))["artifact_id"]

    # Edits, full text, and a new version by parent are all refused, and so is an edit whose text is no longer there.
    for r in (
        revise(v1, edits=[{"find": "3.5x", "replace": "4.8x"}]),
        revise(v1, edits=[{"find": "NOT THERE", "replace": "x"}]),
        revise(v1, content="Leverage 4.8x.\n\nOutlook stable."),
        _art(s, tid, render_mode="markdown", title="Note", content="Leverage 4.8x.", parent_artifact_id=v1),
    ):
        assert r.status_code == 409, r.text
        detail = r.json()["detail"]
        assert (detail["code"], detail["artifact_id"], detail["version"]) == ("newer_version", v2, 2)
        assert v2 in detail["message"] and "This run" not in detail["message"]
    assert versions(v2) == [2, 1]

    # On the newest version the same edit goes through and keeps what Leo wrote.
    ok(s.get(f"/v1/tasks/{tid}/artifacts/{v2}"), 200)
    v3 = ok(revise(v2, edits=[{"find": "3.5x", "replace": "4.8x"}]))
    text = ok(_detail(s, room, v3["artifact_id"], "art_nina"), 200)["artifact"]["inline_content"]
    assert v3["version"] == 3 and text == "Leverage 4.8x.\n\nOutlook negative."

    # A run that made the newer version itself is told so, and can go back to the older text on purpose.
    own = revise(v2, edits=[{"find": "negative", "replace": "stable"}])
    assert own.status_code == 409 and own.json()["detail"]["message"].startswith("This run already saved version 3")
    assert own.json()["detail"]["artifact_id"] == v3["artifact_id"]
    v4 = ok(revise(v3["artifact_id"], content="Leverage 3.5x.\n\nOutlook stable."))
    assert v4["version"] == 4

    # A newer version that the run may not open is not described, and the run is told what to do instead.
    with f.tx() as conn:
        conn.execute("update artifact set label_ids = %s where artifact_id = %s", ([f.label(["art-eq"])], v4["artifact_id"]))
    hidden = revise(v3["artifact_id"], content="Over it")
    assert hidden.status_code == 409 and set(hidden.json()["detail"]) == {"code", "message"}
    assert v4["artifact_id"] not in hidden.text and "artifacts__create" in hidden.text


def test_opus56_audit_regressions_core(art_world):
    """Regression suite covering Opus 5.6 audit findings H4, H5, H7, M1-M7, M12, C1/C2, and LOWs."""
    f, s = art_world, art_world.s
    falcon_lid, credit_lid = f.label(["art-falcon"]), f.label(["art-credit"])

    # H5: DLP parity on metadata (title, description, summary), HTML entities, split tags, prefixed keys,
    # newlines in chart notes, and non-ASCII export_deny_regex inside chart JSON.
    t_dlp = f.task("personal_art_nina", "art_nina", role="art_lead")["task_id"]
    for bad_payload in (
        {"render_mode": "markdown", "title": "AKIAIOSFODNN7EXAMPLE", "content": "clean body"},
        {"render_mode": "markdown", "title": "Clean", "description": "ghp_" + "a" * 30, "content": "clean"},
        {"render_mode": "html", "title": "Entity", "content": "<p>&#65;KIAIOSFODNN7EXAMPLE</p>"},
        {"render_mode": "html", "title": "SplitTag", "content": "<p>AKIA<b></b>IOSFODNN7EXAMPLE</p>"},
        {"render_mode": "markdown", "title": "Prefixed", "content": "kAKIAIOSFODNN7EXAMPLE"},
        {
            "render_mode": "chart",
            "title": "Newline Note",
            "content": json.dumps({"type": "bar", "notes": "line1\nAKIAIOSFODNN7EXAMPLE", "series": [{"key": "v", "label": "V"}], "data": [{"stage": "Q1", "v": 1}]}),
        },
    ):
        r = _art(s, t_dlp, **bad_payload)
        assert r.status_code == 403, f"expected DLP 403 for {bad_payload['title']}, got {r.status_code}: {r.text}"

    # Non-ASCII export_deny_regex inside chart JSON must also be caught (ensure_ascii=False)!
    with _platform_override(s, "non-ascii deny test", {"export_deny_regex": ""}, export_deny_regex="café-secret"):
        r_nonascii = _art(
            s, t_dlp, render_mode="chart", title="Non-ASCII",
            content=json.dumps({"type": "bar", "title": "café-secret metrics", "series": [{"key": "v", "label": "V"}], "data": [{"stage": "Q1", "v": 1}]}),
        )
        assert r_nonascii.status_code == 403

    # M4: Deeply nested JSON, 400-digit integer, and NUL byte all return 400 (NEVER 500)!
    for bad_m4 in (
        {"render_mode": "chart", "title": "Deep", "content": "[" * 2000 + "1" + "]" * 2000},
        {"render_mode": "chart", "title": "HugeInt", "content": '{"type":"bar","series":[{"key":"v","label":"V"}],"data":[{"stage":"Q1","v":' + ("9" * 400) + "}]}"},
        {"render_mode": "markdown", "title": "Nul\x00Title", "content": "hello"},
    ):
        assert _art(s, t_dlp, **bad_m4).status_code == 400

    # M7 & M6: Omitting xKey infers label column cleanly; series_id + summary on create bumps version!
    inf_id = ok(
        _art(
            s, t_dlp, render_mode="chart", title="Inferred XKey", summary="Initial draft",
            content=json.dumps({"type": "bar", "series": [{"key": "rev", "label": "Revenue"}], "data": [{"quarter": "Q1", "rev": 10}, {"quarter": "Q2", "rev": 12}]}),
        ),
        201,
    )["artifact_id"]
    det_inf = ok(_detail(s, "personal_art_nina", inf_id, "art_nina"))
    spec_inf = json.loads(det_inf["artifact"]["inline_content"])
    assert spec_inf["xKey"] == "quarter" and spec_inf["data"][0]["quarter"] == "Q1"

    v2_by_series = ok(_art(s, t_dlp, render_mode="chart", title="Inferred XKey v2", series_id=inf_id, summary="Bumped via series_id", content=det_inf["artifact"]["inline_content"]), 201)
    assert v2_by_series["version"] == 2

    # M3: Failed surgical revise commits read_log taint BEFORE returning 400 (zero untainted content probing!).
    t_fal = f.task("personal_art_nina", "art_nina", role="art_lead")["task_id"]
    _taint(s, t_fal, falcon_lid, "fal-m3")
    fal_art = ok(_art(s, t_fal, render_mode="markdown", title="Falcon Secret", content="Secret Deal X"))["artifact_id"]

    t_probe = f.task("personal_art_nina", "art_nina", role="art_lead")["task_id"]
    assert s.post(f"/v1/tasks/{t_probe}/artifacts/{fal_art}/revise", json={"edits": [{"find": "DOES_NOT_EXIST", "replace": "NOPE"}]}).status_code == 400
    assert falcon_lid in _labels(s, t_probe), "M3 regression: failed revise rolled back parent taint!"

    # M5: Citation inspection accepts server='artifacts' cleanly!
    m_rev = ok(s.post(f"/v1/tasks/{t_probe}/deliver", json={"body": {"text": "Checked artifact"}}))
    ok(s.get("/v1/citations", params={"server": "artifacts", "object_ref": fal_art, "message_id": m_rev["message_id"], "viewer": "art_nina"}), 200)

    # H4 & C2: Private room pre-join comment & parent_artifact_id MUST NOT leak via newer v2!
    pr = f.space("art_nina", ["art_leo"], name="H4 PreJoin Room")
    t_e1 = f.task(pr, "art_nina", role="art_lead")["task_id"]
    a_v1 = ok(_art(s, t_e1, render_mode="markdown", title="Epoch1 Note", content="Epoch 1 body"))["artifact_id"]
    ok(_comment(s, pr, a_v1, "art_nina", "PREJOIN-SECRET-COMMENT"))
    ok(s.post(f"/v1/spaces/{pr}/members", json={"principal_id": "art_maya", "added_by": "art_nina"}))
    # C2: revise-check on pre-join v1 MUST fail with 403!
    assert s.post(f"/v1/spaces/{pr}/artifacts/{a_v1}/revise-check", json={"viewer": "art_nina", "include_open_comments": True}).status_code == 403
    # Create v2 via human save-back on pre-join v1 -> keeps v1's epoch (1) so existing members keep working without exposing v2 to late joiner Maya!
    a_v2 = ok(_version(s, pr, a_v1, "art_nina", "data_e2.csv", "csv", uri="file:///tmp/e2.csv", size_bytes=42, note="Epoch 2 CSV"))
    assert a_v2["render_mode"] == "csv" and a_v2["epoch"] == 1  # M12!
    assert _detail(s, pr, a_v2["artifact_id"], "art_maya").status_code == 404
    assert _detail(s, pr, a_v2["artifact_id"], "art_leo").status_code == 200

    # H4 defense-in-depth: even if a legacy epoch-2 artifact references a pre-join epoch-1 parent/series,
    # Maya MUST NOT see v1's comment or parent_artifact_id!
    legacy_e2_id = f"art_legacy_e2_{a_v1[-8:]}"
    with f.tx() as conn:
        conn.execute(
            """insert into artifact
                 (artifact_id, space_id, epoch, label_ids, uri, kind, name, size_bytes,
                  series_id, version, parent_artifact_id, title, mime_type, content_sha256, render_mode, meta)
               values (%s, %s, 2, '{}', 'file:///tmp/legacy_e2.csv', 'csv', 'legacy_e2.csv', 42,
                       %s, 3, %s, 'legacy_e2.csv', 'text/csv', '', 'csv', '{}'::jsonb)""",
            (legacy_e2_id, pr, a_v1, a_v1),
        )
    dm = ok(_detail(s, pr, legacy_e2_id, "art_maya"), 200)
    assert dm["artifact"]["parent_artifact_id"] is None, "H4: parent_artifact_id leaked pre-join v1!"
    assert all("PREJOIN-SECRET-COMMENT" not in c["body"] for c in dm["comments"]), "H4: pre-join comment leaked!"

    # C1: source_artifact_ids on POST /v1/tasks atomically taints read_log with Falcon label!
    t_src = ok(s.post("/v1/tasks", json={"space_id": "personal_art_nina", "requested_by": "art_nina", "agent_role": "art_lead", "source_artifact_ids": [fal_art]}))["task_id"]
    assert falcon_lid in _labels(s, t_src)

    # LOW: /v1/artifacts rejects foreign parent_artifact_id and forged series_id with 404 (not 500)!
    base_art = {"space_id": pr, "epoch": 2, "label_ids": [credit_lid], "uri": "file:///tmp/x.pdf", "kind": "pdf", "name": "x.pdf"}
    assert s.post("/v1/artifacts", json={**base_art, "parent_artifact_id": fal_art}).status_code == 404
    assert s.post("/v1/artifacts", json={**base_art, "series_id": "art_forged_nonexistent"}).status_code == 404

    # HIGH 5: GET /v1/tasks/{task_id}/artifacts/{artifact_id} returns inline_content AND stamps read_log taint!
    t_rd = f.task("personal_art_nina", "art_nina", role="art_lead")["task_id"]
    assert "Secret Deal X" in ok(s.get(f"/v1/tasks/{t_rd}/artifacts/{fal_art}"), 200)["inline_content"]
    assert falcon_lid in _labels(s, t_rd)

    # HIGH 6: room_files/read on a Falcon-labeled inline artifact (0 chunks!) STILL stamps Falcon taint!
    t_rf = f.task("personal_art_nina", "art_nina", role="art_lead")["task_id"]
    ok(s.post(f"/v1/tasks/{t_rf}/room-files/read", json={"artifact_id": fal_art}), 200)
    assert falcon_lid in _labels(s, t_rf), "HIGH 6: room_files.read laundered label!"

    # M13: Lone surrogates and NUL bytes in series_id/parent_artifact_id/anchors/version meta return 400 (never 500)!
    art_path, cmt_path, ver_path = f"/v1/tasks/{t_dlp}/artifacts", f"/v1/spaces/personal_art_nina/artifacts/{inf_id}/comments", f"/v1/spaces/personal_art_nina/artifacts/{inf_id}/versions"
    assert _post_raw(s, art_path, {"render_mode": "markdown", "title": "Surrogate \ud800", "content": "hi"}).status_code == 400
    assert _post_raw(s, art_path, {"render_mode": "chart", "title": "Clean Chart", "content": json.dumps({"type": "bar", "title": "Bad \ud800 Title", "series": [{"key": "v", "label": "V"}], "data": [{"stage": "Q1", "v": 1}]})}).status_code == 400
    assert _art(s, t_dlp, render_mode="markdown", title="Clean", series_id="art_1\x00", content="hi").status_code == 400
    assert _post_raw(s, cmt_path, {"author": "art_nina", "body": "ok", "anchor": {"k": "bad\ud800val"}}).status_code == 400
    assert _version(s, "personal_art_nina", inf_id, "art_nina", "x.csv", "csv", meta={"bad": "nul\x00byte"}).status_code == 400

    # L14: list_artifacts and get_artifact hide pre-join-epoch a_v2 AND null out pre-join parent_artifact_id on legacy epoch-2 rows for Maya!
    maya_list = ok(s.get(f"/v1/spaces/{pr}/artifacts", params={"viewer": "art_maya"}))
    assert all(x["artifact_id"] != a_v2["artifact_id"] for x in maya_list)
    assert s.get(f"/v1/artifacts/{a_v2['artifact_id']}", params={"viewer": "art_maya"}).status_code == 404
    assert next(x for x in maya_list if x["artifact_id"] == legacy_e2_id)["parent_artifact_id"] is None
    assert ok(s.get(f"/v1/artifacts/{legacy_e2_id}", params={"viewer": "art_maya"}))["parent_artifact_id"] is None

    # L16: DLP catches keys split across quoted '>' attributes, HTML comments, prose '<' + apostrophes, AND >4096-char tags!
    for tricky in (
        '<b title=">"></b>AKIA<b title=">"></b>IOSFODNN7EXAMPLE',
        "AKIA<!-- > -->IOSFODNN7EXAMPLE",
        "EBITDA < 5 isn't met: AKIA<b></b>IOSFODNN7EXAMPLE",
        "AKIA<div data-x=\"'\" data-pad=\"" + ("a" * 5000) + "\">IOSFODNN7EXAMPLE",
    ):
        assert _art(s, t_dlp, render_mode="html", title="Tricky Split", content=tricky).status_code == 403

    # L17: Whitespace-only, zero-width, Hangul/Braille filler, AND variation-selector/combining-only titles & comments -> 400!
    for blank in ("   \t  ", "\u200b\ufeff\u00ad", "\u3164\u2800", "\ufe0f", "\u034f"):
        assert _art(s, t_dlp, render_mode="markdown", title=blank, content="ok").status_code == 400
        assert _comment(s, "personal_art_nina", inf_id, "art_nina", blank).status_code == 400

    # Pass5-M & Pass6-Fix 2: Linear O(N) DLP handles 190 KB of '<' AND 190 KB of 'eyJ' + '&amp;' + '<b>' in < 1s
    # while still blocking real JWTs with 403!
    for mode, title, content in (
        ("markdown", "Linear Angle Brackets", "<" * 190_000),
        ("html", "Linear JWT Scan", ("eyJ" * 63_000) + "&amp;<b>ok</b>"),
    ):
        t0 = time.monotonic()
        ok(_art(s, t_dlp, render_mode=mode, title=title, content=content), 201)
        assert (time.monotonic() - t0) < 1.0

    fake_jwt = "eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiJhbmEiLCJleHAiOjF9.sig_0123456789abcdef"
    assert _art(s, t_dlp, render_mode="markdown", title="JWT Leak", content=f"token={fake_jwt}").status_code == 403

    # Pass5-LOW: Percent-encoded %00 in query string returns 400 (never 500)!
    assert s.get("/v1/principals", params={"q": "\x00"}).status_code == 400

    # B3 / MEDIUM-4: Deeply nested (260-level) or non-scalar comment anchors, NaN/Infinity, and NUL in path/body return 400!
    nested_anchor = '{"a":' * 260 + "1" + "}" * 260
    assert _post_raw(s, cmt_path, ('{"author":"art_nina","body":"ok","anchor":' + nested_anchor + "}").encode()).status_code == 400
    assert _comment(s, "personal_art_nina", inf_id, anchor={"nested": {"k": "v"}}).status_code == 400
    assert _post_raw(s, cmt_path, b'{"author":"art_nina","body":"ok","anchor":{"x":NaN}}').status_code == 400
    assert _post_raw(s, ver_path, b'{"uploaded_by":"art_nina","uri":"file:///tmp/x.csv","name":"x.csv","kind":"csv","size_bytes":10,"meta":{"v":NaN}}').status_code == 400
    assert s.post(f"/v1/spaces/{pr}/messages", json={"author": "art_nina", "kind": "chat", "body": {"text": "hello\x00world"}}).status_code == 400
