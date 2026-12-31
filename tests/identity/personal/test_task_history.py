from __future__ import annotations

from tests.conftest import ok
from tests.identity.personal.helpers import _prompt


def test_task_conversation_history_taint_and_epoch_isolation(ext_world):
    """Multi-turn conversation history returns same-epoch turns chronologically, propagates IFC labels & FIDES
    untrusted taint into read_log without creating fake history source citations, and isolates pre-join epochs."""
    f, s = ext_world, ext_world.s
    agents_hdrs = {**dict(s.headers), "x-conclave-service": "agents"}

    sid = f.space("ps_ana", name="Chat history test", kind="personal")

    t1 = f.task(sid, "ps_ana", role="ps_lead")["task_id"]
    _prompt(s, sid, "ps_ana", "Hi", t1)
    assert (
        s.post(f"/v1/tasks/{t1}/deliver", json={"body": {"text": "Hey Ana! How can I help?"}}).json()[
            "label_ids"
        ]
        == []
    )

    t2 = f.task(sid, "ps_ana", role="ps_lead")["task_id"]
    _prompt(s, sid, "ps_ana", "Summarize Falcon", t2)
    turns2 = ok(s.get(f"/v1/tasks/{t2}/history", headers=agents_hdrs), 200)["turns"]
    assert [(x["role"], x["text"]) for x in turns2] == [
        ("user", "Hi"),
        ("assistant", "Hey Ana! How can I help?"),
    ]
    ls2 = s.get(f"/v1/tasks/{t2}/label-set").json()
    assert ls2["label_ids"] == [] and ls2["untrusted_data_read"] is False

    lbl = f.label(all_of=["acg-deals"])
    ok(
        s.post(
            f"/v1/tasks/{t2}/reads",
            json={
                "server": "docs",
                "items": [{"label_id": lbl, "object_ref": "doc-falcon-1", "evidence": {"kind": "passage"}}],
            },
        )
    )
    assert (
        lbl
        in s.post(
            f"/v1/tasks/{t2}/deliver", json={"body": {"text": "Falcon bid is $42/sh (doc-falcon-1)."}}
        ).json()["label_ids"]
    )

    t3 = f.task(sid, "ps_ana", role="ps_lead")["task_id"]
    _prompt(s, sid, "ps_ana", "Turn that into 2 bullets", t3)
    turns3 = ok(s.get(f"/v1/tasks/{t3}/history", headers=agents_hdrs), 200)["turns"]
    assert len(turns3) == 4 and turns3[-1]["text"] == "Falcon bid is $42/sh (doc-falcon-1)."

    ls3 = s.get(f"/v1/tasks/{t3}/label-set").json()
    assert lbl in ls3["label_ids"], (
        "Turn 3 MUST inherit acg-deals label from history to prevent label laundering!"
    )
    assert ls3["untrusted_data_read"] is True, (
        "Turn 3 MUST inherit untrusted taint from Turn 2's external read!"
    )

    d3 = s.post(f"/v1/tasks/{t3}/deliver", json={"body": {"text": "- Falcon bid: $42/sh"}}).json()
    assert lbl in d3["label_ids"]
    m3 = next(
        m
        for m in s.get(f"/v1/spaces/{sid}/messages?viewer=ps_ana").json()
        if m["message_id"] == d3["message_id"]
    )
    assert all(src["server"] != "history" for src in m3["body"].get("sources", []))

    rid = f.space("ps_ana", name="Hist Iso Room")
    f.message(rid, "ps_ana", "Pre-join private note")
    ok(s.post(f"/v1/spaces/{rid}/members", json={"principal_id": "ps_ben", "added_by": "ps_ana"}))
    f.message(rid, "ps_ben", "Post-join team note")
    t_ep2 = f.task(rid, "ps_ana", role="ps_lead")["task_id"]
    assert [
        t["text"] for t in ok(s.get(f"/v1/tasks/{t_ep2}/history", headers=agents_hdrs), 200)["turns"]
    ] == ["Post-join team note"]


def test_task_history_security_remediations(ext_world):
    """Pass 1 Opus 5.6 audit regressions:
    - HIGH-1: Compliance-released / no_reshare messages are excluded from task history.
    - HIGH-2: Division room chat inherits the division admission label through history (blocks outsider sharing).
    - MEDIUM-1: Bridged, other-person, and taskless-agent messages taint history with untrusted_data_read=True.
    - MEDIUM-2: Scheduled (`svc:`) and playbook_run tasks receive empty history (never ingest room chat).
    - LOWs: `history.read` kill-switch, failed assistant exclusion, and thread-root preservation on long threads."""
    f, s = ext_world, ext_world.s
    agents_hdrs = {**dict(s.headers), "x-conclave-service": "agents"}
    hist = lambda tid, q="": ok(s.get(f"/v1/tasks/{tid}/history{q}", headers=agents_hdrs), 200)["turns"]

    f.group("acg-hist-credit", "Hist Credit", raw=True)
    for pid, name, gs in [
        ("hist_ana", "Hist Ana", ["acg-hist-credit"]),
        ("hist_ben", "Hist Ben", ["acg-hist-credit"]),
        ("hist_out", "Hist Outsider", ["acg-equities"]),
    ]:
        f.principal(pid, name, barrier="public", groups=gs, raw=True)
    ok(
        s.post(
            "/v1/agent-definitions", json={"role": "lead", "version": 6, "tools": ["store1.*", "actions.*"]}
        )
    )
    out_room = f.space("hist_ana", ["hist_out"], name="Outsider Room")

    rel_rm = f.space("hist_ana", name="Release Hist Room")
    f.message(rel_rm, "hist_ana", "Normal room note")
    ok(
        s.post(
            f"/v1/spaces/{rel_rm}/messages",
            json={
                "author": "agent:lead",
                "kind": "agent",
                "body": {"text": "RELEASED-DO-NOT-RESHARE", "released": True, "no_reshare": True},
            },
        )
    )
    assert [x["text"] for x in hist(f.task(rel_rm, "hist_ana")["task_id"])] == ["Normal room note"]

    div_sp = f.space("hist_ana", name="Credit Hist Div", kind="division", admission=[["acg-hist-credit"]])
    f.message(div_sp, "hist_ana", "Credit desk confidential commentary")
    t_div = f.task(div_sp, "hist_ana")["task_id"]
    assert len(hist(t_div)) == 1
    ls_div = s.get(f"/v1/tasks/{t_div}/label-set").json()
    assert ls_div["label_ids"], "HIGH-2: Division chat history MUST carry division admission label!"
    d_div = s.post(
        f"/v1/tasks/{t_div}/deliver", json={"body": {"text": "Derived from credit desk commentary."}}
    ).json()
    assert d_div["label_ids"] == ls_div["label_ids"]
    assert (
        s.post(
            f"/v1/messages/{d_div['message_id']}/share",
            json={"target_space_id": out_room, "shared_by": "hist_ana"},
        ).status_code
        == 403
    )

    f.group("acg-hist-alt-b", "Hist Alt B", raw=True)
    for name, mode, note, reply, expect_turns, expect_labels in [
        (
            "Strict Multi-Alt Div",
            "strict",
            "First message in strict room",
            "Delivered cleanly in strict multi-alt division room.",
            0,
            False,
        ),
        (
            "PerPerson Multi-Alt Div",
            "per_person",
            "Per-person multi-alt note",
            "Per-person multi-alt reply",
            1,
            True,
        ),
    ]:
        sp_id = ok(
            s.post(
                "/v1/spaces",
                json={
                    "kind": "division",
                    "name": name,
                    "created_by": "hist_ana",
                    "admission": [["acg-hist-credit"], ["acg-hist-alt-b"]],
                    "label_mode": mode,
                },
            )
        )["space_id"]
        f.message(sp_id, "hist_ana", note)
        tid = f.task(sp_id, "hist_ana")["task_id"]
        assert len(hist(tid)) == expect_turns
        d_res = ok(s.post(f"/v1/tasks/{tid}/deliver", json={"body": {"text": reply}}), 200)
        if expect_labels:
            assert d_res["label_ids"]

    for case_name, msg_payload in [
        (
            "bridged",
            {"author": "hist_ana", "kind": "chat", "body": {"text": "From Teams", "via_bridge": True}},
        ),
        ("other_person", {"author": "hist_ben", "kind": "chat", "body": {"text": "Ben says hi"}}),
        (
            "taskless_agent",
            {"author": "agent:lead", "kind": "agent", "body": {"text": "Legacy agent message"}},
        ),
    ]:
        m_rm = f.space("hist_ana", ["hist_ben"], name=f"Untrusted {case_name}")
        ok(s.post(f"/v1/spaces/{m_rm}/messages", json=msg_payload))
        t_ut = f.task(m_rm, "hist_ana")["task_id"]
        assert len(hist(t_ut)) == 1
        assert s.get(f"/v1/tasks/{t_ut}/label-set").json()["untrusted_data_read"] is True, (
            f"MEDIUM-1 failed for case {case_name}"
        )

    pb_id = ok(
        s.post(
            "/v1/playbooks",
            json={
                "actor": "ps_admin",
                "space_id": div_sp,
                "slug": "hist-guard-brief",
                "name": "History Guard Brief",
                "prompt_template": "Summarize {input}",
                "role": "lead",
                "schedule_cron": "0 7 * * 1-5",
                "schedule_enabled": True,
            },
        ),
        200,
    )["playbook_id"]
    for trig_kind, trig_by in [("scheduled", None), ("manual", "hist_ana")]:
        tr = ok(
            s.post(
                f"/v1/playbooks/{pb_id}/trigger",
                headers=agents_hdrs,
                json={
                    "trigger_kind": trig_kind,
                    "triggered_by": trig_by,
                    "space_id": div_sp,
                    "input": "risk",
                },
            ),
            200,
        )
        assert hist(tr["task_id"]) == [], (
            f"MEDIUM-2: {trig_kind} playbook task must not ingest room chat history"
        )

    fail_rm = f.space("hist_ana", name="Failed Hist Room")
    t_fail = f.task(fail_rm, "hist_ana")["task_id"]
    ok(
        s.post(
            f"/v1/tasks/{t_fail}/deliver",
            json={"body": {"text": "I couldn't finish this run."}, "failed": True},
        )
    )
    assert all("couldn't finish" not in x["text"] for x in hist(f.task(fail_rm, "hist_ana")["task_id"]))

    root_msg = f.message(div_sp, "hist_ana", "THREAD-ROOT-TOPIC")["message_id"]
    for i in range(18):
        f.message(div_sp, "hist_ana", f"reply-{i}", thread_root_id=root_msg)
    t_thr = f.task(div_sp, "hist_ana", thread_root_id=root_msg)["task_id"]
    h_thr = hist(t_thr, "?limit=6")
    assert h_thr[0]["text"] == "THREAD-ROOT-TOPIC" and h_thr[-1]["text"] == "reply-17"

    prev_cfg = s.get("/v1/config/platform", params={"actor": "ps_admin"}).json()
    try:
        ok(
            s.post(
                "/v1/config/platform",
                json={
                    "actor": "ps_admin",
                    "disabled_tools": ["history.read"],
                    "reason": "Test history.read kill-switch",
                },
            )
        )
        assert hist(t_thr, "?limit=6") == []
    finally:
        ok(
            s.post(
                "/v1/config/platform",
                json={
                    "actor": "ps_admin",
                    "disabled_tools": prev_cfg.get("disabled_tools") or [],
                    "reason": "Restore platform config after history kill-switch test",
                },
            )
        )
