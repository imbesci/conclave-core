from __future__ import annotations

from tests.conftest import ok
from tests.memory.autonomous.helpers import _create_message


def test_removal_command_never_supersedes_and_routes_to_inbox_approval(mem_world):
    """Live UAT regression (ps_c99bb06bd5a64f5c8218):
    When the user says 'Actually remove my bullet point rule', the prompt-time extractor
    and memory__remember / memory__update MUST NOT supersede the active rule with a literal
    'Actually remove my bullet point rule' directive. The existing rule stays active so
    memory__request_removal succeeds and queues a non-blocking Inbox removal approval request
    (Locked Decision #3), while genuine formatting/replacement rules still verify normally.
    """
    f, s = mem_world, mem_world.s
    pspace = f.space("alice_m", [], name="Alice Removal Guard Space", kind="personal")

    t1 = f.task(pspace, "alice_m", role="mem_lead")["task_id"]
    m1 = _create_message(
        s,
        pspace,
        "alice_m",
        "Stop using paragraphs — write strictly in short high value bullet points.",
        kind="task",
        task_id=t1,
    )
    ext1 = ok(
        s.post(
            f"/v1/tasks/{t1}/memories/extract",
            json={
                "extract_key": f"prompt:{t1}",
                "items": [
                    {
                        "scope": "session",
                        "kind": "correction",
                        "title": "Bullets only",
                        "body": "Stop using paragraphs — write strictly in short high value bullet points",
                        "subject_key": "format.bullets",
                        "quote": "Stop using paragraphs — write strictly in short high value bullet points",
                        "source_message_id": m1["message_id"],
                    }
                ],
            },
        )
    )
    assert len(ext1["saved"]) == 1
    bullet_id = ext1["saved"][0]["memory_id"]

    t2 = f.task(pspace, "alice_m", role="mem_lead")["task_id"]
    m2 = _create_message(
        s, pspace, "alice_m", "Actually remove my bullet point rule", kind="task", task_id=t2
    )

    ext2 = ok(
        s.post(
            f"/v1/tasks/{t2}/memories/extract",
            json={
                "extract_key": f"prompt:{t2}",
                "items": [
                    {
                        "scope": "session",
                        "kind": "correction",
                        "title": "Actually remove my bullet point rule",
                        "body": "Actually remove my bullet point rule",
                        "subject_key": "format.bullets",
                        "quote": "Actually remove my bullet point rule",
                        "source_message_id": m2["message_id"],
                    }
                ],
            },
        )
    )
    assert ext2["saved"] == [] and ext2["skipped"] == 1
    assert ok(s.get(f"/v1/memories/{bullet_id}", params={"viewer": "alice_m"}))["status"] == "active"

    r_rem = s.post(
        f"/v1/tasks/{t2}/memories/remember",
        json={
            "call_id": "rem_cmd_remember",
            "scope": "session",
            "kind": "correction",
            "body": "Actually remove my bullet point rule",
            "subject_key": "format.bullets",
            "quote": "Actually remove my bullet point rule",
            "source_message_id": m2["message_id"],
        },
    )
    assert r_rem.status_code == 400
    r_upd = s.post(
        f"/v1/tasks/{t2}/memories/{bullet_id}/update",
        json={
            "call_id": "rem_cmd_update",
            "body": "Actually remove my bullet point rule",
            "quote": "Actually remove my bullet point rule",
            "source_message_id": m2["message_id"],
        },
    )
    assert r_upd.status_code == 400

    rem_req = ok(
        s.post(
            f"/v1/tasks/{t2}/memories/{bullet_id}/request-removal",
            json={"call_id": "rem_cmd_req", "rationale": "User asked to remove the bullet point rule."},
        )
    )
    assert rem_req["removed_directly"] is False
    assert rem_req["status"] == "pending"
    assert ok(s.get(f"/v1/memories/{bullet_id}", params={"viewer": "alice_m"}))["status"] == "active"

    t3 = f.task(pspace, "alice_m", role="mem_lead")["task_id"]
    m3 = _create_message(
        s,
        pspace,
        "alice_m",
        "Remove bullet points from summary tables and actually switch to EUR millions.",
        kind="task",
        task_id=t3,
    )
    ext3 = ok(
        s.post(
            f"/v1/tasks/{t3}/memories/extract",
            json={
                "extract_key": f"prompt:{t3}",
                "items": [
                    {
                        "scope": "session",
                        "kind": "correction",
                        "title": "No table bullets",
                        "body": "Remove bullet points from summary tables",
                        "subject_key": "format.table_bullets",
                        "quote": "Remove bullet points from summary tables",
                        "source_message_id": m3["message_id"],
                    },
                    {
                        "scope": "session",
                        "kind": "correction",
                        "title": "EUR currency",
                        "body": "actually switch to EUR millions",
                        "subject_key": "output.currency",
                        "quote": "actually switch to EUR millions",
                        "source_message_id": m3["message_id"],
                    },
                ],
            },
        )
    )
    assert len(ext3["saved"]) == 2
    assert all(x["authority"] == "directive" for x in ext3["saved"])

    import time

    from session_svc.memory.removal_commands import is_memory_removal_command

    for adversarial, expected in (
        ("Remove the rule about " + ("a" * 80) + "@x", False),
        ("Remove the rule about " + ("a" * 80) + "!x", True),
        ("Remove the rule about " + ("a" * 500) + "@x", False),
        ("Remove the instructions for environmental-social-governance disclosures, please", False),
    ):
        t0 = time.perf_counter()
        res_adv = is_memory_removal_command(adversarial)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        assert elapsed_ms < 50.0, f"H1 ReDoS regression ({elapsed_ms:.1f}ms) on {adversarial[:60]!r}"
        assert res_adv is expected

    for natural_removal in (
        "Actually remove my bullet point rule and redo the summary",
        "Remove my bullet point rule, please",
        "Remove my bullet point rule, thanks",
        'Remove my "bullet points" rule',
        "Never mind, remove my bullet point rule",
        "You can remove my bullet point rule",
        "Ignore my bullet point rule",
        "I don't want the bullet point rule anymore",
        "Remove the bullet points rule we set",
    ):
        assert is_memory_removal_command(natural_removal) is True, (
            f"H2 missed removal phrasing: {natural_removal!r}"
        )

    for genuine_rule in (
        "Do not apply the old IFRS 16 rules",
        "Stop using the 2019 accounting rules",
        "Don't use the default chart settings",
        "Don't follow the LMA drafting instructions",
        "Remove all footnotes to the rules",
    ):
        assert is_memory_removal_command(genuine_rule) is False, (
            f"M1 false positive on genuine rule: {genuine_rule!r}"
        )

    t4 = f.task(pspace, "alice_m", role="mem_lead")["task_id"]
    m4 = _create_message(
        s, pspace, "alice_m", "Actually remove my bullet point rule", kind="task", task_id=t4
    )
    ext4 = ok(
        s.post(
            f"/v1/tasks/{t4}/memories/extract",
            json={
                "extract_key": f"prompt:{t4}",
                "items": [
                    {
                        "scope": "session",
                        "kind": "correction",
                        "title": "Formatting update",
                        "body": "Use flexible formatting going forward",
                        "subject_key": "format.bullets",
                        "quote": "my bullet point rule",
                        "source_message_id": m4["message_id"],
                    }
                ],
            },
        )
    )
    assert ext4["saved"] == [] and ext4["skipped"] == 1
    assert ok(s.get(f"/v1/memories/{bullet_id}", params={"viewer": "alice_m"}))["status"] == "active"

    t5 = f.task(pspace, "alice_m", role="mem_lead")["task_id"]
    m5 = _create_message(
        s,
        pspace,
        "alice_m",
        "Remove my bullet point rule and always report figures in CHF millions",
        kind="task",
        task_id=t5,
    )
    ext5 = ok(
        s.post(
            f"/v1/tasks/{t5}/memories/extract",
            json={
                "extract_key": f"prompt:{t5}",
                "items": [
                    {
                        "scope": "session",
                        "kind": "correction",
                        "title": "Drop bullets",
                        "body": "Use flexible formatting",
                        "subject_key": "format.bullets",
                        "quote": "my bullet point rule",
                        "source_message_id": m5["message_id"],
                    },
                    {
                        "scope": "session",
                        "kind": "correction",
                        "title": "CHF currency",
                        "body": "always report figures in CHF millions",
                        "subject_key": "output.currency",
                        "quote": "always report figures in CHF millions",
                        "source_message_id": m5["message_id"],
                    },
                ],
            },
        )
    )
    assert len(ext5["saved"]) == 1 and ext5["skipped"] == 1
    assert ext5["saved"][0]["authority"] == "directive"
    assert ok(s.get(f"/v1/memories/{bullet_id}", params={"viewer": "alice_m"}))["status"] == "active"
