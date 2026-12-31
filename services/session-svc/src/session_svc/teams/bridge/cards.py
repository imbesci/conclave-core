from __future__ import annotations

from typing import Any

from session_svc.approvals.approval_cards import step_by
from session_svc.notifications.preferences import public_url


def _step_lines(approval: dict, names: dict[str, str]) -> list[str]:
    """Each approval step in plain words: who it needs, or who decided it."""
    stages = approval.get("stages") or [{"role": "requester", "status": approval.get("status", "pending")}]
    out: list[str] = []
    for i, st in enumerate(stages):
        who, status = step_by(st), st.get("status", "pending")
        if status == "pending":
            text = f"needs {who}" if approval.get("status") == "pending" else "not needed"
        else:
            by = st.get("decided_by")
            text = f"{status} by {names.get(by, by)}" if by else status
        out.append(f"{i + 1}. {text}" if len(stages) > 1 else text[:1].upper() + text[1:])
    return out


def approval_outcome(conn, approval: dict) -> str:
    """One line on where an approval stands, for a chat reply."""
    stages, status = approval.get("stages") or [], approval.get("status")
    last = next((s["decided_by"] for s in reversed(stages) if s.get("decided_by")), None)
    if not stages and status in ("approved", "declined"):
        last = approval.get("approver")
    row = (
        conn.execute("select display_name from principal where principal_id = %s", (last,)).fetchone()
        if last
        else None
    )
    by = f" by {row['display_name']}" if row else ""
    if status == "pending":
        i = int(approval.get("current_stage") or 0)
        nxt = step_by(stages[i]) if i < len(stages) else "an approver"
        return (f"Step {i} approved{by}. " if i else "") + f"Waiting for {nxt}."
    return {
        "approved": f"Approved{by}.",
        "declined": f"Declined{by}.",
        "expired": "This request ran out of time.",
    }.get(str(status), "This request is no longer needed.")


def approval_names(conn, approval: dict) -> dict[str, str]:
    ids = [
        approval["approver"],
        *[s["decided_by"] for s in approval.get("stages") or [] if s.get("decided_by")],
    ]
    rows = conn.execute(
        "select principal_id, display_name from principal where principal_id = any(%s)", (ids,)
    ).fetchall()
    return {r["principal_id"]: r["display_name"] for r in rows}


def reply_binding(conn, provider: str, external_channel_id: str, space_id: str) -> bool:
    """Whether this chat channel is connected to that room right now."""
    return bool(
        conn.execute(
            """select 1 from channel_binding where provider = %s and external_channel_id = %s and space_id = %s
                 and enabled and deleted_at is null""",
            (provider, external_channel_id, space_id),
        ).fetchone()
    )


def _sanitize_approval_for_bridge(approval: dict) -> dict[str, Any]:
    """Return ONLY non-sensitive approval metadata (NEVER summary/body/args — preserves C1/H1 invariant)."""
    return {
        "approval_id": approval.get("approval_id"),
        "status": approval.get("status"),
        "current_stage": approval.get("current_stage", 0),
        "stages": approval.get("stages") or [],
    }


def _teams_card(body: list[dict[str, Any]], actions: list[dict[str, Any]]) -> dict[str, Any]:
    return {
        "type": "AdaptiveCard",
        "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
        "version": "1.5",
        "body": body,
        **({"actions": actions} if actions else {}),
    }


def build_approval_card(
    binding: dict,
    space: dict,
    approval: dict,
    *,
    names: dict[str, str] | None = None,
    link: str = "",
    buttons: bool = True,
) -> dict[str, Any]:
    """A Teams Adaptive Card for an approval. It never carries the draft itself."""
    names = names or {}
    summary = approval.get("summary") if isinstance(approval.get("summary"), dict) else {}
    title = str(summary.get("action") or "Approval needed")
    status = approval.get("status", "pending")
    asker = str(approval.get("approver") or "")
    facts: list[tuple[str, str]] = [
        ("Room", str(space["name"])),
        ("Asked by", names.get(asker, asker)),
        (
            "Status",
            {"pending": "Waiting", "cancelled": "No longer needed"}.get(status, str(status).capitalize()),
        ),
    ]
    if space["kind"] == "private":
        summary = {"integrity": summary.get("integrity")}
    if isinstance(summary.get("to"), list) and summary["to"]:
        facts.append(("To", ", ".join(str(x) for x in summary["to"])[:300]))
    if summary.get("subject"):
        facts.append(("Subject", str(summary["subject"])[:140]))
    if summary.get("path") or summary.get("name"):
        facts.append(("File", str(summary.get("path") or summary.get("name"))[:140]))
    if summary.get("integrity") == "untrusted_data_read":
        facts.append(("Check", "Based on outside content. Read it carefully."))
    facts.append(
        (
            "Steps" if len(approval.get("stages") or []) > 1 else "Decision",
            "\n".join(_step_lines(approval, names)),
        )
    )
    note = "The full draft stays in Conclave. Read it there before you approve."

    def press(allow: bool) -> dict[str, Any]:
        return {
            "binding_id": binding["binding_id"],
            "action": "approval_decide",
            "approval_id": approval["approval_id"],
            "allow": allow,
        }

    decidable = status == "pending" and buttons
    actions: list[dict[str, Any]] = []
    if decidable:
        actions += [
            {"type": "Action.Submit", "title": "Approve", "style": "positive", "data": press(True)},
            {"type": "Action.Submit", "title": "Decline", "style": "destructive", "data": press(False)},
        ]
    if link:
        actions.append({"type": "Action.OpenUrl", "title": "Open in Conclave", "url": link})
    return _teams_card(
        [
            {"type": "TextBlock", "text": title, "weight": "Bolder", "size": "Medium", "wrap": True},
            {"type": "FactSet", "facts": [{"title": k, "value": v} for k, v in facts]},
            *(
                [{"type": "TextBlock", "text": note, "isSubtle": True, "size": "Small", "wrap": True}]
                if status == "pending"
                else []
            ),
        ],
        actions,
    )


def build_agent_answer_card(
    space: dict,
    *,
    message_id: str,
    text: str,
    sources: list[dict],
    diff: dict | None = None,
    omit_text: bool = False,
) -> dict[str, Any]:
    """A Teams Adaptive Card for an answer that passed the flow check.

    A private room's members never agreed to who else reads the channel, so its card says only that there is an answer.
    Division rooms also send a text-free card to webhooks until CONCLAVE_BRIDGE_WEBHOOK_HOSTS pins the firm's hosts.
    """
    hide_text = space["kind"] == "private" or omit_text
    if hide_text:
        text, sources, diff = "Open it in Conclave to read it.", [], None
    full = (text or "").strip()
    preview = full[:1200] + ("…" if len(full) > 1200 else "")
    changes = ", ".join((diff or {}).get("reasons") or [])
    header = f"{space['name']}: something changed" if changes else f"New answer in {space['name']}"
    n = len({(s.get("server"), s.get("object_ref")) for s in sources})
    footer = (
        f"Based on {n} source{'' if n == 1 else 's'}. Open it in Conclave to check them."
        if n
        else "No sources were used."
    )
    if space["kind"] == "private":
        footer = "Answers in private rooms stay in Conclave."
    elif omit_text:
        footer = "Set allowed webhook hosts to include answer text in channel posts."
    link = public_url(f"/spaces/{space['space_id']}/messages/{message_id}")
    body: list[dict[str, Any]] = [
        {"type": "TextBlock", "text": header, "weight": "Bolder", "size": "Medium", "wrap": True}
    ]
    if changes:
        body.append({"type": "TextBlock", "text": f"Changes: {changes}", "color": "Attention", "wrap": True})
    body += [
        {"type": "TextBlock", "text": preview, "wrap": True},
        {"type": "TextBlock", "text": footer, "isSubtle": True, "size": "Small", "wrap": True},
    ]
    return _teams_card(
        body, [{"type": "Action.OpenUrl", "title": "Open in Conclave", "url": link}] if link else []
    )
