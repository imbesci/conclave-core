from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from session_svc.memory.quote_verification import _quote_is_explicit_permanent
from session_svc.memory.text_safety import _norm_quote, clean_memory_title
from session_svc.spaces.membership.task_context import _context_label_set


@dataclass
class Wording:
    """What a memory will say, and how far its words can be trusted."""

    title: str
    body: str
    labels: list[int]
    untrusted: bool
    authority: str
    is_verbatim: bool


def verbatim_wording(matched_verbatim: str, verified_msg, authority: str) -> Wording:
    return Wording(
        title=clean_memory_title(matched_verbatim)[:90] or "Saved memory",
        body=matched_verbatim,
        labels=list(verified_msg.get("label_ids") or []),
        untrusted=False,
        authority=authority,
        is_verbatim=True,
    )


def choose_wording(
    conn,
    task: dict[str, Any],
    *,
    scope: str,
    kind: str,
    title: str,
    body: str,
    verified_msg,
    matched_verbatim: str,
    can_grant_trusted: bool,
    paraphrase_untrusted: bool,
) -> tuple[Wording, bool]:
    """The requester's own words when core has verified them, else the agent's; and whether they asked to keep it."""
    proven = can_grant_trusted and matched_verbatim
    if proven and kind in ("correction", "preference", "procedure"):
        wording = verbatim_wording(matched_verbatim, verified_msg, "directive")
    elif proven and _norm_quote(body) == _norm_quote(matched_verbatim):
        wording = verbatim_wording(matched_verbatim, verified_msg, "data")
    else:
        wording = Wording(
            title=title or clean_memory_title(body.splitlines()[0])[:90] or "Saved memory",
            body=body,
            labels=sorted(
                set(_context_label_set(conn, task))
                | (set(verified_msg.get("label_ids") or []) if verified_msg else set())
            ),
            untrusted=paraphrase_untrusted,
            authority="data",
            is_verbatim=False,
        )
    explicit_permanent = bool(proven and _quote_is_explicit_permanent(matched_verbatim))
    if scope == "personal" and explicit_permanent and not wording.is_verbatim:
        wording = verbatim_wording(matched_verbatim, verified_msg, wording.authority)
    return wording, explicit_permanent
