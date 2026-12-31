from __future__ import annotations

from conclave_contracts import EvidenceRef
from conclave_labels import label_set_readable

from session_svc.verification.checks.settings import current_check
from session_svc.verification.signoff.eligibility import viewer_can_see_verification_sources


def reports_of(
    conn,
    message_id: str,
    mine: set[int] | None = None,
    *,
    viewer: str | None = None,
    space: dict | None = None,
    can_see_sources: bool | None = None,
) -> list[dict]:
    """Reports on an answer that ``mine`` (and ``viewer``'s calculator/epoch scopes) may read (R4-N2, R5-1, R5-6)."""
    from session_svc.access.viewer_access.calculators import check_calculators_readable

    rows = conn.execute(
        """select r.report_id, r.claim_n, r.server, r.object_ref, r.quote, r.reason, r.reported_by,
                  p.display_name as reported_by_name, r.created_at, r.label_ids, r.space_id, r.task_id, r.epoch
           from citation_report r join principal p on p.principal_id = r.reported_by
           where r.message_id = %s order by r.created_at limit 100""",
        (message_id,),
    ).fetchall()
    if mine is None:
        return [
            {k: v for k, v in r.items() if k not in ("label_ids", "space_id", "task_id", "epoch")}
            for r in rows
        ]
    chk = current_check(conn, "message", message_id)
    chk_readable = chk is None or (
        label_set_readable(chk["label_ids"], mine)
        and (viewer is None or check_calculators_readable(conn, chk["check_id"], viewer))
    )
    sp = space
    m_row = None
    if viewer is not None:
        if sp is None:
            m_row = conn.execute(
                "select space_id, task_id from message where message_id = %s", (message_id,)
            ).fetchone()
            if m_row:
                sp = conn.execute(
                    "select space_id, kind from space where space_id = %s", (m_row["space_id"],)
                ).fetchone()
        else:
            m_row = conn.execute(
                "select task_id from message where message_id = %s", (message_id,)
            ).fetchone()
    min_ep = 0
    if viewer is not None and sp and sp["kind"] == "private":
        mem = conn.execute(
            "select joined_epoch from space_member where space_id = %s and principal_id = %s",
            (sp["space_id"], viewer),
        ).fetchone()
        if not mem:
            return []
        min_ep = int(mem["joined_epoch"])
    if can_see_sources is None and viewer is not None:
        t_row = (
            conn.execute("select epoch from task where task_id = %s", (m_row["task_id"],)).fetchone()
            if m_row and m_row.get("task_id")
            else None
        )
        if sp and sp["kind"] == "private":
            if chk is not None:
                can_see_sources = viewer_can_see_verification_sources(conn, sp, chk, viewer, task=t_row)
            else:
                can_see_sources = bool(not t_row or int(t_row["epoch"]) >= min_ep)
        else:
            can_see_sources = True
    hide_sources = can_see_sources is False
    out = []
    for r in rows:
        if not label_set_readable(r["label_ids"], mine):
            continue
        if int(r["epoch"]) < min_ep:
            continue
        if r["claim_n"] is not None and not chk_readable:
            continue
        item = {k: v for k, v in r.items() if k not in ("label_ids", "space_id", "task_id", "epoch")}
        if hide_sources:
            item["quote"] = ""
            item["server"] = ""
            item["object_ref"] = ""
        out.append(item)
    return out


def _evidence_in_check(conn, check_id: str, ev: EvidenceRef) -> bool:
    rows = conn.execute(
        "select evidence, calculations from content_claim where check_id = %s", (check_id,)
    ).fetchall()
    for r in rows:
        for item in r["evidence"] or []:
            if (
                isinstance(item, dict)
                and item.get("server") == ev.server
                and item.get("object_ref") == ev.object_ref
            ):
                return True
        for calc in r["calculations"] or []:
            if isinstance(calc, dict):
                for inp in calc.get("inputs") or []:
                    iev = inp.get("evidence") if isinstance(inp, dict) else None
                    if (
                        isinstance(iev, dict)
                        and iev.get("server") == ev.server
                        and iev.get("object_ref") == ev.object_ref
                    ):
                        return True
    return False
