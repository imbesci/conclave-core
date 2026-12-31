from __future__ import annotations

from session_svc.claims.model import PASSING


def claims_of(conn, check_id: str, *, with_sources: bool = True) -> list[dict]:
    """The claims with any acceptance. ``with_sources=False`` leaves out everything taken from a source, for someone
    who may decide on the content but can't read what it was checked against."""
    rows = conn.execute(
        """select c.n, c.start_at as start, c.end_at as "end", c.kind, c.text, c.context, c.verdict, c.method, c.evidence,
                  c.calculations, c.note, case when c.accepted_at is not null then c.accepted_reason end as accepted_reason,
                  c.accepted_by, p.display_name as accepted_by_name, c.accepted_at
           from content_claim c
           left join principal p on p.principal_id = c.accepted_by
           where c.check_id = %s order by c.n""",
        (check_id,),
    ).fetchall()
    for r in rows:
        r["passes"] = r["verdict"] in PASSING
        r["waiting"] = r["method"] is None
        if not with_sources:
            r["evidence"], r["calculations"] = [], []
            if r["method"] == "agent":
                r["note"] = ""
    return rows


def check_summary(check: dict | None, sha: str | None = None) -> dict:
    """The state in one word, with the score. ``stale`` means the content isn't what was checked."""
    if not check:
        return {"status": "none", "total": 0, "passed": 0, "error": None, "finished_at": None}
    stale = sha is not None and check["content_sha256"] != sha
    return {
        "status": "stale" if stale else check["status"],
        "total": check["claims_total"],
        "passed": check["claims_passed"],
        "error": check["error"],
        "finished_at": check["finished_at"],
    }
