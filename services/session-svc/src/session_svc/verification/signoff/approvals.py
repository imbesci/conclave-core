from __future__ import annotations

from conclave_labels import label_set_readable

from session_svc.verification.signoff.schemas import Kind


def approvals_of(
    conn,
    kind: Kind,
    subject_id: str,
    sha: str,
    viewer: str,
    mine: set[int],
    *,
    space: dict | None = None,
) -> list[dict]:
    rows = conn.execute(
        """select d.desk_approval_id, d.approved_by, p.display_name as approved_by_name, d.note, d.created_at,
                  d.label_ids, d.epoch, d.space_id
           from desk_approval d join principal p on p.principal_id = d.approved_by
           where d.subject_kind = %s and d.subject_id = %s and d.withdrawn_at is null and d.content_sha256 = %s
           order by d.created_at limit 50""",
        (kind, subject_id, sha),
    ).fetchall()
    min_ep = 0
    sp = space
    if sp is None and rows:
        sp = conn.execute(
            "select space_id, kind from space where space_id = %s", (rows[0]["space_id"],)
        ).fetchone()
    if sp and sp["kind"] == "private":
        mem = conn.execute(
            "select joined_epoch from space_member where space_id = %s and principal_id = %s",
            (sp["space_id"], viewer),
        ).fetchone()
        if not mem:
            return []
        min_ep = int(mem["joined_epoch"])
    return [
        {
            **{k: v for k, v in r.items() if k not in ("label_ids", "epoch", "space_id")},
            "mine": r["approved_by"] == viewer,
        }
        for r in rows
        if label_set_readable(r["label_ids"], mine) and int(r["epoch"]) >= min_ep
    ]
