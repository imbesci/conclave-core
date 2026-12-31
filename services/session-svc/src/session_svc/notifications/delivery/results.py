from __future__ import annotations

from datetime import UTC, datetime, timedelta

from session_svc.notifications.delivery.queueing import MAX_ATTEMPTS


def record_result(
    conn,
    delivery_id: str,
    attempt: int,
    *,
    ok: bool,
    error: str = "",
    retry_after: float | None = None,
    gone: bool = False,
    provider_ref: str = "",
) -> str | None:
    """Close or reschedule one attempt. A late answer for an attempt somebody else took over is ignored."""
    r = conn.execute(
        """select * from notification_delivery
           where delivery_id = %s and status = 'sending' and gathered_into is null and attempts = %s
           for update""",
        (delivery_id, attempt),
    ).fetchone()
    if not r:
        return None
    if ok:
        status, at = "sent", None
    elif gone or attempt >= MAX_ATTEMPTS:
        status, at = "failed", None
    else:
        status = "queued"
        at = datetime.now(UTC) + timedelta(seconds=min(3600, retry_after or 15 * 4 ** (attempt - 1)))
    conn.execute(
        """update notification_delivery set status = %s, error = %s, provider_ref = %s, lease_until = null,
                  next_attempt_at = coalesce(%s, next_attempt_at), sent_at = case when %s then now() end
           where delivery_id = %s""",
        (status, "" if ok else error[:200], provider_ref[:200], at, ok, delivery_id),
    )
    if ok:
        conn.execute(
            """update notification_delivery
               set status = 'skipped', error = 'sent with others', lease_until = null, sent_at = now()
               where gathered_into = %s and status = 'sending'""",
            (delivery_id,),
        )
    elif gone:
        conn.execute(
            """update notification_delivery
               set status = 'failed', error = %s, gathered_into = null, lease_until = null
               where gathered_into = %s and status = 'sending'""",
            (error[:200], delivery_id),
        )
    else:
        conn.execute(
            """update notification_delivery
               set gathered_into = null, lease_until = null, attempts = attempts + 1,
                   status = case when attempts + 1 >= %s then 'failed' else 'queued' end,
                   next_attempt_at = coalesce(%s, next_attempt_at),
                   error = case when attempts + 1 >= %s then %s else '' end
               where gathered_into = %s and status = 'sending'""",
            (MAX_ATTEMPTS, at, MAX_ATTEMPTS, error[:200], delivery_id),
        )
    if r["channel"] == "push":
        if gone:
            conn.execute("delete from push_subscription where subscription_id = %s", (r["target"],))
        elif ok:
            conn.execute(
                "update push_subscription set last_ok_at = now() where subscription_id = %s", (r["target"],)
            )
    return status
