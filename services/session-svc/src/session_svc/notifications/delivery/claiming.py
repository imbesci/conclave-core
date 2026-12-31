from __future__ import annotations

from session_svc.config.platform_settings import latest_platform_config
from session_svc.notifications.delivery.composing import _address, _gather, _skip_reason, outside_message
from session_svc.notifications.delivery.queueing import LEASE_SECONDS, MAX_ATTEMPTS
from session_svc.notifications.preferences import firm_channels, preferences, reachable


def frozen(conn) -> bool:
    """The platform's stop switch holds everything that leaves the app, not only what agents send."""
    pc = latest_platform_config(conn)
    return bool(pc.get("actions_frozen") or "notifications" in (pc.get("disabled_servers") or []))


def claim(conn, channels: list[str], limit: int, prepare_room=None) -> list[dict]:
    """Take due rows and work out exactly what each may say now. The caller sends them after this commits."""
    conn.execute(
        """with expired_leads as (
             update notification_delivery
             set lease_until = null, error = 'interrupted',
                 status = case when kind = 'brief' or attempts >= %s then 'failed' else 'queued' end
             where status = 'sending' and gathered_into is null and lease_until < now()
             returning delivery_id
           )
           update notification_delivery
           set lease_until = null, gathered_into = null, error = 'interrupted',
               attempts = attempts + 1,
               status = case when attempts + 1 >= %s then 'failed' else 'queued' end
           where status = 'sending' and gathered_into is not null
             and (gathered_into in (select delivery_id from expired_leads) or lease_until < now())""",
        (MAX_ATTEMPTS, MAX_ATTEMPTS),
    )
    if limit <= 0 or frozen(conn):
        return []
    rows = conn.execute(
        """select * from notification_delivery
           where status = 'queued' and gathered_into is null and channel = any(%s) and next_attempt_at <= now()
           order by next_attempt_at limit %s for update skip locked""",
        (channels, limit),
    ).fetchall()
    firm = firm_channels(conn)
    out, gathered = [], set()
    for r in rows:
        if r["delivery_id"] in gathered:
            continue
        if r["kind"] == "room":
            message, why = prepare_room(conn, r) if prepare_room else (None, "no sender")
        else:
            message, why = _prepare(conn, r, firm, gathered)
        if message is None:
            conn.execute(
                "update notification_delivery set status = 'skipped', error = %s where delivery_id = %s",
                (why, r["delivery_id"]),
            )
            continue
        conn.execute(
            """update notification_delivery set status = 'sending', attempts = attempts + 1,
                      lease_until = now() + make_interval(secs => %s) where delivery_id = %s""",
            (LEASE_SECONDS, r["delivery_id"]),
        )
        out.append({**r, "attempt": r["attempts"] + 1, "message": message})
    return out


def _prepare(conn, r: dict, firm: dict, gathered: set[str]) -> tuple[dict | None, str]:
    from session_svc.features.evaluation import is_feature_enabled

    pid, ch = r["principal_id"], r["channel"]
    person = conn.execute("select * from principal where principal_id = %s", (pid,)).fetchone()
    if not person or not person["active"]:
        return None, "inactive"
    n = (
        conn.execute(
            "select * from notification where notification_id = %s", (r["notification_id"],)
        ).fetchone()
        if r["kind"] != "brief" and r.get("notification_id")
        else None
    )
    space_id = n.get("space_id") if n else None
    if not is_feature_enabled(conn, "external_notifications", pid, space_id=space_id):
        return None, "feature off"
    if ch == "teams" and not is_feature_enabled(conn, "microsoft_teams", pid, space_id=space_id):
        return None, "feature off"
    if not firm[ch]["usable"]:
        return None, "channel off"
    if not reachable(conn, pid)[ch]:
        return None, "no address"
    if r["kind"] == "brief":
        from session_svc.notifications.morning_brief.building import build_brief, outside_brief

        message = outside_brief(conn, build_brief(conn, pid), firm[ch]["allow_body"])
        return {
            **message,
            "id": r["notification_id"] or r["delivery_id"],
            "to": _address(conn, person, r),
        }, ""
    pref = preferences(conn, pid)
    why = _skip_reason(conn, n, pref, ch)
    if why is not None:
        return None, why
    can_gather = (
        n["severity"] != "alert"
        and n["kind"] != "approval.waiting"
        and not (isinstance(n.get("source"), dict) and "chat" in n["source"])
    )
    message = (_gather(conn, r, pref, gathered) if can_gather else None) or outside_message(
        conn, n, firm[ch]["allow_body"]
    )
    return {**message, "id": n["notification_id"], "to": _address(conn, person, r)}, ""
