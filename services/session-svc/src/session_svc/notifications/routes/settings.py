from __future__ import annotations

import json
from datetime import UTC, datetime, time

from conclave_db import Database
from conclave_service import EdgeOrCoreCaller, new_id
from fastapi import APIRouter, HTTPException

from session_svc.notifications import webpush
from session_svc.notifications.access import _me
from session_svc.notifications.morning_brief.building import build_brief
from session_svc.notifications.preferences import (
    CATEGORIES,
    OUTSIDE,
    firm_channels,
    next_brief,
    preferences,
    reachable,
    wants,
)
from session_svc.notifications.presentation import _zone_ok
from session_svc.notifications.schemas import PreferencesIn, PushIn


def add_settings_routes(router: APIRouter, db: Database) -> None:
    def _settings(conn, principal_id: str) -> dict:
        pref, firm, reach = (
            preferences(conn, principal_id),
            firm_channels(conn),
            reachable(conn, principal_id),
        )
        accounts = {
            r["provider"]: r["external_name"]
            for r in conn.execute(
                "select provider, external_name from chat_account where principal_id = %s and unlinked_at is null",
                (principal_id,),
            ).fetchall()
        }
        return {
            "categories": [
                {"id": c, "name": name, "channels": {ch: wants(pref, c, ch) for ch in OUTSIDE}}
                for c, name, _ in CATEGORIES
            ],
            "channels": [
                {
                    "id": ch,
                    "reachable": reach[ch],
                    "account": accounts.get(ch, ""),
                    "bot_name": (firm[ch]["chat"] or {}).get("bot_name", ""),
                }
                for ch in OUTSIDE
                if firm[ch]["usable"]
            ],
            "push_key": webpush.public_key() if firm["push"]["usable"] else None,
            "time_zone": pref["time_zone"],
            "quiet_enabled": pref["quiet_enabled"],
            "quiet_start": f"{pref['quiet_start']:%H:%M}",
            "quiet_end": f"{pref['quiet_end']:%H:%M}",
            "urgent_in_quiet": pref["urgent_in_quiet"],
            "brief_enabled": pref["brief_enabled"],
            "brief_time": f"{pref['brief_time']:%H:%M}",
            "brief_days": pref["brief_days"],
            "brief_channels": [c for c in pref["brief_channels"] if c in OUTSIDE],
            "brief_when_empty": pref["brief_when_empty"],
            "next_brief_at": pref["next_brief_at"] if pref["brief_enabled"] else None,
        }

    @router.get("/v1/notification-settings")
    def get_settings(principal_id: str, _=EdgeOrCoreCaller) -> dict:
        with db.tx() as conn:
            _me(conn, principal_id)
            return _settings(conn, principal_id)

    @router.put("/v1/notification-settings")
    def put_settings(body: PreferencesIn, _=EdgeOrCoreCaller) -> dict:
        new = body.model_dump(exclude_none=True, exclude={"principal_id", "only_if_unset"})
        with db.tx() as conn:
            _me(conn, body.principal_id)
            old = preferences(conn, body.principal_id, for_update=True)
            if "time_zone" in new:
                tz = new["time_zone"].strip()
                if body.only_if_unset and old["time_zone"]:
                    new.pop("time_zone")
                elif not _zone_ok(tz):
                    raise HTTPException(400, "unknown time zone")
                else:
                    new["time_zone"] = tz
            if "channels" in new:
                new["channels"] = {
                    c: {**(old["channels"].get(c) or {}), **chosen}
                    for c, chosen in {**old["channels"], **new["channels"]}.items()
                }
            for key in ("quiet_start", "quiet_end", "brief_time"):
                if key in new:
                    new[key] = time.fromisoformat(new[key])
            pref = {**old, **new}
            if pref["brief_enabled"] and not pref["brief_days"]:
                raise HTTPException(400, "choose at least one day for the morning brief")
            conn.execute(
                """update user_preference set notify_channels = %s, time_zone = %s, quiet_enabled = %s, quiet_start = %s,
                          quiet_end = %s, urgent_in_quiet = %s, brief_enabled = %s, brief_time = %s, brief_days = %s,
                          brief_channels = %s, brief_when_empty = %s, next_brief_at = %s
                   where principal_id = %s""",
                (
                    json.dumps(pref["channels"]),
                    pref["time_zone"],
                    pref["quiet_enabled"],
                    pref["quiet_start"],
                    pref["quiet_end"],
                    pref["urgent_in_quiet"],
                    pref["brief_enabled"],
                    pref["brief_time"],
                    pref["brief_days"],
                    pref["brief_channels"],
                    pref["brief_when_empty"],
                    next_brief(pref, datetime.now(UTC)),
                    body.principal_id,
                ),
            )
            return _settings(conn, body.principal_id)

    @router.post("/v1/push-subscriptions", status_code=201)
    def add_push(body: PushIn, _=EdgeOrCoreCaller) -> dict:
        if not webpush.endpoint_ok(body.endpoint) or not webpush.keys_ok(body.p256dh, body.auth):
            raise HTTPException(400, "this browser’s push service isn’t supported")
        with db.tx() as conn:
            _me(conn, body.principal_id)
            from session_svc.features.evaluation import is_feature_enabled

            if not is_feature_enabled(conn, "external_notifications", body.principal_id):
                raise HTTPException(
                    403, "External notification channels are disabled by feature flag policy."
                )
            if not firm_channels(conn)["push"]["usable"]:
                raise HTTPException(409, "push notifications are not available")
            row = conn.execute(
                """insert into push_subscription (subscription_id, principal_id, endpoint, p256dh, auth, device)
                   values (%s, %s, %s, %s, %s, %s)
                   on conflict (endpoint) do update set principal_id = excluded.principal_id, p256dh = excluded.p256dh,
                     auth = excluded.auth, device = excluded.device returning subscription_id""",
                (new_id("psh"), body.principal_id, body.endpoint, body.p256dh, body.auth, body.device),
            ).fetchone()
            conn.execute(
                """delete from push_subscription where principal_id = %s and subscription_id not in (
                     select subscription_id from push_subscription where principal_id = %s
                     order by coalesce(last_ok_at, created_at) desc limit 10)""",
                (body.principal_id, body.principal_id),
            )
        return {"subscription_id": row["subscription_id"]}

    @router.post("/v1/push-subscriptions/remove")
    def remove_push(body: PushIn, _=EdgeOrCoreCaller) -> dict:
        with db.tx() as conn:
            n = conn.execute(
                "delete from push_subscription where principal_id = %s and endpoint = %s",
                (body.principal_id, body.endpoint),
            ).rowcount
        return {"removed": n}

    @router.get("/v1/morning-brief")
    def morning_brief(principal_id: str, _=EdgeOrCoreCaller) -> dict:
        with db.tx() as conn:
            _me(conn, principal_id)
            return build_brief(conn, principal_id)
