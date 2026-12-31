from __future__ import annotations

import asyncio
import json
import time as clock

from conclave_db import Database
from conclave_labels import label_set_readable
from conclave_policy import viewer_permitted
from conclave_service import EdgeOrCoreCaller
from fastapi import APIRouter, HTTPException
from fastapi.responses import StreamingResponse

from session_svc.access.live_access_watch import backstop, watch
from session_svc.features.catalog import GLOBAL_FEATURES_CHANNEL
from session_svc.live.hub.live_hub import hub
from session_svc.notifications.access import _me
from session_svc.notifications.notify import user_channel
from session_svc.notifications.presentation import _what


def add_live_stream_routes(router: APIRouter, db: Database) -> None:
    @router.get("/v1/me/live-stream")
    async def person_live_stream(viewer: str, _=EdgeOrCoreCaller):
        """Tells one person's browsers that something of theirs changed. It carries no content: they fetch it again."""

        def _rooms() -> tuple[dict[str, int], frozenset[int]] | None:
            with db.tx() as conn:
                try:
                    _me(conn, viewer)
                except HTTPException:
                    return None
                rows = conn.execute(
                    """select s.space_id, s.kind, m.joined_epoch
                       from space_member m join space s using (space_id)
                       where m.principal_id = %s""",
                    (viewer,),
                ).fetchall()
                floors = {
                    r["space_id"]: (int(r["joined_epoch"]) if r["kind"] == "private" else 0) for r in rows
                }
                floors[user_channel(viewer)] = 0
                floors[GLOBAL_FEATURES_CHANNEL] = 0
                return floors, viewer_permitted(conn, viewer)

        def _visible_what(ev: dict, floors: dict[str, int], permitted: frozenset[int]) -> str:
            sid = str(ev.get("space_id") or "")
            if sid == GLOBAL_FEATURES_CHANNEL:
                return "rooms" if ev.get("kind") == "joinable" else "features"
            if sid and not sid.startswith("user:"):
                floor = floors.get(sid)
                if floor is None:
                    return ""
                ev_ep = ev.get("_vis_epoch") if isinstance(ev.get("_vis_epoch"), int) else ev.get("epoch")
                if isinstance(ev_ep, int) and ev_ep < floor:
                    return ""
                ev_labels = ev.get("_vis_labels")
                if ev_labels and not label_set_readable(ev_labels, permitted):
                    return ""
            return _what(ev)

        checked_at = clock.monotonic()
        initial = await asyncio.to_thread(_rooms)
        if initial is None:
            raise HTTPException(404, "unknown person")
        floors_now, permitted_now = [initial[0]], [initial[1]]
        q, follow, unsub = hub.subscribe_changes(set(floors_now[0]))

        async def _gen():
            check_every, keepalive_every = 5.0, 10.0
            unsure = False
            last_check, last_sent, anyway_after = checked_at, clock.monotonic(), backstop()
            unwake = watch.wake(viewer, q)
            try:
                yield 'data: {"type":"changed","what":["all"]}\n\n'
                while True:
                    evs: list[dict] = []
                    try:
                        evs.append(await asyncio.wait_for(q.get(), timeout=2.0))
                        await asyncio.sleep(0.15)
                        while not q.empty():
                            evs.append(q.get_nowait())
                    except TimeoutError:
                        pass
                    what = {_visible_what(ev, floors_now[0], permitted_now[0]) for ev in evs}
                    now = clock.monotonic()
                    unsure = unsure or any(
                        ev.get("_vis_labels") and not label_set_readable(ev["_vis_labels"], permitted_now[0])
                        for ev in evs
                    )
                    if (
                        watch.due(viewer, last_check, alone_every=check_every, backstop=anyway_after)
                        or ("rooms" in what and not watch.fresh())
                        or (unsure and now - last_check >= check_every)
                    ):
                        began = clock.monotonic()
                        wanted = await asyncio.to_thread(_rooms)
                        last_check, unsure = began, False
                        if wanted is None:
                            yield 'data: {"type":"revoked"}\n\n'
                            return
                        new_floors, new_permitted = wanted
                        if set(new_floors) != set(floors_now[0]):
                            follow(set(new_floors))
                            what.add("rooms")
                        elif new_permitted != permitted_now[0]:
                            what |= {"rooms", "pending"}
                        floors_now[0], permitted_now[0] = new_floors, new_permitted
                        what |= {_visible_what(ev, new_floors, new_permitted) for ev in evs}
                    if "pending" in what:
                        what.add("rooms")
                    what.discard("")
                    if what:
                        last_sent = clock.monotonic()
                        yield f"data: {json.dumps({'type': 'changed', 'what': sorted(what)}, separators=(',', ':'))}\n\n"
                    elif now - last_sent >= keepalive_every:
                        last_sent = now
                        yield ": keepalive\n\n"
            finally:
                unwake()
                unsub()

        return StreamingResponse(
            _gen(),
            media_type="text/event-stream",
            headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
        )
