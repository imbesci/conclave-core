from __future__ import annotations

import asyncio
import time
from typing import Any

from conclave_db import after_commit

from session_svc.live.drafts import (
    CLOSED_TOMBSTONE_TTL_SECONDS,
    DRAFT_TTL_SECONDS,
    PRESENCE_TTL_SECONDS,
    SWEEP_INTERVAL_SECONDS,
    TYPING_TTL_SECONDS,
)
from session_svc.live.presence import _PresenceEntry


class People:
    def _presence_list_locked(self, space_id: str, now: float) -> tuple[list[dict[str, str]], bool]:
        """Return (sorted_viewers, expired_any). Removes expired client tabs & empty space dicts."""
        pmap = self._presence.get(space_id)
        if not pmap:
            return [], False
        expired_principals: list[str] = []
        for pid, entry in pmap.items():
            stale_cids = [cid for cid, until in entry.clients.items() if now > until]
            for cid in stale_cids:
                entry.clients.pop(cid, None)
            if not entry.clients:
                expired_principals.append(pid)
        for pid in expired_principals:
            pmap.pop(pid, None)
        if not pmap:
            self._presence.pop(space_id, None)
            return [], bool(expired_principals)
        viewers = [
            {"principal_id": pid, "display_name": entry.display_name}
            for pid, entry in sorted(pmap.items(), key=lambda kv: kv[1].display_name.lower())
        ]
        return viewers, bool(expired_principals)

    def _typing_list_locked(self, space_id: str, now: float) -> tuple[list[dict[str, Any]], bool]:
        """Return (sorted_typers, expired_any). Removes expired typers & empty space dicts."""
        tmap = self._typing.get(space_id)
        if not tmap:
            return [], False
        expired = [pid for pid, item in tmap.items() if now >= item[1]]
        for pid in expired:
            tmap.pop(pid, None)
        if not tmap:
            self._typing.pop(space_id, None)
            return [], bool(expired)
        typers: list[dict[str, Any]] = []
        for pid, (name, _, thread, ve, vl) in sorted(tmap.items(), key=lambda kv: kv[1][0].lower()):
            entry: dict[str, Any] = {"principal_id": pid, "display_name": name}
            if thread:
                entry["thread_root_id"] = thread
            if ve is not None:
                entry["_vis_epoch"] = ve
            if vl:
                entry["_vis_labels"] = list(vl)
            typers.append(entry)
        return typers, bool(expired)

    def _sweep_all_locked(
        self, *, force: bool = False
    ) -> list[tuple[list[tuple[asyncio.AbstractEventLoop, asyncio.Queue[dict[str, Any]]]], dict[str, Any]]]:
        now = time.monotonic()
        if not force and now - self._last_sweep < SWEEP_INTERVAL_SECONDS:
            return []
        self._last_sweep = now
        empty_spaces: list[str] = []
        for sid, space_map in self._drafts.items():
            stale = [tid for tid, d in space_map.items() if now - d.updated_at > DRAFT_TTL_SECONDS]
            for tid in stale:
                space_map.pop(tid, None)
            if not space_map:
                empty_spaces.append(sid)
        for sid in empty_spaces:
            self._drafts.pop(sid, None)
        expired_closed = [
            tid for tid, ts in self._closed_tasks.items() if now - ts > CLOSED_TOMBSTONE_TTL_SECONDS
        ]
        for tid in expired_closed:
            self._closed_tasks.pop(tid, None)

        notifications: list[
            tuple[list[tuple[asyncio.AbstractEventLoop, asyncio.Queue[dict[str, Any]]]], dict[str, Any]]
        ] = []
        for sid in list(self._presence.keys()):
            viewers, expired_any = self._presence_list_locked(sid, now)
            if expired_any:
                targets = list(self._subs.get(sid, ()))
                if targets:
                    notifications.append((targets, {"type": "presence", "space_id": sid, "viewers": viewers}))
        for sid in list(self._typing.keys()):
            typers, expired_any = self._typing_list_locked(sid, now)
            if expired_any:
                targets = list(self._subs.get(sid, ()))
                if targets:
                    notifications.append((targets, {"type": "typing", "space_id": sid, "typers": typers}))
        return notifications

    def _sweep_stale(self) -> None:
        with self._lock:
            notes = self._sweep_all_locked(force=False)
        for targets, ev in notes:
            self._fanout(targets, ev)

    def _prune_locked(self, space_id: str) -> None:
        now = time.monotonic()
        space_map = self._drafts.get(space_id)
        if not space_map:
            return
        stale = [tid for tid, d in space_map.items() if now - d.updated_at > DRAFT_TTL_SECONDS]
        for tid in stale:
            space_map.pop(tid, None)
        if not space_map:
            self._drafts.pop(space_id, None)

    def _apply_presence_local(
        self,
        space_id: str,
        principal_id: str,
        display_name: str,
        *,
        online: bool,
        client_id: str = "default",
        ttl: float = PRESENCE_TTL_SECONDS,
    ) -> list[dict[str, str]]:
        if not space_id or not principal_id:
            return []
        cid = (client_id or "default")[:64]
        now = time.monotonic()
        with self._lock:
            pmap = self._presence.get(space_id)
            was_online = bool(pmap and principal_id in pmap and pmap[principal_id].clients)
            typing_changed = False
            if online:
                if pmap is None:
                    pmap = {}
                    self._presence[space_id] = pmap
                entry = pmap.get(principal_id)
                if entry is None:
                    entry = _PresenceEntry(display_name=display_name or principal_id)
                    pmap[principal_id] = entry
                else:
                    if display_name:
                        entry.display_name = display_name
                entry.clients[cid] = now + ttl
            else:
                if pmap is not None:
                    entry = pmap.get(principal_id)
                    if entry is not None:
                        entry.clients.pop(cid, None)
                        if not entry.clients:
                            pmap.pop(principal_id, None)
                            tmap = self._typing.get(space_id)
                            if tmap is not None:
                                typing_changed = tmap.pop(principal_id, None) is not None
                                if not tmap:
                                    self._typing.pop(space_id, None)
                    if not pmap:
                        self._presence.pop(space_id, None)

            viewers, expired_pres = self._presence_list_locked(space_id, now)
            now_online = any(v["principal_id"] == principal_id for v in viewers)
            typers, expired_typ = self._typing_list_locked(space_id, now)
            targets = list(self._subs.get(space_id, ()))
            presence_changed = (was_online != now_online) or expired_pres
            emit_typing = typing_changed or expired_typ
        if presence_changed and targets:
            self._fanout(targets, {"type": "presence", "space_id": space_id, "viewers": viewers})
        if emit_typing and targets:
            self._fanout(targets, {"type": "typing", "space_id": space_id, "typers": typers})
        return viewers

    def _apply_typing_local(
        self,
        space_id: str,
        principal_id: str,
        display_name: str,
        *,
        typing: bool,
        thread_root_id: str | None = None,
        vis_epoch: int | None = None,
        vis_labels: list[int] | None = None,
    ) -> list[dict[str, Any]]:
        if not space_id or not principal_id:
            return []
        now = time.monotonic()
        with self._lock:
            tmap = self._typing.get(space_id)
            was_typing = bool(tmap and principal_id in tmap)
            if typing:
                if tmap is None:
                    tmap = {}
                    self._typing[space_id] = tmap
                tmap[principal_id] = (
                    display_name or principal_id,
                    now + TYPING_TTL_SECONDS,
                    thread_root_id,
                    vis_epoch,
                    list(vis_labels or []),
                )
            elif tmap is not None:
                tmap.pop(principal_id, None)
                if not tmap:
                    self._typing.pop(space_id, None)
            typers, expired_typ = self._typing_list_locked(space_id, now)
            targets = list(self._subs.get(space_id, ()))
            changed = typing or was_typing or expired_typ
        if changed and targets:
            self._fanout(targets, {"type": "typing", "space_id": space_id, "typers": typers})
        return typers

    def update_presence(
        self,
        space_id: str,
        principal_id: str,
        display_name: str,
        *,
        online: bool,
        client_id: str = "default",
        every_seconds: float | None = None,
        conn=None,
    ) -> list[dict[str, str]]:
        cid = (client_id or "default")[:64]
        ttl = every_seconds * 2.5 if every_seconds else PRESENCE_TTL_SECONDS
        op = {
            "type": "presence_op",
            "space_id": space_id,
            "principal_id": principal_id,
            "display_name": display_name,
            "online": online,
            "client_id": cid,
            "ttl": ttl,
        }
        self._pg_notify(conn, op)
        if conn is not None:
            after_commit(
                conn,
                lambda sid=space_id, pid=principal_id, dn=display_name, on=online, c=cid: (
                    self._apply_presence_local(sid, pid, dn, online=on, client_id=c, ttl=ttl)
                ),
            )
            return self.active_presence(space_id)
        return self._apply_presence_local(
            space_id, principal_id, display_name, online=online, client_id=cid, ttl=ttl
        )

    def update_typing(
        self,
        space_id: str,
        principal_id: str,
        display_name: str,
        *,
        typing: bool,
        thread_root_id: str | None = None,
        vis_epoch: int | None = None,
        vis_labels: list[int] | None = None,
        conn=None,
    ) -> list[dict[str, Any]]:
        op: dict[str, Any] = {
            "type": "typing_op",
            "space_id": space_id,
            "principal_id": principal_id,
            "display_name": display_name,
            "typing": typing,
            **({"thread_root_id": thread_root_id} if thread_root_id else {}),
            **({"_vis_epoch": vis_epoch} if vis_epoch is not None else {}),
            **({"_vis_labels": list(vis_labels)} if vis_labels else {}),
        }
        self._pg_notify(conn, op)
        if conn is not None:
            after_commit(
                conn,
                lambda sid=space_id, pid=principal_id, dn=display_name, ty=typing, th=thread_root_id, ve=vis_epoch, vl=list(vis_labels or []): (
                    self._apply_typing_local(
                        sid, pid, dn, typing=ty, thread_root_id=th, vis_epoch=ve, vis_labels=vl
                    )
                ),
            )
            return self.active_typing(space_id)
        return self._apply_typing_local(
            space_id,
            principal_id,
            display_name,
            typing=typing,
            thread_root_id=thread_root_id,
            vis_epoch=vis_epoch,
            vis_labels=vis_labels,
        )

    def active_presence(self, space_id: str) -> list[dict[str, str]]:
        now = time.monotonic()
        with self._lock:
            viewers, expired_any = self._presence_list_locked(space_id, now)
            targets = list(self._subs.get(space_id, ())) if expired_any else []
        if expired_any and targets:
            self._fanout(targets, {"type": "presence", "space_id": space_id, "viewers": viewers})
        return viewers

    def active_typing(self, space_id: str) -> list[dict[str, str]]:
        now = time.monotonic()
        with self._lock:
            typers, expired_any = self._typing_list_locked(space_id, now)
            targets = list(self._subs.get(space_id, ())) if expired_any else []
        if expired_any and targets:
            self._fanout(targets, {"type": "typing", "space_id": space_id, "typers": typers})
        return typers
