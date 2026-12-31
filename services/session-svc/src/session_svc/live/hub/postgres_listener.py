from __future__ import annotations

import json
import logging
import threading

import psycopg

from session_svc.live.drafts import NOTIFY_CHANNEL, PRESENCE_TTL_SECONDS

log = logging.getLogger("conclave.session.live")


class PostgresListener:
    def ensure_pg_listener(self) -> None:
        """Restart the cross-replica PG LISTEN thread if it ever exited unexpectedly (fixes C3)."""
        with self._pg_lock:
            if (
                self._pg_conn_factory is not None
                and not self._pg_stop.is_set()
                and (self._pg_thread is None or not self._pg_thread.is_alive())
            ):
                self._start_pg_listener_locked(self._pg_conn_factory)

    def start_pg_listener(self, conn_factory) -> None:
        """Start a persistent background PG LISTEN thread for cross-replica fan-out on EKS."""
        with self._pg_lock:
            self._pg_conn_factory = conn_factory
            if self._pg_thread and self._pg_thread.is_alive():
                return
            self._start_pg_listener_locked(conn_factory)

    def _start_pg_listener_locked(self, conn_factory) -> None:
        self._pg_stop.clear()

        def _run() -> None:
            backoff = 0.5
            connected_once = False
            while not self._pg_stop.is_set():
                try:
                    with conn_factory() as conn:
                        conn.autocommit = True
                        conn.execute(f"listen {NOTIFY_CHANNEL}")
                        backoff = 0.5
                        if connected_once:
                            try:
                                from session_svc.diagrams.live_editing.hub import diagram_hub

                                diagram_hub.trigger_resync_all()
                            except Exception:
                                log.debug("diagram hub resync trigger failed", exc_info=True)
                        connected_once = True
                        while not self._pg_stop.is_set():
                            for note in list(conn.notifies(timeout=2.0, stop_after=1)):
                                if self._pg_stop.is_set():
                                    break
                                try:
                                    payload = json.loads(note.payload)
                                except (json.JSONDecodeError, TypeError) as exc:
                                    log.debug("ignoring malformed pg notify payload: %s", exc)
                                    continue
                                if not isinstance(payload, dict):
                                    continue
                                if payload.get("origin") == self.origin_id:
                                    continue
                                payload.pop("origin", None)
                                sid = payload.get("space_id")
                                if not sid:
                                    continue
                                ptype = payload.get("type")
                                if ptype == "spillover":
                                    frame_id = str(payload.get("frame_id") or "")
                                    if not frame_id:
                                        continue
                                    try:
                                        row = conn.execute(
                                            "select payload from live_frame_spillover where frame_id = %s",
                                            (frame_id,),
                                        ).fetchone()
                                    except psycopg.Error as exc:
                                        log.debug("failed to load spillover frame %s: %s", frame_id, exc)
                                        continue
                                    if not row:
                                        continue
                                    spilled = row[0] if not isinstance(row, dict) else row.get("payload")
                                    if isinstance(spilled, str):
                                        try:
                                            spilled = json.loads(spilled)
                                        except (json.JSONDecodeError, TypeError):
                                            continue
                                    if not isinstance(spilled, dict):
                                        continue
                                    payload = spilled
                                    payload.pop("origin", None)
                                    sid = payload.get("space_id") or sid
                                    ptype = payload.get("type")
                                try:
                                    if ptype == "presence_op":
                                        self._apply_presence_local(
                                            sid,
                                            str(payload.get("principal_id") or ""),
                                            str(payload.get("display_name") or ""),
                                            online=bool(payload.get("online")),
                                            client_id=str(payload.get("client_id") or "default"),
                                            ttl=float(payload.get("ttl") or PRESENCE_TTL_SECONDS),
                                        )
                                    elif ptype == "typing_op":
                                        self._apply_typing_local(
                                            sid,
                                            str(payload.get("principal_id") or ""),
                                            str(payload.get("display_name") or ""),
                                            typing=bool(payload.get("typing")),
                                            thread_root_id=payload.get("thread_root_id") or None,
                                            vis_epoch=payload.get("_vis_epoch"),
                                            vis_labels=payload.get("_vis_labels"),
                                        )
                                    elif ptype == "diagram_op":
                                        from session_svc.diagrams.live_editing.hub import diagram_hub

                                        diagram_hub.apply_pg_event(payload)
                                    else:
                                        self._dispatch_local(sid, payload, from_pg=True)
                                except Exception:
                                    log.exception("live pg listener failed to dispatch %s event", ptype)
                            self._sweep_stale()
                            try:
                                from session_svc.diagrams.live_editing.hub import diagram_hub

                                diagram_hub.sweep_stale()
                            except Exception:
                                log.debug("diagram hub sweep failed", exc_info=True)
                except Exception as exc:
                    if not self._pg_stop.is_set():
                        log.warning("live pg listener reconnecting in %.1fs: %s", backoff, exc)
                        self._pg_stop.wait(backoff)
                        backoff = min(backoff * 2.0, 5.0)

        self._pg_thread = threading.Thread(target=_run, name="conclave-live-pg", daemon=True)
        self._pg_thread.start()

    def stop(self) -> None:
        self._pg_stop.set()
