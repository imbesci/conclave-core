"""Adaptable multi-source Event Bus, HMAC/bearer webhook ingress, and cron/event trigger dispatcher.

Design goals ("don't care where you connect from and what you want the connection to lead to"):
- Any external system (Outlook/Graph, DealCloud, DocuSign, Datasite VDR, RSS/news, Jira, Slack, custom HTTP)
  can register as a dynamic ``event_source`` with configurable header names, HMAC-SHA256 or bearer secret,
  and dot-path JSON payload mapping.
- Internal Conclave domain events (``file.uploaded``, ``artifact.created``, ``approval.decided``,
  ``message.posted``, ``data.changed``, ``document.added``, ``document.changed``) and external events are rows of
  the same ``domain_event`` stream, read through one projection (``as_bus_event``), so any workflow can react to
  internal OR external triggers uniformly.
- Security invariants:
  * External ``webhook`` sources NEVER allow ``auth_mode = 'none'``.
  * Secrets are AES-256-GCM encrypted in ``encrypted_secret`` (write-only, no WORM trigger).
  * Scope containment: a source with ``allowed_spaces`` or ``division_id`` cannot target spaces outside it
    (and missing/deleted sources fail closed).
  * Namespace separation: whatever comes from outside (a webhook, an agent's own event) is kind ``bus.external``
    with its sender's type in ``bus_event_type``; a database check keeps it from ever carrying an internal kind.
  * IFC containment: an event's ``label_ids`` must be readable by the target space's current epoch before firing,
    and private-room events carry ``epoch`` so late joiners never read pre-join events.
  * Anti-loop protection: ``chain_depth`` is capped at ``MAX_CHAIN_DEPTH = 3`` across both direct emissions
    and internal domain events, with self-trigger prevention.
"""

from __future__ import annotations

from conclave_db import Database
from fastapi import APIRouter

from session_svc.automation.event_bus.routes.events import add_events_routes
from session_svc.automation.event_bus.routes.sources import add_sources_routes


def build_event_bus_router(db: Database) -> APIRouter:
    router = APIRouter()
    add_sources_routes(router, db)
    add_events_routes(router, db)
    return router
