"""Microsoft Teams channel bridge with interactive multi-stage Adaptive Cards.

Security invariants:
- Personal workspaces can NEVER be bridged to external channels.
- Binding a division space requires active `platform_admin`, `compliance_admin`, or `division_admin` for that
  division; binding a private space requires active explicit `space_member` (zero private-room god-mode).
- External-to-Conclave user links require active non-service `space_member` principals (non-compliance/platform
  callers cannot map `compliance_admin` or other `division_admin`s), and non-self mappings require explicit
  self-confirmation via `POST /v1/channel-bindings/{id}/confirm-link` before callbacks are accepted (C2).
- A signed callback speaks only for whoever holds the signing secret (``secret_issued_to``: the creator, or whoever
  replaced it last). A platform admin not involved in an approval may run one relay for everybody in a division room.
- Outbound agent answers AND approval cards enforce `actions_frozen`, `disabled_servers`, epoch permitted labels,
  and live `flow_allowed` checks — blocking private-room delivery when zero mapped members exist (H6, M1).
- Outbound approval cards and webhook callback responses NEVER include confidential email draft bodies (C1, H1).
- Inbound webhooks verify UTF-8 HMAC-SHA256 over `raw_body`, enforce a 5-minute window + `replay_guard` replay
  cache (M2), return uniform 401 on invalid/unknown bindings (L2), and re-parse fields strictly from signed
  `raw_body` (L3).
- A channel without a webhook is served by the chat adapter: ``chat_api`` repeats these checks right before it sends.
- Webhook addresses must be on the installation's list, and a private room's cards carry no answer text.
- Webhook posts go through the ``notification_delivery`` queue: checked again right before sending, retried, and
  recorded on `channel_delivery.status`. The HTTP call pins a public IP, follows no redirects, and has a 5s timeout.
"""

from __future__ import annotations

from conclave_db import Database
from fastapi import APIRouter

from session_svc.teams.bridge.routes.binding_admin import add_binding_admin_routes
from session_svc.teams.bridge.routes.bindings import add_bindings_routes
from session_svc.teams.bridge.routes.callbacks import add_callbacks_routes
from session_svc.teams.bridge.schemas import _sync_self_confirmed_links, _validate_user_map


def build_bridge_router(db: Database, decide_approval_in_tx) -> APIRouter:
    router = APIRouter()
    add_bindings_routes(router, db, _sync_self_confirmed_links, _validate_user_map)
    add_binding_admin_routes(router, db, _sync_self_confirmed_links, _validate_user_map)
    add_callbacks_routes(router, db, decide_approval_in_tx)
    return router
