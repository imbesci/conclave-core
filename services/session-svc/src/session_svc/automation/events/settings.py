from __future__ import annotations

import logging

log = logging.getLogger("conclave.events")


RETENTION_DAYS = 30


MAX_EVENT_ATTEMPTS = 4


RETRY_AFTER_SECONDS = (10, 60, 300)


EXTERNAL_KINDS = {"data.changed", "document.added", "document.changed"}


_COLUMNS = """e.event_id, e.txid::text as txid, e.kind, e.space_id, e.epoch, e.actor, e.ref_id, e.label_ids, e.payload,
              e.created_at, e.bus_event_id, e.source_id, e.bus_event_type, e.subject_ref, e.principal_id,
              e.trust_level, e.idempotency_key, e.causation_id, e.chain_depth, e.occurred_at"""
