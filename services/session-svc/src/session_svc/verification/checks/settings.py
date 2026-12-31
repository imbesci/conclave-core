"""Checks an answer, an outgoing email or a release claim by claim against what the run behind it really read.

One check belongs to one exact piece of content, by hash. It runs in the background: the rules in ``claims`` settle most
claims, and one agent run (role ``checker``) looks for the rest. What the agent says is only a proposal. Every quote it
returns is looked up again in the read logs, and every sum is worked out here.
"""

from __future__ import annotations

import hashlib
import logging
from typing import Any, Literal

from session_svc.config.platform_settings import latest_platform_config

log = logging.getLogger("conclave.verification")


Mode = Literal["off", "on", "required"]


MODES: tuple[Mode, ...] = ("off", "on", "required")


PURPOSE = "verify.message"


ANSWER_CHECKS = "verification.answers"


MAX_FOR_AGENT = 60


AGENT_BATCH_SIZE = 8


AGENT_BATCH_BUDGET_MS = 90_000


AGENT_MINUTES = 6


QUEUED_MINUTES = 20


MAX_CHECK_MINUTES = 30


MAX_INLINE_CHECKS_PER_TICK = 15


_BATCH_FAILED_NOTE = "This verification batch stopped before finishing. Try again."


_TOO_LONG = "The check took too long and was stopped. Try again."


def has_failed_batches(conn, check_id: str) -> bool:
    """True when a settled check still has claims left unchecked by a failed/timed-out Stage-2 batch."""
    return bool(
        conn.execute(
            "select 1 from content_claim where check_id = %s and method = 'agent' and note = %s limit 1",
            (check_id, _BATCH_FAILED_NOTE),
        ).fetchone()
    )


RULE_BUDGET_SECONDS = 5.0


_STRUCTURED = {"sql_row", "sql_aggregate", "crm_note"}


_EVIDENCE_PROPS = {
    "server": {"type": "string", "description": "Where you read it: store1, docs, crm or room_files"},
    "object_ref": {"type": "string", "description": "The id of the record, passage or file you read"},
    "page": {"type": "integer", "minimum": 1},
    "quote": {"type": "string", "description": "The exact words or value, copied from the source"},
}


RESULT_SCHEMA: dict[str, Any] = {
    "type": "object",
    "required": ["claims"],
    "additionalProperties": False,
    "properties": {
        "claims": {
            "type": "array",
            "maxItems": MAX_FOR_AGENT,
            "items": {
                "type": "object",
                "required": ["n", "verdict"],
                "additionalProperties": False,
                "properties": {
                    "n": {"type": "integer"},
                    "verdict": {
                        "type": "string",
                        "enum": [
                            "supported",
                            "calculated",
                            "partly_supported",
                            "not_supported",
                            "couldnt_check",
                        ],
                    },
                    "reason": {"type": "string", "description": "One short plain sentence"},
                    "sources": {
                        "type": "array",
                        "maxItems": 8,
                        "items": {
                            "type": "object",
                            "required": ["server", "object_ref", "quote"],
                            "additionalProperties": False,
                            "properties": _EVIDENCE_PROPS,
                        },
                    },
                    "calculations": {
                        "type": "array",
                        "maxItems": 12,
                        "items": {
                            "type": "object",
                            "required": ["expression", "inputs"],
                            "additionalProperties": False,
                            "properties": {
                                "expression": {"type": "string", "description": "e.g. (a - b) / b"},
                                "inputs": {
                                    "type": "array",
                                    "minItems": 1,
                                    "maxItems": 20,
                                    "items": {
                                        "type": "object",
                                        "required": ["name", "value", "server", "object_ref", "quote"],
                                        "additionalProperties": False,
                                        "properties": {
                                            "name": {"type": "string", "description": "One lowercase word"},
                                            "value": {
                                                "type": "string",
                                                "description": "As written, e.g. $344M",
                                            },
                                            **_EVIDENCE_PROPS,
                                        },
                                    },
                                },
                            },
                        },
                    },
                },
            },
        }
    },
}


def _verification_enabled_for_space(conn, space_id: str, principal_id: str | None = None) -> bool:
    from session_svc.features.evaluation import is_feature_enabled, is_firm_feature_enabled

    if principal_id:
        return is_feature_enabled(conn, "verification", principal_id, space_id=space_id)
    if not is_firm_feature_enabled(conn, "verification"):
        return False
    space_rule = conn.execute(
        """select effect from feature_flag_rule
           where feature_key = 'verification' and scope_kind = 'space' and scope_id = %s
             and (expires_at is null or expires_at > now())
           limit 1""",
        (space_id,),
    ).fetchone()
    return not (space_rule and space_rule["effect"] == "deny")


def room_modes(conn, space_id: str, *, principal_id: str | None = None) -> dict[str, Mode]:
    """The room's own setting, the firm's minimum, and the stricter of the two, which is what applies."""
    row = conn.execute(
        "select verification_mode as mode from space where space_id = %s", (space_id,)
    ).fetchone()
    mode: Mode = row["mode"] if row else "off"
    floor: Mode = latest_platform_config(conn).get("verification_floor") or "off"
    if not _verification_enabled_for_space(conn, space_id, principal_id):
        return {"mode": mode, "floor": floor, "effective": "off"}
    return {"mode": mode, "floor": floor, "effective": max(mode, floor, key=MODES.index)}


def text_digest(text: str) -> str:
    return "sha256:" + hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest()


def current_check(conn, kind: str, subject_id: str, *, lock: bool = False) -> dict | None:
    return conn.execute(
        "select * from content_check where subject_kind = %s and subject_id = %s and current"
        + (" for update" if lock else ""),
        (kind, subject_id),
    ).fetchone()
