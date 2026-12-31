from __future__ import annotations

import json
from typing import Any

from conclave_contracts import CONCLAVE_META_KEY, ToolResultMeta
from mcp.types import CallToolResult, TextContent

from conclave_mcp_kit.core_client import CoreClient
from conclave_mcp_kit.guard import Call


async def labeled_result(
    call: Call,
    core: CoreClient,
    server: str,
    items: list[dict[str, Any]],
    *,
    extra_label_ids: list[int] | None = None,
    artifact_ids: list[str] | None = None,
    summary: str | None = None,
    payload: list[dict[str, Any]] | None = None,
    extra_object_ref: str = "derived",
    extra_evidence: dict[str, Any] | None = None,
) -> CallToolResult:
    """Report what was read to core, then return it with its label IDs in ``_meta.conclave``.

    ``items`` are records, each with ``id`` and ``label_id`` (and optional ``_evidence`` for Click-to-Verify
    citations, which is stripped from the model payload and persisted on ``read_log``). ``extra_label_ids``
    covers derived output such as aggregates, exports, and sandbox cells whose labels are the union of every
    input that went into them.
    """
    extra = sorted(set(extra_label_ids or []))
    reads: list[dict[str, Any]] = []
    clean_items: list[dict[str, Any]] = []
    for raw in items:
        ev = raw.get("_evidence")
        item_clean = {k: v for k, v in raw.items() if k != "_evidence"}
        clean_items.append(item_clean)
        entry: dict[str, Any] = {"label_id": int(raw["label_id"]), "object_ref": str(raw.get("id", ""))}
        if isinstance(ev, dict) and ev:
            entry["evidence"] = ev
        reads.append(entry)
    for idx, lid in enumerate(extra):
        entry = {"label_id": lid, "object_ref": extra_object_ref}
        if idx == 0 and extra_evidence:
            entry["evidence"] = extra_evidence
        reads.append(entry)
    await core.record_reads(call.claims.task_id, server, reads)
    meta = ToolResultMeta(
        label_ids=sorted({r["label_id"] for r in reads}),
        server=server,
        epoch=call.claims.epoch,
        task_id=call.claims.task_id,
        artifact_ids=artifact_ids or [],
    )
    body: dict[str, Any] = {"items": payload if payload is not None else clean_items}
    if summary:
        body["summary"] = summary
    return CallToolResult(
        content=[TextContent(type="text", text=json.dumps(body, default=str))],
        _meta={CONCLAVE_META_KEY: meta.model_dump()},
    )


def text_result(text: str, *, is_error: bool = False) -> CallToolResult:
    return CallToolResult(content=[TextContent(type="text", text=text)], isError=is_error)


def refused(exc: Exception) -> CallToolResult:
    return text_result(f"refused: {exc}", is_error=True)
