"""Wire contracts shared by every Conclave repo.

JSON Schemas generated from these models live in ``schemas/`` so the TypeScript agents repo can
validate the same shapes. Regenerate with ``uv run python packages/conclave-contracts/scripts/export_schemas.py``.
"""

from conclave_contracts.models import (
    CHILD_DENIED_TOOLS,
    AgentDefinition,
    ArtifactRecord,
    EpochInfo,
    EvidenceRef,
    LabeledItem,
    SpaceKind,
    TaskRecord,
    TaskTokenClaims,
    TaskTokenRequest,
    TaskTokenResponse,
    ToolResultMeta,
    server_of_tool,
    tool_matches,
)

CONCLAVE_META_KEY = "conclave"
"""Key under an MCP tool result's ``_meta`` where servers put ``ToolResultMeta``."""

__all__ = [
    "CHILD_DENIED_TOOLS",
    "CONCLAVE_META_KEY",
    "AgentDefinition",
    "ArtifactRecord",
    "EpochInfo",
    "EvidenceRef",
    "LabeledItem",
    "SpaceKind",
    "TaskRecord",
    "TaskTokenClaims",
    "TaskTokenRequest",
    "TaskTokenResponse",
    "ToolResultMeta",
    "server_of_tool",
    "tool_matches",
]
