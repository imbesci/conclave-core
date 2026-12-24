"""Write JSON Schemas for every contract model into packages/conclave-contracts/schemas/."""

import json
from pathlib import Path

import conclave_contracts as c

MODELS = [
    c.AgentDefinition,
    c.ArtifactRecord,
    c.EpochInfo,
    c.EvidenceRef,
    c.LabeledItem,
    c.TaskRecord,
    c.TaskTokenClaims,
    c.TaskTokenRequest,
    c.TaskTokenResponse,
    c.ToolResultMeta,
]

out = Path(__file__).resolve().parent.parent / "schemas"
out.mkdir(exist_ok=True)
for model in MODELS:
    path = out / f"{model.__name__}.schema.json"
    path.write_text(json.dumps(model.model_json_schema(), indent=2, sort_keys=True) + "\n")
    print(f"wrote {path.relative_to(out.parent)}")
