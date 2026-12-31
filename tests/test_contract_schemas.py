"""The JSON schemas other services read are written from the models, by packages/conclave-contracts/scripts/export_schemas.py."""

from __future__ import annotations

import json
from pathlib import Path

from conclave_contracts import TaskRecord

SCHEMAS = Path(__file__).resolve().parent.parent / "packages/conclave-contracts/schemas"


def test_the_task_schema_is_that_of_the_model():
    written = json.loads((SCHEMAS / "TaskRecord.schema.json").read_text())
    assert written == TaskRecord.model_json_schema(), (
        "run packages/conclave-contracts/scripts/export_schemas.py"
    )
    assert {"title", "ended_at"} <= written["properties"].keys()
