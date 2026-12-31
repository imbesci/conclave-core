from __future__ import annotations

GRIDS_FIELDS: dict[str, frozenset[str]] = {
    "question_set": frozenset(
        {
            "set_id",
            "owner_id",
            "space_id",
            "epoch",
            "label_ids",
            "updated_by",
            "created_at",
            "updated_at",
        }
    ),
    "grid": frozenset(
        {
            "grid_id",
            "space_id",
            "epoch",
            "label_ids",
            "created_by",
            "created_at",
            "updated_at",
        }
    ),
    "grid_column": frozenset(
        {
            "column_id",
            "grid_id",
            "space_id",
            "epoch",
            "label_ids",
            "position",
            "answer_type",
            "created_by",
            "updated_by",
            "created_at",
            "updated_at",
        }
    ),
    "grid_row": frozenset(
        {
            "row_id",
            "grid_id",
            "space_id",
            "epoch",
            "label_ids",
            "artifact_id",
            "position",
            "added_by",
            "created_at",
        }
    ),
    "grid_answer": frozenset(
        {
            "answer_id",
            "grid_id",
            "row_id",
            "column_id",
            "space_id",
            "epoch",
            "label_ids",
            "attempt",
            "kind",
            "stated",
            "confidence",
            "agent_flag",
            "check_flag",
            "created_by",
            "task_id",
            "created_at",
        }
    ),
    "grid_export": frozenset(
        {
            "export_id",
            "grid_id",
            "space_id",
            "epoch",
            "label_ids",
            "exported_by",
            "artifact_id",
            "created_at",
        }
    ),
}
