"""Conclave access labels.

The one rule: data may flow to a destination only if every reader of that destination can read the data.

A label has two parts:
  * ``all_of``: groups a reader must hold every one of (compartments, deal codes, barrier tags)
  * ``any_of``: groups a reader must hold at least one of (ordinary entitlements); empty means no requirement

An audience is either the actual participants of a private room (derived scope) or a division space's
admission policy (declared scope). A declared scope is evaluated as placeholder members who hold only the
groups the policy guarantees, one placeholder per alternative.
"""

from conclave_labels.model import (
    Audience,
    Label,
    Mode,
    label_set_readable,
    permitted_label_ids,
    plabels_hash,
    readable_by,
    readable_by_audience,
)

__all__ = [
    "Audience",
    "Label",
    "Mode",
    "label_set_readable",
    "permitted_label_ids",
    "plabels_hash",
    "readable_by",
    "readable_by_audience",
]
