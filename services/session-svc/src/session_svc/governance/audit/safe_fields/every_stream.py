from __future__ import annotations

from session_svc.governance.audit.safe_fields.access import ACCESS_FIELDS
from session_svc.governance.audit.safe_fields.calculators import CALCULATORS_FIELDS
from session_svc.governance.audit.safe_fields.checks import CHECKS_FIELDS
from session_svc.governance.audit.safe_fields.documents import DOCUMENTS_FIELDS
from session_svc.governance.audit.safe_fields.grids import GRIDS_FIELDS
from session_svc.governance.audit.safe_fields.monitors import MONITORS_FIELDS
from session_svc.governance.audit.safe_fields.rooms import ROOMS_FIELDS

_SAFE_FIELDS: dict[str, frozenset[str]] = {
    **ROOMS_FIELDS,
    **DOCUMENTS_FIELDS,
    **CALCULATORS_FIELDS,
    **GRIDS_FIELDS,
    **CHECKS_FIELDS,
    **MONITORS_FIELDS,
    **ACCESS_FIELDS,
}
