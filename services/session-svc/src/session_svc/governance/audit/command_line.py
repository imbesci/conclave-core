from __future__ import annotations

import argparse
import json
from typing import Any

from conclave_db import Database

from session_svc.governance.audit.export import export_audit_batch


def main() -> None:
    from conclave_telemetry import setup_telemetry, shutdown_telemetry, start_span

    setup_telemetry("conclave-audit-exporter")
    try:
        parser = argparse.ArgumentParser(
            description="Export tamper-evident WORM audit bundles and expire wall-crossings"
        )
        parser.add_argument(
            "--expire-wall-crossings", action="store_true", help="also expire overdue wall-crossings"
        )
        args = parser.parse_args()
        db = Database()
        out: dict[str, Any] = {}
        with start_span("audit.cron"):
            if args.expire_wall_crossings:
                from session_svc.governance.compliance.wall_crossings import expire_wall_crossings

                with db.tx() as conn:
                    out["expired_wall_crossings"] = expire_wall_crossings(conn)
            out["audit"] = export_audit_batch(db)
        print(json.dumps(out, default=str))
    finally:
        shutdown_telemetry()
