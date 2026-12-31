import argparse
import logging
from urllib.parse import urlparse

from conclave_telemetry import log_event, setup_telemetry, shutdown_telemetry, start_span

from conclave_db.db import connect_url
from conclave_db.migrate import apply_migrations, ensure_database

log = logging.getLogger("conclave.db.migrate")


def main() -> None:
    setup_telemetry("conclave-core-migrate", instrument_httpx=False, instrument_botocore=False)
    try:
        parser = argparse.ArgumentParser(prog="conclave-db")
        sub = parser.add_subparsers(dest="cmd", required=True)
        m = sub.add_parser("migrate", help="apply pending migrations to the app database")
        m.add_argument("--url", default=None)
        m.add_argument(
            "--create-db", action="store_true", help="create the database if it does not exist yet"
        )
        args = parser.parse_args()
        if args.cmd == "migrate":
            url = args.url or connect_url()
            with start_span("db.migrate", kind="app"):
                if args.create_db:
                    db_name = urlparse(url).path.lstrip("/")
                    if db_name:
                        ensure_database(url, db_name)
                applied = apply_migrations(url)
                log_event(
                    log,
                    logging.INFO,
                    "db.migrate.complete",
                    f"applied {len(applied)} migration(s)",
                    kind="app",
                )
                print("applied:", ", ".join(applied) if applied else "nothing new")
    finally:
        shutdown_telemetry()


if __name__ == "__main__":
    main()
