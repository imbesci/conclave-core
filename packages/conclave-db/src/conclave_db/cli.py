import argparse
from urllib.parse import urlparse

from .db import connect_url
from .migrate import apply_migrations, ensure_database


def main() -> None:
    parser = argparse.ArgumentParser(prog="conclave-db")
    sub = parser.add_subparsers(dest="cmd", required=True)
    m = sub.add_parser("migrate", help="apply pending migrations to the app database")
    m.add_argument("--url", default=None)
    m.add_argument("--create-db", action="store_true", help="create the database if it does not exist yet")
    args = parser.parse_args()
    if args.cmd == "migrate":
        url = args.url or connect_url()
        if args.create_db:
            db_name = urlparse(url).path.lstrip("/")
            if db_name:
                ensure_database(url, db_name)
        applied = apply_migrations(url)
        print("applied:", ", ".join(applied) if applied else "nothing new")


if __name__ == "__main__":
    main()
