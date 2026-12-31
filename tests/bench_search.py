"""Measure search and paging on a large, made-up database: 100,000 messages and 200,000 sections of files.

    CONCLAVE_TEST_PG=postgresql://postgres@localhost:5443 uv run python tests/bench_search.py [--keep] [--explain]

It fills its own database (`conclave_search_bench`, about two minutes) and calls the real endpoints. ``--keep`` leaves
the database for the next run; ``--explain`` prints the plan of the slowest statement of each search.
"""

from __future__ import annotations

import os
import random
import statistics
import sys
import tempfile
import time

import psycopg

BASE = os.environ.get("CONCLAVE_TEST_PG") or sys.exit("set CONCLAVE_TEST_PG to a Postgres server for tests")
DB = "conclave_search_bench"
MESSAGES, FILES, SECTIONS_PER_FILE, ROOMS = 100_000, 4_000, 50, 120
VIEWER_ROOMS = 40

COMMON = """borrower lender facility covenant leverage ebitda margin quarter revenue maturity tranche senior secured term loan
amendment consent waiver default interest coverage ratio guarantee collateral lien debt capital expenditure working cash flow
forecast budget model sponsor equity valuation multiple peer market rate spread hedge index pricing fee commitment agent notice
payment schedule asset sale basket permitted indebtedness restriction dividend subsidiary report audit financial statement
compliance certificate officer board memo committee approval credit risk rating sector industry customer supplier contract""".split()


def text(rng: random.Random, words: list[str], weights: list[float], n: int) -> str:
    return " ".join(rng.choices(words, cum_weights=weights, k=n))


def fill(url: str) -> None:
    from conclave_db import apply_migrations

    apply_migrations(url)
    rng = random.Random(7)
    words = COMMON + [
        f"{a}{b}{c}"
        for a in ("bar", "cor", "del", "fen", "gal", "hol", "kel", "lom", "mar", "nor")
        for b in "aeiou"
        for c in ("ton", "vik", "dex", "ric", "sen", "mond", "bury", "field", "wick", "stad")
    ]
    words += [f"NW-{i}" for i in range(2000)]
    weights, total = [], 0.0
    for i in range(len(words)):
        total += 1 / (i + 3)
        weights.append(total)
    with psycopg.connect(url) as conn:
        conn.execute(
            "insert into acg_group (group_id, display_name) values ('g0', 'Bench') on conflict do nothing"
        )
        for i in range(200):
            conn.execute(
                "insert into principal (principal_id, display_name) values (%s, %s)", (f"u{i}", f"Person {i}")
            )
        conn.execute("insert into principal_group (principal_id, group_id) values ('u0', 'g0')")
        mine = conn.execute("insert into label (all_of) values ('{g0}') returning label_id").fetchone()[0]
        other = conn.execute("insert into label (all_of) values ('{g9}') returning label_id").fetchone()[0]
        for r in range(ROOMS):
            conn.execute(
                "insert into space (space_id, kind, name, created_by, current_epoch) values (%s, 'private', %s, 'u1', 5)",
                (f"s{r}", f"Room {words[len(COMMON) + r]}"),
            )
            people = {f"u{rng.randrange(1, 200)}" for _ in range(8)} | ({"u0"} if r < VIEWER_ROOMS else set())
            for p in people:
                conn.execute(
                    "insert into space_member (space_id, principal_id, joined_epoch) values (%s, %s, %s)",
                    (f"s{r}", p, 3 if p == "u0" and r < 5 else 1),
                )
        with conn.cursor().copy(
            "copy message (message_id, space_id, epoch, author, kind, body, label_ids, thread_root_id, created_at) from stdin"
        ) as c:
            for i in range(MESSAGES):
                agent = i % 4 == 3
                room = 0 if i % 10 == 0 else rng.randrange(ROOMS)
                body = text(rng, words, weights, 120 if agent else 18)
                c.write_row(
                    (
                        f"m{i:06d}",
                        f"s{room}",
                        1 + i * 5 // MESSAGES,
                        "agent:lead" if agent else f"u{rng.randrange(200)}",
                        "agent" if agent else "chat",
                        psycopg.types.json.Jsonb({"text": body}),
                        [other] if i % 50 == 0 else [mine] if i % 7 == 0 else [],
                        None,
                        f"2025-{1 + i * 12 // MESSAGES:02d}-{1 + i % 28:02d}T{i % 24:02d}:{i % 60:02d}:00Z",
                    )
                )
        for f in range(FILES):
            conn.execute(
                """insert into artifact (artifact_id, space_id, epoch, label_ids, uri, kind, name, title, series_id, uploaded_by, created_at)
                   values (%s, %s, %s, %s, 's3://b', 'pdf', %s, %s, %s, 'u1', %s)""",
                (
                    f"a{f}",
                    f"s{rng.randrange(ROOMS)}",
                    1 + f % 5,
                    [other] if f % 50 == 0 else [],
                    name := f"{text(rng, words, weights, 3)} {f}.pdf",
                    name,
                    f"a{f}",
                    f"2025-{1 + f * 12 // FILES:02d}-11T00:00:00Z",
                ),
            )
        with conn.cursor().copy(
            "copy space_file_chunk (chunk_id, artifact_id, space_id, epoch, page, ord, heading, text) from stdin"
        ) as c:
            for f in range(FILES):
                for n in range(SECTIONS_PER_FILE):
                    c.write_row((f"a{f}#{n}", f"a{f}", "s0", 1, n + 1, n, "", text(rng, words, weights, 150)))
    with psycopg.connect(url, autocommit=True) as conn:
        conn.execute("vacuum analyze")


SEARCHES = {
    "a rare word": {"q": "holuwick"},
    "a code": {"q": "NW-1500"},
    "a common word": {"q": "covenant"},
    "two common words": {"q": "leverage covenant"},
    "four common words": {"q": "senior secured term loan"},
    "a quoted phrase": {"q": '"interest coverage ratio"'},
    "three letters": {"q": "cov"},
    "a common word, one room": {"q": "covenant", "space_id": "s0"},
    "a common word, one person": {"q": "covenant", "person_id": "u7"},
    "a common word, not another": {"q": "covenant -leverage"},
    "nothing matches": {"q": "zzyzx covenant"},
    "results page, 50 files": {"q": "leverage covenant", "kinds": ["file"], "limit": 50},
    "newest first": {"q": "covenant", "sort": "newest", "limit": 20},
    "a filter alone": {"q": "from:agent", "limit": 20},
}


def main() -> None:
    url = f"{BASE}/{DB}"
    with psycopg.connect(f"{BASE}/postgres", autocommit=True) as conn:
        there = conn.execute("select 1 from pg_database where datname = %s", (DB,)).fetchone()
        if not there:
            conn.execute(f"create database {DB}")
    os.environ |= {
        "CONCLAVE_APP_DB_URL": url,
        "CONCLAVE_SERVICE_AUTH": "static",
        "CONCLAVE_SERVICE_TOKEN": "bench",
        "CONCLAVE_BROKER_KEY_FILE": os.path.join(tempfile.mkdtemp(), "broker.pem"),
    }
    if not there:
        began = time.perf_counter()
        try:
            fill(url)
        except BaseException:
            with psycopg.connect(f"{BASE}/postgres", autocommit=True) as conn:
                conn.execute(f"drop database {DB} with (force)")
            raise
        print(f"filled in {time.perf_counter() - began:.0f} s")
    if "--explain" in sys.argv:
        with psycopg.connect(url, autocommit=True) as conn:
            conn.execute(f"alter database {DB} set session_preload_libraries = 'auto_explain'")
            conn.execute(f"alter database {DB} set auto_explain.log_min_duration = 40")
            conn.execute(f"alter database {DB} set auto_explain.log_analyze = on")
            conn.execute(f"alter database {DB} set client_min_messages = log")

    from fastapi.testclient import TestClient
    from session_svc.app import app

    c = TestClient(app, headers={"Authorization": "Bearer bench", "X-Conclave-Service": "bench"})

    def measure(name: str, call) -> None:
        r = call()
        r.raise_for_status()
        times = []
        for _ in range(15):
            began = time.perf_counter()
            r = call()
            times.append((time.perf_counter() - began) * 1000)
        body = r.json()
        n = sum(len(g["items"]) for g in body["groups"]) if "groups" in body else len(body["messages"])
        late = "  ran out of time" if body.get("incomplete") else ""
        print(
            f"{name:32} {statistics.median(times):6.0f} ms   slowest {max(times):6.0f} ms   {n:3} shown{late}"
        )

    for name, body in SEARCHES.items():
        measure(name, lambda body=body: c.post("/v1/search", params={"viewer": "u0"}, json=body))
    page = {"viewer": "u0", "limit": 60}
    measure("newest page of a long room", lambda: c.get("/v1/spaces/s0/messages/page", params=page))
    measure(
        "a page around an old message",
        lambda: c.get("/v1/spaces/s0/messages/page", params={**page, "around": "m050020"}),
    )
    if "--keep" not in sys.argv:
        with psycopg.connect(f"{BASE}/postgres", autocommit=True) as conn:
            conn.execute(f"drop database {DB} with (force)")


if __name__ == "__main__":
    main()
