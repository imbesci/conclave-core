# Working in conclave-core

The services that hold the firm's data and decide who may see and do what. How they work is in the [README](README.md); this file is how to write code here.

## The rules

These rules are required for every change, whether a person or an agent makes it. Someone who has never seen this repo should find the right file from the folder names and understand it in one read.

**Files and folders**

- One file does one job, and its name says which. If you need "and" to describe it, split it.
- Aim for under 300 lines. Split a file before it reaches 500. Tests may be a little longer.
- Group by what the product does (`approvals/`, `documents/`), not by kind of code. When a folder has more than about 12 files, give the topics inside it folders of their own.
- Use plain, specific names. Never `utils`, `misc`, `common`, `helpers2`, `part1` or `new_`, and no abbreviation the product itself doesn't use.
- Import from the file that defines the thing. No re-export files and no compatibility aliases; when something moves, update every caller in the same change.

**Functions**

- One function is one step. Aim for under 40 lines, and split it before it reaches 100. `tests/house_rules` fails at 100. Tests are not counted.
- A long job reads as a short list of named steps. Return early instead of nesting.
- State that several steps need is one named object, not ten parameters that travel together.
- Name each shared shape once and import it. Don't write the same type out twice.

**Comments**

- Don't write comments. Make the name or the structure say it instead.
- The exceptions are lines a tool reads (`# noqa`, `# fmt: skip`, `# type: ignore`) and SQL migrations, Cedar policies and configuration files.

**Changes**

- Tidying and changing behaviour are separate commits. A tidying commit changes no result, message, route, log event or stored value.
- Leave no dead code, unused options or commented-out lines.
- Fix the rule break you touch; don't copy it because the file next door does it.
- When a file moves or is renamed, correct the README and this file in the same change.

## Where things go

| Path | What belongs there |
| --- | --- |
| `services/session-svc/src/session_svc/<domain>/` | One folder per product area: `spaces`, `tasks`, `documents`, `approvals`, `calculators`, `claims` and so on |
| `services/broker-svc/` | Minting and checking tool tokens |
| `services/policy-svc/` | Policy decisions |
| `packages/` | Code that more than one service or repo uses: database, labels, policy, telemetry, the MCP kit, shared contracts |
| `tests/<domain>/` | Tests of session-svc and broker-svc. A package's own tests are in the package |

## Python

- Python 3.12, `ruff` with 110 columns. Type every function's parameters and result.
- A domain folder has `schemas.py` for request and response models, `router.py` for its routes, and plainly named modules for the work. A folder with several routers calls them `<topic>_router.py`. When the routes outgrow one file they go in `routes/`, one topic per file.
- A route is thin: it checks who is asking, calls one domain function and returns the result. SQL and rules live in the domain function.
- Modules that register things expose `add_<topic>_routes(router, …)` or `add_<topic>_tools(server, …)`. Nothing registers itself as a side effect of being imported, except where a package's `__init__.py` exists for that.
- A check raises one refusal exception that carries the reason. Don't pass error tuples around.
- Docstrings are allowed only where they earn their place: on a module or function whose purpose the name can't carry, and wherever a framework shows them (API descriptions, tool descriptions, command help). They are part of the program there, so changing one changes behaviour.

## Rules of this repo

- **Access is visible.** A route that returns room content must itself call a function that reaches `access.viewer_access`. Passing that function to `to_thread` as an argument hides the call; use `to_thread(lambda: open_thing(...))`. Code behind a content route never decides by `is_compliance`, a role name or `can()`. `tests/access/guard` checks all of this.
- A function that expects an open transaction ends in `_in_tx` and never commits.
- Migrations are only ever added. Never edit one that has been released, and keep the comments in SQL and Cedar files: they are the record of why.
- Other repos test against this one, and their CI uses `main` here. Before renaming anything in `session_svc` or `packages/`, search edge, sandbox and data for it, and push core first.
- `tests/scenario_cases.json` stays where it is. Edge reads it to prove that both calculator engines agree.

## Tests

- `tests/<domain>/[<subject>/]test_<topic>.py`, with the same domain names as the source.
- Shared helpers go in that folder's `helpers.py` and fixtures in its `conftest.py`. Import them absolutely: `from tests.<domain>.helpers import …`.
- A test passes alone and in any order. The database goes back to its starting rows before each file (`tests/clean_database.py`), so never rely on what another file left behind.
- Patch a function where it is looked up, not where it is defined.

## Before you say it is done

```bash
# needs Postgres 16 with pgvector, see the README
uv sync --locked --all-packages
uv run ruff check .
uv run ruff format --check .
uv run pytest
```

All of it must pass. If something can't be run, say so.
