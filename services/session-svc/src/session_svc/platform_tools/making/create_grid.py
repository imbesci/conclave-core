from __future__ import annotations

import fnmatch
import re

from fastapi import HTTPException
from pydantic import ValidationError

from session_svc.features.evaluation import is_feature_enabled
from session_svc.files.uploads.room_files import _room_file_min_epoch
from session_svc.grids.contents import grid_room, make_grid
from session_svc.grids.questions.rules import Question
from session_svc.grids.reading import MAX_ROWS
from session_svc.grids.runs.ending import readable_by_space
from session_svc.platform_tools.making.audience import _in_room, _target
from session_svc.platform_tools.making.inputs import MAX_PATTERNS, one_line
from session_svc.platform_tools.making.proposals import Ask, Proposal


def _room_files(conn, ask: Ask, room: dict, only: list[str] | None = None) -> list[dict]:
    """The uploaded files of a room that the person may read, newest first, and whether agents there can. ``only`` these."""
    floor = _room_file_min_epoch(conn, room)
    rows = conn.execute(
        """select artifact_id, name, label_ids, epoch from artifact
           where space_id = %s and uploaded_by is not null and inline_content is null
             and (%s::text[] is null or artifact_id = any(%s)) order by created_at desc, artifact_id""",
        (room["space_id"], only, only),
    ).fetchall()
    return [
        {**f, "usable": f["epoch"] >= floor}
        for f in rows
        if ask.who.can_read(room["space_id"], f["epoch"], f["label_ids"])
    ]


def _named_files(files: list[dict], wanted: list[str]) -> tuple[list[dict], list[str]]:
    """The files meant by ids, links, names or names with * in them, and what matches none."""
    by_id = {f["artifact_id"]: f for f in files}
    by_name: dict[str, list[dict]] = {}
    for f in files:
        by_name.setdefault(f["name"].casefold(), []).append(f)
    names = dict.fromkeys(wanted)
    if sum("*" in n for n in names) > MAX_PATTERNS:
        raise HTTPException(422, f"at most {MAX_PATTERNS} of the files can be given with a *")
    chosen, missing = [], []
    for named in names:
        linked, want = re.search(r"\bart_\w+", named), named.casefold()
        if linked and linked[0] in by_id:
            some = [by_id[linked[0]]]
        elif "*" in want:
            fits = re.compile(fnmatch.translate(re.sub(r"[\[?]", r"[\g<0>]", want))).match
            some = [f for name, same in by_name.items() if fits(name) for f in same]
        else:
            some = by_name.get(want, [])
        chosen += some
        missing += [] if some else [named]
    return chosen, missing


def _old_files(conn, ask: Ask, room: dict, old: list[dict]) -> str:
    """Files for a refusal. The agent repeats it where it was asked, so it gives no name that people there may not know."""
    here = room["space_id"] == ask.space["space_id"]
    given = {n.casefold() for n in ask.args.files}
    known = {
        f["artifact_id"]: f["name"]
        for f in old
        if ask.alone
        or f["name"].casefold() in given
        or (here and readable_by_space(conn, room, f["label_ids"] or []))
    }
    names, more = list(known.values())[:5], len({f["artifact_id"] for f in old}) - min(len(known), 5)
    if not names:
        return f"{more:,} of those files"
    return ", ".join(names) + (f" and {more:,} more of those files" if more else "")


def _grid_find(conn, ask: Ask) -> dict:
    room = _target(conn, ask, ask.args.room)
    files = _room_files(conn, ask, room)
    if not ask.args.files:
        chosen = [f for f in files if f["usable"]]
    else:
        chosen, missing = _named_files(files, ask.args.files)
        if missing:
            raise HTTPException(
                404, f"that room has no file that this person can open called {', '.join(missing[:5])}"
            )
        if old := [f for f in chosen if not f["usable"]]:
            raise HTTPException(
                409,
                f"agents can't read {_old_files(conn, ask, room, old)}, uploaded before the newest member joined: "
                "promote them to the current room or upload again what should be included",
            )
    ids = list(dict.fromkeys(f["artifact_id"] for f in chosen))
    if not ids:
        raise HTTPException(409, "that room has no files that agents can read for this person")
    if len(ids) > MAX_ROWS:
        raise HTTPException(
            409, f"a grid can have up to {MAX_ROWS:,} files, and these are {len(ids):,}: name fewer"
        )
    return {"space_id": room["space_id"], "artifact_ids": ids}


def _questions(ask: Ask) -> list[Question]:
    try:
        return [Question(**q.model_dump()) for q in ask.args.questions]
    except ValidationError as exc:
        raise HTTPException(422, _problem(exc)) from None


_KINDS = {"number": "a number", "date": "a date", "yes_no": "yes or no", "list": "a list"}


def _question_words(n: int, q: Question) -> str:
    kind = f"one of: {', '.join(q.options)}" if q.answer_type == "choice" else _KINDS.get(q.answer_type, "")
    kind += f" in {q.unit}" if q.unit else ""
    words = (
        f"{q.title}: {q.question}"
        + (f" ({kind})" if kind else "")
        + (f"\n{q.guidance}" if q.guidance else "")
    )
    return f"{n}. " + "\n   ".join(words.splitlines())


def _grid_card(conn, ask: Ask, plan: dict) -> Proposal:
    room, seen_by = _in_room(conn, ask, plan, ask.labels)
    person, here = ask.who.principal_id, room["space_id"] == ask.space["space_id"]
    if not is_feature_enabled(conn, "data_rooms", person, space_id=room["space_id"]):
        raise HTTPException(403, "review grids are turned off for this person")
    grid_room(conn, room["space_id"], person, ask.labels)
    known = {f["artifact_id"]: f for f in _room_files(conn, ask, room, plan["artifact_ids"]) if f["usable"]}
    files = [known[a] for a in plan["artifact_ids"] if a in known]
    if len(files) != len(plan["artifact_ids"]):
        raise HTTPException(409, "some of those files are gone, or can't be read any more")
    questions = _questions(ask)
    asked = "\n".join(_question_words(i, q) for i, q in enumerate(questions, 1))
    names = "\n".join(f"- {one_line(f['name'])}" for f in files)
    labels = sorted({*ask.labels, *(x for f in files for x in f["label_ids"] or [])})
    return Proposal(
        [
            ("Title", ask.args.title),
            ("Room", room["name"]),
            ("Who can see it", seen_by),
            ("Files", f"{len(files):,}"),
            ("Questions", str(len(questions))),
            ("What happens", f"Agents work out {len(files) * len(questions):,} answers"),
        ],
        f"Questions\n{asked}\n\nFiles\n{names}",
        plan,
        labels=labels,
        elsewhere=not here or not readable_by_space(conn, room, labels),
    )


def _grid(conn, ask: Ask, plan: dict) -> tuple[str, str]:
    made = make_grid(
        conn,
        plan["space_id"],
        ask.who.principal_id,
        ask.args.title,
        _questions(ask),
        artifact_ids=plan["artifact_ids"],
        label_ids=ask.labels,
    )
    return "grid", made["grid_id"]


def _problem(exc: ValidationError) -> str:
    first = exc.errors()[0]
    where = ".".join(str(x) for x in first["loc"])
    return f"{where}: {first['msg']}" if where else first["msg"]
