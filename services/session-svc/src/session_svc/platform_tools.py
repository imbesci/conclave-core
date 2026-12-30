"""Tools that let an agent use Conclave itself for a person: finding their work and what is waiting for them. Those that
make something are in ``platform_making``.

``Acting`` says for whom and within what limits. It is worked out here from the run, never from what the model sends, and
the tools below it take nothing else, so another way in only has to work out its own ``Acting``. They return what they
read as well, for ``read_log``: what a run has read limits where it may write.

An answer is seen by everybody in its room. So outside a person's own session a search covers only what all of them may
open, and says the same whether or not there is more.
"""

from __future__ import annotations

from dataclasses import dataclass, replace
from typing import Any

from conclave_db import Database
from conclave_policy import barrier_conflicts
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from .brief import MAX_LINES, brief_lines
from .config_common import check_tool_policy_allowed, workflow_for_task
from .room_files import AgentsOrCoreCaller, active_task, log_reads
from .search_api import SearchIn, run_search
from .search_query import MAX_QUERY_CHARS
from .search_sources import AGENT, Room, Viewer, load_viewer

SERVER = "conclave"
FIND_WORK = f"{SERVER}.find_work"
EXCERPT_CHARS = 450
# What counts as work, what to call it, and the tool that reads it: a run that may not use that doesn't find it here either.
KINDS = {
    "message": ("message", None),
    "answer": ("answer", None),
    "file": ("file", "room_files.search"),
    "scenario": ("calculator", "scenarios.read"),
    "diagram": ("diagram", "diagrams.read"),
    "grid": ("review grid", "grids.read"),
    "note": ("note", "memory.read"),
}
NEEDS = ("waiting", "alerts", "mentions", "finished", "monitors")
PRIVATE_SCOPE = "Searched everything this person can open in Conclave."
# Word for word the same however much was left out, or it would tell the room that there is something to find.
SHARED_SCOPE = (
    "Searched only what everyone in this room can open. Tell the person that they can ask the same in a private session "
    "to search everything they can open themselves."
)
SHARED_PROBLEM = "One of the filters doesn't match a room, person, kind or date that everyone in this room shares."
UNCHECKED = "Some of what may be waiting couldn't be checked just now. Say so, and that their inbox has the full list."
NOT_PRIVATE = "What is waiting for a person is private. Suggest that they ask in a private session or open their inbox."

Read = tuple[str, list[int], dict[str, Any]]


@dataclass(frozen=True)
class Acting:
    """The person a tool works for, what the answer may be made of, and whether only they will see it."""

    reach: Viewer
    alone: bool
    kinds: frozenset[str]
    skip: frozenset[str] = frozenset()  # the question being answered always matches itself


class FindIn(BaseModel):
    query: str = Field(default="", max_length=MAX_QUERY_CHARS)
    newest: bool = False
    limit: int = Field(default=4, ge=1, le=8)


def _joinable_rooms(conn, space: dict, rooms: dict[str, Room]) -> set[str]:
    """Division rooms that whoever may join ``space`` later, and read back in it, could join as well."""
    ways_in = [set(a) for a in space["admission"] or []]
    pairs = barrier_conflicts(conn)
    walled_off = {b: {x for p in pairs if b in p for x in p if x != b} for b in {b for p in pairs for b in p}}
    # Who can never join here. Only the room's own setting counts: the members who keep somebody out today may leave.
    kept_out = {c for b in space["barriers"] or [] for c in walled_off.get(b.strip().lower(), ())}
    return {
        r["space_id"]
        for r in conn.execute(
            """select s.space_id, s.admission, s.barriers || array(
                        select distinct b from (
                          select pb.barrier as b from space_member m join principal_barrier pb using (principal_id)
                          where m.space_id = s.space_id
                          union
                          select p.barrier as b from space_member m join principal p using (principal_id)
                          where m.space_id = s.space_id and p.barrier is not null
                        ) u) as barriers
               from space s where s.space_id = any(%s) and s.kind = 'division'""",
            (list(rooms),),
        ).fetchall()
        if ways_in
        and all(any(set(alt) <= way for alt in r["admission"] or []) for way in ways_in)
        and all(walled_off.get(b.strip().lower(), set()) <= kept_out for b in r["barriers"])
    }


def _shared_reach(conn, space: dict, who: Viewer, min_epoch: int) -> Viewer:
    """``who`` cut down to the rooms, and the parts of them, that everyone in ``space`` may open."""
    here = space["space_id"]
    others = [
        r["principal_id"]
        for r in conn.execute(
            """select m.principal_id from space_member m join principal p using (principal_id)
               where m.space_id = %s and m.principal_id <> %s and p.active and not p.is_service""",
            (here, who.principal_id),
        ).fetchall()
    ]
    rooms = {k: r for k, r in who.rooms.items() if k != here}
    # A linked Teams channel has readers nobody here knows of.
    linked = conn.execute(
        "select 1 from channel_binding where space_id = %s and provider = 'teams' and enabled and deleted_at is null limit 1", (here,)
    ).fetchone()
    if linked:
        rooms = {}
    elif space["kind"] != "private":
        rooms = {k: rooms[k] for k in _joinable_rooms(conn, space, rooms)}
    if rooms and others:
        since = {
            r["space_id"]: r["since"]
            for r in conn.execute(
                # Somebody whose information-barrier exception has run out is as good as gone from that room.
                """select m.space_id, max(m.joined_epoch) as since from space_member m
                   where m.space_id = any(%s) and m.principal_id = any(%s) and not exists (
                     select 1 from wall_crossing w where w.space_id = m.space_id and w.principal_id = m.principal_id
                       and w.status = 'approved' and w.expires_at <= now())
                   group by m.space_id having count(*) = %s""",
                (list(rooms), others, len(others)),
            ).fetchall()
        }
        rooms = {
            k: replace(rooms[k], since=max(rooms[k].since, at)) if rooms[k].kind == "private" else rooms[k]
            for k, at in since.items()
        }
    if here in who.rooms:
        rooms[here] = replace(who.rooms[here], since=max(who.rooms[here].since, min_epoch))
    return replace(who, rooms=rooms)


def _own_workflow(conn, task: dict, space: dict) -> bool:
    """Whether this is a run of the person's own workflow that only they see. Not one that something from outside set off:
    nobody is there to notice what that text makes the agent look for."""
    wf = workflow_for_task(conn, task)
    return bool(
        wf
        and wf["scope"] == "user"
        and wf["owner_principal_id"] == task["requested_by"]
        and not wf["untrusted_trigger"]
        and is_alone(conn, space)
    )


def check_person(conn, task: dict, space: dict, tool: str) -> Viewer:
    """The person a run's tool call is for. 403 when the tool is off, or nobody asked for this run in a
    conversation. Finding work also works in a person's own workflow, which only reads and answers only them."""
    blocked = check_tool_policy_allowed(conn, task, space, tool)
    if blocked is not None:
        raise HTTPException(403, blocked)
    from .platform_making import MAKERS, ensure_actions_registered
    from .tool_approvals import require_promoted_tool_approval

    ensure_actions_registered()
    if tool not in MAKERS:
        require_promoted_tool_approval(conn, task, tool)
    root = conn.execute("select purpose from task where task_id = %s", (task["root_task_id"],)).fetchone()
    person = conn.execute("select is_service from principal where principal_id = %s", (task["requested_by"],)).fetchone()
    asked = bool(root) and (root["purpose"] == "chat" or (tool == FIND_WORK and _own_workflow(conn, task, space)))
    if not asked or not person or person["is_service"]:
        raise HTTPException(403, "this only works in a conversation with a person")
    who = load_viewer(conn, task["requested_by"])
    if space["space_id"] not in who.rooms:
        raise HTTPException(403, "this person is no longer in this room")
    return who


def is_alone(conn, space: dict) -> bool:
    """Whether what is said in this room is seen by one person only."""
    members = conn.execute("select count(*) as n from space_member where space_id = %s", (space["space_id"],)).fetchone()["n"]
    return space["kind"] == "personal" and members == 1


def acting_for_task(conn, task_id: str, tool: str) -> tuple[dict, Acting]:
    """Whom a run's tool call that reads is for, and what it may find for them here."""
    task, space, min_epoch, permitted = active_task(conn, task_id)
    who = check_person(conn, task, space, tool)
    who = replace(who, labels=who.labels & permitted)
    alone = is_alone(conn, space)
    asked = conn.execute(
        """select m.message_id from message m join task t using (task_id)
           where t.root_task_id = %s and m.kind = 'task'""",  # the index on message.task_id has only these
        (task["root_task_id"],),
    ).fetchall()
    return task, Acting(
        reach=who if alone else _shared_reach(conn, space, who, min_epoch),
        alone=alone,
        kinds=frozenset(
            k for k, (_, reads) in KINDS.items()
            # A conversation gets the room's notes whatever its agent's tools are, as in ``memory_history_api``.
            if not reads or check_tool_policy_allowed(conn, task, space, reads, check_scope=k != "note", enforce_promoted_approval=False) is None
        ),
        skip=frozenset(r["message_id"] for r in asked),
    )


def find_work(conn, acting: Acting, body: FindIn) -> tuple[dict, list[Read]]:
    out = run_search(
        conn,
        acting.reach,
        SearchIn(
            q=body.query, kinds=sorted(acting.kinds), sort="newest" if body.newest else "best",
            limit=min(50, body.limit + 1 + len(acting.skip)),
        ),
    )  # fmt: skip
    items, reads, more = [], [], False
    for source, found in out.groups:
        # Without its labels a hit can't be followed to where it is written next, so it isn't given out.
        hits = [h for h in found.hits if h.labels is not None and h.id not in acting.skip]
        # A place to go on from can come from rows that were then left out, which a shared room mustn't hear of.
        more = more or len(hits) > body.limit or (acting.alone and found.next_key is not None)
        for h in hits[: body.limit]:
            excerpt = out.ask.query.snippet(h.text, EXCERPT_CHARS)[0] if h.text else ""
            title = h.title or f"{KINDS[source.kind][0].capitalize()} from {'an agent' if h.author_id == AGENT else h.author_name}"
            item_out: dict[str, Any] = {
                "id": h.id,
                "item_id": h.id,
                "kind": KINDS[source.kind][0],
                "read_kind": source.kind,
                "title": title,
                "excerpt": excerpt,
                "room": acting.reach.rooms[h.space_id].name,
                "space_id": h.space_id,
                "by": "an agent" if h.author_id == AGENT else h.author_name,
                "at": h.created_at,
                "link": h.link,
            }
            if source.kind in ("file", "scenario", "diagram"):
                item_out["artifact_id"] = h.id
            elif source.kind == "grid":
                item_out["grid_id"] = h.id
            elif source.kind in ("message", "answer"):
                item_out["message_id"] = h.id
            elif source.kind == "note":
                item_out["memory_id"] = h.id
            items.append(item_out)
            reads.append((h.id, sorted(h.labels), {"kind": "passage", "title": title, "text": excerpt or title, "from_space": h.space_id}))
    problems = out.problems if acting.alone else [SHARED_PROBLEM] * bool(out.problems)
    return {
        "items": items,
        "more": more,
        "incomplete": out.incomplete,
        "problems": problems,
        "scope": PRIVATE_SCOPE if acting.alone else SHARED_SCOPE,
    }, reads


def needs_me(conn, acting: Acting) -> tuple[dict, list[Read]]:
    if not acting.alone:
        raise HTTPException(403, NOT_PRIVATE)
    since, found, failed = brief_lines(conn, acting.reach.principal_id, only=NEEDS)
    sections, labels = [], set()
    for _, title, lines in found:
        items = []
        for x in lines[:MAX_LINES]:
            # Without labels, or with ones this run may not read, only the wording that is safe anywhere.
            open_text = x.labels is not None and x.labels <= acting.reach.labels
            if open_text:
                labels |= x.labels
            items.append({"text": x.text if open_text else x.safe or x.text, "link": x.link, "at": x.at})
        sections.append({"title": title, "total": len(lines), "items": items})
    text = "\n".join(f"{s['title']}: {i['text']}" for s in sections for i in s["items"]) or ("" if failed else "Nothing is waiting.")
    evidence = {"kind": "passage", "title": "What is waiting", "text": text[:4000]}
    reply = {"sections": sections, "since": since, "incomplete": failed, **({"note": UNCHECKED} if failed else {})}
    return reply, [("needs_me", sorted(labels), evidence)]


def build_platform_tools_router(db: Database) -> APIRouter:
    router = APIRouter()

    @router.post("/v1/tasks/{task_id}/conclave/find-work")
    def find_work_for_task(task_id: str, body: FindIn, _=AgentsOrCoreCaller) -> dict:
        with db.tx() as conn:
            task, acting = acting_for_task(conn, task_id, FIND_WORK)
            reply, reads = find_work(conn, acting, body)
            log_reads(conn, task, SERVER, reads)
            return reply

    @router.post("/v1/tasks/{task_id}/conclave/needs-me")
    def needs_me_for_task(task_id: str, _=AgentsOrCoreCaller) -> dict:
        with db.tx() as conn:
            task, acting = acting_for_task(conn, task_id, f"{SERVER}.needs_me")
            reply, reads = needs_me(conn, acting)
            log_reads(conn, task, SERVER, reads)
            return reply

    return router
