"""Tools that let an agent use Conclave itself for a person: finding their work, what is waiting for them, and starting
a session.

``Acting`` says for whom and within what limits. It is worked out here from the run, never from what the model sends, and
the tools below it take nothing else, so another way in only has to work out its own ``Acting``. They return what they
read as well, for ``read_log``: what a run has read limits where it may write.

An answer is seen by everybody in its room. So outside a person's own session a search covers only what all of them may
open, and says the same whether or not there is more.

Making something always needs the person's confirmation of exactly that (``CONFIRM_TOOLS`` in ``approval_engine``). It is
checked twice by the same rules: before they are asked (``check_proposal``) and when it is done.
"""

from __future__ import annotations

from dataclasses import dataclass, replace
from typing import Any

from conclave_db import Database
from conclave_labels import label_set_readable
from conclave_policy import barrier_conflicts
from conclave_service import new_id
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from .approval_engine import call_digest
from .brief import MAX_LINES, brief_lines
from .config_common import canonical_tool_args, check_tool_policy_allowed
from .epochs import epoch_info
from .helpers import _context_label_set
from .room_files import AgentsOrCoreCaller, active_task, log_reads
from .search_api import SearchIn, run_search
from .search_query import MAX_QUERY_CHARS
from .search_sources import AGENT, Room, Viewer, load_viewer
from .spaces_api import open_personal_session
from .tasks_api import start_chat_run

SERVER = "conclave"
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

START = f"{SERVER}.start_session"
MAX_SESSIONS = 3  # from one request
MAX_TITLE, MAX_BRIEF = 120, 8000
NOT_THERE = "this includes information that this person can't take into a session of their own"
STARTED = "An agent is working on it there. Give the person the link as [title](link). The session is private to them."
STARTED_SHARED = (
    "An agent is working on it there. The session is private to the person and others read this room: say only that it is "
    "ready, with the link as [your new session](link), and repeat neither its title nor its brief."
)

Read = tuple[str, list[int], dict[str, Any]]


@dataclass(frozen=True)
class Acting:
    """The person a tool works for, what the answer may be made of, and whether only they will see it."""

    reach: Viewer
    alone: bool
    kinds: frozenset[str]
    skip: frozenset[str] = frozenset()  # the question being answered always matches itself


class StartIn(BaseModel):
    title: str = Field(max_length=1000)
    brief: str = Field(max_length=50_000)
    call_id: str = Field(min_length=1, max_length=200)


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
                        select distinct p.barrier from space_member m join principal p using (principal_id)
                        where m.space_id = s.space_id and p.barrier is not null) as barriers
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
    # A linked Slack or Teams channel has readers nobody here knows of.
    linked = conn.execute(
        "select 1 from channel_binding where space_id = %s and enabled and deleted_at is null limit 1", (here,)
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


def _check_person(conn, task: dict, space: dict, tool: str) -> Viewer:
    """The person a run's tool call is for. 403 when the tool is off, or nobody asked for this run in a conversation."""
    blocked = check_tool_policy_allowed(conn, task, space, tool)
    if blocked is not None:
        raise HTTPException(403, blocked)
    root = conn.execute("select purpose from task where task_id = %s", (task["root_task_id"],)).fetchone()
    person = conn.execute("select is_service from principal where principal_id = %s", (task["requested_by"],)).fetchone()
    if not root or root["purpose"] != "chat" or not person or person["is_service"]:
        raise HTTPException(403, "this only works in a conversation with a person")
    who = load_viewer(conn, task["requested_by"])
    if space["space_id"] not in who.rooms:
        raise HTTPException(403, "this person is no longer in this room")
    return who


def _alone(conn, space: dict) -> bool:
    """Whether what is said in this room is seen by one person only."""
    members = conn.execute("select count(*) as n from space_member where space_id = %s", (space["space_id"],)).fetchone()["n"]
    return space["kind"] == "personal" and members == 1


def acting_for_task(conn, task_id: str, tool: str) -> tuple[dict, Acting]:
    """Whom a run's tool call that reads is for, and what it may find for them here."""
    task, space, min_epoch, permitted = active_task(conn, task_id)
    who = _check_person(conn, task, space, tool)
    who = replace(who, labels=who.labels & permitted)
    alone = _alone(conn, space)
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
            if not reads or check_tool_policy_allowed(conn, task, space, reads, check_scope=k != "note") is None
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
            items.append(
                {
                    "id": h.id,
                    "kind": KINDS[source.kind][0],
                    "title": title,
                    "excerpt": excerpt,
                    "room": acting.reach.rooms[h.space_id].name,
                    "by": "an agent" if h.author_id == AGENT else h.author_name,
                    "at": h.created_at,
                    "link": h.link,
                }
            )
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


# ---------------------------------------------------------------------------------------------- starting a session
def _may_start(conn, task: dict, args: dict, call_id: str) -> tuple[dict, str, list[int]]:
    """The room a new session is asked from, whom it is for and the restrictions its brief carries. 4xx when it can't be."""
    from .compliance import expire_wall_crossings

    if not args["title"] or not args["brief"]:
        raise HTTPException(422, "give the session a title and a brief")
    if len(args["title"]) > MAX_TITLE or len(args["brief"]) > MAX_BRIEF:
        raise HTTPException(422, f"keep the title under {MAX_TITLE} characters and the brief under {MAX_BRIEF}")
    expire_wall_crossings(conn, space_id=task["space_id"])
    # Read again: that may have ended the run.
    task = conn.execute("select * from task where task_id = %s", (task["task_id"],)).fetchone()
    if task["status"] != "running":
        raise HTTPException(409, f"task is {task['status']}")
    space = conn.execute("select * from space where space_id = %s", (task["space_id"],)).fetchone()
    # Unlike a search it reads nothing here, so it may go on after somebody joined the room.
    who = _check_person(conn, task, space, START)
    if conn.execute("select 1 from agent_made where object_id = %s and tool = %s", (space["space_id"], START)).fetchone():
        raise HTTPException(403, "a session that an agent started can't start another one")
    others = conn.execute(
        """select count(*) as n from approval a join task t using (task_id)
           where t.root_task_id = %s and a.tool = %s and a.status in ('pending', 'approved') and a.args_digest <> %s""",
        (task["root_task_id"], START, call_digest(args, call_id)),
    ).fetchone()["n"]
    if others >= MAX_SESSIONS:
        raise HTTPException(429, f"at most {MAX_SESSIONS} sessions can be started from one request")
    labels = _context_label_set(conn, task)
    if not label_set_readable(labels, who.labels):
        raise HTTPException(403, NOT_THERE)
    return space, who.principal_id, labels


def check_proposal(conn, task: dict, tool: str, args: dict, call_id: str) -> dict:
    """What the card asks the person to confirm. Refuses here what would be refused afterwards."""
    if tool != START:
        raise HTTPException(400, "unknown tool")
    _may_start(conn, task, args, call_id)
    return {
        "fields": [["Title", args["title"]], ["Who can see it", "Only you"], ["What happens", "An agent starts on this brief"]],
        "text": args["brief"],
    }


def one_at_a_time(conn, root_task_id: str) -> None:
    """Until this transaction ends, no other call from the same request is checked, counted or carried out."""
    conn.execute("select pg_advisory_xact_lock(hashtext(%s))", (f"conclave.agent_made:{root_task_id}",))


def start_session(conn, task_id: str, args: dict, call_id: str) -> dict:
    task = conn.execute("select * from task where task_id = %s", (task_id,)).fetchone()
    if not task:
        raise HTTPException(404, "unknown task")
    one_at_a_time(conn, task["root_task_id"])  # so that a call sent twice finds what the first one made
    made = conn.execute(
        """select m.object_id, s.name from agent_made m join space s on s.space_id = m.object_id
           where m.task_id = %s and m.call_id = %s""",
        (task_id, call_id),
    ).fetchone()
    if made:
        return _started(conn, task, made["object_id"], made["name"])
    space, person, labels = _may_start(conn, task, args, call_id)
    ok = conn.execute(
        """select approval_id from approval where task_id = %s and tool = %s and args_digest = %s and status = 'approved'
             and approver = %s and stages -> 0 ->> 'decided_by' = approver""",
        (task_id, START, call_digest(args, call_id), person),
    ).fetchone()
    if not ok:
        raise HTTPException(403, "this hasn't been confirmed")
    conn.execute("select set_config('conclave.actor', %s, true)", (f"{person} (through an agent)",))
    new = open_personal_session(conn, person, args["title"])
    if not label_set_readable(labels, set(epoch_info(conn, new["space_id"], new["epoch"])["permitted_label_ids"])):
        raise HTTPException(403, NOT_THERE)
    run = start_chat_run(conn, new["space_id"], person, args["brief"], {"by_agent": True}, label_ids=labels)
    _carry_reads(conn, task, space, run)
    conn.execute(
        """insert into agent_made (made_id, tool, made_for, task_id, root_task_id, call_id, approval_id, object_kind, object_id)
           values (%s, %s, %s, %s, %s, %s, %s, 'space', %s)""",
        (new_id("mad"), START, person, task_id, task["root_task_id"], call_id, ok["approval_id"], new["space_id"]),
    )
    return _started(conn, task, new["space_id"], new["name"])


def _carry_reads(conn, source: dict, room: dict, run: dict) -> None:
    """The brief comes from what the source run read, so the new run starts out as if it had read that too: with the same
    labels, the rooms it came from, and outside content still counted as such."""
    outside = conn.execute(
        """select exists (select 1 from read_log where root_task_id = %s and (server not in ('memory', 'history')
             or coalesce((evidence ->> 'untrusted')::boolean, false))) as u""",
        (source["root_task_id"],),
    ).fetchone()["u"]
    read = conn.execute(
        """select label_id, array_agg(distinct evidence ->> 'from_space') filter (where evidence ? 'from_space') as rooms
           from read_log where root_task_id = %s group by label_id""",
        (source["root_task_id"],),
    ).fetchall()
    labels = sorted(r["label_id"] for r in read)
    rooms = {room["space_id"], *(s for r in read for s in r["rooms"] or [])}
    # As 'history', which is never shown as a source of an answer.
    log_reads(conn, run, "history", [(f"brief:{r}", labels, {"from_space": r, "untrusted": outside}) for r in sorted(rooms)])


def _started(conn, task: dict, space_id: str, name: str) -> dict:
    """What the agent hears. Where others read along it isn't given the title to repeat."""
    asked_in = conn.execute("select * from space where space_id = %s", (task["space_id"],)).fetchone()
    link = f"/spaces/{space_id}"
    if _alone(conn, asked_in):
        return {"title": name, "link": link, "note": STARTED}
    return {"link": link, "note": STARTED_SHARED}


def build_platform_tools_router(db: Database) -> APIRouter:
    router = APIRouter()

    @router.post("/v1/tasks/{task_id}/conclave/find-work")
    def find_work_for_task(task_id: str, body: FindIn, _=AgentsOrCoreCaller) -> dict:
        with db.tx() as conn:
            task, acting = acting_for_task(conn, task_id, f"{SERVER}.find_work")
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

    @router.post("/v1/tasks/{task_id}/conclave/start-session")
    def start_session_for_task(task_id: str, body: StartIn, _=AgentsOrCoreCaller) -> dict:
        with db.tx() as conn:
            return start_session(conn, task_id, canonical_tool_args(START, body.model_dump()), body.call_id)

    return router
