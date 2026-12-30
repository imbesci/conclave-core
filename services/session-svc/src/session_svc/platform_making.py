"""Tools with which an agent makes something in Conclave for a person: a new session, a copy of a calculator or diagram in
another of their rooms, a review grid, a post, or a draft of a skill or workflow.

A draft is theirs alone and turned off, so it needs no confirmation. Each of the others always needs the person's
confirmation of exactly that (``CONFIRM_TOOLS`` in ``approval_engine``). Before they are
asked, ``propose`` works out the ``plan`` (which room, files or answer is meant) and the card. The plan is kept with the
approval and is what is carried out, so that a name that means something else by then changes nothing. The same checks run
both times, and what is made goes through the functions the web app uses.
"""

from __future__ import annotations

import fnmatch
import json
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Annotated, Any, Literal

from conclave_contracts import tool_matches
from conclave_db import Database
from conclave_labels import label_set_readable
from conclave_service import new_id
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, BeforeValidator, ConfigDict, Field, StringConstraints, ValidationError

from .approval_engine import call_digest
from .artifacts_api import _scan_inline_dlp
from .content_guard import classify_and_check_room_content
from .diagrams_api import DIAGRAM_KIND, copy_diagram, room_for_diagram_copy
from .epochs import epoch_info
from .features import disabled_tools_for_task, is_feature_enabled
from .file_text import _announce as announce_file_text
from .file_text import copy_text
from .grid_questions import AnswerType, Question
from .grid_read import MAX_COLUMNS, MAX_ROWS
from .grid_runs import readable_by_space
from .grids_api import grid_room, make_grid
from .helpers import _context_label_set, _principal, rooms_behind, task_has_untrusted_reads
from .live import hub
from .messages_api import share_answer, shareable_answer
from .platform_tools import SERVER, check_person, is_alone
from .room_files import AgentsOrCoreCaller, log_reads
from .scenarios_api import SCENARIO_KIND, copy_calculator, room_for_calculator_copy
from .search_sources import Viewer
from .skills import _PLACEHOLDER_RE, SkillCreateIn, SkillParamDef, free_slug, make_skill
from .spaces_api import open_personal_session
from .tasks_api import start_chat_run
from .tool_approvals import requires_default_approval
from .uploads import _division_upload_labels, _room_file_min_epoch
from .verification import message_text
from .viewer_access import visible_artifact_scope
from .workflows_api import TriggerSpecIn, WorkflowIn, make_workflow

START, COPY = f"{SERVER}.start_session", f"{SERVER}.copy_to_room"
GRID, POST = f"{SERVER}.create_grid", f"{SERVER}.post_to_room"
DRAFT = f"{SERVER}.save_draft"
MAX_EACH = 3  # of each kind, from one request
MAX_TITLE, MAX_BRIEF, MAX_POST, MAX_INSTRUCTIONS = 120, 8000, 8000, 16_000
MAX_START_FILES = 25
NAMES_SHOWN = 6
MAX_PATTERNS = 20  # each is held against every file of the room

NO_ROOM = "none of this person's open rooms has that name or link"
NOT_THERE = "this includes information that this person can't take into a session of their own"
NOT_TO_KEEP = "this includes information that this person can't keep in a draft of their own"
NOT_FOR_ALL = "this includes information that not everyone in that room may see"
JOINED = "somebody joined that room after this was confirmed, so ask the person again"



def one_line(value: Any) -> Any:
    """Without line breaks, which could pass for another line of the card."""
    return " ".join(value.split()) if isinstance(value, str) else value


OneLine = Annotated[str, BeforeValidator(one_line), StringConstraints(min_length=1, max_length=MAX_TITLE)]
Named = Annotated[str, StringConstraints(strip_whitespace=True, max_length=300)]


class Input(BaseModel):
    model_config = ConfigDict(extra="ignore")


class StartIn(Input):
    title: OneLine
    brief: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=MAX_BRIEF)]
    files: list[Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=300)]] = Field(
        default_factory=list, max_length=MAX_START_FILES
    )


class CopyIn(Input):
    item: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=300)]
    room: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=300)]


class GridQuestion(Input):
    title: OneLine
    question: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=1000)]
    answer_type: AnswerType = "text"
    unit: Annotated[str, BeforeValidator(one_line), StringConstraints(max_length=20)] = ""
    options: list[OneLine] = Field(default_factory=list, max_length=20)
    guidance: Annotated[str, StringConstraints(strip_whitespace=True, max_length=600)] = ""


class GridIn(Input):
    title: OneLine
    questions: list[GridQuestion] = Field(min_length=1, max_length=MAX_COLUMNS)
    files: list[Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=300)]] = Field(
        default_factory=list, max_length=MAX_ROWS
    )
    room: Named = ""


class PostIn(Input):
    room: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=300)]
    text: Annotated[str, StringConstraints(strip_whitespace=True, max_length=MAX_POST)] = ""
    answer: Named = ""


class DraftInput(Input):
    name: Annotated[str, StringConstraints(strip_whitespace=True, pattern=r"^[a-zA-Z][a-zA-Z0-9_]{0,31}$")]
    label: Annotated[str, BeforeValidator(one_line), StringConstraints(max_length=80)] = ""
    required: bool = True


class DraftIn(Input):
    kind: Literal["skill", "workflow"]
    name: Annotated[str, BeforeValidator(one_line), StringConstraints(min_length=2, max_length=MAX_TITLE)]
    description: Annotated[str, BeforeValidator(one_line), StringConstraints(max_length=400)] = ""
    instructions: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=MAX_INSTRUCTIONS)]
    inputs: list[DraftInput] = Field(default_factory=list, max_length=12)
    schedule: Annotated[str, BeforeValidator(one_line), StringConstraints(max_length=120)] = ""
    timezone: Annotated[str, StringConstraints(strip_whitespace=True, max_length=64)] = ""


@dataclass(frozen=True)
class Ask:
    """One call of one of these tools: whom it is for, where it was asked, and what the run has read."""

    tool: str
    task: dict
    space: dict
    who: Viewer
    args: Any
    labels: list[int]
    alone: bool


@dataclass(frozen=True)
class Proposal:
    """What the card shows, and the plan it stands for."""

    fields: list[tuple[str, str]]
    text: str
    plan: dict[str, Any]
    elsewhere: bool = True  # not about the room it was asked in, or not for everybody there to see
    labels: list[int] = field(default_factory=list)  # what somebody has to be allowed to read to see the card
    rooms: tuple[str, ...] = ()  # where the content comes from, besides the room it was asked in and the one it is for
    link: tuple[str, str] | None = None

    def summary(self) -> dict[str, Any]:
        """What the approval keeps. ``KEPT`` in ``approval_engine`` names the same keys."""
        confirm = {"fields": [[name, one_line(value)] for name, value in self.fields], "text": self.text}
        if self.link:
            confirm["link"] = {"label": self.link[0], "href": self.link[1]}
        rooms = {*self.rooms, *([self.plan["space_id"]] if "space_id" in self.plan else [])}
        return {
            "confirm": confirm, "plan": self.plan, "elsewhere": self.elsewhere, "content_labels": sorted(self.labels),
            "content_rooms": sorted(rooms),
        }  # fmt: skip


@dataclass(frozen=True)
class Maker:
    """How one tool works. ``find`` turns names into a plan, ``card`` checks the plan and words it, ``make`` does it and
    returns ``(kind, id)`` or ``(kind, id, extra_dict)``."""

    args: type[Input]
    card: Callable[[Any, Ask, dict], Proposal]
    make: Callable[[Any, Ask, dict], tuple[str, str] | tuple[str, str, dict[str, Any]]]
    find: Callable[[Any, Ask], dict] = lambda _conn, _ask: {}


def reason_of(exc: HTTPException) -> str:
    """The reason in a refusal, whichever shape its endpoint gives it."""
    d = exc.detail
    return str(d.get("reason") or d.get("message") or "this isn't possible") if isinstance(d, dict) else str(d)


# ------------------------------------------------------------------------------------------------ rooms and people
def _target(conn, ask: Ask, named: str) -> dict:
    """The person's own open room with this link, id or name; the one the run is in when nothing is named."""
    if not named:
        return ask.space
    linked = re.search(r"/spaces/([\w-]+)", named)
    want = linked[1] if linked else named
    rooms = [r for r in ask.who.rooms.values() if not r.archived]
    found = [r for r in rooms if r.space_id == want] or [r for r in rooms if r.name.strip().casefold() == want.casefold()]
    if not found:
        raise HTTPException(404, NO_ROOM)
    if len(found) > 1:
        raise HTTPException(409, "more than one of this person's rooms has that name, so give the room's link")
    return conn.execute("select * from space where space_id = %s", (found[0].space_id,)).fetchone()


def _other(conn, ask: Ask, named: str, instead: str) -> dict:
    room = _target(conn, ask, named)
    if room["space_id"] == ask.space["space_id"]:
        raise HTTPException(409, f"that is this room: {instead}")
    return room


def _planned(conn, ask: Ask, plan: dict) -> dict:
    """The room of a plan, if it is still open and the person still in it."""
    known = ask.who.rooms.get(plan["space_id"])
    if not known or known.archived:
        raise HTTPException(404, NO_ROOM)
    return conn.execute("select * from space where space_id = %s", (plan["space_id"],)).fetchone()


def _members(conn, space_id: str) -> list[dict]:
    return conn.execute(
        """select p.principal_id, p.display_name from space_member m join principal p using (principal_id)
           where m.space_id = %s and p.active and not p.is_service order by p.display_name, p.principal_id""",
        (space_id,),
    ).fetchall()


def _audience(conn, ask: Ask, room: dict) -> tuple[str, list[str]]:
    """Who can see what is made in a room, for the card, and the ids that go in the plan."""
    people = _members(conn, room["space_id"])
    others = [p["display_name"] for p in people if p["principal_id"] != ask.who.principal_id]
    ids = [p["principal_id"] for p in people]
    more = len(others) - NAMES_SHOWN
    names = ", ".join(others[:NAMES_SHOWN]) + (f" and {more} more" if more > 0 else "")
    if room["kind"] == "division":
        return f"Anyone who can open this division room{f', now you, {names}' if others else ''}", ids
    return (f"You, {names}" if others else "Only you"), ids


def _nobody_new(conn, room: dict, plan: dict) -> None:
    """The card named who can see it. A division room's says that others can come in."""
    if room["kind"] != "division" and {p["principal_id"] for p in _members(conn, room["space_id"])} - set(plan["people"]):
        raise HTTPException(409, JOINED)


def _in_room(conn, ask: Ask, plan: dict, labels: list[int]) -> tuple[dict, str]:
    """The planned room and who can see it, once everybody there may read this."""
    room = _planned(conn, ask, plan)
    # What is off here was refused already; the room it is for has its own switches.
    off = disabled_tools_for_task(conn, {"requested_by": ask.who.principal_id}, room)
    if any(tool_matches(pattern, ask.tool) for pattern in off):
        raise HTTPException(403, "this is turned off for that room")
    if "people" in plan:
        _nobody_new(conn, room, plan)
    seen_by, plan["people"] = _audience(conn, ask, room)
    if not readable_by_space(conn, room, labels):
        raise HTTPException(403, NOT_FOR_ALL)
    return room, seen_by


# ------------------------------------------------------------------------------------------------ artifact cloning
# L3: Safe format metadata allowlist copied onto cloned artifacts (never private source room/file/import keys).
_CLONE_META_ALLOWLIST = frozenset(
    {"sheets", "raw_sha256", "sensitivity_labels", "page_count", "mime_type", "width", "height", "columns", "row_count"}
)


def _artifact_no_reshare(art: dict) -> bool:
    meta = art.get("meta") if isinstance(art.get("meta"), dict) else {}
    return bool(meta.get("released") or meta.get("no_reshare"))


def _check_no_reshare(conn, art: dict, *, neutral_404: bool = False) -> None:
    """Block copying any no-reshare/released artifact or one whose bytes/text match a no-reshare artifact (M7/L4)."""
    blocked = _artifact_no_reshare(art)
    if not blocked and (sha := str(art.get("content_sha256") or "")):
        blocked = bool(
            conn.execute(
                """select 1 from artifact
                   where content_sha256 = %s and content_sha256 <> ''
                     and (meta ->> 'no_reshare' = 'true' or meta ->> 'released' = 'true')
                   limit 1""",
                (sha,),
            ).fetchone()
        )
    if not blocked and (tsha := str(art.get("text_sha256") or "")):
        blocked = bool(
            conn.execute(
                """select 1 from artifact
                   where text_sha256 = %s
                     and (meta ->> 'no_reshare' = 'true' or meta ->> 'released' = 'true')
                   limit 1""",
                (tsha,),
            ).fetchone()
        )
    if blocked:
        if neutral_404:
            raise HTTPException(404, "no calculator or diagram, or file, of this person has that id")
        raise HTTPException(403, "Compliance-released items marked no-reshare cannot be copied to another room.")


def _check_agent_artifact_verification(
    conn,
    art: dict,
    source_space: dict,
    target_space: dict | None,
) -> set[int]:
    """Enforce verification gate on agent-authored artifacts leaving their room and return extra task context labels (H2)."""
    from .send_gate import require_verified_message
    from .verification import room_modes

    is_agent = bool(art.get("task_id") or art.get("origin_is_agent"))
    if not is_agent:
        return set()
    # Trace clone chain back to original task/space if this is a clone of an agent-authored file.
    orig_task_id = art.get("task_id")
    orig_space_id = source_space["space_id"]
    cur = art
    seen: set[str] = {art["artifact_id"]}
    for _ in range(10):
        if orig_task_id:
            break
        parent_id = cur.get("copied_from_artifact_id")
        if not parent_id or parent_id in seen:
            break
        seen.add(parent_id)
        parent = conn.execute("select * from artifact where artifact_id = %s", (parent_id,)).fetchone()
        if not parent:
            break
        cur = parent
        orig_space_id = parent["space_id"]
        orig_task_id = parent.get("task_id")

    extra_labels: set[int] = set()
    check_spaces = {source_space["space_id"], orig_space_id}
    if target_space is not None:
        check_spaces.add(target_space["space_id"])
    ver_required = any(room_modes(conn, sid)["effective"] == "required" for sid in check_spaces)

    if orig_task_id:
        t = conn.execute("select * from task where task_id = %s", (orig_task_id,)).fetchone()
        root_tid = t["root_task_id"] if t else orig_task_id
        if t:
            extra_labels |= set(_context_label_set(conn, t))
        src_agent_msg = conn.execute(
            """select * from message
               where space_id = %s and kind = 'agent' and task_id = %s
               order by created_at desc limit 1""",
            (orig_space_id, root_tid),
        ).fetchone()
        if src_agent_msg:
            require_verified_message(
                conn,
                src_agent_msg,
                target_space_id=target_space["space_id"] if target_space is not None else source_space["space_id"],
            )
        elif ver_required:
            raise HTTPException(409, "Verification is required before copying agent-created files.")
    elif ver_required:
        raise HTTPException(409, "Verification is required before copying agent-created files.")
    return extra_labels


def _check_copyable_artifact(
    conn,
    art: dict,
    source_space: dict,
    target_space: dict | None,
    actor: str,
    extra_labels: list[int],
    *,
    check_target: bool = True,
    allow_unscreened_solo: bool = False,
) -> tuple[list[int], bool]:
    """Validate that an uploaded file, sandbox export, or inline artifact can be safely cloned.

    Returns ``(classified_labels, is_unscreened_binary)``. Enforces H2 (verification gate + task context labels),
    H3 (screening/no_text/missing file_text blocked for multi-person destinations), and M7 (no-reshare hash check).
    """
    if art.get("deleted_at") is not None:
        raise HTTPException(404, "no calculator or diagram, or file, of this person has that id")
    if (art.get("classification_state") or "ready") != "ready":
        raise HTTPException(409, "This file has not finished security screening and cannot be copied yet.")
    _check_no_reshare(conn, art)
    is_unscreened = False
    if art.get("inline_content") is None and art["kind"] not in (SCENARIO_KIND, DIAGRAM_KIND):
        ft = conn.execute("select state from file_text where artifact_id = %s", (art["artifact_id"],)).fetchone()
        if ft and ft["state"] in ("waiting", "reading"):
            raise HTTPException(409, "This file is still being read and cannot be copied yet.")
        if ft and ft["state"] == "failed":
            raise HTTPException(409, "This file could not be read for security screening and cannot be copied.")
        has_chunks = bool(
            conn.execute("select 1 from space_file_chunk where artifact_id = %s limit 1", (art["artifact_id"],)).fetchone()
        )
        is_unscreened = bool(art.get("unscreened_copy")) or (bool(ft) and ft["state"] == "no_text") or (ft is None and not has_chunks)
        if is_unscreened and not allow_unscreened_solo:
            raise HTTPException(
                409, "This binary file has not been extracted and screened for text and cannot be copied to another room."
            )
    task_ctx_labels = _check_agent_artifact_verification(conn, art, source_space, target_space)
    div_labels = _division_upload_labels(conn, source_space)
    base_labels = sorted({*(art.get("label_ids") or []), *div_labels, *extra_labels, *task_ctx_labels})
    meta = art.get("meta") if isinstance(art.get("meta"), dict) else {}
    raw_mips = meta.get("sensitivity_labels")
    mips = [str(x) for x in raw_mips if isinstance(x, str)] if isinstance(raw_mips, list) else []
    texts: list[str] = [str(art.get("title") or ""), str(art.get("name") or "")]
    if art.get("inline_content") is not None:
        texts.append(str(art["inline_content"]))
    for ch in conn.execute(
        "select heading, text from space_file_chunk where artifact_id = %s order by ord",
        (art["artifact_id"],),
    ).fetchall():
        if ch.get("heading"):
            texts.append(ch["heading"])
        if ch.get("text"):
            texts.append(ch["text"])
    if check_target and target_space is not None:
        include_adm = target_space["kind"] == "division" or (
            target_space["kind"] == "private" and bool(target_space.get("admission"))
        )
        labels = classify_and_check_room_content(
            conn,
            space=target_space,
            actor=actor,
            texts=texts,
            sensitivity_labels=mips,
            existing_label_ids=base_labels,
            enforce_actor=True,
            enforce_epoch=False,
            include_space_admission=include_adm,
        )
        return labels, is_unscreened
    labels = classify_and_check_room_content(
        conn,
        space=source_space,
        actor=actor,
        texts=texts,
        sensitivity_labels=mips,
        existing_label_ids=base_labels,
        enforce_actor=True,
        enforce_epoch=False,
        include_space_admission=False,
    )
    return labels, is_unscreened


def _clone_artifact_to_room(
    conn,
    art: dict,
    *,
    target_space: dict,
    actor: str,
    label_ids: list[int],
    source_space_id: str,
    unscreened_copy: bool = False,
) -> dict[str, Any]:
    """Clone an artifact and its extracted text/chunks into ``target_space`` at its current epoch.

    Preserves agent origin without masquerading as a human upload (H2), stores provenance on dedicated DB columns
    outside public ``meta`` (H1/L3), marks unscreened solo copies (H3), and emits ``file.text_ready`` for monitors (M2).
    """
    new_art_id = new_id("art")
    target_space_id = target_space["space_id"]
    target_epoch = int(target_space.get("current_epoch") or target_space.get("epoch") or 1)
    clean_labels = sorted({int(x) for x in label_ids})
    raw_meta = art.get("meta") if isinstance(art.get("meta"), dict) else {}
    safe_meta = {k: v for k, v in raw_meta.items() if k in _CLONE_META_ALLOWLIST}
    origin_is_agent = bool(art.get("task_id") or art.get("origin_is_agent"))
    # H2: Only preserve uploaded_by for genuine human uploads; never mark agent-made files as human-uploaded.
    uploaded_by = actor if (art.get("uploaded_by") is not None and not origin_is_agent) else None
    conn.execute(
        """insert into artifact (
               artifact_id, space_id, epoch, task_id, label_ids, uri, kind, name, size_bytes,
               uploaded_by, page_count, meta, series_id, version, parent_artifact_id,
               title, mime_type, content_sha256, render_mode, inline_content,
               classification_state, text_sha256,
               copied_from_artifact_id, copied_from_space_id, origin_is_agent, unscreened_copy
           )
           values (%s, %s, %s, null, %s, %s, %s, %s, %s, %s, %s, %s, %s, 1, null, %s, %s, %s, %s, %s, 'ready', %s, %s, %s, %s, %s)""",
        (
            new_art_id, target_space_id, target_epoch, clean_labels, art["uri"], art["kind"], art["name"],
            art["size_bytes"], uploaded_by, art.get("page_count"), json.dumps(safe_meta), new_art_id,
            art.get("title") or art["name"], art.get("mime_type") or "", art.get("content_sha256") or "",
            art.get("render_mode") or "", art.get("inline_content"), art.get("text_sha256"),
            art["artifact_id"], source_space_id, origin_is_agent, bool(unscreened_copy),
        ),
    )
    copy_text(conn, art["artifact_id"], new_art_id, target_space_id, target_epoch)
    # M2: Emit file.text_ready with the clone's labels so room monitors react to copied files.
    ft_new = conn.execute("select state from file_text where artifact_id = %s", (new_art_id,)).fetchone()
    if (ft_new and ft_new["state"] in ("ready", "no_text")) or (ft_new is None and not unscreened_copy):
        announce_file_text(
            conn,
            {
                "artifact_id": new_art_id,
                "space_id": target_space_id,
                "epoch": target_epoch,
                "label_ids": clean_labels,
                "kind": art["kind"],
                "uploaded_by": uploaded_by,
            },
            ft_new["state"] if ft_new else "ready",
        )
    return {
        "artifact_id": new_art_id,
        "source_artifact_id": art["artifact_id"],
        "name": art["name"],
        "title": art.get("title") or art["name"],
        "kind": art["kind"],
        "size_bytes": art.get("size_bytes"),
        "space_id": target_space_id,
    }


def _resolve_start_file(conn, ask: Ask, ref: str) -> tuple[dict, dict]:
    """Resolve one file reference (artifact_id/link or filename in current room) for ``conclave.start_session``."""
    linked = re.search(r"\bart_\w+", ref)
    if linked:
        return _item(conn, ask, linked[0])
    floor = _room_file_min_epoch(conn, ask.space)
    rows = conn.execute(
        """select * from artifact
           where space_id = %s and deleted_at is null and classification_state = 'ready' and epoch >= %s
           order by created_at desc, artifact_id desc""",
        (ask.space["space_id"], floor),
    ).fetchall()
    want = ref.strip().casefold()
    # L4: In a shared room, filename lookup checks only files readable by everyone in the room (preventing existence probing).
    matches = [
        r for r in rows
        if (r["name"].strip().casefold() == want or (r.get("title") or "").strip().casefold() == want)
        and ask.who.can_read(ask.space["space_id"], r["epoch"], r["label_ids"])
        and (ask.alone or readable_by_space(conn, ask.space, r["label_ids"] or []))
    ]
    if not matches:
        raise HTTPException(404, f"no readable file or artifact called {ref!r} (pass its artifact_id)")
    return _item(conn, ask, matches[0]["artifact_id"])


def _start_find(conn, ask: Ask) -> dict:
    if not ask.args.files:
        return {}
    file_ids: list[str] = []
    seen: set[str] = set()
    for ref in ask.args.files:
        art, _src_room = _resolve_start_file(conn, ask, ref)
        aid = art["artifact_id"]
        if aid not in seen:
            seen.add(aid)
            file_ids.append(aid)
    return {"file_ids": file_ids}


# ------------------------------------------------------------------------------------------------ a new session
def _start_card(conn, ask: Ask, plan: dict) -> Proposal:
    if conn.execute("select 1 from agent_made where object_id = %s and tool = %s", (ask.space["space_id"], START)).fetchone():
        raise HTTPException(403, "a session that an agent started can't start another one")
    file_ids: list[str] = list(plan.get("file_ids") or [])
    all_labels: set[int] = set(ask.labels)
    src_rooms: set[str] = set()
    names: list[str] = []
    for aid in file_ids:
        art, src_room = _item(conn, ask, aid)
        if art["kind"] in _COPIES:
            div_lids = _division_upload_labels(conn, src_room)
            ver_lids = _check_agent_artifact_verification(conn, art, src_room, None)
            flabels = sorted({*(art.get("label_ids") or []), *div_lids, *ver_lids})
        else:
            flabels, _unscreened = _check_copyable_artifact(
                conn, art, src_room, None, ask.who.principal_id, ask.labels, check_target=False, allow_unscreened_solo=True
            )
        all_labels.update(flabels)
        src_rooms.add(src_room["space_id"])
        src_rooms.update(rooms_behind(conn, things=[art["artifact_id"]]))
        names.append(one_line(art.get("name") or art.get("title") or aid))
    sorted_labels = sorted(all_labels)
    if not label_set_readable(sorted_labels, ask.who.labels):
        raise HTTPException(403, NOT_THERE)
    fields: list[tuple[str, str]] = [
        ("Title", ask.args.title),
        ("Who can see it", "Only you"),
        ("What happens", "An agent starts on this brief"),
    ]
    text = ask.args.brief
    if names:
        more = len(names) - NAMES_SHOWN
        shown = ", ".join(names[:NAMES_SHOWN]) + (f" and {more} more" if more > 0 else "")
        fields.append(("Files carried over", f"{len(names)} file{'s' if len(names) != 1 else ''}: {shown}"))
        text = f"{ask.args.brief}\n\nAttached files\n" + "\n".join(f"- {n}" for n in names)
    return Proposal(
        fields, text, plan, labels=sorted_labels, rooms=tuple(sorted(src_rooms)),
    )


def _start(conn, ask: Ask, plan: dict) -> tuple[str, str, dict[str, Any]]:
    from .verification import MODES as VER_MODES
    from .verification import room_modes

    person = ask.who.principal_id
    file_ids: list[str] = list(plan.get("file_ids") or [])
    # M1: Lock every source artifact row in sorted artifact_id order before re-reading labels/content!
    if file_ids:
        conn.execute(
            "select artifact_id from artifact where artifact_id = any(%s) order by artifact_id for update",
            (sorted(file_ids),),
        ).fetchall()
    resolved_files: list[tuple[dict, dict, list[int], bool]] = []
    all_labels: set[int] = set(ask.labels)
    src_rooms: set[str] = set()
    for aid in file_ids:
        art, src_room = _item(conn, ask, aid)
        if art["kind"] in _COPIES:
            ver_lids = _check_agent_artifact_verification(conn, art, src_room, None)
            flabels = sorted({*(art.get("label_ids") or []), *_division_upload_labels(conn, src_room), *ver_lids})
            is_unscreened = False
        else:
            flabels, is_unscreened = _check_copyable_artifact(
                conn, art, src_room, None, person, ask.labels, check_target=False, allow_unscreened_solo=True
            )
        all_labels.update(flabels)
        src_rooms.add(src_room["space_id"])
        src_rooms.update(rooms_behind(conn, things=[art["artifact_id"]]))
        resolved_files.append((art, src_room, flabels, is_unscreened))
    sorted_labels = sorted(all_labels)
    new = open_personal_session(conn, person, ask.args.title)
    new_permitted = set(epoch_info(conn, new["space_id"], new["epoch"])["permitted_label_ids"])
    if not label_set_readable(sorted_labels, new_permitted):
        raise HTTPException(403, NOT_THERE)
    # H2: Inherit the strictest verification mode across the current room and every source room (matching fork_room).
    origin_spaces = {ask.space["space_id"], *src_rooms, *rooms_behind(conn, runs=[ask.task["root_task_id"]])}
    strictest = max((room_modes(conn, sid)["mode"] for sid in origin_spaces), key=VER_MODES.index, default="off")
    if strictest != "off":
        conn.execute(
            "update space set verification_mode = %s, verification_changed_by = %s, verification_changed_at = now() where space_id = %s",
            (strictest, person, new["space_id"]),
        )
    attached: list[dict[str, Any]] = []
    by = f"{_principal(conn, person)['display_name']}, through an agent"
    for art, src_room, flabels, is_unscreened in resolved_files:
        if art["kind"] in _COPIES:
            copy_fn = copy_calculator if art["kind"] == SCENARIO_KIND else copy_diagram
            copied = copy_fn(conn, art, new["space_id"], person, saved_by_name=by)
            new_aid = copied["artifact_id"]
            merged_lids = sorted({*(copied.get("label_ids") or []), *flabels})
            origin_is_agent = bool(art.get("task_id") or art.get("origin_is_agent"))
            conn.execute(
                """update artifact
                      set label_ids = array(select distinct unnest(label_ids || %s::int[]) order by 1),
                          copied_from_artifact_id = %s,
                          copied_from_space_id = %s,
                          origin_is_agent = %s
                    where artifact_id = %s""",
                (merged_lids, art["artifact_id"], src_room["space_id"], origin_is_agent, new_aid),
            )
            attached.append(
                {
                    "artifact_id": new_aid,
                    "source_artifact_id": art["artifact_id"],
                    "name": art.get("name") or art.get("title") or new_aid,
                    "kind": art["kind"],
                    "size_bytes": art.get("size_bytes"),
                }
            )
        else:
            cloned = _clone_artifact_to_room(
                conn,
                art,
                target_space=new,
                actor=person,
                label_ids=flabels,
                source_space_id=src_room["space_id"],
                unscreened_copy=is_unscreened,
            )
            attached.append(
                {
                    "artifact_id": cloned["artifact_id"],
                    "source_artifact_id": art["artifact_id"],
                    "name": cloned["name"],
                    "kind": cloned["kind"],
                    "size_bytes": cloned["size_bytes"],
                }
            )
    prompt = ask.args.brief
    about: dict[str, Any] = {"by_agent": True}
    if attached:
        lines = [
            f"- {f['name']} (artifact_id: {f['artifact_id']}, kind: {f['kind']}, copied_from: {f['source_artifact_id']})"
            for f in attached
        ]
        prompt = (
            f"{ask.args.brief}\n\n"
            "[ATTACHED FILES IN THIS SESSION]\n"
            "The following files were carried over into this session. Use these exact new `artifact_id` values "
            "with `room_files__read`, `room_files__search`, `artifacts__read`, `sandbox__load_data`, or `sandbox__office_inspect`:\n"
            + "\n".join(lines)
        )
        about["attachments"] = [
            {"artifact_id": f["artifact_id"], "name": f["name"], "kind": f["kind"], "size_bytes": f["size_bytes"]}
            for f in attached
        ]
    run = start_chat_run(conn, new["space_id"], person, prompt, about, label_ids=sorted_labels)
    _carry_reads(conn, ask.task, ask.space, run, extra_labels=sorted_labels, extra_rooms=src_rooms)
    extra: dict[str, Any] = {"task_id": run["task_id"]}
    if attached:
        extra["attached_files"] = attached
    return "space", new["space_id"], extra


def _carry_reads(
    conn,
    source: dict,
    room: dict,
    run: dict,
    *,
    extra_labels: list[int] | None = None,
    extra_rooms: set[str] | None = None,
) -> None:
    """The brief comes from what the source run read, so the new run starts out as if it had read that too: with the same
    labels, the rooms it came from, and outside content still counted as such."""
    outside = task_has_untrusted_reads(conn, source["root_task_id"], exempt_history=True) or bool(extra_rooms)
    read = conn.execute(
        "select distinct label_id from read_log where root_task_id = %s", (source["root_task_id"],)
    ).fetchall()
    labels = sorted({*(r["label_id"] for r in read), *(extra_labels or [])})
    rooms = {room["space_id"], *rooms_behind(conn, runs=[source["root_task_id"]]), *(extra_rooms or set())}
    # As 'history', which is never shown as a source of an answer.
    log_reads(conn, run, "history", [(f"brief:{r}", labels, {"from_space": r, "untrusted": outside}) for r in sorted(rooms)])


# ------------------------------------------------------------------------------------------------ a copy elsewhere
# What each is called, its path, and the feature it belongs to.
_COPIES = {SCENARIO_KIND: ("calculator", "scenarios", "calculators"), DIAGRAM_KIND: ("diagram", "diagrams", "diagrams")}


def _item(conn, ask: Ask, artifact_id: str) -> tuple[dict, dict]:
    """A saved calculator, diagram, uploaded file, or artifact that the person may open, and its room."""
    try:
        art, room, _since, _mine = visible_artifact_scope(conn, artifact_id, ask.who.principal_id)
    except HTTPException as exc:
        if exc.status_code != 404:
            raise
        art = None
    if not art:
        raise HTTPException(404, "no calculator or diagram, or file, of this person has that id")
    # L4: In a shared room, never return distinct error messages for files outside the room's shared visibility.
    hidden_from_room = not ask.alone and (
        room["space_id"] != ask.space["space_id"] or not readable_by_space(conn, ask.space, art["label_ids"] or [])
    )
    # M7: Check no_reshare (including hash match) BEFORE the calculator/diagram early return!
    _check_no_reshare(conn, art, neutral_404=hidden_from_room)
    if art["kind"] in _COPIES:
        what, _path, feature = _COPIES[art["kind"]]
        if not is_feature_enabled(conn, feature, ask.who.principal_id, space_id=room["space_id"]):
            raise HTTPException(403, f"{what}s are turned off in the room that it is in")
        return art, room
    if (art.get("classification_state") or "ready") != "ready":
        if hidden_from_room:
            raise HTTPException(404, "no calculator or diagram, or file, of this person has that id")
        raise HTTPException(409, "This file has not finished security screening and cannot be copied yet.")
    return art, room


def _copy_find(conn, ask: Ask) -> dict:
    found = re.search(r"\bart_\w+", ask.args.item)
    if not found:
        raise HTTPException(422, "give the file's, calculator's or diagram's id or link")
    art, room = _item(conn, ask, found[0])
    target = _target(conn, ask, ask.args.room)
    if target["space_id"] == room["space_id"]:
        raise HTTPException(409, "it is already in that room")
    return {"space_id": target["space_id"], "artifact_id": art["artifact_id"]}


def _copy_card(conn, ask: Ask, plan: dict) -> Proposal:
    art, source = _item(conn, ask, plan["artifact_id"])
    person = ask.who.principal_id
    target_preview = _planned(conn, ask, plan)
    if art["kind"] in _COPIES:
        ver_lids = _check_agent_artifact_verification(conn, art, source, target_preview)
        labels = sorted({*(art["label_ids"] or []), *ver_lids})
        room, seen_by = _in_room(conn, ask, plan, labels)
        what, path, _feature = _COPIES[art["kind"]]
        if art["kind"] == SCENARIO_KIND:
            room_for_calculator_copy(conn, art, room["space_id"], person)
            stays = "Its saved cases go with it. Its sources, comments and earlier versions don't."
        else:
            room_for_diagram_copy(conn, art, room["space_id"], person)
            stays = "Its comments, earlier versions and unsaved changes don't go with it."
        return Proposal(
            [("Room", room["name"]), ("Who can see it", seen_by), ("What", f"{art['title']} ({what}, version {art['version']})"),
             ("From", source["name"])],
            stays, plan, labels=labels, rooms=(source["space_id"], *rooms_behind(conn, things=[art["artifact_id"]])),
            link=(f"Open this {what}", f"/{path}/{art['artifact_id']}"),
        )  # fmt: skip
    labels, _is_unscreened = _check_copyable_artifact(
        conn,
        art,
        source,
        target_preview,
        person,
        ask.labels,
        check_target=True,
        allow_unscreened_solo=is_alone(conn, target_preview),
    )
    room, seen_by = _in_room(conn, ask, plan, labels)
    display_name = one_line(art.get("name") or art.get("title") or art["artifact_id"])
    return Proposal(
        [("Room", room["name"]), ("Who can see it", seen_by), ("What", f"{display_name} ({art['kind']})"),
         ("From", source["name"])],
        "A separate copy of this file is placed in the destination room. Later edits to the original don't reach the copy.",
        plan, labels=labels, rooms=(source["space_id"], *rooms_behind(conn, things=[art["artifact_id"]])),
        link=("Open this file", f"/spaces/{source['space_id']}/artifacts/{art['artifact_id']}"),
    )  # fmt: skip


def _copy(conn, ask: Ask, plan: dict) -> tuple[str, str, dict[str, Any]]:
    # M1: Lock source artifact row FOR UPDATE before re-reading labels/state so concurrent relabels cannot be lost.
    conn.execute("select 1 from artifact where artifact_id = %s for update", (plan["artifact_id"],))
    art, source = _item(conn, ask, plan["artifact_id"])
    person = ask.who.principal_id
    target_preview = _planned(conn, ask, plan)
    if art["kind"] in _COPIES:
        ver_lids = _check_agent_artifact_verification(conn, art, source, target_preview)
        base_lids = sorted({*(art["label_ids"] or []), *ver_lids})
        room, _ = _in_room(conn, ask, plan, base_lids)
        by = f"{_principal(conn, person)['display_name']}, through an agent"
        copy = copy_calculator if art["kind"] == SCENARIO_KIND else copy_diagram
        copied = copy(conn, art, room["space_id"], person, saved_by_name=by)
        new_aid = copied["artifact_id"]
        merged_lids = sorted({*(copied.get("label_ids") or []), *base_lids})
        if not readable_by_space(conn, room, merged_lids):
            raise HTTPException(403, NOT_FOR_ALL)
        origin_is_agent = bool(art.get("task_id") or art.get("origin_is_agent"))
        conn.execute(
            """update artifact
                  set label_ids = array(select distinct unnest(label_ids || %s::int[]) order by 1),
                      copied_from_artifact_id = %s,
                      copied_from_space_id = %s,
                      origin_is_agent = %s
                where artifact_id = %s""",
            (merged_lids, art["artifact_id"], source["space_id"], origin_is_agent, new_aid),
        )
        return art["kind"], new_aid, {"source_space_id": source["space_id"]}
    labels, is_unscreened = _check_copyable_artifact(
        conn,
        art,
        source,
        target_preview,
        person,
        ask.labels,
        check_target=True,
        allow_unscreened_solo=is_alone(conn, target_preview),
    )
    room, _ = _in_room(conn, ask, plan, labels)
    cloned = _clone_artifact_to_room(
        conn,
        art,
        target_space=room,
        actor=person,
        label_ids=labels,
        source_space_id=source["space_id"],
        unscreened_copy=is_unscreened,
    )
    return "artifact", cloned["artifact_id"], {
        "source_artifact_id": art["artifact_id"],
        "source_space_id": source["space_id"],
    }


# ------------------------------------------------------------------------------------------------ a review grid
def _room_files(conn, ask: Ask, room: dict, only: list[str] | None = None) -> list[dict]:
    """The uploaded files of a room that the person may read, newest first, and whether agents there can. ``only`` these."""
    floor = _room_file_min_epoch(conn, room)
    rows = conn.execute(
        """select artifact_id, name, label_ids, epoch from artifact
           where space_id = %s and uploaded_by is not null and inline_content is null
             and (%s::text[] is null or artifact_id = any(%s)) order by created_at desc, artifact_id""",
        (room["space_id"], only, only),
    ).fetchall()
    return [{**f, "usable": f["epoch"] >= floor} for f in rows if ask.who.can_read(room["space_id"], f["epoch"], f["label_ids"])]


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
        elif "*" in want:  # the only wildcard: ? and [ are taken as written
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
        f["artifact_id"]: f["name"] for f in old
        if ask.alone or f["name"].casefold() in given or (here and readable_by_space(conn, room, f["label_ids"] or []))
    }  # fmt: skip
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
            raise HTTPException(404, f"that room has no file that this person can open called {', '.join(missing[:5])}")
        if old := [f for f in chosen if not f["usable"]]:
            raise HTTPException(
                409, f"agents can't read {_old_files(conn, ask, room, old)}, uploaded before the newest member joined: "
                "promote them to the current room or upload again what should be included",
            )  # fmt: skip
    ids = list(dict.fromkeys(f["artifact_id"] for f in chosen))
    if not ids:
        raise HTTPException(409, "that room has no files that agents can read for this person")
    if len(ids) > MAX_ROWS:
        raise HTTPException(409, f"a grid can have up to {MAX_ROWS:,} files, and these are {len(ids):,}: name fewer")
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
    words = f"{q.title}: {q.question}" + (f" ({kind})" if kind else "") + (f"\n{q.guidance}" if q.guidance else "")
    # Set in, so that a line break in a question can't pass for the next question or the list of files.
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
        [("Title", ask.args.title), ("Room", room["name"]), ("Who can see it", seen_by), ("Files", f"{len(files):,}"),
         ("Questions", str(len(questions))), ("What happens", f"Agents work out {len(files) * len(questions):,} answers")],
        f"Questions\n{asked}\n\nFiles\n{names}", plan, labels=labels,
        elsewhere=not here or not readable_by_space(conn, room, labels),
    )  # fmt: skip


def _grid(conn, ask: Ask, plan: dict) -> tuple[str, str]:
    made = make_grid(
        conn, plan["space_id"], ask.who.principal_id, ask.args.title, _questions(ask),
        artifact_ids=plan["artifact_ids"], label_ids=ask.labels,
    )  # fmt: skip
    return "grid", made["grid_id"]


# ------------------------------------------------------------------------------------------------ a post
CHECKED_ONLY = (
    "answers have to be checked before they go to another room. Give the answer here first, then post that answer once it "
    "has been checked"
)


def _post_find(conn, ask: Ask) -> dict:
    room = _other(conn, ask, ask.args.room, "answer here instead")
    if ask.args.text and ask.args.answer:
        raise HTTPException(422, "give either a text or an earlier answer, not both")
    if ask.args.text:
        return {"space_id": room["space_id"]}
    if ask.args.answer:
        linked = re.search(r"\bmsg_\w+", ask.args.answer)
        if not linked:
            raise HTTPException(422, "give the answer's link, or leave it out for the last answer here")
        return {"space_id": room["space_id"], "message_id": linked[0]}
    last = conn.execute(
        """select message_id from message
           where space_id = %s and kind = 'agent' and thread_root_id is not distinct from %s and label_ids <@ %s::int[]
             and epoch >= %s order by created_at desc, message_id desc limit 1""",
        (ask.space["space_id"], ask.task.get("thread_root_id"), sorted(ask.who.labels), ask.who.rooms[ask.space["space_id"]].since),
    ).fetchone()
    if not last:
        raise HTTPException(404, "there is no earlier answer here, so give the text to post")
    return {"space_id": room["space_id"], "message_id": last["message_id"]}


def _goes_along(body: dict) -> str:
    """What an answer takes with it besides its text and the notes on its figures."""
    def size(key: str) -> int:
        return len(body[key]) if isinstance(body.get(key), list) else 0

    counted = (
        (size("sources"), "source", "sources"),
        (size("calculations") + int(body.get("calculations_more") or 0), "calculation", "calculations"),
        (size("artifacts"), "chart or file", "charts or files"),
    )  # fmt: skip
    parts = [f"{n:,} {one if n == 1 else many}" for n, one, many in counted if n]
    return ", ".join([*parts, *(["the agent's notes on how it worked"] if body.get("thinking") else [])])


def _post_card(conn, ask: Ask, plan: dict) -> Proposal:
    if "message_id" in plan:
        src, source, _target_room, labels, _needs = shareable_answer(
            conn, plan["message_id"], ask.who.principal_id, plan["space_id"]
        )
        text, what, along = message_text(src), "An answer an agent gave earlier", _goes_along(src["body"])
        came_from = rooms_behind(conn, things=[src["message_id"]])
        if notes := src["body"].get("figure_notes"):
            text += f"\n\n{notes}"
    else:
        from .send_gate import room_modes

        text, what, source, along = ask.args.text, "A text an agent wrote", ask.space, ""
        came_from = rooms_behind(conn, runs=[ask.task["root_task_id"]])
        if any(room_modes(conn, s)["effective"] == "required" for s in (plan["space_id"], source["space_id"])):
            raise HTTPException(409, CHECKED_ONLY)
        if hit := _scan_inline_dlp(conn, text):
            raise HTTPException(400, f"text blocked by data loss prevention policy ({hit})")
        target_space = _planned(conn, ask, plan)
        labels = classify_and_check_room_content(
            conn,
            space=target_space,
            actor=ask.who.principal_id,
            texts=[text],
            existing_label_ids=ask.labels,
            enforce_actor=True,
            enforce_epoch=False,
            include_space_admission=target_space["kind"] == "private" and bool(target_space.get("admission")),
        )
    room, seen_by = _in_room(conn, ask, plan, labels)
    if room.get("archived_at") is not None:
        raise HTTPException(404, NO_ROOM)
    origin = "your workspace" if source["kind"] == "personal" else source["name"]
    return Proposal(
        [("Room", room["name"]), ("Who can see it", seen_by), ("What", what), *([("Goes along", along)] if along else []),
         ("Shown as", f"Shared by you from {origin}")],
        text, plan, labels=labels, rooms=(source["space_id"], *came_from),
    )  # fmt: skip


def _post(conn, ask: Ask, plan: dict) -> tuple[str, str]:
    person = ask.who.principal_id
    if "message_id" in plan:
        return "message", share_answer(conn, plan["message_id"], person, plan["space_id"], {"by_agent": True})["message_id"]
    target = conn.execute("select * from space where space_id = %s for update", (plan["space_id"],)).fetchone()
    post_labels = classify_and_check_room_content(
        conn,
        space=target,
        actor=person,
        texts=[ask.args.text],
        existing_label_ids=ask.labels,
        enforce_actor=True,
        enforce_epoch=False,
        include_space_admission=target["kind"] == "private" and bool(target.get("admission")),
    )
    if not readable_by_space(conn, target, post_labels):
        raise HTTPException(403, NOT_FOR_ALL)
    message_id = new_id("msg")
    body = {
        "text": ask.args.text, "by_agent": True, "shared_by": person,
        "shared_by_name": _principal(conn, person)["display_name"],
        "shared_from": "their workspace" if ask.space["kind"] == "personal" else ask.space["name"],
        "shared_from_space_id": ask.space["space_id"],
    }  # fmt: skip
    # Without a task: that run's own answer is another message, and what belongs to the run stays in its room.
    conn.execute(
        """insert into message (message_id, space_id, epoch, author, kind, body, label_ids)
           values (%s, %s, %s, %s, 'agent', %s, %s)""",
        (message_id, target["space_id"], target["current_epoch"], f"agent:{ask.task['agent_role']}", json.dumps(body), post_labels),
    )
    hub.publish_space_event(
        target["space_id"], "message", epoch=int(target["current_epoch"]), vis_epoch=int(target["current_epoch"]),
        vis_labels=post_labels, conn=conn,
    )  # fmt: skip
    return "message", message_id


# ------------------------------------------------------------------------------------------------ a draft
def _draft_card(conn, ask: Ask, plan: dict) -> Proposal:
    """Nobody is asked unless a rule says so. Then others in the room hear no more than of anything else done elsewhere."""
    a = ask.args
    if not is_feature_enabled(conn, f"{a.kind}s", ask.who.principal_id, space_id=ask.space["space_id"]):
        raise HTTPException(403, f"{a.kind}s are turned off for this person")
    if not label_set_readable(ask.labels, ask.who.labels):
        raise HTTPException(403, NOT_TO_KEEP)
    if a.kind == "skill" and (a.schedule or a.timezone):
        raise HTTPException(422, "only a workflow has a schedule")
    if a.kind == "workflow" and a.inputs:
        raise HTTPException(422, "only a skill has inputs: nobody is there to fill them in when a workflow runs")
    if a.kind == "workflow" and a.timezone and not a.schedule:
        raise HTTPException(422, "a time zone needs a schedule")
    if a.kind == "skill" and (unknown := set(_PLACEHOLDER_RE.findall(a.instructions)) - {i.name for i in a.inputs}):
        raise HTTPException(422, f"list these in inputs, or they stay empty: {', '.join(sorted(unknown))}")
    draft_texts = [a.name, a.description, a.instructions, *(i.label for i in a.inputs)]
    if hit := _scan_inline_dlp(conn, "\n".join(draft_texts)):
        raise HTTPException(400, f"text blocked by data loss prevention policy ({hit})")
    draft_labels = classify_and_check_room_content(
        conn,
        space=ask.space,
        actor=ask.who.principal_id,
        texts=draft_texts,
        existing_label_ids=ask.labels,
        enforce_actor=True,
        enforce_epoch=False,
        include_space_admission=False,
    )
    more = [("What it is for", a.description), ("Asks for", ", ".join(i.label or i.name for i in a.inputs)),
            ("Schedule", f"{a.schedule} ({a.timezone or 'America/New_York'})" if a.schedule else "")]  # fmt: skip
    return Proposal(
        [("Draft", a.kind), ("Name", a.name), *((k, v) for k, v in more if v), ("Who can see it", "Only the person"),
         ("What happens", "It is saved turned off")],
        a.instructions, plan, labels=draft_labels, rooms=tuple(rooms_behind(conn, runs=[ask.task["root_task_id"]])),
    )  # fmt: skip


def _draft(conn, ask: Ask, _plan: dict) -> tuple[str, str]:
    """Always the person's own and turned off. It keeps the labels of what the run has read."""
    a, person = ask.args, ask.who.principal_id
    draft_texts = [a.name, a.description, a.instructions, *(i.label for i in a.inputs)]
    draft_labels = classify_and_check_room_content(
        conn,
        space=ask.space,
        actor=person,
        texts=draft_texts,
        existing_label_ids=ask.labels,
        enforce_actor=True,
        enforce_epoch=False,
        include_space_admission=False,
    )
    same = {"actor": person, "name": a.name, "description": a.description, "instructions": a.instructions, "enabled": False}
    if a.kind == "skill":
        # Two saved at the same time, from two sessions, would otherwise pick the same slash command.
        conn.execute("select pg_advisory_xact_lock(hashtext(%s))", (f"conclave.skill_slug:{person}",))
        inputs = [SkillParamDef(name=i.name, label=i.label or i.name, required=i.required) for i in a.inputs]
        skill = SkillCreateIn(**same, scope="personal", slug=free_slug(conn, a.name, person), parameters=inputs)
        return a.kind, make_skill(conn, skill, label_ids=draft_labels)["skill_id"]
    zone = {"timezone": a.timezone} if a.timezone else {}
    triggers = [TriggerSpecIn(kind="cron", cron_expr=a.schedule, **zone)] if a.schedule else []
    return a.kind, make_workflow(conn, WorkflowIn(**same, scope="user", triggers=triggers), label_ids=draft_labels)["workflow_id"]


# ------------------------------------------------------------------------------------------------ asking and doing
MAKERS: dict[str, Maker] = {
    START: Maker(StartIn, _start_card, _start, _start_find),
    COPY: Maker(CopyIn, _copy_card, _copy, _copy_find),
    GRID: Maker(GridIn, _grid_card, _grid, _grid_find),
    POST: Maker(PostIn, _post_card, _post, _post_find),
    DRAFT: Maker(DraftIn, _draft_card, _draft),
}

_ACTIONS_REGISTERED = False


def ensure_actions_registered() -> None:
    """Idempotently register all 26 extended approval-gated platform action makers into ``MAKERS``."""
    global _ACTIONS_REGISTERED
    if _ACTIONS_REGISTERED:
        return
    _ACTIONS_REGISTERED = True
    from .platform_actions import register_platform_actions

    register_platform_actions()


def _problem(exc: ValidationError) -> str:
    first = exc.errors()[0]
    where = ".".join(str(x) for x in first["loc"])
    return f"{where}: {first['msg']}" if where else first["msg"]


def canonical(tool: str, args: dict[str, Any]) -> dict[str, Any]:
    """The arguments as they are used, which is what a confirmation is bound to. 422 when they can't be."""
    ensure_actions_registered()
    try:
        dumped = MAKERS[tool].args.model_validate(args).model_dump()
    except ValidationError as exc:
        raise HTTPException(422, _problem(exc)) from None
    # M6: Keep start_session digests backward-compatible with pre-existing cards when `files` is empty/omitted.
    if tool == START and not dumped.get("files"):
        dumped.pop("files", None)
    return dumped


def one_at_a_time(conn, root_task_id: str) -> None:
    """Until this transaction ends, no other call from the same request is checked, counted or carried out."""
    conn.execute("select pg_advisory_xact_lock(hashtext(%s))", (f"conclave.agent_made:{root_task_id}",))


def _asked(conn, task: dict, tool: str, args: dict, call_id: str, *, hold: str | None = None) -> Ask:
    """Whom a call is for, if it may be made at all. 4xx otherwise. Nobody joins or leaves the room ``hold`` until this
    transaction ends, and everything checked from here on is as it is then."""
    from .compliance import expire_wall_crossings

    expire_wall_crossings(conn, space_id=task["space_id"])
    # Read again: that may have ended the run.
    task = conn.execute("select * from task where task_id = %s", (task["task_id"],)).fetchone()
    if task["status"] != "running":
        raise HTTPException(409, f"task is {task['status']}")
    if hold:
        conn.execute("select 1 from space where space_id = %s for update", (hold,))
    if conn.execute(
        "select 1 from agent_made where task_id = %s and call_id = %s and tool <> %s", (task["task_id"], call_id, tool)
    ).fetchone():
        raise HTTPException(409, "that call_id was used for something else already")
    space = conn.execute("select * from space where space_id = %s", (task["space_id"],)).fetchone()
    # Unlike a search it reads nothing here, so it may go on after somebody joined the room.
    who = check_person(conn, task, space, tool)
    if requires_default_approval(conn, tool):
        others = conn.execute(
            """select count(*) as n from approval a join task t using (task_id)
               where t.root_task_id = %s and a.tool = %s and a.args_digest <> %s
                 and (a.status = 'approved' or (a.status = 'pending' and coalesce(a.expires_at > now(), true)))""",
            (task["root_task_id"], tool, call_digest(args, call_id)),
        ).fetchone()["n"]
    else:
        others = conn.execute(
            "select count(*) as n from agent_made where root_task_id = %s and tool = %s", (task["root_task_id"], tool)
        ).fetchone()["n"]
    if others >= MAX_EACH:
        raise HTTPException(429, f"at most {MAX_EACH} of these from one request")
    return Ask(tool, task, space, who, MAKERS[tool].args(**args), _context_label_set(conn, task), is_alone(conn, space))


def propose(conn, task: dict, tool: str, args: dict, call_id: str) -> dict:
    """What the card asks the person to confirm, for the approval to keep. Refuses here what would be refused afterwards."""
    ensure_actions_registered()
    maker, ask = MAKERS[tool], _asked(conn, task, tool, args, call_id)
    before = conn.execute(
        "select summary from approval where task_id = %s and tool = %s and args_digest = %s",
        (task["task_id"], tool, call_digest(args, call_id)),
    ).fetchone()
    plan = before["summary"].get("plan") if before else None
    summary = maker.card(conn, ask, maker.find(conn, ask) if plan is None else plan).summary()
    # M6: Every maker automatically inherits source rooms read by this task so source-room approval rules apply.
    summary["content_rooms"] = sorted({*(summary.get("content_rooms") or []), *rooms_behind(conn, runs=[ask.task["root_task_id"]])})
    return summary


def preflight_carry_out(conn, task_id: str, tool: str, args: dict, call_id: str) -> tuple[dict | None, Ask | None, dict | None, dict | None]:
    """Validate authorization, approvals, policies, and plan inside a transaction without mutating state yet.

    Returns ``(cached_reply, None, None, None)`` if this ``(task_id, call_id, tool)`` already executed,
    or ``(None, ask, plan, approved_row)`` when ready to execute.
    """
    ensure_actions_registered()
    task = conn.execute("select * from task where task_id = %s", (task_id,)).fetchone()
    if not task:
        raise HTTPException(404, "unknown task")
    one_at_a_time(conn, task["root_task_id"])  # so that a call sent twice finds what the first one made
    made = conn.execute(
        "select object_kind, object_id, extra from agent_made where task_id = %s and call_id = %s and tool = %s",
        (task_id, call_id, tool),
    ).fetchone()
    if made:
        saved_extra = made.get("extra") if isinstance(made.get("extra"), dict) else None
        is_elsewhere = bool(
            (saved_extra or {}).get("space_id") and (saved_extra or {}).get("space_id") != task["space_id"]
        ) or made["object_kind"] in ("space", "wall_crossing", "release_request", "feature_request")
        return _reply(conn, task, made["object_kind"], made["object_id"], extra=saved_extra or None, elsewhere=is_elsewhere), None, None, None
    needs_confirm = requires_default_approval(conn, tool)
    asked = conn.execute(
        "select approval_id, approver, summary, status, stages, decided_at, created_at from approval where task_id = %s and tool = %s and args_digest = %s",
        (task_id, tool, call_digest(args, call_id)),
    ).fetchone()
    ok = asked if asked and asked["status"] == "approved" else None
    if ok and needs_confirm and ok["stages"] and ok["stages"][0].get("decided_by") != ok["approver"]:
        ok = None
    if ok:
        from datetime import UTC, datetime

        from .tool_approvals import approval_max_age_seconds

        ref_ts = ok.get("decided_at") or ok.get("created_at")
        if ref_ts is not None and (datetime.now(UTC) - ref_ts).total_seconds() > approval_max_age_seconds():
            raise HTTPException(403, "this confirmation has expired")
    # When a tool was unpromoted to mode='none' and no approval policy asked for approval, compute its plan directly
    # while still enforcing every IFC, DLP, membership, and wall-crossing check via Maker.find + Maker.card!
    if ok:
        plan = dict(ok["summary"].get("plan") or {})
        ask = _asked(conn, task, tool, args, call_id, hold=plan.get("space_id"))
    elif needs_confirm or asked:
        raise HTTPException(403, "this hasn't been confirmed")
    else:
        ask = _asked(conn, task, tool, args, call_id)
        plan = MAKERS[tool].find(conn, ask)
        if plan.get("space_id"):
            conn.execute("select 1 from space where space_id = %s for update", (plan["space_id"],))
    person = ask.who.principal_id
    if (needs_confirm or asked) and (not ok or ok["approver"] != person):
        raise HTTPException(403, "this hasn't been confirmed")
    proposal = MAKERS[tool].card(conn, ask, plan)
    # H2 + M6: Re-evaluate declarative approval policies (Compliance/Division/Platform) across the current, target,
    # and source rooms right before execution so direct calls or mid-flight policy activations can never bypass
    # monotonic rules even when a tool is unpromoted to mode='none'.
    from .approval_engine import _both_rules, evaluate_approval_policies, stage_key

    summary = proposal.summary()
    content_rooms = sorted({*(summary.get("content_rooms") or []), *rooms_behind(conn, runs=[ask.task["root_task_id"]])})
    about = sorted({*ask.labels, *proposal.labels})
    untrusted = task_has_untrusted_reads(conn, ask.task["root_task_id"])
    ev = evaluate_approval_policies(
        conn, space=ask.space, tool=tool, label_ids=about, untrusted_data_read=untrusted, args=args
    )
    for room_id in content_rooms:
        if room_id == ask.space["space_id"]:
            continue
        room_row = conn.execute("select * from space where space_id = %s", (room_id,)).fetchone()
        if room_row:
            there = evaluate_approval_policies(
                conn, space=room_row, tool=tool, label_ids=about, untrusted_data_read=untrusted, args=args
            )
            ev = _both_rules(ev, there)
    if ev["required"]:
        if not ok:
            raise HTTPException(403, "this action requires policy approval before running")
        approved_keys = {
            stage_key(s)
            for s in (ok.get("stages") or [])
            if s.get("status") == "approved" and s.get("decided_by")
        }
        for req_stage in ev["stages"]:
            if stage_key(req_stage) not in approved_keys:
                raise HTTPException(403, "this action requires additional policy approval stages")
    return None, ask, plan, ok


def carry_out(conn, task_id: str, tool: str, args: dict, call_id: str) -> dict:
    cached, ask, plan, ok = preflight_carry_out(conn, task_id, tool, args, call_id)
    if cached is not None:
        return cached
    assert ask is not None and plan is not None
    person = ask.who.principal_id
    conn.execute("select set_config('conclave.actor', %s, true)", (f"{person} (through an agent)",))
    made_out = MAKERS[tool].make(conn, ask, plan)
    if len(made_out) == 3:
        kind, object_id, extra = made_out  # type: ignore[misc]
    else:
        kind, object_id = made_out  # type: ignore[misc]
        extra = None
    conn.execute(
        """insert into agent_made (made_id, tool, made_for, task_id, root_task_id, call_id, approval_id, object_kind, object_id, extra)
           values (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s::jsonb)""",
        (
            new_id("mad"), tool, person, task_id, ask.task["root_task_id"], call_id,
            ok["approval_id"] if ok else "", kind, object_id, json.dumps(extra or {}, default=str),
        ),
    )
    is_elsewhere = bool(plan.get("space_id") and plan["space_id"] != ask.space["space_id"]) or kind in (
        "space",
        "wall_crossing",
        "release_request",
        "feature_request",
    )
    return _reply(conn, ask.task, kind, object_id, extra=extra, elsewhere=is_elsewhere)


# What the agent should know about it.
_NOW = {
    "space": "An agent is working on it there. ",
    "grid": "Its answers are being worked out. ",
    **dict.fromkeys(("skill", "workflow"), "It is turned off. Say that, and that only they can turn it on, on that page. "),
}
# What each kind is called, its link, and where its name and room are.
_MADE = {
    "space": ("new session", "/spaces/{id}", "select name as title, space_id from space where space_id = %s"),
    SCENARIO_KIND: ("copy", "/scenarios/{id}", "select title, space_id from artifact where artifact_id = %s and deleted_at is null"),
    DIAGRAM_KIND: ("copy", "/diagrams/{id}", "select title, space_id from artifact where artifact_id = %s and deleted_at is null"),
    "artifact": (
        "copy",
        "/spaces/{space}/artifacts/{id}",
        "select coalesce(nullif(title, ''), name) as title, name, kind as artifact_kind, space_id from artifact where artifact_id = %s and deleted_at is null",
    ),
    "grid": ("review grid", "/grids/{id}", "select title, space_id from grid where grid_id = %s"),
    # In no room: only the person themselves sees them.
    "skill": ("draft", "/skills/{id}", "select name as title, slug, null as space_id from skill where skill_id = %s"),
    "workflow": ("draft", "/workflows/{id}", "select name as title, null as space_id from workflow_agent where workflow_id = %s"),
    "message": ("post", "/spaces/{space}/messages/{id}", "select '' as title, space_id from message where message_id = %s"),
}


def _typed_ids_for_made(kind: str, object_id: str, row: dict) -> dict[str, Any]:
    """Structured parameter IDs derived deterministically from the made object (immutable across replays — L2)."""
    params: dict[str, Any] = {"kind": kind, "id": object_id}
    if row.get("space_id"):
        params["space_id"] = row["space_id"]
    if kind == "space":
        params["space_id"] = object_id
    elif kind == SCENARIO_KIND:
        params["artifact_id"] = object_id
        params["scenario_id"] = object_id
    elif kind == DIAGRAM_KIND:
        params["artifact_id"] = object_id
        params["diagram_id"] = object_id
    elif kind == "artifact":
        params["artifact_id"] = object_id
        if row.get("name"):
            params["name"] = row["name"]
        if row.get("artifact_kind"):
            params["artifact_kind"] = row["artifact_kind"]
    elif kind == "grid":
        params["grid_id"] = object_id
    elif kind == "skill":
        params["skill_id"] = object_id
        if row.get("slug"):
            params["slug"] = row["slug"]
    elif kind == "workflow":
        params["workflow_id"] = object_id
    elif kind == "message":
        params["message_id"] = object_id
    return params


def _reply(
    conn,
    task: dict,
    kind: str,
    object_id: str,
    *,
    extra: dict[str, Any] | None = None,
    elsewhere: bool = False,
) -> dict:
    """What the agent hears. Where others read along it isn't given the name of something in another room to repeat."""
    asked_in = conn.execute("select * from space where space_id = %s", (task["space_id"],)).fetchone()
    alone = is_alone(conn, asked_in)
    if kind in _MADE:
        called, link, look_up = _MADE[kind]
        row = conn.execute(look_up, (object_id,)).fetchone()
        if not row:
            raise HTTPException(404, "this was made, and has been deleted since")
        out = {"link": link.format(id=object_id, space=row["space_id"])}
        working = _NOW.get(kind, "")
        if row["space_id"] != task["space_id"] and not alone:
            # M5: Never merge `extra` or IDs/metadata of another room when others read along.
            return {**out, "note": (
                f"Done. {working}Others read this room: say only that it is ready, with the link as [your {called}](link), and "
                "name neither the other room nor what it is about."
            )}  # fmt: skip
        title = {"title": row["title"]} if row.get("title") else {}
        typed = _typed_ids_for_made(kind, object_id, row)
        safe_extra = dict(extra or {})
        src_space = safe_extra.pop("source_space_id", None)
        # L3: Never expose private source_artifact_id into a shared room when copying from another room.
        if not alone and src_space and src_space != task["space_id"]:
            safe_extra.pop("source_artifact_id", None)
        return {**typed, **title, **out, **safe_extra, "note": f"Done. {working}Give the person the link as [{'title' if title else f'your {called}'}](link)."}
    # Generic reply for registered platform_actions outcomes (e.g. monitor/grid/memory/comment/request updates).
    # M-1: Strip `extra` (which may contain private room/monitor/item names) whenever acting elsewhere from a shared room!
    extra_space = (extra or {}).get("space_id")
    if not alone and (elsewhere or (extra_space and extra_space != task["space_id"])):
        return {
            "ok": True,
            "kind": kind,
            "id": object_id,
            "note": "Done. Others read this room: say only that it is ready, and name neither the other room nor its details.",
        }
    return {"ok": True, "kind": kind, "id": object_id, **(extra or {})}


def build_platform_making_router(db: Database) -> APIRouter:
    router = APIRouter()

    def answer(task_id: str, tool: str, body: dict[str, Any]) -> dict:
        call_id = str(body.get("call_id") or "")
        if not 1 <= len(call_id) <= 200:
            raise HTTPException(422, "this tool needs a call_id")
        args = canonical(tool, body)
        with db.tx() as conn:
            try:
                return carry_out(conn, task_id, tool, args, call_id)
            except HTTPException as exc:
                raise HTTPException(exc.status_code, reason_of(exc)) from exc

    @router.post("/v1/tasks/{task_id}/conclave/start-session")
    def start_session_for_task(task_id: str, body: dict[str, Any], _=AgentsOrCoreCaller) -> dict:
        return answer(task_id, START, body)

    @router.post("/v1/tasks/{task_id}/conclave/copy-to-room")
    def copy_to_room_for_task(task_id: str, body: dict[str, Any], _=AgentsOrCoreCaller) -> dict:
        return answer(task_id, COPY, body)

    @router.post("/v1/tasks/{task_id}/conclave/create-grid")
    def create_grid_for_task(task_id: str, body: dict[str, Any], _=AgentsOrCoreCaller) -> dict:
        return answer(task_id, GRID, body)

    @router.post("/v1/tasks/{task_id}/conclave/post-to-room")
    def post_to_room_for_task(task_id: str, body: dict[str, Any], _=AgentsOrCoreCaller) -> dict:
        return answer(task_id, POST, body)

    @router.post("/v1/tasks/{task_id}/conclave/save-draft")
    def save_draft_for_task(task_id: str, body: dict[str, Any], _=AgentsOrCoreCaller) -> dict:
        return answer(task_id, DRAFT, body)

    return router
