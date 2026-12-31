from __future__ import annotations

from conclave_labels import label_set_readable
from fastapi import HTTPException

from session_svc.agents.skills.definitions import free_slug, make_skill
from session_svc.agents.skills.schemas import SkillCreateIn, SkillParamDef
from session_svc.agents.skills.text_cleaning import _PLACEHOLDER_RE
from session_svc.automation.workflows.definitions import make_workflow
from session_svc.automation.workflows.schemas import TriggerSpecIn, WorkflowIn
from session_svc.documents.artifacts.content_scan import _scan_inline_dlp
from session_svc.features.evaluation import is_feature_enabled
from session_svc.governance.content_guard.checking import classify_and_check_room_content
from session_svc.platform_tools.making.inputs import NOT_TO_KEEP
from session_svc.platform_tools.making.proposals import Ask, Proposal
from session_svc.spaces.membership.acting_for import rooms_behind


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
        raise HTTPException(
            422, "only a skill has inputs: nobody is there to fill them in when a workflow runs"
        )
    if a.kind == "workflow" and a.timezone and not a.schedule:
        raise HTTPException(422, "a time zone needs a schedule")
    if a.kind == "skill" and (
        unknown := set(_PLACEHOLDER_RE.findall(a.instructions)) - {i.name for i in a.inputs}
    ):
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
    more = [
        ("What it is for", a.description),
        ("Asks for", ", ".join(i.label or i.name for i in a.inputs)),
        ("Schedule", f"{a.schedule} ({a.timezone or 'America/New_York'})" if a.schedule else ""),
    ]
    return Proposal(
        [
            ("Draft", a.kind),
            ("Name", a.name),
            *((k, v) for k, v in more if v),
            ("Who can see it", "Only the person"),
            ("What happens", "It is saved turned off"),
        ],
        a.instructions,
        plan,
        labels=draft_labels,
        rooms=tuple(rooms_behind(conn, runs=[ask.task["root_task_id"]])),
    )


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
    same = {
        "actor": person,
        "name": a.name,
        "description": a.description,
        "instructions": a.instructions,
        "enabled": False,
    }
    if a.kind == "skill":
        conn.execute("select pg_advisory_xact_lock(hashtext(%s))", (f"conclave.skill_slug:{person}",))
        inputs = [SkillParamDef(name=i.name, label=i.label or i.name, required=i.required) for i in a.inputs]
        skill = SkillCreateIn(
            **same, scope="personal", slug=free_slug(conn, a.name, person), parameters=inputs
        )
        return a.kind, make_skill(conn, skill, label_ids=draft_labels)["skill_id"]
    zone = {"timezone": a.timezone} if a.timezone else {}
    triggers = [TriggerSpecIn(kind="cron", cron_expr=a.schedule, **zone)] if a.schedule else []
    return a.kind, make_workflow(
        conn, WorkflowIn(**same, scope="user", triggers=triggers), label_ids=draft_labels
    )["workflow_id"]
