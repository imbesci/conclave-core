"""What the agents cost, by month, and the caps that stop them.

The numbers are the ones each run reports when it ends (``task.usage``). A run counts in the month it started (UTC), and
in the division of the space it ran in. A cap stops new runs from starting; a run already going is allowed to finish, so
a month can end slightly over. Whoever sees spend for one division sees that division only, and nobody sees which
private room the money went to.
"""

from __future__ import annotations

from datetime import UTC, date, datetime

from conclave_db import Database
from conclave_service import EdgeOrCoreCaller
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from .permissions import can, permission_scopes, require_permission
from .viewer_access import require_active_principal


def _usd(usage: str) -> str:
    """The cost in a run's report; one that isn't a number counts as nothing, it never stops the firm's runs."""
    return f"(case when jsonb_typeof({usage} -> 'cost_usd') = 'number' then ({usage} ->> 'cost_usd')::numeric else 0 end)"


_COST = _usd("t.usage")


class CapIn(BaseModel):
    actor: str
    scope_id: str = Field(min_length=1, max_length=60)
    monthly_usd: float | None = Field(default=None, ge=0, le=100_000_000)  # none removes the cap


def _month(text: str | None) -> tuple[date, date]:
    if text:
        try:
            first = datetime.strptime(text, "%Y-%m").date()
        except ValueError as exc:
            raise HTTPException(400, "give the month as YYYY-MM") from exc
        if not 2000 <= first.year <= 2100:
            raise HTTPException(400, "give a month between 2000 and 2100")
    else:
        first = datetime.now(UTC).date().replace(day=1)
    return first, _next(first)


def _next(first: date) -> date:
    return first.replace(year=first.year + first.month // 12, month=first.month % 12 + 1)


def _previous(first: date) -> date:
    return first.replace(year=first.year - (first.month == 1), month=(first.month - 2) % 12 + 1)


def _spent(conn, start: date, end: date, division_id: str | None = None) -> float:
    row = conn.execute(
        f"""select coalesce(sum({_COST}), 0)::float8 as usd from task t join space s using (space_id)
            where t.parent_task_id is null and t.created_at >= %s::timestamp at time zone 'utc'
              and t.created_at < %s::timestamp at time zone 'utc' and (%s::text is null or s.division_id = %s)""",
        (start, end, division_id, division_id),
    ).fetchone()
    return row["usd"]


def require_budget(conn, division_id: str | None) -> None:
    """429 when the firm, or this division, has reached its cap for the month."""
    caps = conn.execute(
        "select scope_id, monthly_usd::float8 as usd from spend_cap where scope_id = '*' or scope_id = %s", (division_id,)
    ).fetchall()
    if not caps:
        return
    start, end = _month(None)
    for cap in caps:
        firm = cap["scope_id"] == "*"
        if _spent(conn, start, end, None if firm else division_id) >= cap["usd"]:
            who = "The firm" if firm else "This division"
            raise HTTPException(
                429, f"{who} has reached its spending cap for this month, so no new runs can start. An admin can raise it."
            )


def build_spend_router(db: Database) -> APIRouter:
    router = APIRouter()

    @router.get("/v1/spend")
    def spend(viewer: str, month: str | None = None, _=EdgeOrCoreCaller) -> dict:
        with db.tx() as conn:
            require_active_principal(conn, viewer)
            scopes = permission_scopes(conn, viewer, "spend.view") | permission_scopes(conn, viewer, "spend.manage")
            if not scopes:
                raise HTTPException(403, "you need the 'see spend' permission")
            firm = "*" in scopes
            start, end = _month(month)
            args = {"start": start, "end": end, "firm": firm, "divs": sorted(scopes)}
            base = f"""
                with run as (
                  select t.task_id, t.requested_by, t.usage, t.purpose, s.division_id, {_COST} as usd,
                         (t.created_at at time zone 'utc')::date as day
                  from task t join space s using (space_id)
                  where t.parent_task_id is null and t.created_at >= %(start)s::timestamp at time zone 'utc'
                    and t.created_at < %(end)s::timestamp at time zone 'utc'
                    and (%(firm)s or s.division_id = any(%(divs)s))
                )"""
            total = conn.execute(base + " select coalesce(sum(usd), 0)::float8 as usd, count(*)::int as runs from run", args).fetchone()
            days = conn.execute(base + " select day, sum(usd)::float8 as usd from run group by day order by day", args).fetchall()
            divisions = conn.execute(
                base
                + """ select r.division_id as id, coalesce(d.display_name, 'Chats and private rooms') as name,
                             sum(usd)::float8 as usd, count(*)::int as runs
                      from run r left join division d using (division_id) group by 1, 2 order by 3 desc, 2""",
                args,
            ).fetchall()
            people = conn.execute(
                base
                + """ select r.requested_by as id, case when p.is_service then 'Automations' else p.display_name end as name,
                             sum(usd)::float8 as usd, count(*)::int as runs
                      from run r join principal p on p.principal_id = r.requested_by group by 1, 2 order by 3 desc, 2 limit 100""",
                args,
            ).fetchall()
            models = conn.execute(
                base
                + f""" select m.key as id, m.key as name, sum({_usd('m.value')})::float8 as usd,
                             count(*)::int as runs
                      from run, jsonb_each(case when jsonb_typeof(run.usage -> 'models') = 'object'
                                                then run.usage -> 'models' else '{{}}'::jsonb end) m
                      group by 1 order by 3 desc, 1""",
                args,
            ).fetchall()
            before = _previous(start)
            last_month = (
                _spent(conn, before, start) if firm else sum(_spent(conn, before, start, d) for d in scopes)
            )
            caps = {
                r["scope_id"]: r["usd"]
                for r in conn.execute(
                    "select scope_id, monthly_usd::float8 as usd from spend_cap where %s or scope_id = any(%s)",
                    (firm, sorted(scopes)),
                ).fetchall()
            }
            return {
                "month": start.strftime("%Y-%m"),
                "whole_firm": firm,
                "usd": total["usd"],
                "runs": total["runs"],
                "last_month_usd": last_month,
                "days": days,
                "divisions": divisions,
                "people": people,
                "models": models,
                "caps": caps,
                "all_divisions": conn.execute(
                    "select division_id as id, display_name as name from division where %s or division_id = any(%s) order by 2",
                    (firm, sorted(scopes)),
                ).fetchall(),
                "can_set_caps": can(conn, viewer, "spend.manage"),
            }

    @router.put("/v1/spend/caps")
    def set_cap(body: CapIn, _=EdgeOrCoreCaller) -> dict:
        with db.tx() as conn:
            require_permission(conn, body.actor, "spend.manage")
            if body.scope_id != "*" and not conn.execute(
                "select 1 from division where division_id = %s", (body.scope_id,)
            ).fetchone():
                raise HTTPException(404, "unknown division")
            if body.monthly_usd is None:
                conn.execute("delete from spend_cap where scope_id = %s", (body.scope_id,))
            else:
                conn.execute(
                    """insert into spend_cap (scope_id, monthly_usd, updated_by) values (%s, %s, %s)
                       on conflict (scope_id) do update set monthly_usd = excluded.monthly_usd,
                         updated_by = excluded.updated_by, updated_at = now()""",
                    (body.scope_id, body.monthly_usd, body.actor),
                )
        return {"scope_id": body.scope_id, "monthly_usd": body.monthly_usd}

    return router
