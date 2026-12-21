-- Playbook Scheduler & Run-over-Run Diff Escalations (0008):
-- 1. Mark non-human desk scheduler principals (`is_service`) so they never appear in people search,
--    cannot be invited to private rooms, cannot hold admin roles, and have `can_act = false` enforced by Cedar.
-- 2. Add configurable `diff_threshold_pct` and `schedule_timezone` on `playbook`.
-- 3. Add WORM-audited `playbook_run` table storing extracted structured fingerprints, run-over-run diffs,
--    and `material_change` flags driving desk Inbox escalations.

alter table principal add column if not exists is_service boolean not null default false;

alter table playbook add column if not exists diff_threshold_pct double precision not null default 5.0
  check (diff_threshold_pct >= 0.0 and diff_threshold_pct <= 100.0);
alter table playbook add column if not exists schedule_timezone text not null default 'America/New_York';

create table if not exists playbook_run (
  run_id               text primary key,
  playbook_id          text not null references playbook (playbook_id) on delete cascade,
  playbook_slug        text not null,
  division_id          text references division (division_id) on delete set null,
  space_id             text not null references space (space_id) on delete cascade,
  task_id              text not null unique references task (task_id) on delete cascade,
  trigger_kind         text not null check (trigger_kind in ('scheduled', 'manual')),
  triggered_by         text not null,
  status               text not null default 'running' check (status in ('running', 'done', 'failed', 'cancelled')),
  delivered_message_id text references message (message_id) on delete set null,
  summary_text         text,
  extracted_metrics    jsonb not null default '{}',
  previous_run_id      text references playbook_run (run_id) on delete set null,
  diff_summary         jsonb not null default '{}',
  material_change      boolean not null default false,
  started_at           timestamptz not null default now(),
  completed_at         timestamptz
);
create index if not exists playbook_run_lookup_idx
  on playbook_run (coalesce(division_id, ''), playbook_slug, space_id, completed_at desc);
create index if not exists playbook_run_alerts_idx
  on playbook_run (space_id, completed_at desc) where material_change and status = 'done';

drop trigger if exists trg_audit_playbook_run on playbook_run;
create trigger trg_audit_playbook_run after insert or update or delete on playbook_run
  for each row execute function conclave_record_audit_event('playbook_run', 'run_id');

do $$ begin
  if exists (select 1 from pg_roles where rolname = 'conclave_core') then
    grant select, insert, update, delete on playbook_run to conclave_core;
  end if;
end $$;
