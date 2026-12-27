-- 0038_sandbox_audit.sql: what happened to each Python session and its sandboxes, kept in the audit trail.
--
-- The sandbox service reports these events; core takes the space, epoch and run from the task's own row. They hold ids
-- and counts only: never code, output or file contents. Rows are only ever added.
--
-- The sandbox keeps each event until core has it and sends it again when in doubt. source_event_id is its own number for
-- the event, so that one sent twice is kept once. Those numbers start over in a new sandbox database and session ids
-- never do, so the two go together. occurred_at is when it happened there, created_at when core heard of it.

create table if not exists sandbox_audit_event (
  event_id          text primary key,
  space_id          text not null,
  epoch             int not null,
  task_id           text not null,
  root_task_id      text not null,
  session_id        text not null,
  session_kind      text not null check (session_kind in ('conversation', 'run', 'sub')),
  sandbox_id        text,
  parent_session_id text,
  event_kind        text not null,
  detail            jsonb not null default '{}'::jsonb,
  source_event_id   bigint,
  occurred_at       timestamptz not null default now(),
  created_at        timestamptz not null default now()
);
create index if not exists sandbox_audit_event_root_occurred_idx on sandbox_audit_event (root_task_id, occurred_at);
create index if not exists sandbox_audit_event_space_idx on sandbox_audit_event (space_id, created_at);
create unique index if not exists sandbox_audit_event_source_uq
  on sandbox_audit_event (session_id, source_event_id) where source_event_id is not null;

-- The sweep for subagents whose run is over looks at running ones only.
create index if not exists task_running_child_idx
  on task (root_task_id) where parent_task_id is not null and status = 'running';

drop trigger if exists trg_audit_sandbox_audit_event on sandbox_audit_event;
create trigger trg_audit_sandbox_audit_event after insert or update or delete on sandbox_audit_event
  for each row execute function conclave_record_audit_event('sandbox_audit_event', 'event_id');

do $$ begin
  if exists (select 1 from pg_roles where rolname = 'conclave_core') then
    grant select, insert on sandbox_audit_event to conclave_core;
  end if;
end $$;
