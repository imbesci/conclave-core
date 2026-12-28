-- 0044_run_control.sql: whoever runs the platform sees which agents are at work and can stop one.

update access_role
set permissions = array_append(permissions, 'runs.manage'), updated_at = now()
where role_id in ('super_admin', 'platform_admin') and not ('runs.manage' = any(permissions));

-- Who stopped somebody else's run, and why. The task itself only says that it was cancelled.
create table if not exists run_stop (
  task_id      text primary key references task on delete cascade,
  space_id     text not null,
  requested_by text not null,
  stopped_by   text not null references principal,
  reason       text not null default '',
  stopped_at   timestamptz not null default now()
);

-- The list of runs is asked for every few seconds while somebody looks at it.
create index if not exists task_running_idx on task (created_at) where status = 'running' and parent_task_id is null;
create index if not exists message_task_idx on message (task_id) where kind = 'task';
create index if not exists approval_open_idx on approval (task_id) where status = 'pending';

drop trigger if exists trg_audit_run_stop on run_stop;
create trigger trg_audit_run_stop after insert or update or delete on run_stop
  for each row execute function conclave_record_audit_event('run_stop', 'task_id');

do $$ begin
  if exists (select 1 from pg_roles where rolname = 'conclave_core') then
    grant select, insert, update, delete on run_stop to conclave_core;
  end if;
end $$;
