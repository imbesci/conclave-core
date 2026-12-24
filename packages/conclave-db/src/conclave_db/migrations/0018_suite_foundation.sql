-- Shared base for the feature suite (0018):
-- 1. `domain_event`: one append-only stream of "something happened", written by triggers so no code path can forget it.
--    It carries ids and labels only, never content; consumers re-read what they need under their own permission checks.
-- 2. `notification`: what one person should be told. Any feature writes here through session_svc.notify.
-- 3. Background runs: `task.purpose` marks work started by a feature instead of a chat message, `result_schema` asks the
--    agent for a structured result, and `agent_launch` queues such runs so a grid of 500 rows can't start 500 agents.

-- ------------------------------------------------------------------ events
create table if not exists domain_event (
  event_id   bigserial primary key,
  txid       xid8 not null default pg_current_xact_id(),
  kind       text not null,
  space_id   text,
  epoch      int,
  actor      text,
  ref_id     text not null default '',
  label_ids  int[] not null default '{}',
  payload    jsonb not null default '{}',
  created_at timestamptz not null default now()
);
create index if not exists domain_event_order_idx on domain_event (txid, event_id);
create index if not exists domain_event_space_idx on domain_event (space_id, created_at desc);
create index if not exists domain_event_created_idx on domain_event (created_at);

create table if not exists domain_event_cursor (
  consumer   text primary key,
  last_txid  xid8 not null default '0',
  last_event bigint not null default 0,
  updated_at timestamptz not null default now()
);

create or replace function conclave_emit_domain_event() returns trigger
language plpgsql as $$
declare
  k text;
begin
  if tg_table_name = 'artifact' then
    if new.uploaded_by is not null and new.task_id is null then
      k := 'file.uploaded';
    elsif new.version > 1 then
      k := 'artifact.revised';
    else
      k := 'artifact.created';
    end if;
    insert into domain_event (kind, space_id, epoch, actor, ref_id, label_ids, payload)
    values (k, new.space_id, new.epoch, new.uploaded_by, new.artifact_id, new.label_ids,
            jsonb_build_object('series_id', new.series_id, 'version', new.version, 'task_id', new.task_id, 'kind', new.kind));
  elsif tg_table_name = 'message' then
    insert into domain_event (kind, space_id, epoch, actor, ref_id, label_ids, payload)
    values ('message.posted', new.space_id, new.epoch, new.author, new.message_id, new.label_ids,
            jsonb_build_object('kind', new.kind, 'task_id', new.task_id, 'thread_root_id', new.thread_root_id));
  elsif tg_table_name = 'approval' then
    if tg_op = 'INSERT' then
      k := 'approval.requested';
    elsif new.status is distinct from old.status then
      k := 'approval.decided';
    elsif new.current_stage is distinct from old.current_stage then
      k := 'approval.advanced';
    else
      return new;
    end if;
    insert into domain_event (kind, space_id, epoch, actor, ref_id, payload)
    select k, t.space_id, t.epoch, t.requested_by, new.approval_id,
           jsonb_build_object('task_id', new.task_id, 'tool', new.tool, 'status', new.status)
    from task t where t.task_id = new.task_id;
  elsif tg_table_name = 'task' then
    if new.parent_task_id is null and new.status <> 'running' and old.status = 'running' then
      insert into domain_event (kind, space_id, epoch, actor, ref_id, payload)
      values ('task.finished', new.space_id, new.epoch, new.requested_by, new.task_id,
              jsonb_build_object('status', new.status, 'purpose', new.purpose, 'purpose_ref', new.purpose_ref));
    end if;
  elsif tg_table_name = 'artifact_comment' then
    insert into domain_event (kind, space_id, epoch, actor, ref_id, label_ids, payload)
    values ('comment.created', new.space_id, new.epoch, new.author, new.comment_id, new.label_ids,
            jsonb_build_object('artifact_id', new.artifact_id, 'series_id', new.series_id));
  end if;
  return new;
end;
$$;

-- ------------------------------------------------------------------ notifications
create table if not exists notification (
  notification_id text primary key,
  principal_id    text not null references principal (principal_id) on delete cascade,
  kind            text not null,
  severity        text not null default 'info' check (severity in ('info', 'action', 'alert')),
  title           text not null,
  body            text not null default '',
  link            text not null default '',
  space_id        text references space (space_id) on delete cascade,
  epoch           int,
  label_ids       int[] not null default '{}',
  source          jsonb not null default '{}',
  dedupe_key      text,
  created_at      timestamptz not null default now(),
  read_at         timestamptz
);
create unique index if not exists notification_dedupe_uq
  on notification (principal_id, dedupe_key) where dedupe_key is not null;
create index if not exists notification_inbox_idx on notification (principal_id, created_at desc);
create index if not exists notification_unread_idx on notification (principal_id) where read_at is null;

-- ------------------------------------------------------------------ background runs
alter table task
  add column if not exists purpose text not null default 'chat',
  add column if not exists purpose_ref text,
  add column if not exists result_schema jsonb,
  add column if not exists result jsonb;
create index if not exists task_purpose_idx on task (purpose, purpose_ref) where purpose <> 'chat';

create table if not exists agent_launch (
  launch_id     text primary key,
  space_id      text not null references space (space_id) on delete cascade,
  requested_by  text not null references principal (principal_id),
  role          text not null,
  prompt        text not null,
  purpose       text not null,
  purpose_ref   text not null,
  result_schema jsonb,
  spec          jsonb not null default '{}',   -- allowed_tools, source_artifact_ids, model_id, thinking_level
  group_key     text not null,
  group_limit   int not null default 6 check (group_limit between 1 and 50),
  status        text not null default 'queued' check (status in ('queued', 'claimed', 'started', 'failed', 'cancelled')),
  task_id       text references task (task_id),
  attempts      int not null default 0,
  error         text,
  not_before    timestamptz not null default now(),
  claimed_at    timestamptz,
  created_at    timestamptz not null default now()
);
create index if not exists agent_launch_queue_idx on agent_launch (not_before, created_at) where status = 'queued';
create index if not exists agent_launch_group_idx on agent_launch (group_key, status);
create index if not exists agent_launch_ref_idx on agent_launch (purpose, purpose_ref);

-- Triggers last: the task trigger reads the columns added above.
drop trigger if exists trg_event_artifact on artifact;
create trigger trg_event_artifact after insert on artifact
  for each row execute function conclave_emit_domain_event();
drop trigger if exists trg_event_message on message;
create trigger trg_event_message after insert on message
  for each row execute function conclave_emit_domain_event();
drop trigger if exists trg_event_approval on approval;
create trigger trg_event_approval after insert or update on approval
  for each row execute function conclave_emit_domain_event();
drop trigger if exists trg_event_task on task;
create trigger trg_event_task after update on task
  for each row execute function conclave_emit_domain_event();
drop trigger if exists trg_event_artifact_comment on artifact_comment;
create trigger trg_event_artifact_comment after insert on artifact_comment
  for each row execute function conclave_emit_domain_event();

drop trigger if exists trg_audit_agent_launch on agent_launch;
create trigger trg_audit_agent_launch after insert or update on agent_launch
  for each row execute function conclave_record_audit_event('agent_launch', 'launch_id');

do $$ begin
  if exists (select 1 from pg_roles where rolname = 'conclave_core') then
    grant select, insert, delete on domain_event to conclave_core;
    grant usage on sequence domain_event_event_id_seq to conclave_core;
    grant select, insert, update, delete on domain_event_cursor, notification, agent_launch to conclave_core;
  end if;
end $$;
