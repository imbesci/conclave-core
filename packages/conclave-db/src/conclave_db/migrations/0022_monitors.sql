-- Monitors and watchlists (0022): watch a figure or a topic, on a timer or when something changes.
--
-- Everything read from a source carries the epoch and labels of the run that read it. A monitor's own epoch and labels
-- are those of whatever it was written from, so someone who joined a private room later never sees it.

create table if not exists monitor (
  monitor_id     text primary key,
  space_id       text not null references space (space_id) on delete cascade,
  epoch          int not null,
  label_ids      int[] not null default '{}',
  name           text not null,
  created_by     text not null references principal (principal_id),
  run_as         text not null references principal (principal_id),  -- whose membership the checks depend on
  state          text not null default 'watching' check (state in ('watching', 'paused', 'attention', 'confirm')),
  state_reason   text not null default '',
  subjects       jsonb not null,                      -- [{id, name}]
  figures        jsonb not null default '[]',         -- [{id, name, note}]
  conditions     jsonb not null,                      -- [{id, type, subject, figure, limit, ...}], see monitor_rules
  schedule       jsonb not null default '{"every": "none"}',
  on_changes     text[] not null default '{}',        -- files | documents | data
  tell           text not null default 'people' check (tell in ('people', 'everyone')),
  tell_people    text[] not null default '{}',
  post_in_room   boolean not null default false,
  daily_limit    int not null default 12 check (daily_limit between 1 and 48),
  tripped        jsonb not null default '{}',         -- which conditions are true now, so each is told once
  sources        jsonb not null default '[]',         -- where the last verified figures came from
  baseline_at    timestamptz not null default now(),
  next_check_at  timestamptz,
  event_due_at   timestamptz,
  pending        jsonb not null default '[]',         -- library documents to look at in the next check
  retry_at       timestamptz,
  fail_count     int not null default 0,
  told_attention boolean not null default false,
  source_task_id text,
  source_call    text,                               -- the agent's tool call, so a repeated call makes no second one
  source_message_id text,
  created_at     timestamptz not null default now(),
  updated_at     timestamptz not null default now()
);
create index if not exists monitor_space_idx on monitor (space_id, created_at desc);
create index if not exists monitor_due_idx on monitor (least(next_check_at, event_due_at, retry_at))
  where state in ('watching', 'attention');
create unique index if not exists monitor_source_call_uq on monitor (source_task_id, source_call);

create table if not exists monitor_check (
  check_id    text primary key,
  monitor_id  text not null references monitor (monitor_id) on delete cascade,
  space_id    text not null,
  epoch       int,                                   -- known once the run has started
  label_ids   int[] not null default '{}',
  trigger     text not null check (trigger in ('first', 'schedule', 'event', 'manual', 'retry', 'created')),
  status      text not null default 'running' check (status in ('running', 'ok', 'attention', 'failed', 'cancelled')),
  problem     text not null default '',
  documents   jsonb not null default '[]',
  launch_id   text,
  task_id     text,
  usage       jsonb not null default '{}',
  created_at  timestamptz not null default now(),
  ended_at    timestamptz
);
create unique index if not exists monitor_check_active_uq on monitor_check (monitor_id) where status = 'running';
create index if not exists monitor_check_recent_idx on monitor_check (monitor_id, created_at desc);

create table if not exists monitor_reading (
  reading_id  text primary key,
  monitor_id  text not null references monitor (monitor_id) on delete cascade,
  check_id    text not null references monitor_check (check_id) on delete cascade,
  space_id    text not null,
  epoch       int not null,
  label_ids   int[] not null default '{}',
  subject_id  text not null,
  figure_id   text not null,
  status      text not null check (status in ('value', 'unavailable', 'unverified')),
  kind        text,                                  -- percent | multiple | amount | number | rating | date | text
  value       numeric,
  step        numeric,
  currency    text,
  shown       text not null default '',
  as_of       date,
  as_of_text  text not null default '',
  evidence    jsonb,                                 -- an EvidenceRef
  how         jsonb not null default '{}',           -- how it was found, so the next check reads it the same way
  problem     text not null default '',
  created_at  timestamptz not null default now(),
  unique (check_id, subject_id, figure_id)
);
create index if not exists monitor_reading_series_idx
  on monitor_reading (monitor_id, subject_id, figure_id, created_at desc);

create table if not exists monitor_alert (
  alert_id     text primary key,
  monitor_id   text not null references monitor (monitor_id) on delete cascade,
  check_id     text references monitor_check (check_id) on delete set null,
  space_id     text not null,
  epoch        int not null,
  label_ids    int[] not null default '{}',
  subject_id   text not null,
  figure_id    text not null default '',
  condition_id text not null,
  summary      text not null,
  before_shown text not null default '',
  after_shown  text not null default '',
  evidence     jsonb,
  dedupe_key   text not null,
  created_at   timestamptz not null default now(),
  unique (monitor_id, dedupe_key)
);
create index if not exists monitor_alert_recent_idx on monitor_alert (monitor_id, created_at desc);

-- A filled-in form waiting for the person who asked for it. Nobody else can see it.
create table if not exists monitor_draft (
  draft_id     text primary key,
  space_id     text not null references space (space_id) on delete cascade,
  requested_by text not null references principal (principal_id) on delete cascade,
  epoch        int not null,
  label_ids    int[] not null default '{}',
  request      text not null default '',
  message_id   text,
  status       text not null default 'working' check (status in ('working', 'ready', 'failed')),
  proposal     jsonb,
  readings     jsonb not null default '[]',
  problem      text not null default '',
  launch_id    text,
  task_id      text,
  created_at   timestamptz not null default now(),
  ended_at     timestamptz
);
create index if not exists monitor_draft_recent_idx on monitor_draft (requested_by, created_at desc);

drop trigger if exists trg_audit_monitor on monitor;
create trigger trg_audit_monitor
  after insert or delete or update of name, run_as, state, subjects, figures, conditions, schedule, on_changes, tell,
    tell_people, post_in_room, daily_limit, epoch on monitor
  for each row execute function conclave_record_audit_event('monitor', 'monitor_id');
drop trigger if exists trg_audit_monitor_check on monitor_check;
create trigger trg_audit_monitor_check after insert or update on monitor_check
  for each row execute function conclave_record_audit_event('monitor_check', 'check_id');
drop trigger if exists trg_audit_monitor_reading on monitor_reading;
create trigger trg_audit_monitor_reading after insert on monitor_reading
  for each row execute function conclave_record_audit_event('monitor_reading', 'reading_id');
drop trigger if exists trg_audit_monitor_alert on monitor_alert;
create trigger trg_audit_monitor_alert after insert on monitor_alert
  for each row execute function conclave_record_audit_event('monitor_alert', 'alert_id');
drop trigger if exists trg_audit_monitor_draft on monitor_draft;
create trigger trg_audit_monitor_draft after insert or update on monitor_draft
  for each row execute function conclave_record_audit_event('monitor_draft', 'draft_id');

-- Divisions that list their tools explicitly get the new ones, as earlier migrations did for theirs.
update division
set enabled_tools = array_append(enabled_tools, 'monitors.*'),
    updated_at = now()
where cardinality(enabled_tools) > 0
  and not ('monitors.*' = any(enabled_tools));

do $$ begin
  if exists (select 1 from pg_roles where rolname = 'conclave_core') then
    grant select, insert, update, delete on monitor, monitor_draft to conclave_core;
    grant select, insert, update on monitor_check to conclave_core;
    grant select, insert on monitor_reading, monitor_alert to conclave_core;
    revoke delete, truncate on monitor_check from conclave_core;
    revoke update, delete, truncate on monitor_reading, monitor_alert from conclave_core;
  end if;
end $$;
