-- 0075_widgets.sql: each person's board, the page they start on, made of widgets.
--
-- * A widget is a saved question about a data source and how to show the answer. It holds no code.
-- * Its answer is read again with the owner's own access, by a short task that uses no model (see `widgets_api`), so the
--   broker, the data source's row rules, the read log and the audit trail treat it like any other read.
-- * `widget_result` keeps the last answer with the labels it was made from. It is shown only while the owner may read them.

insert into feature_flag (feature_key, parent_key, category, display_name, description, default_enabled)
values ('board', null, 'workspaces', 'Board',
        'A home page for each person, made of widgets that read the firm''s data with that person''s own access.', true)
on conflict (feature_key) do nothing;

insert into agent_definition (role, version, tools, model, description)
values ('widget', 1, '{store1.query}', null, 'Reads the data behind one person''s widgets. No model runs.')
on conflict (role, version) do nothing;

create table if not exists board (
  principal_id text primary key references principal (principal_id) on delete cascade,
  created_at   timestamptz not null default now()
);

create table if not exists widget (
  widget_id       text primary key,
  owner_id        text not null references principal (principal_id) on delete cascade,
  title           text not null,
  spec            jsonb not null,
  size            text not null default 'm' check (size in ('s', 'm', 'l')),
  position        int not null default 0,
  refresh_minutes int not null default 15 check (refresh_minutes in (15, 60, 1440)),
  created_at      timestamptz not null default now(),
  updated_at      timestamptz not null default now()
);
create index if not exists widget_owner_idx on widget (owner_id, position);

create table if not exists widget_result (
  widget_id  text primary key references widget (widget_id) on delete cascade,
  task_id    text references task (task_id) on delete set null,  -- the read that is allowed to fill this in
  rows       jsonb,
  label_ids  int[] not null default '{}',
  epoch      int,
  fetched_at timestamptz,
  tried_at   timestamptz,
  reading_at timestamptz,
  error      text
);

create index if not exists task_widget_idx on task (requested_by, created_at) where purpose = 'widget';

-- A widget being read again is not a run that finished: nothing should start, or be told, because of it.
drop trigger if exists trg_event_task on task;
create trigger trg_event_task after update on task
  for each row when (new.purpose is distinct from 'widget') execute function conclave_emit_domain_event();

drop trigger if exists trg_audit_widget on widget;
create trigger trg_audit_widget after insert or update or delete on widget
  for each row execute function conclave_record_audit_event('widget', 'widget_id');

do $$ begin
  if exists (select 1 from pg_roles where rolname = 'conclave_core') then
    grant select, insert, update, delete on board, widget, widget_result to conclave_core;
  end if;
end $$;
