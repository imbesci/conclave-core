-- 0034_rooms_spend_files.sql:
-- 1. Rooms can be closed: read-only for everyone, with a record of who closed them, a keeping period and legal holds.
--    A closed room is an archived one (`archived_at`) that says who closed it (`closed_by`).
-- 2. Monthly spending caps for the firm and for divisions.
-- 3. Where each line of a scanned page is, so quotes can be marked on the scan.
-- 4. File sources: Microsoft 365 and network folders that people bring files in from, and their own sign-ins.

-- 1 ------------------------------------------------------------------------------------------------ closed rooms
alter table space add column if not exists closed_by   text references principal (principal_id);
alter table space add column if not exists held_at     timestamptz;
alter table space add column if not exists held_by     text references principal (principal_id);
alter table space add column if not exists hold_reason text not null default '';

create table if not exists room_keeping (
  only_row   boolean primary key default true check (only_row),
  keep_days  int check (keep_days between 1 and 36500),  -- null: for ever
  updated_by text not null default 'system',
  updated_at timestamptz not null default now()
);
insert into room_keeping default values on conflict do nothing;

-- The last word on "read-only": whatever route a write takes, a closed room refuses it.
create or replace function conclave_refuse_closed_room() returns trigger language plpgsql as $$
declare
  sid  text := case when tg_op = 'DELETE' then old.space_id else new.space_id end;
  shut text;
begin
  if tg_table_name = 'message' and tg_op = 'INSERT' and to_jsonb(new) ->> 'kind' = 'event' then
    return new;  -- "Someone left" is still noted
  end if;
  -- Closing locks the row "for update", which waits for this lock and is waited for by it: no write lands just after.
  select closed_by into shut from space where space_id = sid for key share;
  if shut is not null then
    raise exception 'This room is closed, so nothing in it can be changed.' using errcode = 'CL001';
  end if;
  return case when tg_op = 'DELETE' then old else new end;
end;
$$;

do $$
declare t text;
begin
  foreach t in array array['message', 'artifact', 'memory', 'artifact_comment', 'grid', 'grid_row', 'grid_column',
                           'monitor', 'workflow_agent', 'channel_binding', 'task', 'space_member', 'space_verification',
                           'desk_approval', 'citation_report']
  loop
    execute format('drop trigger if exists trg_closed_room_insert on %I', t);
    execute format('create trigger trg_closed_room_insert before insert on %I for each row execute function conclave_refuse_closed_room()', t);
  end loop;
  foreach t in array array['message', 'artifact', 'memory', 'artifact_comment', 'grid', 'grid_row', 'grid_column', 'monitor']
  loop
    execute format('drop trigger if exists trg_closed_room_delete on %I', t);
    execute format('create trigger trg_closed_room_delete before delete on %I for each row execute function conclave_refuse_closed_room()', t);
  end loop;
  foreach t in array array['memory', 'artifact_comment', 'space_verification', 'desk_approval']
  loop
    execute format('drop trigger if exists trg_closed_room_update on %I', t);
    execute format('create trigger trg_closed_room_update before update on %I for each row execute function conclave_refuse_closed_room()', t);
  end loop;
end $$;

-- What people wrote can't be changed either. The rest of these rows is bookkeeping that goes on after closing: a file
-- still being read, a run being wound up, a person being removed.
drop trigger if exists trg_closed_room_update on grid;
create trigger trg_closed_room_update before update of title on grid
  for each row execute function conclave_refuse_closed_room();
drop trigger if exists trg_closed_room_update on grid_column;
create trigger trg_closed_room_update before update of title, question, options, guidance, flag_rule, position on grid_column
  for each row execute function conclave_refuse_closed_room();
drop trigger if exists trg_closed_room_update on monitor;
create trigger trg_closed_room_update before update of name, subjects, figures, conditions, tell_people on monitor
  for each row execute function conclave_refuse_closed_room();
drop trigger if exists trg_closed_room_update on channel_binding;
create trigger trg_closed_room_update before update on channel_binding
  for each row when (new.enabled and not old.enabled) execute function conclave_refuse_closed_room();
drop trigger if exists trg_closed_room_update on space;
create trigger trg_closed_room_update before update on space
  for each row when (
    old.closed_by is not null and new.closed_by is not null
    and (new.archived_at is null
         or (old.name, old.admission, old.label_mode, old.division_id) is distinct from (new.name, new.admission, new.label_mode, new.division_id)))
  execute function conclave_refuse_closed_room();

-- 2 ------------------------------------------------------------------------------------------------ spending caps
create table if not exists spend_cap (
  scope_id    text primary key,  -- '*' is the whole firm, otherwise a division_id
  monthly_usd numeric(12, 2) not null check (monthly_usd >= 0),
  updated_by  text not null,
  updated_at  timestamptz not null default now()
);
create index if not exists task_month_idx on task (created_at) where parent_task_id is null;

-- 3 ------------------------------------------------------------------------------------------------ scanned pages
create table if not exists file_page_layout (
  artifact_id text not null references artifact on delete cascade,
  page        int not null,
  lines       jsonb not null,  -- [[text, left, top, width, height], ...], as fractions of the page
  primary key (artifact_id, page)
);
alter table file_text add column if not exists later boolean not null default false;  -- read only when nothing new waits
-- Scans that were given up on are read again, now that scans can be read.
update file_text f set state = 'waiting', error = '', notice = '', attempts = 0, finished_at = null, later = true
from artifact a where a.artifact_id = f.artifact_id and f.state = 'no_text' and a.kind = 'pdf' and a.uri <> '';

-- 4 ------------------------------------------------------------------------------------------------ file sources
create table if not exists file_source (
  source_id      text primary key,
  kind           text not null check (kind in ('microsoft', 'folder')),
  name           text not null check (length(name) between 2 and 60),
  settings       jsonb not null default '{}',     -- microsoft: tenant_id, client_id. folder: path
  allowed_groups text[] not null default '{}',    -- empty: everyone (microsoft only; a folder must name its groups)
  enabled        boolean not null default true,
  ciphertext     bytea,                           -- microsoft: the app's client secret
  nonce          bytea,
  updated_by     text not null,
  created_at     timestamptz not null default now(),
  updated_at     timestamptz not null default now()
);
create table if not exists file_source_sign_in (   -- one person's own sign-in; nobody else ever uses it
  source_id    text not null references file_source on delete cascade,
  principal_id text not null references principal on delete cascade,
  account      text not null default '',
  ciphertext   bytea not null,
  nonce        bytea not null,
  updated_at   timestamptz not null default now(),
  primary key (source_id, principal_id)
);
create table if not exists file_source_pending (   -- a sign-in on its way back from Microsoft
  state        text primary key,
  source_id    text not null references file_source on delete cascade,
  principal_id text not null references principal on delete cascade,
  verifier     text not null,
  created_at   timestamptz not null default now()
);

drop trigger if exists trg_audit_spend_cap on spend_cap;
create trigger trg_audit_spend_cap after insert or update or delete on spend_cap
  for each row execute function conclave_record_audit_event('spend_cap', 'scope_id');
drop trigger if exists trg_audit_room_keeping on room_keeping;
create trigger trg_audit_room_keeping after update on room_keeping
  for each row execute function conclave_record_audit_event('room_keeping', 'only_row');

do $$ begin
  if exists (select 1 from pg_roles where rolname = 'conclave_core') then
    grant select, insert, update, delete on spend_cap, file_page_layout, file_source, file_source_sign_in, file_source_pending to conclave_core;
    grant select, update on room_keeping to conclave_core;
  end if;
end $$;
