-- 0064_multiplayer_data_controls.sql:
-- 1. Explicit deny/conflict labels (`label.none_of`) with (all_of, any_of, none_of) uniqueness + GIN index.
-- 2. Multi-barrier ethical walls per principal (`principal_barrier`), backfilled from `principal.barrier`,
--    wired into `access_change` (open-page wake) and WORM `audit_event`.
-- 3. Group classification & DLP metadata (`acg_group.dlp_patterns`, `acg_group.sensitivity_labels`) for
--    human-ingested files (local uploads, SharePoint/OneDrive Purview MIP labels, network folders) and
--    human chat/edits.
-- 4. Custom MCP connector data-label ceilings (`connector_config.label_groups`, `is_public_data`).
--
-- Requires draining pre-0064 services before applying because replacing the legacy
-- 2-column UNIQUE (all_of, any_of) constraint with (all_of, any_of, none_of) breaks
-- pre-0064 ON CONFLICT (all_of, any_of) statements and pre-0064 readers ignore none_of.
-- Safe to run again once applied.
set local lock_timeout = '10s';

-- ------------------------------------------------------------------ 1. explicit deny labels (none_of)
alter table label add column if not exists none_of text[] not null default '{}';

do $$
declare
  old_con text;
begin
  -- Drop the legacy 2-column unique constraint on (all_of, any_of) if still present.
  select c.conname into old_con
  from pg_constraint c
  where c.conrelid = 'label'::regclass
    and c.contype = 'u'
    and c.conname <> 'label_all_any_none_uq'
    and array_length(c.conkey, 1) = 2;
  if old_con is not null then
    execute format('alter table label drop constraint %I', old_con);
  end if;
  if not exists (
    select 1 from pg_constraint
    where conrelid = 'label'::regclass and conname = 'label_all_any_none_uq'
  ) then
    alter table label add constraint label_all_any_none_uq unique (all_of, any_of, none_of);
  end if;
end $$;

create index if not exists label_none_of_idx on label using gin (none_of);

-- ------------------------------------------------------------------ 2. multi-deal barriers per principal
create table if not exists principal_barrier (
  principal_id text not null references principal on delete cascade,
  barrier      text not null,
  created_at   timestamptz not null default now(),
  primary key (principal_id, barrier)
);
create index if not exists principal_barrier_barrier_idx on principal_barrier (lower(barrier));

insert into principal_barrier (principal_id, barrier)
select principal_id, lower(btrim(barrier))
from principal
where barrier is not null and btrim(barrier) <> ''
on conflict (principal_id, barrier) do nothing;

drop trigger if exists trg_access_principal_barrier on principal_barrier;
create trigger trg_access_principal_barrier after insert or update or delete on principal_barrier
  for each row execute function conclave_note_access_change();

create or replace function conclave_audit_principal_barrier() returns trigger
language plpgsql as $$
declare
  payload jsonb := case when tg_op = 'DELETE' then to_jsonb(old) else to_jsonb(new) end;
  rid text := coalesce(payload ->> 'principal_id', '') || ':' || coalesce(payload ->> 'barrier', '');
begin
  insert into audit_event (stream, record_id, op, record)
  values ('principal_barrier', rid, lower(tg_op), payload);
  return coalesce(new, old);
end $$;

drop trigger if exists trg_audit_principal_barrier on principal_barrier;
create trigger trg_audit_principal_barrier after insert or update or delete on principal_barrier
  for each row execute function conclave_audit_principal_barrier();

-- ------------------------------------------------------------------ 3. group DLP & Purview/MIP sensitivity labels
alter table acg_group add column if not exists dlp_patterns text[] not null default '{}';
alter table acg_group add column if not exists sensitivity_labels text[] not null default '{}';

-- ------------------------------------------------------------------ 4. custom MCP connector label ceilings
alter table connector_config add column if not exists label_groups text[] not null default '{}';
alter table connector_config add column if not exists is_public_data boolean not null default false;

do $$ begin
  if exists (select 1 from pg_roles where rolname = 'conclave_core') then
    grant select, insert, update, delete on principal_barrier to conclave_core;
  end if;
end $$;
