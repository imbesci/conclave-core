-- 0065_multiplayer_audit_fixes.sql:
-- Security & correctness hardening from the Opus 5.6 audit of multiplayer data controls:
-- 1. Source-scoped multi-deal barriers (`principal_barrier.source`) + trigger-derived `principal.barrier` mirror
--    + actor-attributed WORM audit trigger + re-backfill from `principal.barrier`.
-- 2. Custom MCP connector explicit read-only tool allowlist (`connector_config.read_only_tools`).
-- 3. Grid answer promotion lineage (`grid_answer.promoted_from`).
-- 4. Explicit unrestricted MIP sensitivity labels (`platform_config.unrestricted_sensitivity_labels`).
-- 5. Deferred upload classification gating (`artifact.classification_state`, `artifact.text_sha256`) and
--    search_entry trigger gating so pending/failed uploads are never indexed or searchable by other members.
-- 6. WORM audit trigger on `acg_group` so DLP/MIP rule edits are recorded.
--
-- Safe while services of the previous version run, and safe to run again.
set local lock_timeout = '10s';

-- ------------------------------------------------------------------ 1. source-scoped barriers + scalar mirror trigger
-- Default existing pre-0065 rows to 'legacy' so Entra/SCIM desk transitions work cleanly (B2)
-- while hand-set 'manual' walls survive Entra syncs (L-c).
alter table principal_barrier
  add column if not exists source text not null default 'legacy';

do $$
begin
  if exists (
    select 1 from pg_constraint
    where conrelid = 'principal_barrier'::regclass and conname = 'principal_barrier_source_chk'
  ) then
    alter table principal_barrier drop constraint principal_barrier_source_chk;
  end if;
  alter table principal_barrier
    add constraint principal_barrier_source_chk
    check (source in ('entra', 'scim', 'acl_push', 'manual', 'legacy'));
end $$;

-- Composite PK (principal_id, barrier, source) so independent writers (e.g. entra + acl_push)
-- asserting the same barrier each own their row and never wipe each other on re-sync (B1).
do $$
declare
  pk_cols text[];
begin
  select array_agg(a.attname::text order by u.ord)
    into pk_cols
  from pg_constraint c
  join unnest(c.conkey) with ordinality as u(attnum, ord) on true
  join pg_attribute a on a.attrelid = c.conrelid and a.attnum = u.attnum
  where c.conrelid = 'principal_barrier'::regclass and c.contype = 'p';
  if pk_cols is distinct from array['principal_id', 'barrier', 'source']::text[] then
    alter table principal_barrier drop constraint if exists principal_barrier_pkey;
    alter table principal_barrier add primary key (principal_id, barrier, source);
  end if;
end $$;

create index if not exists principal_barrier_source_idx on principal_barrier (principal_id, source);

-- Update audit trigger FIRST so the re-backfill and all subsequent writes capture `_actor`.
create or replace function conclave_audit_principal_barrier() returns trigger
language plpgsql as $$
declare
  payload jsonb := case when tg_op = 'DELETE' then to_jsonb(old) else to_jsonb(new) end;
  rid text := coalesce(payload ->> 'principal_id', '') || ':' || coalesce(payload ->> 'barrier', '') || ':' || coalesce(payload ->> 'source', '');
  act text := nullif(current_setting('conclave.actor', true), '');
begin
  if act is not null then
    payload := payload || jsonb_build_object('_actor', act);
  end if;
  insert into audit_event (stream, record_id, op, record)
  values ('principal_barrier', rid, lower(tg_op), payload);
  return coalesce(new, old);
end $$;

drop trigger if exists trg_audit_principal_barrier on principal_barrier;
create trigger trg_audit_principal_barrier after insert or update or delete on principal_barrier
  for each row execute function conclave_audit_principal_barrier();

-- Re-backfill any principal.barrier rows missing from principal_barrier (including rows written since 0064).
insert into principal_barrier (principal_id, barrier, source)
select p.principal_id, lower(btrim(p.barrier)), 'legacy'
from principal p
where p.barrier is not null and btrim(p.barrier) <> ''
  and not exists (
    select 1 from principal_barrier pb
    where pb.principal_id = p.principal_id and lower(btrim(pb.barrier)) = lower(btrim(p.barrier))
  )
on conflict (principal_id, barrier, source) do nothing;

-- Keep legacy scalar `principal.barrier` deterministically derived from `principal_barrier`.
create or replace function conclave_sync_principal_barrier_scalar() returns trigger
language plpgsql as $$
declare
  pid text := coalesce(new.principal_id, old.principal_id);
  primary_b text;
begin
  select min(lower(btrim(barrier))) into primary_b
  from principal_barrier
  where principal_id = pid and btrim(barrier) <> '';
  update principal
     set barrier = primary_b
   where principal_id = pid and barrier is distinct from primary_b;
  return coalesce(new, old);
end $$;

drop trigger if exists trg_sync_principal_barrier_scalar on principal_barrier;
create trigger trg_sync_principal_barrier_scalar after insert or update or delete on principal_barrier
  for each row execute function conclave_sync_principal_barrier_scalar();

-- ------------------------------------------------------------------ 2. custom connector read-only allowlist
alter table connector_config
  add column if not exists read_only_tools text[] not null default '{}';

-- ------------------------------------------------------------------ 3. grid answer promotion lineage
alter table grid_answer
  add column if not exists promoted_from text references grid_answer (answer_id);

-- ------------------------------------------------------------------ 4. explicit unrestricted MIP sensitivity labels
alter table platform_config
  add column if not exists unrestricted_sensitivity_labels text[] not null default '{}';

-- ------------------------------------------------------------------ 5. deferred upload classification gating + text hash
alter table artifact
  add column if not exists classification_state text not null default 'ready',
  add column if not exists text_sha256 text;

do $$
begin
  if not exists (
    select 1 from pg_constraint
    where conrelid = 'artifact'::regclass and conname = 'artifact_classification_state_chk'
  ) then
    alter table artifact
      add constraint artifact_classification_state_chk
      check (classification_state in ('ready', 'pending', 'failed'));
  end if;
end $$;

create index if not exists artifact_text_sha256_idx
  on artifact (text_sha256)
  where text_sha256 is not null;

-- Keep search_entry free of pending/failed unclassified artifacts (and index chunks once cleared to 'ready').
create or replace function conclave_index_section() returns trigger
language plpgsql as $$
begin
  if tg_op = 'DELETE' then
    delete from search_entry where kind = 'file' and ref_id = old.chunk_id;
    return old;
  end if;
  insert into search_entry (kind, ref_id, parent_id, space_id, epoch, label_ids, author, created_at, tsv)
  select 'file', new.chunk_id, a.artifact_id, a.space_id, a.epoch, a.label_ids, coalesce(a.uploaded_by, 'agent'),
         a.created_at, conclave_search_vector(new.heading || ' ' || new.text, a.title || ' ' || a.name)
  from artifact a
  where a.artifact_id = new.artifact_id
    and a.deleted_at is null
    and a.classification_state = 'ready'
  on conflict (kind, ref_id) do update set tsv = excluded.tsv;
  return new;
end;
$$;

create or replace function conclave_index_artifact() returns trigger
language plpgsql as $$
begin
  if tg_op = 'DELETE' then
    delete from search_entry where space_id = old.space_id and kind = 'file' and parent_id = old.artifact_id;
    return old;
  end if;
  if new.deleted_at is not null or new.classification_state <> 'ready' then
    delete from search_entry where space_id = new.space_id and kind = 'file' and parent_id = new.artifact_id;
    return new;
  end if;
  if tg_op = 'UPDATE' then
    if old.classification_state <> 'ready' and new.classification_state = 'ready' then
      insert into search_entry (kind, ref_id, parent_id, space_id, epoch, label_ids, author, created_at, tsv)
      select 'file', c.chunk_id, new.artifact_id, new.space_id, new.epoch, new.label_ids,
             coalesce(new.uploaded_by, 'agent'), new.created_at,
             conclave_search_vector(c.heading || ' ' || c.text, new.title || ' ' || new.name)
      from space_file_chunk c
      where c.artifact_id = new.artifact_id
      on conflict (kind, ref_id) do update
        set epoch = excluded.epoch, label_ids = excluded.label_ids, tsv = excluded.tsv;
    else
      update search_entry set epoch = new.epoch, label_ids = new.label_ids
      where space_id = new.space_id and kind = 'file' and parent_id = new.artifact_id
        and (epoch, label_ids) is distinct from (new.epoch, new.label_ids);
    end if;
  end if;
  if coalesce(new.inline_content, '') <> '' then
    insert into search_entry (kind, ref_id, parent_id, space_id, epoch, label_ids, author, created_at, tsv)
    values ('file', new.artifact_id, new.artifact_id, new.space_id, new.epoch, new.label_ids,
            coalesce(new.uploaded_by, 'agent'), new.created_at,
            conclave_search_vector(conclave_artifact_text(new.render_mode, new.inline_content), new.title || ' ' || new.name))
    on conflict (kind, ref_id) do update set epoch = excluded.epoch, label_ids = excluded.label_ids, tsv = excluded.tsv;
  elsif tg_op = 'UPDATE' then
    delete from search_entry where space_id = new.space_id and kind = 'file' and ref_id = new.artifact_id;
  end if;
  return new;
end;
$$;

drop trigger if exists trg_search_artifact on artifact;
create trigger trg_search_artifact
  after insert or update of inline_content, label_ids, epoch, deleted_at, classification_state or delete on artifact
  for each row execute function conclave_index_artifact();

-- ------------------------------------------------------------------ 6. WORM audit on acg_group DLP/MIP rule edits
drop trigger if exists trg_audit_acg_group on acg_group;
create trigger trg_audit_acg_group after insert or update or delete on acg_group
  for each row execute function conclave_record_audit_event('acg_group', 'group_id');
