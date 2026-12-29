-- 0063_artifact_soft_delete.sql: soft-delete support for room artifacts (starting with room calculators)
-- so removed calculators disappear from the room and from all agent discovery/execution/search surfaces
-- while preserving WORM audit history and historical calculation_run proofs.
--
-- Safe while services of the previous version run, and safe to run again.
set local lock_timeout = '10s';

alter table artifact
  add column if not exists deleted_at timestamptz,
  add column if not exists deleted_by text references principal(principal_id);

-- Enforce closed-room immutability at the DB layer for soft-deletes as well.
drop trigger if exists trg_closed_room_update on artifact;
create trigger trg_closed_room_update before update of deleted_at on artifact
  for each row execute function conclave_refuse_closed_room();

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
  from artifact a where a.artifact_id = new.artifact_id and a.deleted_at is null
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
  if new.deleted_at is not null then
    delete from search_entry where space_id = new.space_id and kind = 'file' and parent_id = new.artifact_id;
    return new;
  end if;
  if tg_op = 'UPDATE' then
    update search_entry set epoch = new.epoch, label_ids = new.label_ids
    where space_id = new.space_id and kind = 'file' and parent_id = new.artifact_id
      and (epoch, label_ids) is distinct from (new.epoch, new.label_ids);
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
create trigger trg_search_artifact after insert or update of inline_content, label_ids, epoch, deleted_at or delete on artifact
  for each row execute function conclave_index_artifact();
