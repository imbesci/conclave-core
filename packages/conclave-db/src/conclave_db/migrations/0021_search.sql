-- Search across everything a person may see, and stable paging through old messages (0021):
-- 1. `search_entry`: one row per message, answer, pinned note, and section of a file, holding only its words (a
--    tsvector) and who may see it. A side table, because a stored column would rewrite `message` and
--    `space_file_chunk` and would copy every word into the audit log (the audit trigger records whole rows).
-- 2. Triggers keep it in step with the source rows. It is only an index: every result is read again from its source
--    row, under the viewer's current access, before it is returned. So it is not audited (the source rows are), and
--    it has no foreign keys: a leftover row finds nothing, and indexing must never stop a message from being saved.
-- 3. A trigram index on file names, so any part of a name matches.
-- 0021_search_backfill.sql fills it for existing rows without blocking writers.

create extension if not exists pg_trgm;

-- Codes, file names and figures are split the same way in text and in queries: "NW-2031" is always "nw 2031". The
-- parser on its own would read "-2031" as a number and "a/b.pdf" as a path. 60,000 characters is far below the size
-- at which a tsvector fails, so indexing can never make a message or a file impossible to save.
create or replace function conclave_search_words(t text) returns text
language sql immutable parallel safe as $$
  select translate(left(coalesce(t, ''), 60000), '-_/.:@#&+=~|\''"`<>()[]{},;!?*%$^–—‘’“”…·•', repeat(' ', 41))
$$;

-- For matching parts of names: lower case, single spaces. (Schema names are written out because index builds run
-- with an empty search path.)
create or replace function conclave_search_name(t text) returns text
language sql immutable parallel safe as $$
  select btrim(regexp_replace(lower(public.conclave_search_words(t)), '\s+', ' ', 'g'))
$$;

-- Words of the title go in as `t.<word>`, so a query can ask for "Zephyr" in a file's name and "covenant" in its text
-- without every page of every Zephyr file matching "Zephyr".
create or replace function conclave_search_vector(body text, title text default '') returns tsvector
language sql immutable parallel safe as $$
  select to_tsvector('pg_catalog.simple'::regconfig, public.conclave_search_words(body))
      || array_to_tsvector(array(
           select 't.' || w from unnest(tsvector_to_array(
             to_tsvector('pg_catalog.simple'::regconfig, public.conclave_search_words(title)))) as w))
$$;

-- What a message says: a person's words, what they asked an agent, or the agent's answer. Empty for room events and
-- approval cards, and for the "Shared file.pdf" line written for a plain upload (the file itself is found instead).
create or replace function conclave_message_text(kind text, body jsonb) returns text
language sql immutable parallel safe as $$
  select case
    when kind = 'task' then coalesce(body ->> 'prompt', body ->> 'text', '')
    when kind not in ('chat', 'agent') then ''
    when body ->> 'text' = 'Shared ' || (body #>> '{attachments,0,name}') then ''
    else coalesce(body ->> 'text', '')
  end
$$;

-- The words in an artifact stored inline: the strings of a chart or JSON file, a web page without its tags, scripts
-- and styles, and any other text as it is. (plpgsql, so the cast runs only after the check.)
create or replace function conclave_artifact_text(render_mode text, content text) returns text
language plpgsql immutable parallel safe as $$
begin
  if render_mode in ('chart', 'json') and pg_input_is_valid(content, 'jsonb') then
    return (select coalesce(string_agg(v #>> '{}', ' '), '')
            from jsonb_path_query(content::jsonb, 'strict $.** ? (@.type() == "string")') as v);
  elsif render_mode in ('html', 'svg') then
    return regexp_replace(regexp_replace(regexp_replace(left(content, 400000),
      '<script\M.*?</script\s*>', ' ', 'gis'), '<style\M.*?</style\s*>', ' ', 'gis'), '<[^<>]*>', ' ', 'g');
  end if;
  return coalesce(content, '');
end;
$$;

create table if not exists search_entry (
  kind       text not null check (kind in ('message', 'answer', 'note', 'file')),
  ref_id     text not null,              -- message, memory or chunk id; the artifact id for an inline artifact
  parent_id  text not null default '',   -- the artifact a section belongs to
  space_id   text not null,
  epoch      int not null,
  label_ids  int[] not null default '{}',
  author     text not null default '',   -- a person's id, or 'agent'
  created_at timestamptz not null,
  tsv        tsvector not null,
  primary key (kind, ref_id)
);
-- One text index per kind: a common word is in most sections of most files, and a search for messages shouldn't read them.
create index if not exists search_entry_message_idx on search_entry using gin (tsv) where kind = 'message';
create index if not exists search_entry_answer_idx on search_entry using gin (tsv) where kind = 'answer';
create index if not exists search_entry_note_idx on search_entry using gin (tsv) where kind = 'note';
create index if not exists search_entry_file_idx on search_entry using gin (tsv) where kind = 'file';
-- For words so common that walking back from the newest row is quicker: everywhere, in one room, by one person.
create index if not exists search_entry_recent_idx on search_entry (kind, created_at desc, parent_id desc, ref_id desc);
create index if not exists search_entry_space_idx on search_entry (space_id, kind, created_at desc, parent_id desc, ref_id desc);
create index if not exists search_entry_author_idx on search_entry (author, kind, created_at desc, parent_id desc, ref_id desc);

create or replace function conclave_index_message() returns trigger
language plpgsql as $$
declare
  words text;
  eff_epoch int := new.epoch;
  eff_labels int[] := coalesce(new.label_ids, '{}');
  root_epoch int;
  root_labels int[];
  sp_kind text;
begin
  if tg_op = 'DELETE' then
    delete from search_entry where kind in ('message', 'answer') and ref_id = old.message_id;
    return old;
  end if;
  words := conclave_message_text(new.kind, new.body);
  if btrim(words) = '' then
    if tg_op = 'UPDATE' then
      delete from search_entry where kind in ('message', 'answer') and ref_id = new.message_id;
    end if;
    return new;
  end if;
  if new.thread_root_id is not null then
    select m.epoch, m.label_ids, s.kind into root_epoch, root_labels, sp_kind
    from message m join space s using (space_id)
    where m.message_id = new.thread_root_id and m.space_id = new.space_id and m.thread_root_id is null;
    if found then
      if sp_kind = 'private' then
        eff_epoch := least(eff_epoch, root_epoch);
      end if;
      if coalesce(cardinality(root_labels), 0) > 0 then
        eff_labels := coalesce(
          array(select distinct x from unnest(eff_labels || root_labels) as x order by 1),
          '{}'::int[]
        );
      end if;
    else
      eff_epoch := 0;
    end if;
  end if;
  insert into search_entry (kind, ref_id, space_id, epoch, label_ids, author, created_at, tsv)
  values (case when new.kind = 'agent' then 'answer' else 'message' end, new.message_id, new.space_id, eff_epoch,
          eff_labels, case when new.kind = 'agent' then 'agent' else new.author end, new.created_at,
          conclave_search_vector(words))
  on conflict (kind, ref_id) do update
    set epoch = excluded.epoch, label_ids = excluded.label_ids, tsv = excluded.tsv;
  return new;
end;
$$;

create or replace function conclave_index_note() returns trigger
language plpgsql as $$
begin
  if tg_op = 'DELETE' then
    delete from search_entry where kind = 'note' and ref_id = old.memory_id;
    return old;
  end if;
  insert into search_entry (kind, ref_id, space_id, epoch, label_ids, author, created_at, tsv)
  values ('note', new.memory_id, new.space_id, new.epoch, new.label_ids, new.created_by, new.created_at,
          conclave_search_vector(new.title || ' ' || new.body))
  on conflict (kind, ref_id) do update
    set epoch = excluded.epoch, label_ids = excluded.label_ids, tsv = excluded.tsv;
  return new;
end;
$$;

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
  from artifact a where a.artifact_id = new.artifact_id
  on conflict (kind, ref_id) do update set tsv = excluded.tsv;
  return new;
end;
$$;

create or replace function conclave_index_artifact() returns trigger
language plpgsql as $$
begin
  if tg_op = 'DELETE' then
    delete from search_entry where kind = 'file' and ref_id = old.artifact_id;
    return old;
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
    delete from search_entry where kind = 'file' and ref_id = new.artifact_id;
  end if;
  return new;
end;
$$;

drop trigger if exists trg_search_message on message;
create trigger trg_search_message after insert or update of body, label_ids, epoch, thread_root_id or delete on message
  for each row execute function conclave_index_message();
drop trigger if exists trg_search_note on memory;
create trigger trg_search_note after insert or update or delete on memory
  for each row execute function conclave_index_note();
drop trigger if exists trg_search_section on space_file_chunk;
create trigger trg_search_section after insert or update or delete on space_file_chunk
  for each row execute function conclave_index_section();
drop trigger if exists trg_search_artifact on artifact;
create trigger trg_search_artifact after insert or update of inline_content, label_ids, epoch or delete on artifact
  for each row execute function conclave_index_artifact();

create index if not exists artifact_search_name_idx
  on artifact using gin (conclave_search_name(title || ' ' || name) gin_trgm_ops);

-- Pages of a room's feed: ties on created_at (rows written in one transaction) are broken by id.
create index if not exists message_feed_idx
  on message (space_id, created_at desc, message_id desc) where thread_root_id is null;

do $$ begin
  if exists (select 1 from pg_roles where rolname = 'conclave_core') then
    grant select, insert, update, delete on search_entry to conclave_core;
  end if;
end $$;
