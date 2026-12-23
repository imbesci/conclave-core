-- Native in-room file uploads & searchable page/sheet chunks (0012):
-- 1. Track uploader, page/sheet count, and structured preview metadata on `artifact`.
-- 2. Store extracted text chunks with Postgres full-text search (`tsv`) scoped to `(space_id, epoch)` so private-room
--    newcomers never see pre-join uploads and agents can search/cite uploaded PDFs, Excel workbooks, CSVs, and notes.
-- 3. Seed the universal empty label (`{}`, `{}`) so uploaded room-scoped files can record Click-to-Verify read_log rows.

alter table artifact add column if not exists uploaded_by text;
alter table artifact add column if not exists page_count int;
alter table artifact add column if not exists meta jsonb not null default '{}';

create table if not exists space_file_chunk (
  chunk_id    text primary key,
  artifact_id text not null references artifact (artifact_id) on delete cascade,
  space_id    text not null references space (space_id) on delete cascade,
  epoch       int not null,
  page        int,
  ord         int not null,
  heading     text not null default '',
  text        text not null,
  tsv         tsvector generated always as (
    to_tsvector('english', coalesce(heading, '') || ' ' || text)
  ) stored
);
create index if not exists space_file_chunk_space_idx on space_file_chunk (space_id, epoch);
create index if not exists space_file_chunk_art_idx on space_file_chunk (artifact_id, ord);
create index if not exists space_file_chunk_tsv_idx on space_file_chunk using gin (tsv);

insert into label (all_of, any_of) values ('{}', '{}') on conflict do nothing;

-- Ensure any already-open epochs include the universal empty label in permitted_label_ids.
update epoch e
set permitted_label_ids = array_append(e.permitted_label_ids, l.label_id)
from label l
where l.all_of = '{}' and l.any_of = '{}'
  and e.ended_at is null
  and not (l.label_id = any(e.permitted_label_ids));

do $$ begin
  if exists (select 1 from pg_roles where rolname = 'conclave_core') then
    grant select, insert, update, delete on space_file_chunk to conclave_core;
  end if;
end $$;
