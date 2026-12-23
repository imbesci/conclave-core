-- 0014_artifacts_versioning_and_comments.sql:
-- 1. Upgrade `artifact` with logical version series (`series_id`, `version`, `parent_artifact_id`),
--    display metadata (`title`, `mime_type`, `content_sha256`, `render_mode`), and bounded `inline_content`
--    for interactive charts, HTML/SVG/Mermaid/Markdown artifacts — inheriting exact `space_id`, `epoch`, and `label_ids`.
-- 2. Add a BEFORE INSERT trigger defaulting `series_id := artifact_id` so rolling deploys with older pods
--    inserting without `series_id` remain 100% zero-downtime compatible (M1).
-- 3. Backfill `render_mode` for pre-existing artifacts so upgraded PDF/Office/CSV/Image/HTML rows keep
--    their interactive viewers (H7/M12).
-- 4. Add `artifact_comment` table for IFC-safe anchored review comments with WORM audit triggers.
--    Note: division `enabled_tools` ceilings are intentionally NOT mutated here (opt-in via admin/world.json, M2).

alter table artifact
  add column if not exists series_id text,
  add column if not exists version int not null default 1,
  add column if not exists parent_artifact_id text references artifact(artifact_id) on delete set null,
  add column if not exists title text not null default '',
  add column if not exists mime_type text not null default '',
  add column if not exists content_sha256 text not null default '',
  add column if not exists render_mode text not null default '',
  add column if not exists inline_content text;

alter table artifact
  alter column render_mode set default '';

update artifact
set series_id = artifact_id
where series_id is null or series_id = '';

-- Backfill render_mode for pre-existing rows (including rows defaulted to 'file' on earlier runs).
update artifact
set render_mode = case
  when lower(kind) in ('chart', 'html', 'svg', 'mermaid', 'markdown', 'docx', 'xlsx', 'pptx', 'pdf', 'image', 'csv', 'json', 'text')
    then lower(kind)
  when lower(name) ~ '\.(docx|doc|odt)$' then 'docx'
  when lower(name) ~ '\.(xlsx|xlsm|xlsb|xls)$' then 'xlsx'
  when lower(name) ~ '\.(pptx|ppt|odp)$' then 'pptx'
  when lower(name) ~ '\.pdf$' then 'pdf'
  when lower(name) ~ '\.(png|jpg|jpeg|webp|gif)$' then 'image'
  when lower(name) ~ '\.svg$' then 'svg'
  when lower(name) ~ '\.(html|htm)$' then 'html'
  when lower(name) ~ '\.(mmd|mermaid)$' then 'mermaid'
  when lower(name) ~ '\.(md|markdown)$' then 'markdown'
  when lower(name) ~ '\.csv$' then 'csv'
  when lower(name) ~ '\.json$' then 'json'
  when lower(name) ~ '\.txt$' then 'text'
  else 'file'
end
where render_mode in ('', 'file');

create or replace function conclave_artifact_default_series_id() returns trigger
language plpgsql as $$
begin
  if new.series_id is null or new.series_id = '' then
    new.series_id := new.artifact_id;
  end if;
  return new;
end;
$$;

drop trigger if exists trg_artifact_default_series_id on artifact;
create trigger trg_artifact_default_series_id
  before insert on artifact
  for each row execute function conclave_artifact_default_series_id();

alter table artifact
  alter column series_id set not null;

create index if not exists artifact_space_series_idx
  on artifact (space_id, series_id, version desc);

create unique index if not exists artifact_series_version_uq
  on artifact (series_id, version);

create table if not exists artifact_comment (
  comment_id  text primary key,
  artifact_id text not null references artifact(artifact_id) on delete cascade,
  series_id   text not null,
  space_id    text not null references space(space_id) on delete cascade,
  epoch       int not null,
  label_ids   int[] not null default '{}',
  author      text not null references principal(principal_id),
  anchor      jsonb not null default '{}'::jsonb,
  body        text not null,
  status      text not null default 'open' check (status in ('open', 'resolved')),
  resolved_by text references principal(principal_id),
  resolved_at timestamptz,
  created_at  timestamptz not null default now()
);

create index if not exists artifact_comment_series_idx
  on artifact_comment (space_id, series_id, created_at asc);

create index if not exists artifact_comment_art_idx
  on artifact_comment (artifact_id, created_at asc);

drop trigger if exists trg_audit_artifact on artifact;
create trigger trg_audit_artifact after insert or update or delete on artifact
  for each row execute function conclave_record_audit_event('artifact', 'artifact_id');

drop trigger if exists trg_audit_artifact_comment on artifact_comment;
create trigger trg_audit_artifact_comment after insert or update or delete on artifact_comment
  for each row execute function conclave_record_audit_event('artifact_comment', 'comment_id');

do $$ begin
  if exists (select 1 from pg_roles where rolname = 'conclave_core') then
    execute 'grant select, insert, update, delete on artifact_comment to conclave_core';
  end if;
end $$;
