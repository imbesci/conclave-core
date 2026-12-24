-- Data rooms and review grids (0019):
-- 1. `file_text`: how far reading each file's text has got. Files are stored first and read in the background, so a file
--    can be waiting, being read, ready, without any text (a scan), or unreadable, and `notice` says what was left out.
-- 2. `question_set`: reusable lists of questions, private to a person or shared with a space.
-- 3. `grid` and its columns, rows and cells: many files, the same questions of each. `grid_answer` is append-only: an
--    agent's answer, a person's correction or confirmation, and taking one back are each one row, so nothing is overwritten.
-- 4. `grid_run`: one background agent run for one file and some of its questions.
-- `changed_txid` lets a reader ask for everything that changed since a snapshot without missing a slow writer's change.

create table if not exists file_text (
  artifact_id text primary key references artifact (artifact_id) on delete cascade,
  space_id    text not null references space (space_id) on delete cascade,
  state       text not null default 'waiting' check (state in ('waiting', 'reading', 'ready', 'no_text', 'failed')),
  error       text not null default '',
  notice      text not null default '',
  sections    int not null default 0,
  pages_read  int not null default 0,
  attempts    int not null default 0,
  claim       text,
  claimed_at  timestamptz,
  created_at  timestamptz not null default now(),
  finished_at timestamptz
);
create index if not exists file_text_queue_idx on file_text (created_at) where state in ('waiting', 'reading');
create index if not exists file_text_space_idx on file_text (space_id);
create index if not exists artifact_space_sha_idx on artifact (space_id, content_sha256) where content_sha256 <> '';
create index if not exists space_file_chunk_page_idx on space_file_chunk (artifact_id, page);

-- Files from before this migration were read on upload, under smaller limits.
insert into file_text (artifact_id, space_id, state, notice, sections, finished_at)
select a.artifact_id, a.space_id,
       case when count(c.chunk_id) = 0 then 'no_text' else 'ready' end,
       case when (a.meta ->> 'truncated') = 'true' and count(c.chunk_id) > 0
            then 'Only the first part of this file was read. Read it again to include the rest.' else '' end,
       count(c.chunk_id), a.created_at
from artifact a left join space_file_chunk c using (artifact_id)
where a.uploaded_by is not null and a.inline_content is null
group by a.artifact_id
on conflict (artifact_id) do nothing;

-- ------------------------------------------------------------------ question sets
create table if not exists question_set (
  set_id      text primary key,
  owner_id    text not null references principal (principal_id) on delete cascade,
  space_id    text references space (space_id) on delete cascade,  -- null: only the owner sees it
  epoch       int,
  label_ids   int[] not null default '{}',
  name        text not null,
  description text not null default '',
  questions   jsonb not null,
  updated_by  text not null,
  created_at  timestamptz not null default now(),
  updated_at  timestamptz not null default now()
);
create index if not exists question_set_owner_idx on question_set (owner_id);
create index if not exists question_set_space_idx on question_set (space_id) where space_id is not null;

-- ------------------------------------------------------------------ grids
create table if not exists grid (
  grid_id    text primary key,
  space_id   text not null references space (space_id) on delete cascade,
  epoch      int not null,
  label_ids  int[] not null default '{}',
  title      text not null,
  created_by text not null references principal (principal_id),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);
create index if not exists grid_space_idx on grid (space_id, created_at desc);

create table if not exists grid_column (
  column_id   text primary key,
  grid_id     text not null references grid (grid_id) on delete cascade,
  space_id    text not null,
  epoch       int not null,
  label_ids   int[] not null default '{}',
  position    int not null,
  title       text not null,
  question    text not null,
  answer_type text not null check (answer_type in ('text', 'number', 'date', 'yes_no', 'choice', 'list')),
  unit        text not null default '',
  options     text[] not null default '{}',
  guidance    text not null default '',
  flag_rule   jsonb,
  created_by  text not null,
  updated_by  text,
  created_at  timestamptz not null default now(),
  updated_at  timestamptz not null default now()
);
create index if not exists grid_column_grid_idx on grid_column (grid_id, position);

create table if not exists grid_row (
  row_id       text primary key,
  grid_id      text not null references grid (grid_id) on delete cascade,
  space_id     text not null,
  epoch        int not null,
  label_ids    int[] not null default '{}',
  artifact_id  text not null references artifact (artifact_id) on delete cascade,
  position     int not null,
  added_by     text not null,
  created_at   timestamptz not null default now(),
  changed_txid xid8 not null default pg_current_xact_id(),
  unique (grid_id, artifact_id)
);
create index if not exists grid_row_grid_idx on grid_row (grid_id, position);
create index if not exists grid_row_artifact_idx on grid_row (artifact_id);

create table if not exists grid_answer (
  answer_id   text primary key,
  grid_id     text not null references grid (grid_id) on delete cascade,
  row_id      text not null references grid_row (row_id) on delete cascade,
  column_id   text not null references grid_column (column_id) on delete cascade,
  space_id    text not null,
  epoch       int not null,
  label_ids   int[] not null default '{}',
  attempt     int not null,
  kind        text not null check (kind in ('agent', 'correction', 'confirmation', 'withdrawal')),
  question    text not null default '',            -- as it was asked, since a question can be edited later
  stated      boolean not null default true,       -- false: the document doesn't say
  value       jsonb,
  display     text not null default '',
  confidence  text check (confidence in ('high', 'medium', 'low')),
  reasons     text[] not null default '{}',        -- why the confidence is what it is, in plain words
  agent_flag  text not null default '',            -- a red flag the agent raised, under the column's guidance
  check_flag  text not null default '',            -- set when the answer couldn't be confirmed against the document
  evidence    jsonb not null default '[]',
  created_by  text not null,
  reason      text not null default '',
  task_id     text,
  created_at  timestamptz not null default now()
);
create index if not exists grid_answer_cell_idx on grid_answer (row_id, column_id, created_at desc);
create index if not exists grid_answer_grid_idx on grid_answer (grid_id);
create index if not exists grid_answer_column_idx on grid_answer (column_id);

create table if not exists grid_cell (
  row_id        text not null references grid_row (row_id) on delete cascade,
  column_id     text not null references grid_column (column_id) on delete cascade,
  grid_id       text not null references grid (grid_id) on delete cascade,
  space_id      text not null,
  epoch         int not null,
  label_ids     int[] not null default '{}',
  state         text not null default 'queued' check (state in ('queued', 'running', 'answered', 'failed', 'cancelled')),
  attempt       int not null default 1,           -- a result for an older attempt is dropped
  error         text not null default '',
  answer_id     text references grid_answer (answer_id),     -- the latest answer from an agent
  correction_id text references grid_answer (answer_id),     -- what a person put in its place, if anyone did
  replace_correction boolean not null default false,         -- someone agreed that the next answer replaces it
  flag          text not null default '' check (flag in ('', 'rule', 'agent', 'check')),
  flag_reason   text not null default '',
  changed_txid  xid8 not null default pg_current_xact_id(),
  primary key (row_id, column_id)
);
create index if not exists grid_cell_grid_idx on grid_cell (grid_id, changed_txid);
create index if not exists grid_cell_column_idx on grid_cell (column_id);

create table if not exists grid_run (
  run_id       text primary key,
  batch_id     text not null,
  grid_id      text not null references grid (grid_id) on delete cascade,
  row_id       text not null references grid_row (row_id) on delete cascade,
  space_id     text not null,
  requested_by text not null references principal (principal_id),
  column_ids   text[] not null,
  attempts     int[] not null,                    -- the cell attempt this run answers, one per column
  priority     int not null default 0,
  state        text not null default 'waiting' check (state in ('waiting', 'started', 'done', 'failed', 'cancelled')),
  restarts     int not null default 0,
  launch_id    text,
  error        text not null default '',
  created_at   timestamptz not null default now(),
  finished_at  timestamptz
);
create index if not exists grid_run_open_idx on grid_run (grid_id, priority desc, created_at) where state in ('waiting', 'started');
create index if not exists grid_run_batch_idx on grid_run (batch_id);
create index if not exists grid_run_row_idx on grid_run (row_id);

-- What an export was built from. The edge builds the file, so core fixes its labels when it hands over the content.
create table if not exists grid_export (
  export_id   text primary key,
  grid_id     text not null references grid (grid_id) on delete cascade,
  space_id    text not null,
  epoch       int not null,
  label_ids   int[] not null default '{}',
  exported_by text not null,
  artifact_id text,
  created_at  timestamptz not null default now()
);
create index if not exists grid_export_grid_idx on grid_export (grid_id);

-- Any change to a cell or row is visible to readers asking "what changed since".
create or replace function conclave_stamp_change() returns trigger
language plpgsql as $$
begin
  new.changed_txid := pg_current_xact_id();
  return new;
end;
$$;
drop trigger if exists trg_grid_cell_changed on grid_cell;
create trigger trg_grid_cell_changed before update on grid_cell
  for each row execute function conclave_stamp_change();
drop trigger if exists trg_grid_row_changed on grid_row;
create trigger trg_grid_row_changed before update on grid_row
  for each row execute function conclave_stamp_change();

-- ------------------------------------------------------------------ audit
drop trigger if exists trg_audit_question_set on question_set;
create trigger trg_audit_question_set after insert or update or delete on question_set
  for each row execute function conclave_record_audit_event('question_set', 'set_id');
drop trigger if exists trg_audit_grid on grid;
create trigger trg_audit_grid after insert or update or delete on grid
  for each row execute function conclave_record_audit_event('grid', 'grid_id');
drop trigger if exists trg_audit_grid_column on grid_column;
create trigger trg_audit_grid_column after insert or update or delete on grid_column
  for each row execute function conclave_record_audit_event('grid_column', 'column_id');
drop trigger if exists trg_audit_grid_row on grid_row;
create trigger trg_audit_grid_row after insert or delete on grid_row
  for each row execute function conclave_record_audit_event('grid_row', 'row_id');
drop trigger if exists trg_audit_grid_answer on grid_answer;
create trigger trg_audit_grid_answer after insert on grid_answer
  for each row execute function conclave_record_audit_event('grid_answer', 'answer_id');
drop trigger if exists trg_audit_grid_export on grid_export;
create trigger trg_audit_grid_export after insert or update on grid_export
  for each row execute function conclave_record_audit_event('grid_export', 'export_id');

-- A grid is a view of a room's files, so a division that lets agents read room files lets them read its grids.
update division
set enabled_tools = array_append(enabled_tools, 'grids.*'), updated_at = now()
where cardinality(enabled_tools) > 0
  and 'room_files.*' = any(enabled_tools)
  and not ('grids.*' = any(enabled_tools));

do $$ begin
  if exists (select 1 from pg_roles where rolname = 'conclave_core') then
    grant select, insert, update, delete on file_text, question_set, grid, grid_column, grid_row, grid_cell, grid_run to conclave_core;
    revoke update, delete, truncate on grid_answer, grid_export from conclave_core;
    grant select, insert on grid_answer to conclave_core;
    grant select, insert, update on grid_export to conclave_core;
  end if;
end $$;
