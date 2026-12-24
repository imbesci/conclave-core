-- Document co-review (0024):
-- 1. `artifact_comment` gains replies, mentions, editing, deletion, and the version that settled it.
-- 2. `artifact_review`: one "apply these comments" request. An agent proposes exact edits, our code applies them, and the
--    outcome of every edit is kept so people can see what changed and what could not be done.

alter table artifact_comment
  add column if not exists parent_comment_id text references artifact_comment (comment_id) on delete cascade,
  add column if not exists mentions text[] not null default '{}',
  add column if not exists edited_at timestamptz,
  add column if not exists deleted_at timestamptz,
  add column if not exists settled_by_artifact_id text references artifact (artifact_id) on delete set null;
create index if not exists artifact_comment_parent_idx
  on artifact_comment (parent_comment_id) where parent_comment_id is not null;

create table if not exists artifact_review (
  review_id       text primary key,
  space_id        text not null references space (space_id) on delete cascade,
  epoch           int not null,
  label_ids       int[] not null default '{}',      -- the file, its comments, and later everything the agent read
  series_id       text not null,
  artifact_id     text not null references artifact (artifact_id) on delete cascade, -- the version the edits are for
  requested_by    text not null references principal (principal_id),
  role            text not null,
  instruction     text not null default '',
  comment_ids     text[] not null,
  -- running: the agent is working. ready: edits are waiting for the edge to write them into the file. applying: it is.
  -- stale: somebody saved a newer version first. unchanged: nothing could be applied.
  status          text not null default 'running'
                    check (status in ('running', 'ready', 'applying', 'done', 'unchanged', 'stale', 'failed', 'cancelled')),
  proposal        jsonb,                             -- what the agent returned, by comment
  changes         jsonb not null default '[]',       -- every edit with its outcome
  new_artifact_id text references artifact (artifact_id) on delete set null,
  error           text,
  attempts        int not null default 0,
  lease_until     timestamptz,
  created_at      timestamptz not null default now(),
  updated_at      timestamptz not null default now()
);
create index if not exists artifact_review_series_idx on artifact_review (space_id, series_id, created_at desc);
create index if not exists artifact_review_waiting_idx on artifact_review (updated_at) where status in ('ready', 'applying');
create unique index if not exists artifact_review_one_active_idx
  on artifact_review (space_id, series_id) where status in ('running', 'ready', 'applying');

drop trigger if exists trg_audit_artifact_review on artifact_review;
create trigger trg_audit_artifact_review after insert or update on artifact_review
  for each row execute function conclave_record_audit_event('artifact_review', 'review_id');

do $$ begin
  if exists (select 1 from pg_roles where rolname = 'conclave_core') then
    grant select, insert, update on artifact_review to conclave_core;
    revoke delete, truncate on artifact_review from conclave_core;
  end if;
end $$;
