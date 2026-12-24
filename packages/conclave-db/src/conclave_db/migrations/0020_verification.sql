-- Verified answers (0020):
-- 1. `content_check`: one check of one exact piece of content (an answer, an email waiting for approval, a release, or
--    an Excel file version), with `content_claim` for each claim in it and what was found.
-- 2. `claim_acceptance`: an approver let a failing claim through, with a written reason.
-- 3. `desk_approval` and `citation_report`: people signing work off, or saying a citation is wrong.
-- 4. Settings: per room in `space_verification`, a firm-wide floor on `platform_config`, and per run on `task`.
-- Every row that holds content carries the space, epoch and labels it was built from; readers check all three.

create table if not exists content_check (
  check_id        text primary key,
  subject_kind    text not null check (subject_kind in ('message', 'approval', 'release', 'workbook')),
  subject_id      text not null,                -- message_id, approval_id, release_id or artifact_id
  space_id        text not null references space (space_id) on delete cascade,
  epoch           int not null,
  label_ids       int[] not null default '{}',  -- the content's labels and those of everything the check read
  content_sha256  text not null,                -- exactly what was checked; anything else needs its own check
  root_task_id    text references task (task_id),  -- the run whose reads count as evidence
  requested_by    text references principal (principal_id),
  required        boolean not null default false,  -- the content can't leave until this passes
  status          text not null default 'queued' check (status in ('queued', 'checking', 'done', 'failed')),
  error           text,
  agent_task_id   text,
  claims_total    int not null default 0,
  claims_passed   int not null default 0,       -- supported or calculated
  claims_by_agent int not null default 0,       -- of those, how many the rules alone couldn't confirm
  findings        jsonb not null default '[]',  -- workbook only
  current         boolean not null default true,
  created_at      timestamptz not null default now(),
  finished_at     timestamptz
);
create unique index if not exists content_check_current_uq on content_check (subject_kind, subject_id) where current;
create index if not exists content_check_queue_idx on content_check (created_at) where status in ('queued', 'checking') and current;
create index if not exists content_check_space_idx on content_check (space_id, created_at desc);

create table if not exists content_claim (
  check_id     text not null references content_check (check_id) on delete cascade,
  n            int not null,
  start_at     int not null,                    -- range in the text, in UTF-16 units, as browsers count
  end_at       int not null,
  kind         text not null,
  text         text not null,
  context      text not null default '',        -- a table cell's row and column names
  verdict      text not null default 'unchecked'
               check (verdict in ('supported', 'calculated', 'partial', 'unsupported', 'unchecked')),
  method       text check (method in ('rule', 'agent')),
  evidence     jsonb not null default '[]',     -- EvidenceRef list; every quote was found in its source by rule
  calculations jsonb not null default '[]',
  note         text not null default '',
  primary key (check_id, n)
);

create table if not exists claim_acceptance (
  acceptance_id text primary key,
  check_id      text not null,
  n             int not null,
  accepted_by   text not null references principal (principal_id),
  reason        text not null,
  created_at    timestamptz not null default now(),
  unique (check_id, n),
  foreign key (check_id, n) references content_claim (check_id, n) on delete cascade
);

create table if not exists desk_approval (
  desk_approval_id text primary key,
  subject_kind     text not null check (subject_kind in ('message', 'artifact')),
  subject_id       text not null,
  series_id        text,                        -- artifacts: a new version withdraws approvals of the older ones
  space_id         text not null references space (space_id) on delete cascade,
  epoch            int not null,
  label_ids        int[] not null default '{}',
  content_sha256   text not null default '',
  approved_by      text not null references principal (principal_id),
  note             text not null default '',
  created_at       timestamptz not null default now(),
  withdrawn_at     timestamptz,
  withdrawn_by     text,
  withdrawn_reason text
);
create unique index if not exists desk_approval_active_uq
  on desk_approval (subject_kind, subject_id, approved_by) where withdrawn_at is null;
create index if not exists desk_approval_series_idx on desk_approval (series_id) where withdrawn_at is null;

create table if not exists citation_report (
  report_id   text primary key,
  message_id  text references message (message_id) on delete cascade,
  task_id     text references task (task_id),   -- the run that made the citation
  space_id    text not null references space (space_id) on delete cascade,
  epoch       int not null,
  label_ids   int[] not null default '{}',
  claim_n     int,
  server      text not null default '',
  object_ref  text not null default '',
  quote       text not null default '',
  reason      text not null,
  reported_by text not null references principal (principal_id),
  created_at  timestamptz not null default now()
);
create index if not exists citation_report_message_idx on citation_report (message_id, created_at);
create index if not exists citation_report_task_idx on citation_report (task_id);

create table if not exists space_verification (
  space_id   text primary key references space (space_id) on delete cascade,
  mode       text not null default 'off' check (mode in ('off', 'on', 'required')),
  changed_by text not null references principal (principal_id),
  changed_at timestamptz not null default now()
);

alter table platform_config
  add column if not exists verification_floor text not null default 'off';
do $$ begin
  if not exists (select 1 from pg_constraint where conname = 'platform_config_verification_floor_check') then
    alter table platform_config add constraint platform_config_verification_floor_check
      check (verification_floor in ('off', 'on', 'required'));
  end if;
end $$;
alter table task add column if not exists check_answer boolean not null default false;

-- A new version of a file isn't what was signed off.
create or replace function conclave_withdraw_desk_approvals() returns trigger
language plpgsql as $$
begin
  update desk_approval set withdrawn_at = now(), withdrawn_by = coalesce(new.uploaded_by, 'system'),
         withdrawn_reason = 'new_version'
  where series_id = new.series_id and subject_id <> new.artifact_id and withdrawn_at is null;
  return new;
end;
$$;
drop trigger if exists trg_withdraw_desk_approvals on artifact;
create trigger trg_withdraw_desk_approvals after insert on artifact
  for each row when (new.version > 1) execute function conclave_withdraw_desk_approvals();

drop trigger if exists trg_audit_content_check on content_check;
create trigger trg_audit_content_check after insert or update on content_check
  for each row execute function conclave_record_audit_event('content_check', 'check_id');
drop trigger if exists trg_audit_content_claim on content_claim;
create trigger trg_audit_content_claim after insert or update on content_claim
  for each row execute function conclave_record_audit_event('content_claim', 'check_id');
drop trigger if exists trg_audit_claim_acceptance on claim_acceptance;
create trigger trg_audit_claim_acceptance after insert or update or delete on claim_acceptance
  for each row execute function conclave_record_audit_event('claim_acceptance', 'acceptance_id');
drop trigger if exists trg_audit_desk_approval on desk_approval;
create trigger trg_audit_desk_approval after insert or update or delete on desk_approval
  for each row execute function conclave_record_audit_event('desk_approval', 'desk_approval_id');
drop trigger if exists trg_audit_citation_report on citation_report;
create trigger trg_audit_citation_report after insert or update or delete on citation_report
  for each row execute function conclave_record_audit_event('citation_report', 'report_id');
drop trigger if exists trg_audit_space_verification on space_verification;
create trigger trg_audit_space_verification after insert or update or delete on space_verification
  for each row execute function conclave_record_audit_event('space_verification', 'space_id');

do $$ begin
  if exists (select 1 from pg_roles where rolname = 'conclave_core') then
    grant select, insert, update on content_check, content_claim, desk_approval, space_verification to conclave_core;
    grant select, insert on claim_acceptance, citation_report to conclave_core;
    revoke update, delete, truncate on claim_acceptance, citation_report from conclave_core;
    revoke delete, truncate on content_check, content_claim, desk_approval, space_verification from conclave_core;
  end if;
end $$;
