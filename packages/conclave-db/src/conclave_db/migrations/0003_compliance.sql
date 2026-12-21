-- Compliance & governance: wall-crossing exceptions, controlled releases (redaction), WORM audit chain,
-- non-declassifiable barrier groups, and compliance officer role flag.

alter table acg_group add column if not exists allow_release boolean not null default true;
alter table principal add column if not exists is_compliance boolean not null default false;

-- Time-bounded information-barrier wall-crossings, approved by Compliance for a specific person & space.
create table if not exists wall_crossing (
  crossing_id    text primary key,
  principal_id   text not null references principal on delete cascade,
  space_id       text not null references space on delete cascade,
  requested_by   text not null references principal,
  purpose        text not null,
  duration_hours int not null check (duration_hours >= 1 and duration_hours <= 720),
  status         text not null default 'pending'
                 check (status in ('pending', 'approved', 'declined', 'revoked', 'expired')),
  approver       text references principal,
  expires_at     timestamptz,
  decided_at     timestamptz,
  revoked_at     timestamptz,
  created_at     timestamptz not null default now()
);
create index if not exists wall_crossing_active_idx
  on wall_crossing (principal_id, space_id) where status = 'approved';
create index if not exists wall_crossing_expiry_idx
  on wall_crossing (expires_at) where status = 'approved';

-- Controlled declassification / redaction release requests (never permitted for allow_release = false groups).
create table if not exists release_request (
  release_id          text primary key,
  source_message_id   text not null references message on delete cascade,
  source_space_id     text not null references space on delete cascade,
  target_space_id     text not null references space on delete cascade,
  requested_by        text not null references principal,
  original_label_ids  int[] not null default '{}',
  redacted_text       text not null,
  justification       text not null,
  status              text not null default 'pending' check (status in ('pending', 'approved', 'declined')),
  approver            text references principal,
  decided_at          timestamptz,
  released_message_id text references message,
  created_at          timestamptz not null default now()
);
create index if not exists release_request_status_idx on release_request (status, created_at desc);

-- Tamper-evident hash-chained WORM audit exports (SEC 17a-4 / FINRA 4511).
create table if not exists audit_export (
  export_id    text primary key,
  batch_seq    bigserial not null unique,
  prev_hash    text not null,
  bundle_hash  text not null,
  record_count int not null,
  counts       jsonb not null default '{}',
  s3_uri       text not null,
  from_ts      timestamptz,
  to_ts        timestamptz not null,
  created_at   timestamptz not null default now()
);

create table if not exists audit_cursor (
  stream   text primary key,
  last_ts  timestamptz not null,
  last_id  text not null default ''
);

-- Ensure runtime role has privileges on the new tables and sequences.
do $$ begin
  if exists (select 1 from pg_roles where rolname = 'conclave_core') then
    grant select, insert, update, delete on all tables in schema public to conclave_core;
    grant usage, select on all sequences in schema public to conclave_core;
  end if;
end $$;
