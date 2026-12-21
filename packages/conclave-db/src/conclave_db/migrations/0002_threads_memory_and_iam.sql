-- Threads, labeled space memory, read-log/artifact indexes, and RDS IAM role setup.

alter table message add column if not exists thread_root_id text references message (message_id) on delete cascade;
create index if not exists message_thread_idx on message (space_id, thread_root_id, created_at);
create index if not exists read_log_task_idx on read_log (task_id);
create index if not exists artifact_space_idx on artifact (space_id, created_at);

-- Labeled space memory: carries the label set of what produced it; filtered by epoch permitted labels.
create table if not exists memory (
  memory_id  text primary key,
  space_id   text not null references space on delete cascade,
  epoch      int not null,
  task_id    text references task,
  label_ids  int[] not null default '{}',
  body       text not null,
  created_by text not null,
  created_at timestamptz not null default now()
);
create index if not exists memory_space_idx on memory (space_id, created_at);

-- Provision the runtime IAM role on RDS (a no-op if already present or on local Postgres without rds_iam).
do $$ begin
  if not exists (select 1 from pg_roles where rolname = 'conclave_core') then
    create role conclave_core login nobypassrls;
  end if;
  if exists (select 1 from pg_roles where rolname = 'rds_iam') then
    execute 'grant rds_iam to conclave_core';
  end if;
end $$;
grant select, insert, update, delete on all tables in schema public to conclave_core;
grant usage, select on all sequences in schema public to conclave_core;
alter default privileges in schema public grant select, insert, update, delete on tables to conclave_core;
alter default privileges in schema public grant usage, select on sequences to conclave_core;
