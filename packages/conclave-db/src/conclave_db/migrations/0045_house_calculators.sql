-- 0045_house_calculators.sql: a calculator can be the firm's required way to work out a figure, and every run is kept.

-- The figures this calculator must be used for, by the name people write: 'Net IRR', 'Covenant headroom'. Only an approved
-- request can fill it in; whoever manages the calculator can take names out at once.
alter table calculator_def add column if not exists required_for text[] not null default '{}';
-- Null: the request didn't name any, so the calculator keeps the ones it has when the request is approved.
alter table calculator_promotion_request add column if not exists desired_required_for text[];

alter table calculator_def drop constraint if exists calculator_def_required_shared_chk;
alter table calculator_def add constraint calculator_def_required_shared_chk
  check (cardinality(required_for) <= 10 and (scope <> 'personal' or cardinality(required_for) = 0));

create index if not exists calculator_def_required_idx on calculator_def (calc_id)
  where cardinality(required_for) > 0 and agent_discoverable and status = 'active';

-- What an agent ran a calculator with, and what came out. read_log keeps one row per calculator and run, for the labels;
-- this keeps each set of inputs, so that an answer can show how a figure was worked out.
create table if not exists calculation_run (
  run_id       text primary key,
  task_id      text not null references task on delete cascade,
  root_task_id text not null,
  space_id     text not null,
  epoch        int not null,
  source       text not null check (source in ('library', 'room')),
  ref_id       text not null,                 -- calc_id@v3, or the room calculator's artifact
  calc_id      text,
  slug         text,
  version      int not null,
  title        text not null,
  sha256       text not null default '',
  case_label   text not null default '',
  inputs       jsonb not null,                -- [{name, label, text, example}]
  results      jsonb not null,                -- [{name, label, value, text, format, unit}]
  warnings     jsonb not null default '[]',
  label_ids    int[] not null default '{}',
  input_key    text not null,
  created_at   timestamptz not null default now(),
  unique (root_task_id, ref_id, input_key)
);
create index if not exists calculation_run_calc_idx on calculation_run (space_id, calc_id, created_at desc) where calc_id is not null;

do $$ begin
  if exists (select 1 from pg_roles where rolname = 'conclave_core') then
    grant select, insert, update, delete on calculation_run to conclave_core;
  end if;
end $$;
