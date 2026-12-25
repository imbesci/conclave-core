-- 0032_diagrams.sql:
-- 1. Fast lookup of versioned collaborative diagrams stored in `artifact` (kind = 'diagram').
-- 2. Shared authoritative live canvas state (`diagram_live_state`) so multi-pod deployments and
--    agent `diagrams.read`/`diagrams.update` (`merge_live`) always observe consistent live state.
-- 3. Idempotent backfill of `division.enabled_tools` so divisions with explicit tool lists receive `diagrams.*`.

create index if not exists artifact_diagram_space_idx
  on artifact (space_id, series_id, version desc)
  where kind = 'diagram';

create table if not exists diagram_live_state (
  series_id         text primary key,
  space_id          text not null references space (space_id) on delete cascade,
  base_artifact_id  text not null references artifact (artifact_id) on delete cascade,
  base_version      int not null,
  vis_epoch         int not null,
  vis_labels        int[] not null default '{}',
  seq               bigint not null default 0,
  elements          jsonb not null default '[]'::jsonb,
  dirty             boolean not null default false,
  dirty_by          text not null default '',
  updated_at        timestamptz not null default now()
);

create index if not exists diagram_live_state_space_idx
  on diagram_live_state (space_id, updated_at desc);

do $$ begin
  if exists (select 1 from pg_roles where rolname = 'conclave_core') then
    grant select, insert, update, delete on diagram_live_state to conclave_core;
  end if;
end $$;

update division
set enabled_tools = array_append(enabled_tools, 'diagrams.*'),
    updated_at = now()
where cardinality(enabled_tools) > 0
  and not ('diagrams.*' = any(enabled_tools));
