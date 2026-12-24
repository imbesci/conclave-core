-- Integration seam additions (0026):
-- 1. `thread_read`: per-person, per-thread read position so thread unread marks live in Postgres alongside `space_read`.
-- 2. Backfill `division.enabled_tools` idempotently so divisions with explicit tool lists get the suite's new tools
--    (`scenarios.*`, `grids.*`, `monitors.*`, and `store1.query` where `store1.*` wasn't already granted).

create table if not exists thread_read (
  principal_id   text not null references principal (principal_id) on delete cascade,
  space_id       text not null references space (space_id) on delete cascade,
  thread_root_id text not null references message (message_id) on delete cascade,
  last_read_at   timestamptz not null default now(),
  primary key (principal_id, space_id, thread_root_id)
);
create index if not exists thread_read_space_idx on thread_read (principal_id, space_id);

-- Existing threads count as read for current members on upgrade, matching `space_read` in 0023.
insert into thread_read (principal_id, space_id, thread_root_id, last_read_at)
select distinct sm.principal_id, m.space_id, m.thread_root_id, now()
from message m
join space_member sm on sm.space_id = m.space_id
where m.thread_root_id is not null
on conflict do nothing;

-- Divisions that list their tools explicitly get the suite's new tools idempotently.
update division
set enabled_tools = array_append(enabled_tools, 'scenarios.*'),
    updated_at = now()
where cardinality(enabled_tools) > 0
  and not ('scenarios.*' = any(enabled_tools));

update division
set enabled_tools = array_append(enabled_tools, 'grids.*'),
    updated_at = now()
where cardinality(enabled_tools) > 0
  and 'room_files.*' = any(enabled_tools)
  and not ('grids.*' = any(enabled_tools));

update division
set enabled_tools = array_append(enabled_tools, 'monitors.*'),
    updated_at = now()
where cardinality(enabled_tools) > 0
  and not ('monitors.*' = any(enabled_tools));

update division
set enabled_tools = array_append(enabled_tools, 'store1.query'),
    updated_at = now()
where cardinality(enabled_tools) > 0
  and ('store1.search' = any(enabled_tools) or 'store1.get' = any(enabled_tools))
  and not ('store1.*' = any(enabled_tools))
  and not ('store1.query' = any(enabled_tools));

do $$ begin
  if exists (select 1 from pg_roles where rolname = 'conclave_core') then
    grant select, insert, update, delete on thread_read to conclave_core;
  end if;
end $$;
