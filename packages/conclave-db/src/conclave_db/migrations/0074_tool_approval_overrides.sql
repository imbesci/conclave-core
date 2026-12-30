-- Admin-configurable per-tool approval mode overrides (promote to Temporal approval / unpromote to auto-run).
create table if not exists tool_approval_override (
  tool        text primary key,
  mode        text not null check (mode in ('required', 'none')),
  updated_by  text not null,
  reason      text not null default '',
  updated_at  timestamptz not null default now()
);

create index if not exists tool_approval_override_updated_idx
  on tool_approval_override (updated_at desc);
