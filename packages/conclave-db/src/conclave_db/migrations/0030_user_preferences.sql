-- Server-backed per-user UI and workspace preferences.
-- Typed columns cover core settings; `extras` provides a bounded, extensible key-value bag for future UI settings.

create table if not exists user_preference (
  principal_id     text primary key references principal (principal_id) on delete cascade,
  theme            text not null default 'light' check (theme in ('light', 'dark', 'system')),
  density          text not null default 'comfortable' check (density in ('comfortable', 'compact')),
  enter_to_send    boolean not null default true,
  default_model    text not null default '',
  default_thinking text not null default ''
    check (default_thinking in ('', 'off', 'minimal', 'low', 'medium', 'high', 'xhigh', 'max')),
  extras           jsonb not null default '{}'::jsonb,
  updated_at       timestamptz not null default now()
);

do $$
begin
  if exists (select 1 from pg_roles where rolname = 'conclave_core') then
    grant select, insert, update, delete on user_preference to conclave_core;
  end if;
end $$;
