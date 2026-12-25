-- 0036_entra_group_cache.sql: shared L2 cache for Entra ID / Microsoft Graph group lookups across edge replicas,
-- plus core-side `principal.entry_denied` flag for defense-in-depth enforcement on non-HTTP paths.
-- Keyed by immutable Entra Object ID (`external_oid`) so all gateway replicas share one Graph-verified snapshot
-- (default 15m soft stale-while-revalidate, 20m hard fail-closed cutoff) and coordinate single-flight refreshes
-- via fenced leases (`refresh_claimed_until` + `lease_token`). `principal_id` is nullable so entry-denied
-- callers can be negative-cached briefly without JIT-creating a `principal` row.

alter table principal add column if not exists entry_denied boolean not null default false;

create table if not exists entra_group_cache (
  external_oid           text primary key,
  principal_id           text references principal on delete cascade,
  raw_groups             text[] not null default '{}',
  fetched_at             timestamptz not null default now(),
  expires_at             timestamptz not null,
  refresh_claimed_until  timestamptz not null default to_timestamp(0),
  lease_token            text not null default '',
  source                 text not null default 'graph' check (source in ('graph', 'jwt', 'scim')),
  negative               boolean not null default false,
  updated_at             timestamptz not null default now()
);

create index if not exists entra_group_cache_principal_idx on entra_group_cache (principal_id);
create index if not exists entra_group_cache_expires_idx on entra_group_cache (expires_at);

do $$ begin
  if exists (select 1 from pg_roles where rolname = 'conclave_core') then
    grant select, insert, update, delete on entra_group_cache to conclave_core;
  end if;
end $$;
