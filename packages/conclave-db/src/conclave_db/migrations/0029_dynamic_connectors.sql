-- Dynamic MCP connector metadata, write/auth policy, cached tool catalog, and write-only connector secrets.

alter table connector_config
  add column if not exists description text not null default '',
  add column if not exists instructions text not null default '',
  add column if not exists access_mode text not null default 'read_only'
    check (access_mode in ('read_only', 'read_write')),
  add column if not exists auth_type text not null default 'broker_jwt'
    check (auth_type in ('broker_jwt', 'bearer_secret', 'none')),
  add column if not exists catalog_tools jsonb not null default '[]'::jsonb,
  add column if not exists catalog_version int not null default 0,
  add column if not exists catalog_synced_at timestamptz,
  add column if not exists catalog_error text not null default '';

-- Encrypted at rest (AES-256-GCM); intentionally has NO WORM row-capture trigger so secret material
-- never enters audit_event blobs. Sanitized metadata events (server_id + masked hint) are logged explicitly.
create table if not exists connector_secret (
  server_id  text primary key references connector_config (server_id) on delete cascade,
  ciphertext bytea not null,
  nonce      bytea not null,
  key_hint   text not null default '',
  updated_by text not null,
  updated_at timestamptz not null default now()
);

do $$
begin
  if exists (select 1 from pg_roles where rolname = 'conclave_core') then
    grant select, insert, update, delete on connector_secret to conclave_core;
  end if;
end $$;
