-- Multi-session Personal Workspace (archived_at, title_customized), live model_provider switching,
-- AES-256-GCM encrypted write-only provider secrets (non-WORM-audited), Entra ID external_oid +
-- token/entitlement watermarks, and list_spaces activity indexes.

alter table space add column if not exists archived_at timestamptz;
alter table space add column if not exists title_customized boolean not null default false;

alter table platform_config
  add column if not exists model_provider text not null default ''
  check (model_provider in ('', 'scripted', 'bedrock', 'openrouter'));

alter table principal add column if not exists external_oid text;
alter table principal add column if not exists upn text;
alter table principal add column if not exists entitlements_updated_at timestamptz;
alter table principal add column if not exists last_entra_iat bigint not null default 0;
create unique index if not exists principal_external_oid_uidx
  on principal (external_oid) where external_oid is not null;
create unique index if not exists principal_upn_uidx
  on principal (lower(upn)) where upn is not null;

-- Performance indexes for list_spaces live activity_state / Working-Idle queries.
create index if not exists task_space_running_idx
  on task (space_id) where status = 'running' and parent_task_id is null;
create index if not exists task_space_created_idx
  on task (space_id, created_at desc);
create index if not exists message_space_created_idx
  on message (space_id, created_at desc);
create index if not exists message_space_agent_idx
  on message (space_id, created_at desc) where kind = 'agent';
create index if not exists approval_pending_task_idx
  on approval (task_id) where status = 'pending';

-- Encrypted at rest (AES-256-GCM); intentionally has NO WORM row-capture trigger so secret material
-- never enters audit_event blobs. Sanitized metadata events (provider + masked hint) are logged explicitly.
create table if not exists provider_secret (
  provider   text primary key check (provider in ('openrouter')),
  ciphertext bytea not null,
  nonce      bytea not null,
  key_hint   text not null default '',
  updated_by text not null,
  updated_at timestamptz not null default now()
);

do $$
begin
  if exists (select 1 from pg_roles where rolname = 'conclave_core') then
    grant select, insert, update, delete on provider_secret to conclave_core;
  end if;
end $$;
