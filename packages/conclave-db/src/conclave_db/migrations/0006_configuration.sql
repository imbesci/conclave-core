-- Declarative configuration control plane:
-- 1. Divisions & scoped admin roles (platform_admin, division_admin, compliance_admin) with zero god-mode.
-- 2. Versioned platform_config (models, kill-switches, budgets, global ceilings) & connector_config registry.
-- 3. Declarative multi-stage approval_policy engine + multi-stage columns on approval.
-- 4. Versioned desk playbooks & scheduled briefs.
-- 5. WORM audit_event triggers on every configuration table.

create table if not exists division (
  division_id                   text primary key,
  display_name                  text not null,
  group_ids                     text[] not null default '{}',
  enabled_tools                 text[] not null default '{}', -- empty = inherit platform ceiling
  label_mode                    text not null default 'per_person' check (label_mode in ('per_person', 'strict')),
  token_budget_per_task         int not null default 200000,
  max_concurrent_tasks_per_room int not null default 4 check (max_concurrent_tasks_per_room >= 1 and max_concurrent_tasks_per_room <= 50),
  allow_cross_division_rooms    boolean not null default true,
  created_at                    timestamptz not null default now(),
  updated_at                    timestamptz not null default now()
);

create table if not exists principal_role (
  principal_id text not null references principal on delete cascade,
  role         text not null check (role in ('platform_admin', 'division_admin', 'compliance_admin')),
  scope_id     text not null default '*',
  granted_by   text,
  created_at   timestamptz not null default now(),
  primary key (principal_id, role, scope_id)
);

alter table space add column if not exists division_id text references division (division_id) on delete set null;
alter table space add column if not exists label_mode text check (label_mode in ('per_person', 'strict'));

-- Versioned global platform settings (append-only; highest version is active).
create table if not exists platform_config (
  version                       bigserial primary key,
  lead_model                    text not null default 'us.anthropic.claude-sonnet-4-5-20250929-v1:0',
  specialist_model              text not null default '',
  default_label_mode            text not null default 'per_person' check (default_label_mode in ('per_person', 'strict')),
  max_task_runtime_seconds      int not null default 1800 check (max_task_runtime_seconds >= 30 and max_task_runtime_seconds <= 14400),
  max_concurrent_tasks_per_room int not null default 20 check (max_concurrent_tasks_per_room >= 1 and max_concurrent_tasks_per_room <= 50),
  actions_frozen                boolean not null default false,
  disabled_servers              text[] not null default '{}',
  disabled_tools                text[] not null default '{}',
  export_deny_regex             text not null default '',
  changed_by                    text not null default 'system',
  reason                        text not null default 'initial defaults',
  created_at                    timestamptz not null default now()
);

insert into platform_config (changed_by, reason)
select 'system', 'initial defaults'
where not exists (select 1 from platform_config);

-- Dynamic MCP connector registry (rollout scopes, replay-safe tools, per-server enable/disable).
create table if not exists connector_config (
  server_id         text primary key,
  display_name      text not null,
  url               text not null default '',
  enabled           boolean not null default true,
  rollout_scope     text not null default 'global' check (rollout_scope in ('global', 'divisions', 'spaces')),
  allowed_divisions text[] not null default '{}',
  allowed_spaces    text[] not null default '{}',
  replay_safe_tools text[] not null default '{}',
  timeout_seconds   int not null default 30 check (timeout_seconds >= 1 and timeout_seconds <= 900),
  updated_by        text not null default 'system',
  updated_at        timestamptz not null default now()
);

-- Declarative approval & gate policies (evaluated dynamically at runtime — zero Temporal workflow edits).
create table if not exists approval_policy (
  policy_id                   text primary key,
  name                        text not null,
  description                 text not null default '',
  owner_tier                  text not null check (owner_tier in ('platform', 'compliance', 'division')),
  division_id                 text references division (division_id) on delete cascade,
  space_kind                  text check (space_kind in ('personal', 'private', 'division')),
  space_id                    text references space (space_id) on delete cascade,
  tool_pattern                text not null,
  require_when_untrusted_only boolean not null default false,
  label_groups                text[] not null default '{}',
  arg_rules                   jsonb not null default '{}',
  stages                      jsonb not null default '[{"role": "requester"}]',
  enabled                     boolean not null default true,
  version                     int not null default 1,
  created_by                  text not null,
  created_at                  timestamptz not null default now(),
  updated_at                  timestamptz not null default now()
);
create index if not exists approval_policy_enabled_idx on approval_policy (enabled, owner_tier);

-- Multi-stage approval tracking on approval table (backward compatible with single-stage approvals).
alter table approval add column if not exists policy_id text references approval_policy (policy_id) on delete set null;
alter table approval add column if not exists stages jsonb not null default '[]';
alter table approval add column if not exists current_stage int not null default 0;

-- Declarative versioned desk playbooks & scheduled briefs.
create table if not exists playbook (
  playbook_id      text primary key,
  division_id      text references division (division_id) on delete cascade,
  space_id         text references space (space_id) on delete cascade,
  slug             text not null,
  name             text not null,
  description      text not null default '',
  version          int not null default 1,
  prompt_template  text not null,
  role             text not null default 'lead',
  steps            jsonb not null default '[]',
  allowed_tools    text[] not null default '{}',
  schedule_cron    text,
  schedule_enabled boolean not null default false,
  last_run_at      timestamptz,
  created_by       text not null,
  created_at       timestamptz not null default now(),
  updated_at       timestamptz not null default now()
);
create index if not exists playbook_division_idx on playbook (division_id, slug, version desc);

-- Wire every configuration table into the tamper-evident WORM audit_event log.
drop trigger if exists trg_audit_division on division;
create trigger trg_audit_division after insert or update on division
  for each row execute function conclave_record_audit_event('division', 'division_id');

drop trigger if exists trg_audit_principal_role on principal_role;
create trigger trg_audit_principal_role after insert or update or delete on principal_role
  for each row execute function conclave_record_audit_event('principal_role', 'principal_id');

drop trigger if exists trg_audit_platform_config on platform_config;
create trigger trg_audit_platform_config after insert on platform_config
  for each row execute function conclave_record_audit_event('platform_config', 'version');

drop trigger if exists trg_audit_connector_config on connector_config;
create trigger trg_audit_connector_config after insert or update on connector_config
  for each row execute function conclave_record_audit_event('connector_config', 'server_id');

drop trigger if exists trg_audit_approval_policy on approval_policy;
create trigger trg_audit_approval_policy after insert or update on approval_policy
  for each row execute function conclave_record_audit_event('approval_policy', 'policy_id');

drop trigger if exists trg_audit_playbook on playbook;
create trigger trg_audit_playbook after insert or update on playbook
  for each row execute function conclave_record_audit_event('playbook', 'playbook_id');

-- Fix trigger function to handle DELETE safely (using OLD when NEW is null).
create or replace function conclave_record_audit_event() returns trigger
language plpgsql as $$
declare
  rid text;
  stream_name text := tg_argv[0];
  pk_col text := tg_argv[1];
  payload jsonb := case when tg_op = 'DELETE' then to_jsonb(old) else to_jsonb(new) end;
begin
  rid := coalesce(payload ->> pk_col, '');
  insert into audit_event (stream, record_id, op, record)
  values (stream_name, rid, lower(tg_op), payload);
  return coalesce(new, old);
end;
$$;

-- Sync existing is_compliance principals into principal_role.
insert into principal_role (principal_id, role, scope_id, granted_by)
select principal_id, 'compliance_admin', '*', 'migration'
from principal where is_compliance = true
on conflict do nothing;

do $$ begin
  if exists (select 1 from pg_roles where rolname = 'conclave_core') then
    grant select, insert, update, delete on division, principal_role, connector_config, approval_policy, playbook to conclave_core;
    grant select, insert on platform_config to conclave_core;
    grant usage, select on all sequences in schema public to conclave_core;
  end if;
end $$;
