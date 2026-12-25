-- Autonomous Workflow Agents (user/space/division/template), Adaptable Multi-Source Event Bus,
-- Per-User OAuth Connector Secrets, Human-Authorized Service Writes, and Daily Digest Feed.

-- 1. Upgrade connector_config to support per-user OAuth credentials (`user_oauth`) and shared-room read guard.
do $$
declare
  cname text;
begin
  select conname into cname
  from pg_constraint
  where conrelid = 'connector_config'::regclass
    and contype = 'c'
    and pg_get_constraintdef(oid) like '%auth_type%';
  if cname is not null then
    execute format('alter table connector_config drop constraint %I', cname);
  end if;
end $$;

alter table connector_config
  add column if not exists oauth_config jsonb not null default '{}'::jsonb,
  add column if not exists allow_shared_room_reads boolean not null default false,
  add constraint connector_config_auth_type_check
    check (auth_type in ('broker_jwt', 'bearer_secret', 'user_oauth', 'none'));

-- Per-user encrypted connector tokens (AES-256-GCM, write-only, intentionally NO WORM row-capture trigger).
create table if not exists connector_user_secret (
  server_id    text not null references connector_config (server_id) on delete cascade,
  principal_id text not null references principal (principal_id) on delete cascade,
  ciphertext   bytea not null,
  nonce        bytea not null,
  key_hint     text not null default '',
  expires_at   timestamptz,
  updated_at   timestamptz not null default now(),
  primary key (server_id, principal_id)
);
create index if not exists connector_user_secret_principal_idx on connector_user_secret (principal_id);

-- 2. Stamp the authorizing human principal on approved tool executions (enables audited division/service write approvals).
alter table approval
  add column if not exists authorized_by text references principal (principal_id);

-- 3. Adaptable Event Bus: dynamic event sources, write-only webhook secrets, and canonical deduplicated bus events.
create table if not exists event_source (
  source_id        text primary key,
  display_name     text not null,
  kind             text not null default 'webhook' check (kind in ('webhook', 'internal', 'mcp_poll')),
  auth_mode        text not null default 'hmac_sha256' check (auth_mode in ('hmac_sha256', 'bearer_secret', 'none')),
  signature_header text not null default 'X-Conclave-Signature',
  timestamp_header text not null default '',
  trust_level      text not null default 'external_untrusted'
    check (trust_level in ('external_untrusted', 'internal_verified')),
  mapping          jsonb not null default '{}'::jsonb,
  division_id      text references division (division_id) on delete set null,
  allowed_spaces   text[] not null default '{}',
  enabled          boolean not null default true,
  created_by       text not null,
  created_at       timestamptz not null default now(),
  updated_at       timestamptz not null default now()
);

-- Encrypted webhook signing/bearer secrets (AES-256-GCM, write-only, NO WORM row-capture trigger).
create table if not exists event_source_secret (
  source_id  text primary key references event_source (source_id) on delete cascade,
  ciphertext bytea not null,
  nonce      bytea not null,
  key_hint   text not null default '',
  updated_by text not null,
  updated_at timestamptz not null default now()
);

create table if not exists bus_event (
  bus_event_id    text primary key,
  source_id       text not null,
  event_type      text not null,
  subject_ref     text not null default '',
  space_id        text references space (space_id) on delete set null,
  epoch           int,
  principal_id    text references principal (principal_id) on delete set null,
  label_ids       int[] not null default '{}',
  payload         jsonb not null default '{}'::jsonb,
  trust_level     text not null default 'external_untrusted'
    check (trust_level in ('internal_verified', 'external_untrusted')),
  idempotency_key text not null default '',
  causation_id    text not null default '',
  chain_depth     int not null default 0 check (chain_depth between 0 and 10),
  dispatched      boolean not null default false,
  occurred_at     timestamptz not null default now(),
  received_at     timestamptz not null default now()
);
create unique index if not exists bus_event_idemp_uq
  on bus_event (source_id, coalesce(space_id, ''), idempotency_key) where idempotency_key <> '';
create index if not exists bus_event_pending_idx
  on bus_event (received_at) where not dispatched;
create index if not exists bus_event_type_idx on bus_event (event_type, received_at desc);

-- 4. Persistent Workflow Agents (user-level, private-room-level, division-level, and reusable templates).
create table if not exists workflow_agent (
  workflow_id        text primary key,
  slug               text not null,
  name               text not null,
  description        text not null default '',
  scope              text not null check (scope in ('template', 'user', 'space', 'division')),
  template_id        text references workflow_agent (workflow_id) on delete set null,
  owner_principal_id text references principal (principal_id) on delete cascade,
  division_id        text references division (division_id) on delete cascade,
  space_id           text references space (space_id) on delete cascade,
  run_as             text not null default 'owner' check (run_as in ('owner', 'space_service')),
  instructions       text not null default '',
  allowed_tools      text[] not null default '{}',
  write_policy       text not null default 'propose_writes'
    check (write_policy in ('read_only', 'propose_writes', 'auto_internal')),
  approver_mode      text not null default 'owner'
    check (approver_mode in ('owner', 'division_admin', 'space_member')),
  output_mode        text not null default 'room'
    check (output_mode in ('room', 'inbox', 'digest')),
  model_id           text not null default '',
  thinking_level     text not null default ''
    check (thinking_level in ('', 'off', 'minimal', 'low', 'medium', 'high', 'xhigh', 'max')),
  token_budget       int check (token_budget is null or token_budget between 1000 and 5000000),
  enabled            boolean not null default true,
  version            int not null default 1,
  created_by         text not null,
  created_at         timestamptz not null default now(),
  updated_at         timestamptz not null default now()
);
create index if not exists workflow_agent_owner_idx on workflow_agent (owner_principal_id) where owner_principal_id is not null;
create index if not exists workflow_agent_space_idx on workflow_agent (space_id) where space_id is not null;
create index if not exists workflow_agent_div_idx on workflow_agent (division_id) where division_id is not null;
create index if not exists workflow_agent_scope_idx on workflow_agent (scope, enabled);

create table if not exists workflow_trigger (
  trigger_id       text primary key,
  workflow_id      text not null references workflow_agent (workflow_id) on delete cascade,
  kind             text not null check (kind in ('cron', 'event', 'manual')),
  cron_expr        text,
  timezone         text not null default 'America/New_York',
  next_run_at      timestamptz,
  event_pattern    text not null default '',
  source_filter    text not null default '',
  match_rules      jsonb not null default '{}'::jsonb,
  debounce_seconds int not null default 0 check (debounce_seconds between 0 and 3600),
  max_runs_per_hour int not null default 12 check (max_runs_per_hour between 1 and 120),
  concurrency_mode text not null default 'coalesce' check (concurrency_mode in ('coalesce', 'queue', 'drop')),
  enabled          boolean not null default true,
  created_at       timestamptz not null default now(),
  updated_at       timestamptz not null default now()
);
create index if not exists workflow_trigger_wf_idx on workflow_trigger (workflow_id);
create index if not exists workflow_trigger_cron_idx on workflow_trigger (next_run_at) where kind = 'cron' and enabled;
create index if not exists workflow_trigger_event_idx on workflow_trigger (enabled) where kind = 'event';

create table if not exists workflow_trigger_batch (
  trigger_id      text primary key references workflow_trigger (trigger_id) on delete cascade,
  event_ids       text[] not null default '{}',
  max_chain_depth int not null default 0,
  untrusted       boolean not null default false,
  due_at          timestamptz not null,
  updated_at      timestamptz not null default now()
);
create index if not exists workflow_trigger_batch_due_idx on workflow_trigger_batch (due_at);

create table if not exists workflow_state (
  workflow_id        text not null references workflow_agent (workflow_id) on delete cascade,
  state_key          text not null,
  value              jsonb not null default '{}'::jsonb,
  epoch              int not null default 1,
  label_ids          int[] not null default '{}',
  untrusted          boolean not null default false,
  updated_by_task_id text,
  updated_at         timestamptz not null default now(),
  primary key (workflow_id, state_key)
);

create table if not exists workflow_run (
  run_id            text primary key,
  workflow_id       text not null references workflow_agent (workflow_id) on delete cascade,
  workflow_version  int not null default 1,
  trigger_id        text references workflow_trigger (trigger_id) on delete set null,
  trigger_kind      text not null check (trigger_kind in ('cron', 'event', 'manual')),
  space_id          text not null references space (space_id) on delete cascade,
  epoch             int,
  label_ids         int[] not null default '{}',
  requested_by      text not null references principal (principal_id),
  task_id           text references task (task_id) on delete set null,
  launch_id         text references agent_launch (launch_id) on delete set null,
  event_ids         text[] not null default '{}',
  chain_depth       int not null default 0,
  untrusted_trigger boolean not null default false,
  status            text not null default 'queued'
    check (status in ('queued', 'running', 'done', 'failed', 'cancelled', 'skipped')),
  summary           text not null default '',
  error             text not null default '',
  started_at        timestamptz not null default now(),
  completed_at      timestamptz
);
create index if not exists workflow_run_wf_idx on workflow_run (workflow_id, started_at desc);
create index if not exists workflow_run_task_idx on workflow_run (task_id) where task_id is not null;
create index if not exists workflow_run_launch_idx on workflow_run (launch_id) where launch_id is not null;

-- 5. Daily Digest curated feed (relevance-scored items + suggested next steps + user dismissal feedback).
create table if not exists digest_item (
  item_id          text primary key,
  space_id         text not null references space (space_id) on delete cascade,
  principal_id     text references principal (principal_id) on delete cascade,
  workflow_id      text references workflow_agent (workflow_id) on delete set null,
  task_id          text references task (task_id) on delete set null,
  epoch            int not null default 1,
  label_ids        int[] not null default '{}',
  title            text not null,
  summary          text not null default '',
  source_name      text not null default '',
  source_url       text not null default '',
  relevance_score  int not null default 50 check (relevance_score between 0 and 100),
  tags             text[] not null default '{}',
  suggested_action text not null default '',
  suggested_prompt text not null default '',
  status           text not null default 'active' check (status in ('active', 'saved', 'dismissed', 'acted')),
  dedupe_key       text not null default '',
  created_at       timestamptz not null default now(),
  updated_at       timestamptz not null default now()
);
create unique index if not exists digest_item_dedupe_uq
  on digest_item (space_id, coalesce(principal_id, ''), coalesce(workflow_id, ''), dedupe_key) where dedupe_key <> '';
create index if not exists digest_item_principal_idx on digest_item (principal_id, status, created_at desc);
create index if not exists digest_item_space_idx on digest_item (space_id, status, created_at desc);

-- Per-user state on digest items so dismissing/saving a shared division digest item never affects other members.
create table if not exists digest_user_state (
  item_id      text not null references digest_item (item_id) on delete cascade,
  principal_id text not null references principal (principal_id) on delete cascade,
  status       text not null check (status in ('active', 'saved', 'dismissed', 'acted')),
  updated_at   timestamptz not null default now(),
  primary key (item_id, principal_id)
);

do $$
begin
  if exists (select 1 from pg_roles where rolname = 'conclave_core') then
    grant select, insert, update, delete on
      connector_user_secret,
      event_source,
      event_source_secret,
      bus_event,
      workflow_agent,
      workflow_trigger,
      workflow_trigger_batch,
      workflow_state,
      workflow_run,
      digest_item,
      digest_user_state
    to conclave_core;
  end if;
end $$;
