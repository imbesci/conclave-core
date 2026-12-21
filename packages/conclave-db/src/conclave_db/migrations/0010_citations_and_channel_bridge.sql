-- Click-to-Verify Citation Evidence & Teams/Slack Channel Bridge (0010):
-- 1. Store structured source evidence (highlighted passage, SQL row, CRM note, or Python sandbox cell + inputs)
--    directly on `read_log` alongside its authoritative `label_id`, so citation clicks re-check live `viewer_permitted`.
-- 2. Add WORM-audited `channel_binding` and `channel_delivery` tables binding Conclave division/private spaces to
--    Microsoft Teams / Slack channels with HMAC-verified interactive Adaptive Cards / Block Kit callbacks.

alter table read_log add column if not exists evidence jsonb not null default '{}';
create index if not exists read_log_citation_idx on read_log (root_task_id, server, object_ref);

create table if not exists channel_binding (
  binding_id            text primary key,
  space_id              text not null references space (space_id) on delete cascade,
  provider              text not null check (provider in ('teams', 'slack')),
  external_channel_id   text not null,
  external_channel_name text not null,
  webhook_url           text not null default '',
  signing_secret        text not null,
  allowed_external_users jsonb not null default '{}',
  post_agent_answers    boolean not null default true,
  post_approvals        boolean not null default true,
  enabled               boolean not null default true,
  created_by            text not null,
  created_at            timestamptz not null default now(),
  updated_at            timestamptz not null default now(),
  unique (provider, external_channel_id)
);
create index if not exists channel_binding_space_idx on channel_binding (space_id);

create table if not exists channel_delivery (
  delivery_id   text primary key,
  binding_id    text not null references channel_binding (binding_id) on delete cascade,
  space_id      text not null references space (space_id) on delete cascade,
  epoch         int not null,
  provider      text not null check (provider in ('teams', 'slack')),
  kind          text not null check (kind in ('agent_answer', 'approval_card', 'playbook_alert', 'approval_update')),
  reference_id  text not null,
  card_payload  jsonb not null default '{}',
  status        text not null default 'recorded' check (status in ('recorded', 'delivered', 'blocked', 'failed')),
  error         text,
  created_at    timestamptz not null default now()
);
create index if not exists channel_delivery_binding_idx on channel_delivery (binding_id, created_at desc);
create index if not exists channel_delivery_space_idx on channel_delivery (space_id, created_at desc);

drop trigger if exists trg_audit_channel_binding on channel_binding;
create trigger trg_audit_channel_binding after insert or update or delete on channel_binding
  for each row execute function conclave_record_audit_event('channel_binding', 'binding_id');

drop trigger if exists trg_audit_channel_delivery on channel_delivery;
create trigger trg_audit_channel_delivery after insert or update or delete on channel_delivery
  for each row execute function conclave_record_audit_event('channel_delivery', 'delivery_id');

do $$ begin
  if exists (select 1 from pg_roles where rolname = 'conclave_core') then
    grant select, insert, update, delete on channel_binding to conclave_core;
    grant select, insert, update on channel_delivery to conclave_core;
  end if;
end $$;
