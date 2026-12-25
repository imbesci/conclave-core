-- 0035_feature_flags.sql: granular feature flags, configurable ownership & approval chains,
-- customizable private-room policy, and durable change requests backed by Temporal approval workflows.

-- 1. Permission: `features.govern` (included in super_admin and platform_admin by default;
--    super admins can assign it to any custom role under Admin > Roles).
update access_role
set permissions = array_append(permissions, 'features.govern'),
    updated_at = now()
where role_id in ('super_admin', 'platform_admin')
  and not ('features.govern' = any(permissions));

-- 2. Firm-wide feature flag settings (singleton row, same pattern as `room_keeping`).
create table if not exists feature_flag_settings (
  only_row            boolean primary key default true check (only_row),
  private_room_policy text not null default 'acting_user'
                        check (private_room_policy in ('acting_user', 'intersection')),
  updated_by          text not null default 'system',
  updated_at          timestamptz not null default now()
);
insert into feature_flag_settings default values on conflict do nothing;

-- 3. Feature catalog + governance configuration (all features default ON; customizable per feature).
create table if not exists feature_flag (
  feature_key         text primary key,
  parent_key          text references feature_flag (feature_key) on delete cascade,
  category            text not null,
  display_name        text not null,
  description         text not null default '',
  default_enabled     boolean not null default true,
  kill_switched       boolean not null default false,
  kill_reason         text not null default '',
  killed_by           text,
  killed_at           timestamptz,
  private_room_policy text check (private_room_policy is null or private_room_policy in ('acting_user', 'intersection')),
  owners              jsonb not null default '[{"kind":"role","id":"platform_admin"}]'::jsonb,
  approval_policy     jsonb not null default '{"enable_stages":[{"kind":"owner","label":"Feature owner"}],"disable_requires_approval":false,"allow_owner_self_approve":true,"reminder_hours":24,"ttl_hours":168}'::jsonb,
  version             int not null default 1,
  updated_by          text not null default 'system',
  updated_at          timestamptz not null default now()
);

-- Pre-seed canonical catalog rows in the migration so read endpoints never mutate the database.
insert into feature_flag (feature_key, parent_key, category, display_name, description) values
  ('data_rooms', null, 'workspaces', 'Data rooms', 'Extraction grids, bulk document uploads, question sets, and structured cell review.'),
  ('calculators', null, 'workspaces', 'Calculators', 'Interactive scenario models, sensitivity tables, charts, and workbook export.'),
  ('diagrams', null, 'workspaces', 'Diagrams', 'Collaborative whiteboard and architecture diagrams embedded in rooms or standalone.'),
  ('digest', null, 'workspaces', 'Daily digest & morning brief', 'Ranked daily digest feed and scheduled morning brief summaries.'),
  ('automations', null, 'automations', 'Automations suite', 'Master switch for autonomous workflows, scheduled playbooks, monitors, and shared skills.'),
  ('sandbox', null, 'room_tools', 'Isolated sandbox', 'Master switch for isolated task sandboxes (Python execution and Office deliverables).'),
  ('document_review', null, 'room_tools', 'Document co-review', 'PDF and text co-review workflows, tracked changes, and anchored review comments.'),
  ('verification', null, 'room_tools', 'Answer & workbook verification', 'Automated claim checking, room verification policies, workbook formula checks, and model quality.'),
  ('desk_signoff', null, 'room_tools', 'Desk approval sign-off', 'Four-eyes desk approval stamps on agent answers and room artifacts.'),
  ('pinned_memory', null, 'room_tools', 'Pinned room context', 'Pin labeled notes and deal assumptions to a room''s sidebar for future agent runs.'),
  ('diff_viewer', null, 'room_tools', 'Document & run diff viewer', 'Side-by-side and unified comparison of document versions and playbook runs.'),
  ('ocr_scans', null, 'room_tools', 'Scanned document OCR', 'On-box OCR extraction and line-level citation highlights for scanned PDFs.'),
  ('external_file_sources', null, 'integrations', 'External file sources', 'Browse and import files from SharePoint, OneDrive, and mounted network folders.'),
  ('chat_bridges', null, 'integrations', 'Slack & Teams bridges', 'Bind spaces to Slack or Microsoft Teams channels with interactive approval cards.'),
  ('external_notifications', null, 'integrations', 'External notification channels', 'Deliver notifications outside the app over email, browser push, Slack, or Teams DMs.'),
  ('outbound_actions', null, 'integrations', 'Outbound agent actions', 'Allow agents to trigger external write actions such as sending email via actions-mcp.'),
  ('custom_connectors', null, 'integrations', 'Custom MCP connectors', 'Configure and use external custom MCP servers beyond built-in firm data stores.'),
  ('model_picker', null, 'ai_controls', 'Model & thinking-level picker', 'Let users override the default model or reasoning effort per conversation.'),
  ('agent_modes', null, 'ai_controls', 'Agent focus modes', 'Explicit Sandbox, Research, and Audit mode switcher in the room composer.'),
  ('inline_visuals', null, 'ai_controls', 'Inline charts, Mermaid & HTML frames', 'Render interactive inline SVG charts, Mermaid diagrams, and sandboxed HTML previews.')
on conflict (feature_key) do nothing;

insert into feature_flag (feature_key, parent_key, category, display_name, description) values
  ('automations.workflows', 'automations', 'automations', 'Autonomous workflows', 'Cron and event-driven workflow agents, webhook event sources, and workflow state.'),
  ('automations.playbooks', 'automations', 'automations', 'Scheduled playbooks', 'Recurring Temporal-scheduled desk playbooks with materiality diff alerts.'),
  ('automations.monitors', 'automations', 'automations', 'Monitors & watchers', 'Continuous metric monitors, threshold alerts, and background watcher runs.'),
  ('automations.skills', 'automations', 'automations', 'Skills & templates', 'Reusable slash-command prompt templates and procedural agent skills.'),
  ('sandbox.python', 'sandbox', 'room_tools', 'Python & shell execution', 'Run Python analysis scripts, shell commands, and background jobs in a task sandbox.'),
  ('sandbox.office_deliverables', 'sandbox', 'room_tools', 'Office deliverables & live editing', 'Create, mutate, and live-edit Word, Excel, PowerPoint, and PDF deliverables.')
on conflict (feature_key) do nothing;

-- 4. Scoped allow/deny overrides (global, division, space, group, user) with optional time-boxed expiry.
create table if not exists feature_flag_rule (
  rule_id     text primary key,
  feature_key text not null references feature_flag (feature_key) on delete cascade,
  scope_kind  text not null check (scope_kind in ('global', 'division', 'space', 'group', 'user')),
  scope_id    text not null default '*',
  effect      text not null check (effect in ('allow', 'deny')),
  expires_at  timestamptz,
  request_id  text,
  created_by  text not null default 'system',
  created_at  timestamptz not null default now(),
  updated_at  timestamptz not null default now(),
  unique (feature_key, scope_kind, scope_id)
);
create index if not exists feature_flag_rule_feature_idx on feature_flag_rule (feature_key);
create index if not exists feature_flag_rule_expires_idx on feature_flag_rule (expires_at) where expires_at is not null;

-- 5. Feature change requests (durable state for Temporal multi-stage approval workflows & audit history).
create table if not exists feature_change_request (
  request_id           text primary key,
  feature_key          text not null references feature_flag (feature_key) on delete cascade,
  action               text not null check (action in ('enable', 'disable', 'lift_kill', 'set_rule', 'remove_rule')),
  desired_state        jsonb not null default '{}'::jsonb,
  prior_state          jsonb,
  applied_flag_version int,
  reason               text not null default '',
  requested_by         text not null references principal (principal_id),
  workflow_id          text not null default '',
  stages               jsonb not null default '[]'::jsonb,
  current_stage        int not null default 0,
  status               text not null default 'pending'
                         check (status in ('pending', 'approved', 'scheduled', 'applied', 'declined', 'expired', 'cancelled')),
  scheduled_for        timestamptz,
  expires_at           timestamptz,
  applied_at           timestamptz,
  reverted_at          timestamptz,
  decision_reason      text,
  created_at           timestamptz not null default now(),
  updated_at           timestamptz not null default now()
);
create index if not exists feature_change_request_status_idx on feature_change_request (status, created_at desc);
create index if not exists feature_change_request_feature_idx on feature_change_request (feature_key, created_at desc);

-- 6. WORM audit triggers on all feature flag tables.
drop trigger if exists trg_audit_feature_flag_settings on feature_flag_settings;
create trigger trg_audit_feature_flag_settings after insert or update on feature_flag_settings
  for each row execute function conclave_record_audit_event('feature_flag_settings', 'only_row');

drop trigger if exists trg_audit_feature_flag on feature_flag;
create trigger trg_audit_feature_flag after insert or update or delete on feature_flag
  for each row execute function conclave_record_audit_event('feature_flag', 'feature_key');

drop trigger if exists trg_audit_feature_flag_rule on feature_flag_rule;
create trigger trg_audit_feature_flag_rule after insert or update or delete on feature_flag_rule
  for each row execute function conclave_record_audit_event('feature_flag_rule', 'rule_id');

drop trigger if exists trg_audit_feature_change_request on feature_change_request;
create trigger trg_audit_feature_change_request after insert or update on feature_change_request
  for each row execute function conclave_record_audit_event('feature_change_request', 'request_id');

do $$ begin
  if exists (select 1 from pg_roles where rolname = 'conclave_core') then
    grant select, insert, update, delete on feature_flag_settings, feature_flag, feature_flag_rule, feature_change_request to conclave_core;
  end if;
end $$;
