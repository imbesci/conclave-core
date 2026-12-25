-- 0037_calculator_library.sql: Scoped calculator library (personal -> space/group/division/global),
-- 3-flag calculator feature hierarchy (calculators, calculators.agents, calculators.user_authoring),
-- per-calculator agent_discoverable opt-in, and Temporal-backed multi-stage promotion approvals.

-- 1. Permissions: `calculators.approve` and `calculators.manage`
update access_role
set permissions = array_append(permissions, 'calculators.approve'),
    updated_at = now()
where role_id in ('super_admin', 'platform_admin', 'division_admin')
  and not ('calculators.approve' = any(permissions));

update access_role
set permissions = array_append(permissions, 'calculators.manage'),
    updated_at = now()
where role_id in ('super_admin', 'platform_admin', 'division_admin')
  and not ('calculators.manage' = any(permissions));

-- 2. Child feature flags under `calculators`:
--    - `calculators`: master switch (calculators can be used at all)
--    - `calculators.agents`: calculators can be used & discovered by agents
--    - `calculators.user_authoring`: calculators can be created, structurally edited, and promoted by users
insert into feature_flag (feature_key, parent_key, category, display_name, description) values
  (
    'calculators.agents',
    'calculators',
    'workspaces',
    'Agent calculator use & discovery',
    'Allow agents to discover, list, run, create, and update calculators.'
  ),
  (
    'calculators.user_authoring',
    'calculators',
    'workspaces',
    'User-created calculators',
    'Allow users to create calculators from scratch, edit formulas and structure, and submit calculators for shared approval.'
  )
on conflict (feature_key) do nothing;

-- 3. Reusable calculator library definitions (personal by default; promoted to space/group/division/global via approval).
create table if not exists calculator_def (
  calc_id            text primary key,
  slug               text not null,
  scope              text not null check (scope in ('personal', 'space', 'group', 'division', 'global')),
  owner_id           text references principal (principal_id) on delete cascade,
  space_id           text references space (space_id) on delete cascade,
  group_id           text references acg_group (group_id) on delete cascade,
  division_id        text references division (division_id) on delete cascade,
  created_epoch      int not null default 0,
  label_ids          int[] not null default '{}',
  title              text not null,
  description        text not null default '',
  when_to_use        text not null default '',
  category           text not null default 'Custom',
  tags               text[] not null default '{}',
  agent_discoverable boolean not null default false,
  status             text not null default 'active' check (status in ('active', 'deprecated', 'archived')),
  active_version     int not null default 1 check (active_version >= 1),
  origin_calc_id     text references calculator_def (calc_id) on delete set null,
  is_builtin         boolean not null default false,
  created_by         text not null,
  updated_by         text not null,
  created_at         timestamptz not null default now(),
  updated_at         timestamptz not null default now(),
  check (
    (scope = 'personal' and owner_id is not null and space_id is null and group_id is null and division_id is null)
    or (scope = 'space' and space_id is not null and owner_id is null and group_id is null and division_id is null)
    or (scope = 'group' and group_id is not null and owner_id is null and space_id is null and division_id is null)
    or (scope = 'division' and division_id is not null and owner_id is null and space_id is null and group_id is null)
    or (scope = 'global' and owner_id is null and space_id is null and group_id is null and division_id is null)
  )
);

create unique index if not exists calculator_def_personal_slug_uq
  on calculator_def (owner_id, slug) where scope = 'personal' and status <> 'archived';
create unique index if not exists calculator_def_space_slug_uq
  on calculator_def (space_id, slug) where scope = 'space' and status <> 'archived';
create unique index if not exists calculator_def_group_slug_uq
  on calculator_def (group_id, slug) where scope = 'group' and status <> 'archived';
create unique index if not exists calculator_def_division_slug_uq
  on calculator_def (division_id, slug) where scope = 'division' and status <> 'archived';
create unique index if not exists calculator_def_global_slug_uq
  on calculator_def (slug) where scope = 'global' and status <> 'archived';

create index if not exists calculator_def_scope_idx
  on calculator_def (scope, status, agent_discoverable);
create index if not exists calculator_def_owner_idx
  on calculator_def (owner_id) where owner_id is not null;
create index if not exists calculator_def_division_idx
  on calculator_def (division_id) where division_id is not null;
create index if not exists calculator_def_group_idx
  on calculator_def (group_id) where group_id is not null;
create index if not exists calculator_def_space_idx
  on calculator_def (space_id) where space_id is not null;

-- 4. Immutable versioned snapshots of each calculator definition + golden regression test cases.
create table if not exists calculator_def_version (
  calc_version_id     text primary key,
  calc_id             text not null references calculator_def (calc_id) on delete cascade,
  version             int not null check (version >= 1),
  document            jsonb not null,
  document_sha256     text not null,
  test_cases          jsonb not null default '[]'::jsonb,
  headline            jsonb not null default '[]'::jsonb,
  change_note         text not null default '',
  approved_request_id text,
  created_by          text not null,
  created_at          timestamptz not null default now(),
  unique (calc_id, version)
);
create index if not exists calculator_def_version_calc_idx
  on calculator_def_version (calc_id, version desc);

-- 5. Configurable approval policies for calculator promotion requests (per target scope, optional per-division override).
create table if not exists calculator_approval_policy (
  policy_id          text primary key,
  target_scope       text not null check (target_scope in ('space', 'group', 'division', 'global')),
  division_id        text references division (division_id) on delete cascade,
  stages             jsonb not null check (jsonb_typeof(stages) = 'array' and jsonb_array_length(stages) >= 1),
  allow_self_approve boolean not null default false,
  reminder_hours     int not null default 24 check (reminder_hours between 1 and 720),
  ttl_hours          int not null default 168 check (ttl_hours between 1 and 2160),
  updated_by         text not null default 'system',
  updated_at         timestamptz not null default now()
);
create unique index if not exists calculator_approval_policy_firm_uq
  on calculator_approval_policy (target_scope) where division_id is null;
create unique index if not exists calculator_approval_policy_div_uq
  on calculator_approval_policy (target_scope, division_id) where division_id is not null;

insert into calculator_approval_policy (policy_id, target_scope, division_id, stages, allow_self_approve, reminder_hours, ttl_hours) values
  ('cap_default_space',    'space',    null, '[{"kind":"permission","id":"calculators.approve","label":"Calculator approver"}]'::jsonb, false, 24, 168),
  ('cap_default_group',    'group',    null, '[{"kind":"permission","id":"calculators.approve","label":"Calculator approver"}]'::jsonb, false, 24, 168),
  ('cap_default_division', 'division', null, '[{"kind":"permission","id":"calculators.approve","label":"Division calculator approver"}]'::jsonb, false, 24, 168),
  ('cap_default_global',   'global',   null, '[{"kind":"role","id":"platform_admin","label":"Platform admin"},{"kind":"permission","id":"approvals.compliance","label":"Compliance"}]'::jsonb, false, 24, 168)
on conflict (policy_id) do nothing;

-- 6. Durable promotion & discoverability approval requests backed by Temporal `calculatorPromotionApproval`.
create table if not exists calculator_promotion_request (
  request_id                  text primary key,
  request_kind                text not null check (request_kind in ('publish', 'update', 'enable_discovery')),
  source_calc_id              text references calculator_def (calc_id) on delete set null,
  source_version              int not null check (source_version >= 1),
  target_scope                text not null check (target_scope in ('space', 'group', 'division', 'global')),
  target_space_id             text references space (space_id) on delete set null,
  target_group_id             text references acg_group (group_id) on delete set null,
  target_division_id          text references division (division_id) on delete set null,
  target_slug                 text not null,
  target_calc_id              text references calculator_def (calc_id) on delete set null,
  desired_agent_discoverable  boolean not null default false,
  title                       text not null,
  description                 text not null default '',
  when_to_use                 text not null default '',
  category                    text not null default 'Custom',
  tags                        text[] not null default '{}',
  document_snapshot           jsonb,
  document_sha256             text not null,
  test_cases_snapshot         jsonb,
  test_results                jsonb not null default '{}'::jsonb,
  rationale                   text not null default '',
  requested_by                text not null references principal (principal_id),
  workflow_id                 text not null default '',
  stages                      jsonb not null check (jsonb_typeof(stages) = 'array' and jsonb_array_length(stages) >= 1),
  current_stage               int not null default 0,
  allow_self_approve          boolean not null default false,
  reminder_hours              int not null default 24,
  ttl_hours                   int not null default 168,
  status                      text not null default 'pending'
                                check (status in ('pending', 'approved', 'applied', 'declined', 'expired', 'cancelled')),
  decision_reason             text,
  applied_calc_id             text references calculator_def (calc_id) on delete set null,
  applied_version             int,
  applied_at                  timestamptz,
  created_at                  timestamptz not null default now(),
  updated_at                  timestamptz not null default now(),
  check (
    (target_scope = 'space' and target_space_id is not null and target_group_id is null and target_division_id is null)
    or (target_scope = 'group' and target_group_id is not null and target_space_id is null and target_division_id is null)
    or (target_scope = 'division' and target_division_id is not null and target_space_id is null and target_group_id is null)
    or (target_scope = 'global' and target_space_id is null and target_group_id is null and target_division_id is null)
  )
);

create unique index if not exists calculator_promotion_request_pending_uq
  on calculator_promotion_request (
    target_scope,
    coalesce(target_space_id, ''),
    coalesce(target_group_id, ''),
    coalesce(target_division_id, ''),
    target_slug
  )
  where status = 'pending';

create index if not exists calculator_promotion_request_status_idx
  on calculator_promotion_request (status, created_at desc);
create index if not exists calculator_promotion_request_source_idx
  on calculator_promotion_request (source_calc_id, created_at desc);
create index if not exists calculator_promotion_request_requester_idx
  on calculator_promotion_request (requested_by, created_at desc);

-- 7. Immutability guards: versions cannot be updated; promotion snapshots cannot be altered (only redacted to NULL on terminal rejection/expiry/cancel).
create or replace function conclave_calc_version_immutable() returns trigger language plpgsql as $$
begin
  raise exception 'calculator_def_version rows are immutable';
end;
$$;

drop trigger if exists trg_calculator_def_version_immutable on calculator_def_version;
create trigger trg_calculator_def_version_immutable
  before update on calculator_def_version
  for each row execute function conclave_calc_version_immutable();

create or replace function conclave_calc_promo_snapshot_immutable() returns trigger language plpgsql as $$
begin
  if new.document_sha256 is distinct from old.document_sha256 then
    raise exception 'calculator_promotion_request.document_sha256 is immutable';
  end if;
  if new.document_snapshot is distinct from old.document_snapshot then
    if not (new.document_snapshot is null and new.status in ('cancelled', 'declined', 'expired')) then
      raise exception 'calculator_promotion_request.document_snapshot is immutable except redaction on terminal cancellation/decline/expiry';
    end if;
  end if;
  if new.test_cases_snapshot is distinct from old.test_cases_snapshot then
    if not (new.test_cases_snapshot is null and new.status in ('cancelled', 'declined', 'expired')) then
      raise exception 'calculator_promotion_request.test_cases_snapshot is immutable except redaction on terminal cancellation/decline/expiry';
    end if;
  end if;
  return new;
end;
$$;

drop trigger if exists trg_calculator_promo_snapshot_immutable on calculator_promotion_request;
create trigger trg_calculator_promo_snapshot_immutable
  before update on calculator_promotion_request
  for each row execute function conclave_calc_promo_snapshot_immutable();

-- 8. WORM audit triggers
drop trigger if exists trg_audit_calculator_def on calculator_def;
create trigger trg_audit_calculator_def after insert or update or delete on calculator_def
  for each row execute function conclave_record_audit_event('calculator_def', 'calc_id');

drop trigger if exists trg_audit_calculator_def_version on calculator_def_version;
create trigger trg_audit_calculator_def_version after insert or update or delete on calculator_def_version
  for each row execute function conclave_record_audit_event('calculator_def_version', 'calc_version_id');

drop trigger if exists trg_audit_calculator_approval_policy on calculator_approval_policy;
create trigger trg_audit_calculator_approval_policy after insert or update or delete on calculator_approval_policy
  for each row execute function conclave_record_audit_event('calculator_approval_policy', 'policy_id');

drop trigger if exists trg_audit_calculator_promotion_request on calculator_promotion_request;
create trigger trg_audit_calculator_promotion_request after insert or update or delete on calculator_promotion_request
  for each row execute function conclave_record_audit_event('calculator_promotion_request', 'request_id');

do $$ begin
  if exists (select 1 from pg_roles where rolname = 'conclave_core') then
    grant select, insert, update, delete on
      calculator_def,
      calculator_def_version,
      calculator_approval_policy,
      calculator_promotion_request
    to conclave_core;
  end if;
end $$;
