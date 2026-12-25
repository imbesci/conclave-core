-- 0033_access_roles.sql: roles are named sets of permissions.
-- 1. `access_role` holds the built-in roles (read-only) and the roles a firm makes for itself.
-- 2. `access_role_member` gives a custom role to a person, for the whole firm ('*') or one division.
--    Built-in roles stay in `principal_role`, where Entra ID and SCIM write them.
-- 3. `principal_permission` is the one place that says who may do what. Every check reads it.
-- 4. `super_admin` holds every permission. Nobody gets it from this migration; it has to be given.

create table if not exists access_role (
  role_id     text primary key,
  name        text not null check (length(name) between 2 and 60),
  description text not null default '',
  permissions text[] not null default '{}',
  built_in    boolean not null default false,
  created_by  text not null default 'system',
  updated_by  text not null default 'system',
  created_at  timestamptz not null default now(),
  updated_at  timestamptz not null default now()
);
create unique index if not exists access_role_name_uq on access_role (lower(name));

create table if not exists access_role_member (
  principal_id text not null references principal on delete cascade,
  role_id      text not null references access_role on delete cascade,
  scope_id     text not null default '*',
  granted_by   text not null,
  created_at   timestamptz not null default now(),
  primary key (principal_id, role_id, scope_id)
);
create index if not exists access_role_member_role_idx on access_role_member (role_id);

alter table principal_role drop constraint if exists principal_role_role_check;
alter table principal_role add constraint principal_role_role_check
  check (role in ('super_admin', 'platform_admin', 'division_admin', 'compliance_admin'));

insert into access_role (role_id, name, description, permissions, built_in) values
  ('super_admin', 'Super admin', 'Everything, including making roles and giving them to people.', array[
    'roles.manage',
    'audit.view', 'oversight.read', 'approvals.compliance', 'policies.compliance', 'barriers.manage', 'sharing.relax', 'rooms.hold',
    'models.manage', 'keys.manage', 'connectors.manage', 'safety.pause', 'policies.platform', 'notifications.manage', 'spend.manage',
    'divisions.manage', 'divisions.settings', 'spaces.manage', 'policies.division', 'approvals.division',
    'content.moderate', 'channels.manage', 'automations.manage', 'skills.manage', 'spend.view'], true),
  ('platform_admin', 'Platform admin', 'Runs the platform: models, keys, connectors, divisions and automations.', array[
    'models.manage', 'keys.manage', 'connectors.manage', 'safety.pause', 'policies.platform', 'notifications.manage', 'spend.manage',
    'divisions.manage', 'divisions.settings',
    'content.moderate', 'channels.manage', 'automations.manage', 'skills.manage', 'spend.view'], true),
  ('compliance_admin', 'Compliance admin', 'Oversight: audit log, information barriers, releases and holds.', array[
    'audit.view', 'oversight.read', 'approvals.compliance', 'policies.compliance', 'barriers.manage', 'sharing.relax', 'rooms.hold',
    'safety.pause', 'divisions.manage', 'divisions.settings', 'spaces.manage', 'channels.manage'], true),
  ('division_admin', 'Division admin', 'Runs one division: its rooms, rules, automations and skills.', array[
    'divisions.settings', 'spaces.manage', 'policies.division', 'approvals.division',
    'content.moderate', 'channels.manage', 'automations.manage', 'skills.manage', 'spend.view'], true)
on conflict (role_id) do update
  set name = excluded.name, description = excluded.description, permissions = excluded.permissions, built_in = true;

-- Inactive people and service accounts never hold a permission.
create or replace view principal_permission as
select g.principal_id, p.permission, g.scope_id, g.role_id
from (
  select principal_id, role as role_id, scope_id from principal_role
  union
  select principal_id, 'compliance_admin', '*' from principal where is_compliance
  union all
  select principal_id, role_id, scope_id from access_role_member
) g
join access_role r using (role_id)
join principal who on who.principal_id = g.principal_id and who.active and not who.is_service
cross join lateral unnest(r.permissions) as p (permission);

drop trigger if exists trg_audit_access_role on access_role;
create trigger trg_audit_access_role after insert or update or delete on access_role
  for each row execute function conclave_record_audit_event('access_role', 'role_id');
drop trigger if exists trg_audit_access_role_member on access_role_member;
create trigger trg_audit_access_role_member after insert or update or delete on access_role_member
  for each row execute function conclave_record_audit_event('access_role_member', 'principal_id');

do $$ begin
  if exists (select 1 from pg_roles where rolname = 'conclave_core') then
    grant select, insert, update, delete on access_role, access_role_member to conclave_core;
    grant select on principal_permission to conclave_core;
  end if;
end $$;
