-- 0053_principal_role_unify.sql: one table says who holds which role.
-- * `principal_role` now holds the firm's own roles as well as the built-in ones. Its `role` column points at
--   `access_role`, so a role that is deleted is taken from everybody who had it. `access_role_member` is gone.
-- * `principal.is_compliance` is gone. A compliance officer is someone who holds `compliance_admin`. The HTTP API still
--   takes and gives `is_compliance`; it reads and writes that role.
-- * A service account can hold no role at all: the trigger that kept the built-in roles from them
--   (`trg_block_service_principal_role`) now covers every role, because they are all in this table.
--
-- Not a rolling change: a direct expand+contract step of the dev baseline. Stop services of the previous version first.
set local lock_timeout = '10s';

alter table principal_role drop constraint if exists principal_role_role_check;
alter table principal_role drop constraint if exists principal_role_role_fkey;
alter table principal_role add constraint principal_role_role_fkey
  foreign key (role) references access_role (role_id) on delete cascade;
create index if not exists principal_role_role_idx on principal_role (role);

-- A service account's stale membership never gave it a permission and would be refused by the trigger: left behind.
insert into principal_role (principal_id, role, scope_id, granted_by, created_at)
select m.principal_id, m.role_id, m.scope_id, m.granted_by, m.created_at
from access_role_member m
join principal p using (principal_id)
where not p.is_service
on conflict (principal_id, role, scope_id) do nothing;

-- Anyone marked as compliance without the role gets the role the mark stood for.
insert into principal_role (principal_id, role, scope_id, granted_by)
select principal_id, 'compliance_admin', '*', 'migration'
from principal
where is_compliance and not is_service
on conflict (principal_id, role, scope_id) do nothing;

-- Before the column goes: the check named it.
alter table principal drop constraint if exists principal_service_invariants_check;
alter table principal add constraint principal_service_invariants_check check (not is_service or not can_act);

-- Inactive people and service accounts never hold a permission or a role.
create or replace view principal_permission as
select g.principal_id, p.permission, g.scope_id, g.role as role_id
from principal_role g
join access_role r on r.role_id = g.role
join principal who on who.principal_id = g.principal_id and who.active and not who.is_service
cross join lateral unnest(r.permissions) as p (permission);

create or replace view role_holder as
select g.principal_id, g.role as role_id, g.scope_id
from principal_role g
join access_role r on r.role_id = g.role
join principal who on who.principal_id = g.principal_id and who.active and not who.is_service;

drop table access_role_member;
alter table principal drop column is_compliance;

do $$ begin
  if exists (select 1 from pg_roles where rolname = 'conclave_core') then
    grant select on principal_permission, role_holder to conclave_core;
  end if;
end $$;
