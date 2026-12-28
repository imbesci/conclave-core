-- 0049_confirmations.sql: approval steps for any role, and a record of what agents made for people.

-- Who holds which role, built-in or the firm's own, and where. Unlike principal_permission it also has roles without
-- permissions. Inactive people and service accounts never hold one.
create or replace view role_holder as
select g.principal_id, g.role_id, g.scope_id
from (
  select principal_id, role as role_id, scope_id from principal_role
  union
  select principal_id, 'compliance_admin', '*' from principal where is_compliance
  union
  select principal_id, role_id, scope_id from access_role_member
) g
join principal who on who.principal_id = g.principal_id and who.active and not who.is_service;

-- What an agent made with a tool that acts for a person. One call makes one thing, however often it is repeated.
create table if not exists agent_made (
  made_id      text primary key,
  tool         text not null,
  made_for     text not null references principal,
  task_id      text not null references task on delete cascade,
  root_task_id text not null,
  call_id      text not null,
  approval_id  text not null,
  object_kind  text not null,
  object_id    text not null,
  created_at   timestamptz not null default now(),
  unique (task_id, call_id)
);
create index if not exists agent_made_root_idx on agent_made (root_task_id, tool);
create index if not exists agent_made_object_idx on agent_made (object_id);

drop trigger if exists trg_audit_agent_made on agent_made;
create trigger trg_audit_agent_made after insert or update or delete on agent_made
  for each row execute function conclave_record_audit_event('agent_made', 'made_id');

-- The room's card for something that isn't about that room says only whom it waits for. Once it is settled in any way
-- (decided, expired, or cancelled with its run), it waits for nobody.
create index if not exists message_approval_idx on message (task_id) where kind = 'approval';

create or replace function conclave_settle_bare_card() returns trigger language plpgsql as $$
begin
  update message set body = jsonb_set(body, '{waiting_for}', 'null'::jsonb)
  where task_id = new.task_id and kind = 'approval' and body ->> 'approval_id' = new.approval_id and body ? 'scoped';
  return null;
end $$;

drop trigger if exists trg_settle_bare_card on approval;
create trigger trg_settle_bare_card after update of status on approval
  for each row when (old.status = 'pending' and new.status <> 'pending') execute function conclave_settle_bare_card();

do $$ begin
  if exists (select 1 from pg_roles where rolname = 'conclave_core') then
    grant select, insert, update, delete on agent_made to conclave_core;
    grant select on role_holder to conclave_core;
  end if;
end $$;
