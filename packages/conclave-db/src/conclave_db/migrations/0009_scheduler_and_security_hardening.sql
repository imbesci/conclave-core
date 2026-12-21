-- Scheduler & Security Hardening (0009):
-- 1. Enforce non-human service principal invariants at the DB layer (cannot act, cannot hold compliance/admin roles
--    or IdP groups).
-- 2. Add idempotency_key, epoch, label_ids, and monotonic completed_seq to playbook_run; revoke DELETE/TRUNCATE on
--    playbook_run from conclave_core so run history stays WORM.
-- 3. Add an AFTER UPDATE trigger on task so every cancellation or failure path atomically cancels pending approvals
--    and finalizes running playbook_run rows.

alter table principal drop constraint if exists principal_service_invariants_check;
alter table principal add constraint principal_service_invariants_check
  check (not is_service or (not can_act and not is_compliance));

create or replace function conclave_block_service_principal_membership() returns trigger as $$
begin
  if exists (select 1 from principal where principal_id = new.principal_id and is_service) then
    raise exception 'service principal % cannot hold groups or roles', new.principal_id;
  end if;
  return new;
end;
$$ language plpgsql;

drop trigger if exists trg_block_service_principal_group on principal_group;
create trigger trg_block_service_principal_group
  before insert or update on principal_group
  for each row execute function conclave_block_service_principal_membership();

drop trigger if exists trg_block_service_principal_role on principal_role;
create trigger trg_block_service_principal_role
  before insert or update on principal_role
  for each row execute function conclave_block_service_principal_membership();

create sequence if not exists playbook_run_completed_seq;

alter table playbook_run add column if not exists idempotency_key text unique;
alter table playbook_run add column if not exists epoch int;
alter table playbook_run add column if not exists label_ids int[] not null default '{}';
alter table playbook_run add column if not exists completed_seq bigint;

create index if not exists playbook_run_completed_seq_idx
  on playbook_run (coalesce(division_id, ''), playbook_slug, space_id, completed_seq desc nulls last);

create or replace function conclave_on_task_terminated() returns trigger as $$
begin
  update approval
     set status = 'cancelled', decided_at = clock_timestamp()
   where task_id = new.task_id and status = 'pending';
  update playbook_run
     set status = new.status, completed_at = clock_timestamp()
   where task_id = new.task_id and status = 'running';
  return new;
end;
$$ language plpgsql;

drop trigger if exists trg_task_terminated on task;
create trigger trg_task_terminated
  after update of status on task
  for each row
  when (new.status in ('cancelled', 'failed') and old.status = 'running')
  execute function conclave_on_task_terminated();

do $$ begin
  if exists (select 1 from pg_roles where rolname = 'conclave_core') then
    revoke delete, truncate on playbook_run from conclave_core;
    grant select, insert, update on playbook_run to conclave_core;
    grant usage, select on sequence playbook_run_completed_seq to conclave_core;
  end if;
end $$;
