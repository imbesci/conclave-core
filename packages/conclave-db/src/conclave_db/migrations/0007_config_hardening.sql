-- Hardening migration (0007):
-- 1. Counter 0002 ALTER DEFAULT PRIVILEGES so conclave_core cannot UPDATE/DELETE/TRUNCATE platform_config.
-- 2. Complete WORM audit_event triggers: add DELETE coverage on all configuration tables plus full INSERT/UPDATE/DELETE
--    triggers on `space` (admission/barriers/label_mode edits) and `principal` (barrier/is_compliance/active edits).
-- 3. Allow 'cancelled' status on `approval` so cancelled/revoked tasks invalidate pending approvals cleanly.
-- 4. Prevent duplicate playbook version numbers under concurrent inserts.

-- Ensure trigger function safely handles INSERT, UPDATE, and DELETE before wiring triggers.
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

drop trigger if exists trg_audit_division on division;
create trigger trg_audit_division after insert or update or delete on division
  for each row execute function conclave_record_audit_event('division', 'division_id');

drop trigger if exists trg_audit_principal_role on principal_role;
create trigger trg_audit_principal_role after insert or update or delete on principal_role
  for each row execute function conclave_record_audit_event('principal_role', 'principal_id');

drop trigger if exists trg_audit_platform_config on platform_config;
create trigger trg_audit_platform_config after insert or update or delete on platform_config
  for each row execute function conclave_record_audit_event('platform_config', 'version');

drop trigger if exists trg_audit_connector_config on connector_config;
create trigger trg_audit_connector_config after insert or update or delete on connector_config
  for each row execute function conclave_record_audit_event('connector_config', 'server_id');

drop trigger if exists trg_audit_approval_policy on approval_policy;
create trigger trg_audit_approval_policy after insert or update or delete on approval_policy
  for each row execute function conclave_record_audit_event('approval_policy', 'policy_id');

drop trigger if exists trg_audit_playbook on playbook;
create trigger trg_audit_playbook after insert or update or delete on playbook
  for each row execute function conclave_record_audit_event('playbook', 'playbook_id');

drop trigger if exists trg_audit_space on space;
create trigger trg_audit_space after insert or update or delete on space
  for each row execute function conclave_record_audit_event('space', 'space_id');

drop trigger if exists trg_audit_principal on principal;
create trigger trg_audit_principal after insert or update or delete on principal
  for each row execute function conclave_record_audit_event('principal', 'principal_id');

-- Allow 'cancelled' on approval.status so revoked/cancelled tasks cancel pending approvals.
alter table approval drop constraint if exists approval_status_check;
alter table approval add constraint approval_status_check
  check (status in ('pending', 'approved', 'declined', 'expired', 'cancelled'));

-- Enforce monotonic unique playbook versions per (division_id, slug).
create unique index if not exists playbook_div_slug_ver_uidx
  on playbook (coalesce(division_id, ''), slug, version);

-- Explicitly revoke UPDATE/DELETE/TRUNCATE on append-only platform_config from conclave_core
-- (0002's ALTER DEFAULT PRIVILEGES otherwise grants full DML on every newly created table).
do $$ begin
  if exists (select 1 from pg_roles where rolname = 'conclave_core') then
    revoke update, delete, truncate on platform_config from conclave_core;
    grant select, insert on platform_config to conclave_core;
  end if;
end $$;
