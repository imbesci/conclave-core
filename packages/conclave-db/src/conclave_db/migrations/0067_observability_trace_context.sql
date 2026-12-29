-- 0067_observability_trace_context.sql:
-- End-to-end W3C Trace Context persistence across core entities, async queues, outboxes, and WORM audit trail.
-- Columns default from transaction-local PostgreSQL GUCs (`conclave.trace_id`, `conclave.traceparent`)
-- set automatically by `Database.tx()`, so every INSERT (including triggers) records trace correlation
-- without breaking rolling upgrades or existing SQL statements.
-- Note: Partial indexes are created concurrently in 0068_observability_trace_indexes.sql to avoid
-- blocking concurrent writes on hot tables during deployment.
set local lock_timeout = '3s';

-- ------------------------------------------------------------------ 1. Core execution & queue tables
alter table task
  add column if not exists trace_id text default nullif(current_setting('conclave.trace_id', true), ''),
  add column if not exists traceparent text default nullif(current_setting('conclave.traceparent', true), '');

alter table agent_launch
  add column if not exists trace_id text default nullif(current_setting('conclave.trace_id', true), ''),
  add column if not exists traceparent text default nullif(current_setting('conclave.traceparent', true), '');

alter table run_wake
  add column if not exists trace_id text default nullif(current_setting('conclave.trace_id', true), ''),
  add column if not exists traceparent text default nullif(current_setting('conclave.traceparent', true), '');

alter table domain_event
  add column if not exists trace_id text default nullif(current_setting('conclave.trace_id', true), ''),
  add column if not exists traceparent text default nullif(current_setting('conclave.traceparent', true), '');

alter table notification_delivery
  add column if not exists trace_id text default nullif(current_setting('conclave.trace_id', true), ''),
  add column if not exists traceparent text default nullif(current_setting('conclave.traceparent', true), '');

alter table workflow_run
  add column if not exists trace_id text default nullif(current_setting('conclave.trace_id', true), ''),
  add column if not exists traceparent text default nullif(current_setting('conclave.traceparent', true), '');

alter table playbook_run
  add column if not exists trace_id text default nullif(current_setting('conclave.trace_id', true), ''),
  add column if not exists traceparent text default nullif(current_setting('conclave.traceparent', true), '');

alter table feature_change_request
  add column if not exists trace_id text default nullif(current_setting('conclave.trace_id', true), ''),
  add column if not exists traceparent text default nullif(current_setting('conclave.traceparent', true), '');

alter table calculator_promotion_request
  add column if not exists trace_id text default nullif(current_setting('conclave.trace_id', true), ''),
  add column if not exists traceparent text default nullif(current_setting('conclave.traceparent', true), '');

alter table approval
  add column if not exists trace_id text default nullif(current_setting('conclave.trace_id', true), ''),
  add column if not exists traceparent text default nullif(current_setting('conclave.traceparent', true), '');

alter table message
  add column if not exists trace_id text default nullif(current_setting('conclave.trace_id', true), '');

alter table read_log
  add column if not exists trace_id text default nullif(current_setting('conclave.trace_id', true), '');

alter table token_mint_log
  add column if not exists trace_id text default nullif(current_setting('conclave.trace_id', true), '');

alter table sandbox_audit_event
  add column if not exists trace_id text default nullif(current_setting('conclave.trace_id', true), '');

alter table audit_event
  add column if not exists trace_id text default nullif(current_setting('conclave.trace_id', true), '');

-- ------------------------------------------------------------------ 2. Stamp `_trace_id` & `trace_id` in WORM audit triggers
create or replace function conclave_record_audit_event() returns trigger
language plpgsql as $$
declare
  rid text;
  stream_name text := tg_argv[0];
  pk_col text := tg_argv[1];
  payload jsonb := case when tg_op = 'DELETE' then to_jsonb(old) else to_jsonb(new) end;
  act text := nullif(current_setting('conclave.actor', true), '');
  tid text := nullif(current_setting('conclave.trace_id', true), '');
begin
  rid := coalesce(payload ->> pk_col, '');
  if act is not null then
    payload := payload || jsonb_build_object('_actor', act);
  end if;
  if tid is not null then
    payload := payload || jsonb_build_object('_trace_id', tid);
  end if;
  insert into audit_event (stream, record_id, op, record, trace_id)
  values (stream_name, rid, lower(tg_op), payload, tid);
  return coalesce(new, old);
end;
$$;

create or replace function conclave_audit_principal_barrier() returns trigger
language plpgsql as $$
declare
  payload jsonb := case when tg_op = 'DELETE' then to_jsonb(old) else to_jsonb(new) end;
  rid text := coalesce(payload ->> 'principal_id', '') || ':' || coalesce(payload ->> 'barrier', '') || ':' || coalesce(payload ->> 'source', '');
  act text := nullif(current_setting('conclave.actor', true), '');
  tid text := nullif(current_setting('conclave.trace_id', true), '');
begin
  if act is not null then
    payload := payload || jsonb_build_object('_actor', act);
  end if;
  if tid is not null then
    payload := payload || jsonb_build_object('_trace_id', tid);
  end if;
  insert into audit_event (stream, record_id, op, record, trace_id)
  values ('principal_barrier', rid, lower(tg_op), payload, tid);
  return coalesce(new, old);
end;
$$;
