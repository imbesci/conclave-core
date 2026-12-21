-- Security & compliance hardening:
-- 1. Fail-closed group release default (M6), SCIM user active flag (M5), thread replies for agent tasks.
-- 2. Lossless, transaction-ID-watermarked append-only audit_event log with DB triggers (H3 & M8).
-- 3. Durable surveillance retry tracking on audit_export and revoke DELETE on audit tables.

alter table acg_group alter column allow_release set default false;
alter table principal add column if not exists active boolean not null default true;
alter table task add column if not exists thread_root_id text references message (message_id) on delete set null;
alter table audit_export add column if not exists surveillance_sent boolean not null default false;

create table if not exists audit_event (
  seq         bigserial primary key,
  stream      text not null,
  record_id   text not null,
  op          text not null,
  txid        xid8 not null default pg_current_xact_id(),
  record      jsonb not null,
  exported    boolean not null default false,
  recorded_at timestamptz not null default clock_timestamp()
);
create index if not exists audit_event_pending_idx on audit_event (seq) where not exported;

create or replace function conclave_record_audit_event() returns trigger
language plpgsql as $$
declare
  rid text;
  stream_name text := tg_argv[0];
  pk_col text := tg_argv[1];
  payload jsonb := to_jsonb(new);
begin
  rid := coalesce(payload ->> pk_col, '');
  insert into audit_event (stream, record_id, op, record)
  values (stream_name, rid, lower(tg_op), payload);
  return new;
end;
$$;

drop trigger if exists trg_audit_message on message;
create trigger trg_audit_message after insert or update on message
  for each row execute function conclave_record_audit_event('message', 'message_id');

drop trigger if exists trg_audit_read_log on read_log;
create trigger trg_audit_read_log after insert on read_log
  for each row execute function conclave_record_audit_event('read_log', 'id');

drop trigger if exists trg_audit_token_mint on token_mint_log;
create trigger trg_audit_token_mint after insert on token_mint_log
  for each row execute function conclave_record_audit_event('token_mint_log', 'jti');

drop trigger if exists trg_audit_approval on approval;
create trigger trg_audit_approval after insert or update on approval
  for each row execute function conclave_record_audit_event('approval', 'approval_id');

drop trigger if exists trg_audit_entitlement on entitlement_event;
create trigger trg_audit_entitlement after insert on entitlement_event
  for each row execute function conclave_record_audit_event('entitlement_event', 'id');

drop trigger if exists trg_audit_wall_crossing on wall_crossing;
create trigger trg_audit_wall_crossing after insert or update on wall_crossing
  for each row execute function conclave_record_audit_event('wall_crossing', 'crossing_id');

drop trigger if exists trg_audit_release on release_request;
create trigger trg_audit_release after insert or update on release_request
  for each row execute function conclave_record_audit_event('release_request', 'release_id');

drop trigger if exists trg_audit_artifact on artifact;
create trigger trg_audit_artifact after insert on artifact
  for each row execute function conclave_record_audit_event('artifact', 'artifact_id');

do $$ begin
  if exists (select 1 from pg_roles where rolname = 'conclave_core') then
    grant select, insert, update on audit_event, audit_export to conclave_core;
    revoke delete on audit_event, audit_export from conclave_core;
    grant usage, select on all sequences in schema public to conclave_core;
  end if;
end $$;
