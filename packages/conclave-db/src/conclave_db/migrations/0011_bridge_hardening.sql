-- Hardening for Feature #5 (Channel Bridge WORM immutability, secret redaction, replay nonces, self-confirmed links):
-- 1. Strip `signing_secret` from `audit_event` trigger payloads on `channel_binding` (H7).
-- 2. Add `deleted_at` soft-delete on `channel_binding`, switch `channel_delivery` FK to RESTRICT,
--    and revoke DELETE/TRUNCATE on `channel_delivery` while allowing status/error updates only (M6).
-- 3. Add `channel_user_link` for per-user self-confirmed external identity links (C2).
-- 4. Add `bridge_nonce` for replay protection within the 300s HMAC timestamp window (M2).

alter table channel_binding add column if not exists deleted_at timestamptz;
alter table channel_binding drop constraint if exists channel_binding_provider_external_channel_id_key;
create unique index if not exists channel_binding_active_channel_uidx
  on channel_binding (provider, external_channel_id) where deleted_at is null;

-- Switch channel_delivery FK from ON DELETE CASCADE to ON DELETE RESTRICT so history is never wiped.
alter table channel_delivery drop constraint if exists channel_delivery_binding_id_fkey;
alter table channel_delivery
  add constraint channel_delivery_binding_id_fkey
  foreign key (binding_id) references channel_binding (binding_id) on delete restrict;

-- Dedicated audit trigger function that strips `signing_secret` so secrets never enter WORM audit_event.
create or replace function conclave_record_channel_binding_audit() returns trigger language plpgsql as $$
declare
  v_row jsonb;
  v_id  text;
begin
  if tg_op = 'DELETE' then
    v_row := to_jsonb(old) - 'signing_secret';
    v_id  := old.binding_id;
  else
    v_row := to_jsonb(new) - 'signing_secret';
    v_id  := new.binding_id;
  end if;
  insert into audit_event (stream, record_id, op, record)
  values ('channel_binding', v_id, lower(tg_op), v_row);
  return coalesce(new, old);
end $$;

drop trigger if exists trg_audit_channel_binding on channel_binding;
create trigger trg_audit_channel_binding after insert or update or delete on channel_binding
  for each row execute function conclave_record_channel_binding_audit();

-- Per-user self-confirmed external user links (C2: admins cannot unilaterally impersonate other approvers).
create table if not exists channel_user_link (
  binding_id       text not null references channel_binding (binding_id) on delete restrict,
  external_user_id text not null,
  principal_id     text not null references principal (principal_id) on delete cascade,
  confirmed_by     text not null,
  confirmed_at     timestamptz not null default now(),
  primary key (binding_id, external_user_id)
);
create index if not exists channel_user_link_principal_idx on channel_user_link (binding_id, principal_id);

-- Replay protection table for signed bridge webhook callbacks (M2).
create table if not exists bridge_nonce (
  binding_id text not null references channel_binding (binding_id) on delete restrict,
  sig_hash   text not null,
  seen_at    timestamptz not null default now(),
  primary key (binding_id, sig_hash)
);
create index if not exists bridge_nonce_seen_idx on bridge_nonce (seen_at);

do $$ begin
  if exists (select 1 from pg_roles where rolname = 'conclave_core') then
    revoke delete, truncate, update on channel_delivery from conclave_core;
    grant select, insert on channel_delivery to conclave_core;
    grant update (status, error) on channel_delivery to conclave_core;
    revoke delete, truncate on channel_binding from conclave_core;
    grant select, insert, update on channel_binding to conclave_core;
    grant select, insert, update, delete on channel_user_link to conclave_core;
    grant select, insert, delete on bridge_nonce to conclave_core;
  end if;
end $$;
