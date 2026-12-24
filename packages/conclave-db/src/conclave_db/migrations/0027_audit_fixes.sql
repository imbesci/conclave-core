-- Fixes from the December 2026 audit.

-- An incoming-webhook address lets anyone who has it post in the channel, so the audit trail only says there is one.
create or replace function conclave_record_channel_binding_audit() returns trigger language plpgsql as $$
declare
  v_row jsonb;
  v_id  text;
begin
  if tg_op = 'DELETE' then
    v_row := to_jsonb(old);
    v_id  := old.binding_id;
  else
    v_row := to_jsonb(new);
    v_id  := new.binding_id;
  end if;
  v_row := (v_row - 'signing_secret' - 'webhook_url')
           || jsonb_build_object('has_webhook', coalesce(v_row->>'webhook_url', '') <> '');
  insert into audit_event (stream, record_id, op, record)
  values ('channel_binding', v_id, lower(tg_op), v_row);
  return coalesce(new, old);
end $$;

-- Who was last given a channel's signing secret. A signed callback speaks for that person only. Nobody recorded this
-- before, so the callbacks of an existing channel are refused until its secret is replaced once.
alter table channel_binding add column if not exists secret_issued_to text references principal (principal_id);

-- Posts to a channel's incoming webhook use the same queue as everything else that leaves, so they are retried.
alter table notification_delivery drop constraint if exists notification_delivery_channel_check;
alter table notification_delivery add constraint notification_delivery_channel_check
  check (channel in ('push', 'email', 'slack', 'teams', 'webhook'));

-- "What can this person read" is asked on every read of a room, so it must not scan the whole label catalog.
create index if not exists label_any_of_idx on label using gin (any_of);
create index if not exists label_open_idx on label (label_id) where any_of = '{}';

-- Approved emails that did not go out, as the outbound relay reported them: one row per email, so people are told once.
create table if not exists approval_delivery_report (
  outbox_id   text primary key,
  approval_id text not null references approval (approval_id) on delete cascade,
  status      text not null check (status in ('failed', 'blocked', 'unconfirmed')),
  reason      text not null default '',
  created_at  timestamptz not null default now()
);
do $$ begin
  if exists (select 1 from pg_roles where rolname = 'conclave_core') then
    grant select, insert on approval_delivery_report to conclave_core;
  end if;
end $$;
