-- 0059_replay_guard.sql: one table remembers what has been seen before, in place of `bridge_nonce` (a signed callback
-- from a room's channel webhook) and `chat_event_seen` (an event from Slack or Teams).
--   scope 'bridge:<binding_id>', key: hash of the signed callback     kept 10 minutes
--   scope 'chat:<provider>',     key: the provider's event id          kept 2 days
--
-- Not a rolling change: a direct expand+contract step of the dev baseline. Stop services of the previous version first.
set local lock_timeout = '10s';

create table if not exists replay_guard (
  scope      text not null,
  key        text not null,
  seen_at    timestamptz not null default now(),
  expires_at timestamptz not null,
  primary key (scope, key)
);
create index if not exists replay_guard_expires_idx on replay_guard (expires_at);

insert into replay_guard (scope, key, seen_at, expires_at)
select 'bridge:' || binding_id, sig_hash, seen_at, seen_at + interval '10 minutes' from bridge_nonce
on conflict do nothing;
insert into replay_guard (scope, key, seen_at, expires_at)
select 'chat:' || provider, event_id, seen_at, seen_at + interval '2 days' from chat_event_seen
on conflict do nothing;

drop table bridge_nonce;
drop table chat_event_seen;

do $$ begin
  if exists (select 1 from pg_roles where rolname = 'conclave_core') then
    grant select, insert, update, delete on replay_guard to conclave_core;
  end if;
end $$;
