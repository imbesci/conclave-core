-- 0060_ephemeral_token.sql: one table for short-lived tokens that somebody brings back, in place of three.
--
--   kind                 token_key                was                        lives
--   notify_unsubscribe   hash of the link's token notification_unsubscribe   90 days
--   chat_link            hash of the link's token chat_link_request          10 minutes
--   file_source_pkce     the OAuth `state`        file_source_pending        15 minutes
--
-- * `payload` holds what only that kind needs. `lookup_key` finds a chat link by the chat account it is for
--   (provider, workspace and user, one per line).
-- * No trigger copies rows to the audit ledger: a PKCE verifier, a link's code and an unsubscribe token are secrets
--   while they live.
-- * A file source is named in `payload`, so deleting one no longer removes its waiting sign-ins. The code checks
--   that the source is still there, and still this person's to use, when a sign-in comes back.
-- * `grid_export` stays a table of its own: it is a record that is kept, not a token.
--
-- Not a rolling change: a direct expand+contract step of the dev baseline. Stop services of the previous version first.
set local lock_timeout = '10s';

create table if not exists ephemeral_token (
  kind         text not null check (kind in ('notify_unsubscribe', 'chat_link', 'file_source_pkce')),
  token_key    text not null,
  principal_id text references principal (principal_id) on delete cascade,
  lookup_key   text not null default '',
  payload      jsonb not null default '{}'::jsonb,
  tries        int not null default 0,
  expires_at   timestamptz not null,
  created_at   timestamptz not null default now(),
  primary key (kind, token_key)
);
create index if not exists ephemeral_token_lookup_idx on ephemeral_token (kind, lookup_key) where lookup_key <> '';
create index if not exists ephemeral_token_expires_idx on ephemeral_token (expires_at);

insert into ephemeral_token (kind, token_key, principal_id, payload, expires_at, created_at)
select 'notify_unsubscribe', token_hash, principal_id, jsonb_build_object('what', what),
       created_at + interval '90 days', created_at
from notification_unsubscribe
on conflict do nothing;

insert into ephemeral_token (kind, token_key, principal_id, lookup_key, payload, tries, expires_at, created_at)
select 'chat_link', token_hash, principal_id,
       provider || E'\n' || workspace_id || E'\n' || external_user_id,
       jsonb_build_object('provider', provider, 'workspace_id', workspace_id, 'external_user_id', external_user_id,
                          'external_name', external_name, 'code_hash', code_hash),
       tries, expires_at, created_at
from chat_link_request
on conflict do nothing;

insert into ephemeral_token (kind, token_key, principal_id, payload, expires_at, created_at)
select 'file_source_pkce', state, principal_id, jsonb_build_object('source_id', source_id, 'verifier', verifier),
       created_at + interval '15 minutes', created_at
from file_source_pending
on conflict do nothing;

drop table notification_unsubscribe;
drop table chat_link_request;
drop table file_source_pending;

do $$ begin
  if exists (select 1 from pg_roles where rolname = 'conclave_core') then
    grant select, insert, update, delete on ephemeral_token to conclave_core;
  end if;
end $$;
