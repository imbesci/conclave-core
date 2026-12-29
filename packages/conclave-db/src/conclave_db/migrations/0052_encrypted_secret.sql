-- 0052_encrypted_secret.sql: one table for every AES-256-GCM secret Conclave keeps, in place of five tables and two
-- columns that did the same thing: `provider_secret`, `connector_secret`, `connector_user_secret`,
-- `event_source_secret`, `file_source_sign_in` and `file_source.ciphertext` / `nonce`.
--
-- * Each row names what it belongs to in a typed column with a foreign key, so deleting a connector, an event source,
--   a file source or a person takes its secrets with it. Something made again under the same id never finds an old one.
-- * No trigger copies rows to the audit ledger: ciphertext never enters `audit_event`. The code writes its own record
--   of who changed which secret, without the secret.
-- * The bytes move as they are. The tag each secret was sealed with (`openrouter`, `connector:<id>`,
--   `connector_user:<id>:<person>`, `event_source:<id>`, `file_source:<id>`, `file_source:<id>:<person>`) is rebuilt
--   from the same ids, so nothing is encrypted again.
--
-- Not a rolling change: a direct expand+contract step of the dev baseline. Stop services of the previous version first.
set local lock_timeout = '10s';

create table if not exists encrypted_secret (
  secret_id       text primary key,
  scope_kind      text not null check (scope_kind in (
                    'provider', 'connector', 'connector_user', 'event_source', 'file_source', 'file_source_user'
                  )),
  provider        text check (provider is null or provider in ('openrouter')),
  connector_id    text references connector_config (server_id) on delete cascade,
  event_source_id text references event_source (source_id) on delete cascade,
  file_source_id  text references file_source (source_id) on delete cascade,
  principal_id    text references principal (principal_id) on delete cascade,
  ciphertext      bytea not null,
  nonce           bytea not null,
  key_hint        text not null default '',
  account         text not null default '',
  expires_at      timestamptz,
  updated_by      text not null default '',
  updated_at      timestamptz not null default now(),
  constraint encrypted_secret_scope_check check (
    (scope_kind = 'provider'            and provider is not null and connector_id is null and event_source_id is null and file_source_id is null and principal_id is null)
    or (scope_kind = 'connector'        and connector_id is not null and provider is null and event_source_id is null and file_source_id is null and principal_id is null)
    or (scope_kind = 'connector_user'   and connector_id is not null and principal_id is not null and provider is null and event_source_id is null and file_source_id is null)
    or (scope_kind = 'event_source'     and event_source_id is not null and provider is null and connector_id is null and file_source_id is null and principal_id is null)
    or (scope_kind = 'file_source'      and file_source_id is not null and provider is null and connector_id is null and event_source_id is null and principal_id is null)
    or (scope_kind = 'file_source_user' and file_source_id is not null and principal_id is not null and provider is null and connector_id is null and event_source_id is null)
  )
);
create unique index if not exists encrypted_secret_provider_uq         on encrypted_secret (provider) where scope_kind = 'provider';
create unique index if not exists encrypted_secret_connector_uq        on encrypted_secret (connector_id) where scope_kind = 'connector';
create unique index if not exists encrypted_secret_connector_user_uq   on encrypted_secret (connector_id, principal_id) where scope_kind = 'connector_user';
create unique index if not exists encrypted_secret_event_source_uq     on encrypted_secret (event_source_id) where scope_kind = 'event_source';
create unique index if not exists encrypted_secret_file_source_uq      on encrypted_secret (file_source_id) where scope_kind = 'file_source';
create unique index if not exists encrypted_secret_file_source_user_uq on encrypted_secret (file_source_id, principal_id) where scope_kind = 'file_source_user';
create index if not exists encrypted_secret_principal_idx              on encrypted_secret (principal_id) where principal_id is not null;

-- Every secret there is, moved byte for byte.
insert into encrypted_secret (secret_id, scope_kind, provider, ciphertext, nonce, key_hint, updated_by, updated_at)
select 'sec_' || substr(replace(gen_random_uuid()::text, '-', ''), 1, 20), 'provider', provider, ciphertext, nonce,
       key_hint, updated_by, updated_at
from provider_secret
on conflict do nothing;

insert into encrypted_secret (secret_id, scope_kind, connector_id, ciphertext, nonce, key_hint, updated_by, updated_at)
select 'sec_' || substr(replace(gen_random_uuid()::text, '-', ''), 1, 20), 'connector', server_id, ciphertext, nonce,
       key_hint, updated_by, updated_at
from connector_secret
on conflict do nothing;

insert into encrypted_secret (secret_id, scope_kind, connector_id, principal_id, ciphertext, nonce, key_hint, expires_at, updated_by, updated_at)
select 'sec_' || substr(replace(gen_random_uuid()::text, '-', ''), 1, 20), 'connector_user', server_id, principal_id,
       ciphertext, nonce, key_hint, expires_at, principal_id, updated_at
from connector_user_secret
on conflict do nothing;

insert into encrypted_secret (secret_id, scope_kind, event_source_id, ciphertext, nonce, key_hint, updated_by, updated_at)
select 'sec_' || substr(replace(gen_random_uuid()::text, '-', ''), 1, 20), 'event_source', source_id, ciphertext, nonce,
       key_hint, updated_by, updated_at
from event_source_secret
on conflict do nothing;

insert into encrypted_secret (secret_id, scope_kind, file_source_id, ciphertext, nonce, updated_by, updated_at)
select 'sec_' || substr(replace(gen_random_uuid()::text, '-', ''), 1, 20), 'file_source', source_id, ciphertext, nonce,
       updated_by, updated_at
from file_source
where ciphertext is not null and nonce is not null
on conflict do nothing;

insert into encrypted_secret (secret_id, scope_kind, file_source_id, principal_id, ciphertext, nonce, account, updated_by, updated_at)
select 'sec_' || substr(replace(gen_random_uuid()::text, '-', ''), 1, 20), 'file_source_user', source_id, principal_id,
       ciphertext, nonce, account, principal_id, updated_at
from file_source_sign_in
on conflict do nothing;

-- Nothing may be left behind: a secret that did not arrive would be gone for good once its table is dropped.
do $$
declare
  missing bigint;
begin
  select
    (select count(*) from provider_secret s
      where not exists (select 1 from encrypted_secret e where e.scope_kind = 'provider' and e.provider = s.provider))
    + (select count(*) from connector_secret s
      where not exists (select 1 from encrypted_secret e where e.scope_kind = 'connector' and e.connector_id = s.server_id))
    + (select count(*) from connector_user_secret s
      where not exists (select 1 from encrypted_secret e where e.scope_kind = 'connector_user'
                          and e.connector_id = s.server_id and e.principal_id = s.principal_id))
    + (select count(*) from event_source_secret s
      where not exists (select 1 from encrypted_secret e where e.scope_kind = 'event_source' and e.event_source_id = s.source_id))
    + (select count(*) from file_source s
      where s.ciphertext is not null and s.nonce is not null
        and not exists (select 1 from encrypted_secret e where e.scope_kind = 'file_source' and e.file_source_id = s.source_id))
    + (select count(*) from file_source_sign_in s
      where not exists (select 1 from encrypted_secret e where e.scope_kind = 'file_source_user'
                          and e.file_source_id = s.source_id and e.principal_id = s.principal_id))
  into missing;
  if missing > 0 then
    raise exception '% stored secrets did not reach encrypted_secret', missing;
  end if;
end $$;

drop table provider_secret;
drop table connector_secret;
drop table connector_user_secret;
drop table event_source_secret;
drop table file_source_sign_in;
alter table file_source drop column ciphertext, drop column nonce;

do $$ begin
  if exists (select 1 from pg_roles where rolname = 'conclave_core') then
    grant select, insert, update, delete on encrypted_secret to conclave_core;
  end if;
end $$;
