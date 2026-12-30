-- 0073_shared_pages.sql: web pages people and agents publish from a session, opened at a link of their own.
--
-- * A page starts with the session it was made in: the people there who may read what it was made from, or its owner alone.
-- * `shared_page_share` is a request to open one exact version to more people. A second person decides it, and once
--   approved the row itself is the access. Later versions are not covered, because nobody has checked them.
-- * What a share can never do is decided when somebody opens the page, not here: see `pages_api.resolve_access`.

update access_role
set permissions = array_append(permissions, 'pages.approve'), updated_at = now()
where role_id in ('super_admin', 'platform_admin', 'division_admin', 'compliance_admin')
  and not ('pages.approve' = any(permissions));

insert into feature_flag (feature_key, parent_key, category, display_name, description, default_enabled)
values ('pages', null, 'workspaces', 'Pages',
        'Publish interactive web pages from a session and share them by link, with a second person approving wider access.', true)
on conflict (feature_key) do nothing;

create table if not exists shared_page (
  page_id         text primary key,
  space_id        text not null references space (space_id) on delete cascade,
  owner_id        text not null references principal (principal_id),
  audience        text not null default 'session' check (audience in ('session', 'owner')),
  current_version int not null default 1,
  archived_at     timestamptz,
  created_at      timestamptz not null default now(),
  updated_at      timestamptz not null default now()
);
create index if not exists shared_page_space_idx on shared_page (space_id, updated_at desc) where archived_at is null;
create index if not exists shared_page_owner_idx on shared_page (owner_id, updated_at desc);

create table if not exists shared_page_version (
  page_id        text not null references shared_page (page_id) on delete cascade,
  version        int not null,
  title          text not null,
  description    text not null default '',
  html           text not null,
  content_sha256 text not null,
  size_bytes     int not null,
  epoch          int not null,
  label_ids      int[] not null default '{}',
  task_id        text references task (task_id) on delete set null,
  created_by     text not null references principal (principal_id),
  note           text not null default '',
  created_at     timestamptz not null default now(),
  primary key (page_id, version)
);

create table if not exists shared_page_share (
  share_id        text primary key,
  page_id         text not null references shared_page (page_id) on delete cascade,
  version         int not null,
  content_sha256  text not null,
  targets         text[] not null check (cardinality(targets) between 1 and 20),  -- user:<id>, group:<id>, division:<id>, firm
  reason          text not null default '',
  requested_by    text not null references principal (principal_id),
  stages          jsonb not null,
  current_stage   int not null default 0,
  reminder_hours  int not null default 24 check (reminder_hours between 1 and 168),
  ttl_hours       int not null default 168 check (ttl_hours between 1 and 720),
  reminded_at     timestamptz,
  status          text not null default 'pending'
                    check (status in ('pending', 'approved', 'declined', 'expired', 'cancelled', 'revoked')),
  decision_reason text not null default '',
  decided_by      text references principal (principal_id),
  decided_at      timestamptz,
  ended_by        text references principal (principal_id),
  created_at      timestamptz not null default now(),
  updated_at      timestamptz not null default now(),
  foreign key (page_id, version) references shared_page_version (page_id, version) on delete cascade,
  check (status <> 'approved' or decided_by <> requested_by)
);
create index if not exists shared_page_share_page_idx on shared_page_share (page_id, status);
create index if not exists shared_page_share_pending_idx on shared_page_share (created_at) where status = 'pending';
create index if not exists shared_page_share_targets_idx on shared_page_share using gin (targets) where status = 'approved';

-- The page's frame can't sign in, so it brings back a short-lived ticket instead.
alter table ephemeral_token drop constraint if exists ephemeral_token_kind_check;
alter table ephemeral_token add constraint ephemeral_token_kind_check
  check (kind in ('notify_unsubscribe', 'chat_link', 'file_source_pkce', 'page_open'));

drop trigger if exists trg_audit_shared_page on shared_page;
create trigger trg_audit_shared_page after insert or update or delete on shared_page
  for each row execute function conclave_record_audit_event('shared_page', 'page_id');
drop trigger if exists trg_audit_shared_page_share on shared_page_share;
create trigger trg_audit_shared_page_share after insert or update or delete on shared_page_share
  for each row execute function conclave_record_audit_event('shared_page_share', 'share_id');

-- Who opened a page, and which version. Its own stream, like lineage_access.
create table if not exists shared_page_view (
  page_id        text not null references shared_page (page_id) on delete cascade,
  principal_id   text not null references principal (principal_id) on delete cascade,
  version        int not null,
  first_seen_at  timestamptz not null default now(),
  last_seen_at   timestamptz not null default now(),
  opens          int not null default 1,
  primary key (page_id, principal_id, version)
);

update division set enabled_tools = array_append(enabled_tools, 'pages.*'), updated_at = now()
where cardinality(enabled_tools) > 0 and not ('pages.*' = any(enabled_tools));

do $$ begin
  if exists (select 1 from pg_roles where rolname = 'conclave_core') then
    grant select, insert, update, delete on shared_page, shared_page_version, shared_page_share, shared_page_view to conclave_core;
  end if;
end $$;
