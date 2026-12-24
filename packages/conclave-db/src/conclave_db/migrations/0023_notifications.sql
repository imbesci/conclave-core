-- Notifications, read state, delivery channels, the morning brief, and the Teams/Slack adapter (0023):
-- 1. `notification` learns to group bursts, to be cleared, and to be settled by somebody else's decision.
-- 2. `space_read` + `message_mention`: how far each person has read each room. Counts are always recomputed against the
--    reader's current membership and labels; nothing here stores a number.
-- 3. `notification_delivery`: the outbox for everything that leaves the app, one row per thing, channel and address.
-- 4. `chat_*`: accounts people linked in Teams or Slack, where the bot may post, and which events were handled.
-- Secrets (push keys, link codes, unsubscribe tokens) never reach `audit_event`.

-- ------------------------------------------------------------------ notifications
alter table notification
  -- When set, `title` is content like `body`: only people who can read `label_ids` see the row, and other apps get this.
  add column if not exists safe_title    text not null default '',
  add column if not exists group_key     text,
  add column if not exists group_count   int not null default 1,
  add column if not exists settled       text not null default '',   -- why nothing is left to do, e.g. "Approved by Ben"
  add column if not exists updated_at    timestamptz not null default now(),
  add column if not exists cleared_at    timestamptz,
  add column if not exists fanned_out_at timestamptz;
update notification set updated_at = created_at, fanned_out_at = now() where fanned_out_at is null;
create index if not exists notification_list_idx
  on notification (principal_id, updated_at desc) where cleared_at is null;
create index if not exists notification_group_idx
  on notification (principal_id, group_key) where group_key is not null and read_at is null and cleared_at is null;
create index if not exists notification_fanout_idx on notification (created_at) where fanned_out_at is null;
create index if not exists notification_approval_idx
  on notification ((source ->> 'approval_id')) where source ? 'approval_id';

-- ------------------------------------------------------------------ rooms: how far each person has read
create table if not exists space_read (
  principal_id  text not null references principal (principal_id) on delete cascade,
  space_id      text not null references space (space_id) on delete cascade,
  last_read_at  timestamptz not null default now(),
  marked_unread boolean not null default false,
  muted         boolean not null default false,
  updated_at    timestamptz not null default now(),
  primary key (principal_id, space_id)
);
-- Everything that exists today counts as read, so nobody starts with thousands of unread messages.
insert into space_read (principal_id, space_id, last_read_at)
select principal_id, space_id, now() from space_member
on conflict do nothing;

create table if not exists message_mention (
  message_id   text not null references message (message_id) on delete cascade,
  principal_id text not null references principal (principal_id) on delete cascade,
  space_id     text not null references space (space_id) on delete cascade,
  epoch        int not null,
  label_ids    int[] not null default '{}',
  in_thread    boolean not null default false,
  created_at   timestamptz not null,
  read_at      timestamptz,
  primary key (message_id, principal_id)
);
create index if not exists message_mention_unread_idx
  on message_mention (principal_id, space_id, created_at) where read_at is null;
-- What can be unread in a room's feed; keeps the per-room count a short index scan.
create index if not exists message_unread_idx
  on message (space_id, created_at) where thread_root_id is null and kind in ('chat', 'task', 'agent');

-- ------------------------------------------------------------------ preferences and firm-wide channel rules
create table if not exists notification_preference (
  principal_id     text primary key references principal (principal_id) on delete cascade,
  channels         jsonb not null default '{}',  -- only what differs from the defaults: {"mentions": {"push": true}}
  time_zone        text not null default '',
  quiet_enabled    boolean not null default false,
  quiet_start      time not null default '19:00',
  quiet_end        time not null default '07:00',
  urgent_in_quiet  boolean not null default false,
  brief_enabled    boolean not null default false,
  brief_time       time not null default '08:00',
  brief_days       int[] not null default '{1,2,3,4,5}',  -- ISO weekday, Monday = 1
  brief_channels   text[] not null default '{}',
  brief_when_empty text not null default 'short' check (brief_when_empty in ('short', 'none')),
  next_brief_at    timestamptz,
  updated_at       timestamptz not null default now()
);
create index if not exists notification_preference_brief_idx
  on notification_preference (next_brief_at) where brief_enabled;

create table if not exists notification_channel (
  channel         text primary key check (channel in ('push', 'email', 'slack', 'teams')),
  enabled         boolean not null default true,
  allow_body      boolean not null default false,
  allow_decisions boolean not null default false,  -- approve/decline buttons; only ever used by slack and teams
  updated_by      text not null default 'system',
  updated_at      timestamptz not null default now()
);
insert into notification_channel (channel) values ('push'), ('email'), ('slack'), ('teams') on conflict do nothing;

-- A policy's approvals can be decided from Slack or Teams only when its owner says so.
alter table approval_policy add column if not exists decide_outside_app boolean not null default false;

create table if not exists push_subscription (
  subscription_id text primary key,
  principal_id    text not null references principal (principal_id) on delete cascade,
  endpoint        text not null unique,
  p256dh          text not null,
  auth            text not null,
  device          text not null default '',
  created_at      timestamptz not null default now(),
  last_ok_at      timestamptz
);
create index if not exists push_subscription_person_idx on push_subscription (principal_id);

create table if not exists notification_unsubscribe (
  token_hash   text primary key,
  principal_id text not null references principal (principal_id) on delete cascade,
  what         text not null check (what in ('brief', 'email')),
  created_at   timestamptz not null default now()
);
create index if not exists notification_unsubscribe_age_idx on notification_unsubscribe (created_at);

-- ------------------------------------------------------------------ the morning brief
-- One row per person and local date, so a clock change, a new time zone or a second replica never sends it twice.
create table if not exists morning_brief (
  brief_id     text primary key,
  principal_id text not null references principal (principal_id) on delete cascade,
  for_date     date not null,
  created_at   timestamptz not null default now(),
  unique (principal_id, for_date)
);

-- ------------------------------------------------------------------ outbox
create table if not exists notification_delivery (
  delivery_id      text primary key,
  kind             text not null check (kind in ('notification', 'brief', 'room')),
  channel          text not null check (channel in ('push', 'email', 'slack', 'teams')),
  principal_id     text references principal (principal_id) on delete cascade,
  notification_id  text references notification (notification_id) on delete cascade,
  brief_id         text references morning_brief (brief_id) on delete cascade,
  room_delivery_id text references channel_delivery (delivery_id),
  target           text not null default '',   -- the push subscription, or '' where a person has one address
  status           text not null default 'queued' check (status in ('queued', 'sending', 'sent', 'skipped', 'failed')),
  attempts         int not null default 0,
  next_attempt_at  timestamptz not null default now(),
  lease_until      timestamptz,
  gathered_into    text,
  error            text not null default '',
  provider_ref     text not null default '',
  created_at       timestamptz not null default now(),
  sent_at          timestamptz
);
create unique index if not exists notification_delivery_once_uq
  on notification_delivery (notification_id, channel, target) where notification_id is not null;
create unique index if not exists notification_delivery_brief_uq
  on notification_delivery (brief_id, channel, target) where brief_id is not null;
create unique index if not exists notification_delivery_room_uq
  on notification_delivery (room_delivery_id) where room_delivery_id is not null;
create index if not exists notification_delivery_due_idx
  on notification_delivery (channel, next_attempt_at) where status = 'queued';
create index if not exists notification_delivery_lease_idx
  on notification_delivery (lease_until) where status = 'sending';
create index if not exists notification_delivery_gathered_idx
  on notification_delivery (gathered_into) where gathered_into is not null;

-- ------------------------------------------------------------------ Teams and Slack
create table if not exists chat_connection (
  provider       text primary key check (provider in ('slack', 'teams')),
  workspace_id   text not null default '',
  workspace_name text not null default '',
  bot_name       text not null default '',
  state          text not null default 'ok' check (state in ('ok', 'error')),
  detail         text not null default '',
  seen_at        timestamptz not null default now()
);

create table if not exists chat_account (
  account_id       text primary key,
  provider         text not null check (provider in ('slack', 'teams')),
  workspace_id     text not null,
  external_user_id text not null,
  external_name    text not null default '',
  principal_id     text not null references principal (principal_id) on delete cascade,
  linked_at        timestamptz not null default now(),
  unlinked_at      timestamptz
);
create unique index if not exists chat_account_external_uq
  on chat_account (provider, workspace_id, external_user_id) where unlinked_at is null;
create unique index if not exists chat_account_person_uq
  on chat_account (provider, principal_id) where unlinked_at is null;

-- Linking takes both sides: the link (sent only to the chat account) is opened while signed in, and the code shown
-- there is typed back into the chat. A link forwarded to somebody else therefore links nothing.
create table if not exists chat_link_request (
  token_hash       text primary key,
  provider         text not null check (provider in ('slack', 'teams')),
  workspace_id     text not null,
  external_user_id text not null,
  external_name    text not null default '',
  principal_id     text references principal (principal_id) on delete cascade,
  code_hash        text,
  tries            int not null default 0,
  expires_at       timestamptz not null,
  created_at       timestamptz not null default now()
);
create index if not exists chat_link_request_user_idx
  on chat_link_request (provider, workspace_id, external_user_id);

create table if not exists chat_conversation (
  provider         text not null check (provider in ('slack', 'teams')),
  conversation_id  text not null,
  workspace_id     text not null default '',
  scope            text not null check (scope in ('personal', 'channel')),
  external_user_id text not null default '',
  service_url      text not null default '',
  updated_at       timestamptz not null default now(),
  primary key (provider, conversation_id)
);
create index if not exists chat_conversation_person_idx
  on chat_conversation (provider, workspace_id, external_user_id) where scope = 'personal';

create table if not exists chat_event_seen (
  provider text not null,
  event_id text not null,
  seen_at  timestamptz not null default now(),
  primary key (provider, event_id)
);
create index if not exists chat_event_seen_age_idx on chat_event_seen (seen_at);

-- Which chat thread a run was started from, so the answer goes back there.
create table if not exists chat_task (
  task_id         text primary key references task (task_id) on delete cascade,
  provider        text not null check (provider in ('slack', 'teams')),
  conversation_id text not null,
  thread_ref      text not null default '',
  binding_id      text references channel_binding (binding_id),
  created_at      timestamptz not null default now()
);

-- Approvals decided outside the web app: the agents service picks these up and wakes the waiting run.
create table if not exists approval_wake (
  approval_id text primary key references approval (approval_id) on delete cascade,
  attempts    int not null default 0,
  not_before  timestamptz not null default now(),
  created_at  timestamptz not null default now()
);

-- ------------------------------------------------------------------ audit
drop trigger if exists trg_audit_notification_channel on notification_channel;
create trigger trg_audit_notification_channel after insert or update on notification_channel
  for each row execute function conclave_record_audit_event('notification_channel', 'channel');
drop trigger if exists trg_audit_notification_delivery on notification_delivery;
create trigger trg_audit_notification_delivery after insert or update on notification_delivery
  for each row when (new.status in ('sent', 'failed'))
  execute function conclave_record_audit_event('notification_delivery', 'delivery_id');
drop trigger if exists trg_audit_chat_account on chat_account;
create trigger trg_audit_chat_account after insert or update on chat_account
  for each row execute function conclave_record_audit_event('chat_account', 'account_id');

do $$ begin
  if exists (select 1 from pg_roles where rolname = 'conclave_core') then
    grant select, insert, update, delete on
      space_read, message_mention, notification_preference, push_subscription, notification_unsubscribe,
      chat_link_request, chat_conversation, chat_event_seen, chat_task, approval_wake
      to conclave_core;
    grant select, insert, update on
      notification_channel, notification_delivery, chat_connection, chat_account to conclave_core;
    grant select, insert on morning_brief to conclave_core;
    revoke delete, truncate on
      notification_channel, notification_delivery, chat_connection, chat_account from conclave_core;
    revoke update, delete, truncate on morning_brief from conclave_core;
  end if;
end $$;
