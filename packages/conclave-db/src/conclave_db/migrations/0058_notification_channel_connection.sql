-- 0058_notification_channel_connection.sql: what the chat adapter reports about Slack and Teams, about once a minute,
-- is kept on the channel's own row of `notification_channel` in place of `chat_connection`.
--
-- The firm's rules for a channel (on or off, what it may carry) go to the audit ledger whenever they change. The
-- adapter's report does not: it would be a record a minute that says nothing. The trigger for changes therefore
-- leaves out the columns the report writes, by name. Any column added later is audited unless it is added to that
-- list, which is the safe way round.
--
-- Not a rolling change: a direct expand+contract step of the dev baseline. Stop services of the previous version first.
set local lock_timeout = '10s';

alter table notification_channel
  add column if not exists workspace_id   text not null default '',
  add column if not exists workspace_name text not null default '',
  add column if not exists bot_name       text not null default '',
  add column if not exists conn_state     text,                     -- null: the adapter has never reported
  add column if not exists conn_detail    text not null default '',
  add column if not exists conn_seen_at   timestamptz;
alter table notification_channel drop constraint if exists notification_channel_conn_state_check;
alter table notification_channel add constraint notification_channel_conn_state_check
  check (conn_state is null or conn_state in ('ok', 'error'));

drop trigger if exists trg_audit_notification_channel on notification_channel;
drop trigger if exists trg_audit_notification_channel_ins on notification_channel;
create trigger trg_audit_notification_channel_ins
  after insert or delete on notification_channel
  for each row execute function conclave_record_audit_event('notification_channel', 'channel');
drop trigger if exists trg_audit_notification_channel_upd on notification_channel;
create trigger trg_audit_notification_channel_upd
  after update on notification_channel
  for each row
  when (
    (to_jsonb(old) - array['workspace_id', 'workspace_name', 'bot_name', 'conn_state', 'conn_detail', 'conn_seen_at'])
    is distinct from
    (to_jsonb(new) - array['workspace_id', 'workspace_name', 'bot_name', 'conn_state', 'conn_detail', 'conn_seen_at'])
  )
  execute function conclave_record_audit_event('notification_channel', 'channel');

-- After the triggers, so that moving the last report over is no audit record either.
update notification_channel n
set workspace_id = c.workspace_id, workspace_name = c.workspace_name, bot_name = c.bot_name,
    conn_state = c.state, conn_detail = c.detail, conn_seen_at = c.seen_at
from chat_connection c
where c.provider = n.channel;

drop table chat_connection;
