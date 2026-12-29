-- 0054_user_preference_notifications.sql: everything a person has chosen for themselves is one row of
-- `user_preference`. It takes in `notification_preference` (which channels, quiet hours, the morning brief) and
-- `morning_brief` (the brief was sent for this date).
--
-- * `brief_last_for_date` is the last local date a brief was started for. A brief for that date or an earlier one is
--   never started again: a clock change, a moved time zone or a second replica cannot send it twice.
-- * `brief_last_sent_at` and `brief_prev_sent_at` are when the last two were started. A brief covers what happened
--   since the one before it, so Monday's still covers the weekend while it is being written and sent.
-- * A brief's deliveries point at its notification (`notification_delivery.notification_id`), no longer at a
--   `morning_brief` row.
--
-- Not a rolling change: a direct expand+contract step of the dev baseline. Stop services of the previous version first.
set local lock_timeout = '10s';

alter table user_preference
  add column if not exists notify_channels    jsonb not null default '{}',  -- only what differs from the defaults
  add column if not exists time_zone          text not null default '',
  add column if not exists quiet_enabled      boolean not null default false,
  add column if not exists quiet_start        time not null default '19:00',
  add column if not exists quiet_end          time not null default '07:00',
  add column if not exists urgent_in_quiet    boolean not null default false,
  add column if not exists brief_enabled      boolean not null default false,
  add column if not exists brief_time         time not null default '08:00',
  add column if not exists brief_days         int[] not null default '{1,2,3,4,5}',  -- ISO weekday, Monday = 1
  add column if not exists brief_channels     text[] not null default '{}',
  add column if not exists brief_when_empty   text not null default 'short',
  add column if not exists next_brief_at      timestamptz,
  add column if not exists brief_last_for_date date,
  add column if not exists brief_last_sent_at timestamptz,
  add column if not exists brief_prev_sent_at timestamptz;
alter table user_preference drop constraint if exists user_preference_brief_when_empty_check;
alter table user_preference add constraint user_preference_brief_when_empty_check
  check (brief_when_empty in ('short', 'none'));
create index if not exists user_preference_brief_idx on user_preference (next_brief_at) where brief_enabled;

-- What each person chose. Someone with no row here yet gets one with the usual look and feel.
insert into user_preference (
  principal_id, notify_channels, time_zone, quiet_enabled, quiet_start, quiet_end, urgent_in_quiet,
  brief_enabled, brief_time, brief_days, brief_channels, brief_when_empty, next_brief_at, updated_at
)
select principal_id, channels, time_zone, quiet_enabled, quiet_start, quiet_end, urgent_in_quiet,
       brief_enabled, brief_time, brief_days, brief_channels, brief_when_empty, next_brief_at, updated_at
from notification_preference
on conflict (principal_id) do update
  set notify_channels = excluded.notify_channels, time_zone = excluded.time_zone,
      quiet_enabled = excluded.quiet_enabled, quiet_start = excluded.quiet_start, quiet_end = excluded.quiet_end,
      urgent_in_quiet = excluded.urgent_in_quiet, brief_enabled = excluded.brief_enabled,
      brief_time = excluded.brief_time, brief_days = excluded.brief_days, brief_channels = excluded.brief_channels,
      brief_when_empty = excluded.brief_when_empty, next_brief_at = excluded.next_brief_at;

-- The briefs already sent: the latest date, and when the last two were started.
with ranked as (
  select principal_id, for_date, created_at,
         row_number() over (partition by principal_id order by created_at desc, for_date desc) as rn
  from morning_brief
)
insert into user_preference (principal_id, brief_last_for_date, brief_last_sent_at, brief_prev_sent_at)
select principal_id, max(for_date), max(created_at) filter (where rn = 1), max(created_at) filter (where rn = 2)
from ranked
group by principal_id
on conflict (principal_id) do update
  set brief_last_for_date = excluded.brief_last_for_date, brief_last_sent_at = excluded.brief_last_sent_at,
      brief_prev_sent_at = excluded.brief_prev_sent_at;

-- A brief's deliveries now point at the notification that announced it. Moving the pointer is not a new send, so it
-- is not written to the audit ledger again.
alter table notification_delivery disable trigger trg_audit_notification_delivery;
update notification_delivery d set notification_id = n.notification_id
from notification n
where d.brief_id is not null and d.notification_id is null
  and n.kind = 'brief' and n.principal_id = d.principal_id and n.source ->> 'brief_id' = d.brief_id
  and not exists (
    select 1 from notification_delivery o
    where o.notification_id = n.notification_id and o.channel = d.channel and o.target = d.target
  );
alter table notification_delivery enable trigger trg_audit_notification_delivery;

drop index if exists notification_delivery_brief_uq;
alter table notification_delivery drop column brief_id;
drop table notification_preference;
drop table morning_brief;
