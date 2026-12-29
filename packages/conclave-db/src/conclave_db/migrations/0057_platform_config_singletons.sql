-- 0057_platform_config_singletons.sql: three firm-wide settings that each had a table of their own become columns of
-- `platform_config`, and a division's spending cap becomes a column of `division`.
--
--   room_keeping.keep_days                     -> platform_config.room_keep_days             (null: for ever)
--   feature_flag_settings.private_room_policy  -> platform_config.feature_private_room_policy
--   spend_cap('*').monthly_usd                 -> platform_config.firm_monthly_spend_cap_usd (null: no cap)
--   spend_cap(<division>).monthly_usd          -> division.monthly_spend_cap_usd             (null: no cap)
--
-- `platform_config` is only ever added to: changing one of these writes the next version, which says who changed it
-- and why, and which the audit ledger records like every other platform setting.
--
-- Not a rolling change: a direct expand+contract step of the dev baseline. Stop services of the previous version first.
set local lock_timeout = '10s';

alter table platform_config
  add column if not exists room_keep_days              int,
  add column if not exists feature_private_room_policy text not null default 'acting_user',
  add column if not exists firm_monthly_spend_cap_usd  numeric(12, 2);
alter table platform_config drop constraint if exists platform_config_room_keep_days_check;
alter table platform_config add constraint platform_config_room_keep_days_check
  check (room_keep_days between 1 and 36500);
alter table platform_config drop constraint if exists platform_config_feature_private_room_policy_check;
alter table platform_config add constraint platform_config_feature_private_room_policy_check
  check (feature_private_room_policy in ('acting_user', 'intersection'));
alter table platform_config drop constraint if exists platform_config_firm_monthly_spend_cap_usd_check;
alter table platform_config add constraint platform_config_firm_monthly_spend_cap_usd_check
  check (firm_monthly_spend_cap_usd >= 0);

alter table division add column if not exists monthly_spend_cap_usd numeric(12, 2);
alter table division drop constraint if exists division_monthly_spend_cap_usd_check;
alter table division add constraint division_monthly_spend_cap_usd_check check (monthly_spend_cap_usd >= 0);

-- What the firm has set becomes the next version of the platform settings: the latest one, with these three values.
-- A firm that never changed any of them needs no new version, the columns' defaults already say the same.
do $$
declare
  keep   int            := (select keep_days from room_keeping limit 1);
  policy text           := coalesce((select private_room_policy from feature_flag_settings limit 1), 'acting_user');
  cap    numeric(12, 2) := (select monthly_usd from spend_cap where scope_id = '*');
  cols   text;
begin
  if keep is null and policy = 'acting_user' and cap is null then
    return;
  end if;
  if not exists (select 1 from platform_config) then
    insert into platform_config (changed_by, reason) values ('system', 'initial defaults');
  end if;
  select string_agg(quote_ident(column_name), ', ' order by ordinal_position) into cols
  from information_schema.columns
  where table_schema = current_schema() and table_name = 'platform_config'
    and column_name not in ('version', 'created_at', 'changed_by', 'reason',
                            'room_keep_days', 'feature_private_room_policy', 'firm_monthly_spend_cap_usd');
  execute format(
    'insert into platform_config (%1$s, room_keep_days, feature_private_room_policy, firm_monthly_spend_cap_usd,
                                  changed_by, reason)
     select %1$s, $1, $2, $3, ''system'', $4 from platform_config order by version desc limit 1',
    cols
  ) using keep, policy, cap,
          'Moved in: how long closed rooms are kept, the private-room policy and the firm''s spending cap';
end $$;

update division d set monthly_spend_cap_usd = c.monthly_usd
from spend_cap c
where c.scope_id = d.division_id;

drop table room_keeping;
drop table feature_flag_settings;
drop table spend_cap;
