-- 0078_widget_shares.sql: people can share a widget from their Home.
--
-- * 'layout' is only how it looks: the block, its size and shape. It names no data, so it goes out at once.
-- * 'connected' is the whole widget with the question it asks. A second person checks it first. It still carries no
--   figures: whoever adds it reads the data with their own access.
-- * `content` is a copy from the moment of sharing, so a later edit never reaches anybody unchecked.

update access_role
set permissions = array_append(permissions, 'widgets.approve'), updated_at = now()
where role_id in ('super_admin', 'platform_admin', 'division_admin', 'compliance_admin')
  and not ('widgets.approve' = any(permissions));

create table if not exists widget_share (
  share_id        text primary key,
  widget_id       text not null references widget (widget_id) on delete cascade,
  kind            text not null check (kind in ('layout', 'connected')),
  title           text not null,
  content         jsonb not null,
  content_sha256  text not null,
  label_ids       int[] not null default '{}',
  targets         text[] not null check (cardinality(targets) between 1 and 20),  -- user:<id>, group:<id>, division:<id>, firm
  reason          text not null default '',
  requested_by    text not null references principal (principal_id) on delete cascade,
  stages          jsonb not null default '[]',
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
  check (kind = 'layout' or status <> 'approved' or (decided_by is not null and decided_by <> requested_by))
);
create index if not exists widget_share_widget_idx on widget_share (widget_id, created_at desc);
create unique index if not exists widget_share_pending_idx on widget_share (widget_id) where status = 'pending';
create index if not exists widget_share_targets_idx on widget_share using gin (targets) where status = 'approved';

drop trigger if exists trg_audit_widget_share on widget_share;
create trigger trg_audit_widget_share after insert or update or delete on widget_share
  for each row execute function conclave_record_audit_event('widget_share', 'share_id');

do $$ begin
  if exists (select 1 from pg_roles where rolname = 'conclave_core') then
    grant select, insert, update, delete on widget_share to conclave_core;
  end if;
end $$;
