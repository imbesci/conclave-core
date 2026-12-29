-- 0056_fold_satellites.sql: six tables that held at most one row for a row of another table become columns of it.
--
--   space_verification       -> space.verification_*
--   run_stop                 -> gone; a stopped run is written straight to the audit ledger (stream `run_stop`)
--   chat_task                -> task.chat_*
--   workflow_trigger_batch   -> workflow_trigger.batch_*
--   claim_acceptance         -> content_claim.accepted_*
--   approval_delivery_report -> approval.delivery_*
--
-- Not a rolling change: a direct expand+contract step of the dev baseline. Stop services of the previous version first.
set local lock_timeout = '10s';

-- ------------------------------------------------------------------ 1. a room's verification setting
alter table space
  add column if not exists verification_mode       text not null default 'off',
  add column if not exists verification_changed_by text,
  add column if not exists verification_changed_at timestamptz;
alter table space drop constraint if exists space_verification_mode_check;
alter table space add constraint space_verification_mode_check
  check (verification_mode in ('off', 'on', 'required'));
alter table space drop constraint if exists space_verification_changed_by_fkey;
alter table space add constraint space_verification_changed_by_fkey
  foreign key (verification_changed_by) references principal (principal_id);

update space s
set verification_mode = v.mode, verification_changed_by = v.changed_by, verification_changed_at = v.changed_at
from space_verification v
where v.space_id = s.space_id;

-- A closed room keeps the setting it was closed with, as `space_verification` did through its own triggers.
drop trigger if exists trg_closed_room_update on space;
create trigger trg_closed_room_update before update on space
  for each row when (
    old.closed_by is not null and new.closed_by is not null
    and (new.archived_at is null
         or (old.name, old.admission, old.label_mode, old.division_id, old.verification_mode)
            is distinct from (new.name, new.admission, new.label_mode, new.division_id, new.verification_mode)))
  execute function conclave_refuse_closed_room();

drop table space_verification;

-- ------------------------------------------------------------------ 2. runs an admin stopped
-- Nothing ever read this table: its trigger copied each row to the audit ledger, and that is where they are. The code
-- now writes the same record there itself.
drop table run_stop;

-- ------------------------------------------------------------------ 3. the chat thread a run was asked from
alter table task
  add column if not exists chat_provider        text,
  add column if not exists chat_conversation_id text,
  add column if not exists chat_thread_ref      text,
  add column if not exists chat_binding_id      text;
alter table task drop constraint if exists task_chat_check;
alter table task add constraint task_chat_check check (
  (chat_provider is null and chat_conversation_id is null and chat_thread_ref is null and chat_binding_id is null)
  or (chat_provider in ('slack', 'teams') and chat_conversation_id is not null and chat_thread_ref is not null)
);
alter table task drop constraint if exists task_chat_binding_id_fkey;
alter table task add constraint task_chat_binding_id_fkey
  foreign key (chat_binding_id) references channel_binding (binding_id);

update task t
set chat_provider = c.provider, chat_conversation_id = c.conversation_id, chat_thread_ref = c.thread_ref,
    chat_binding_id = c.binding_id
from chat_task c
where c.task_id = t.task_id;

create index if not exists task_chat_binding_idx on task (chat_binding_id) where chat_binding_id is not null;
drop table chat_task;

-- ------------------------------------------------------------------ 4. events waiting to start a workflow together
-- A trigger has a batch waiting while `batch_due_at` is set.
alter table workflow_trigger
  add column if not exists batch_event_ids       text[] not null default '{}',
  add column if not exists batch_max_chain_depth int not null default 0,
  add column if not exists batch_untrusted       boolean not null default false,
  add column if not exists batch_attempts        int not null default 0,
  add column if not exists batch_due_at          timestamptz,
  add column if not exists batch_updated_at      timestamptz;

update workflow_trigger t
set batch_event_ids = b.event_ids, batch_max_chain_depth = b.max_chain_depth, batch_untrusted = b.untrusted,
    batch_attempts = b.attempts, batch_due_at = b.due_at, batch_updated_at = b.updated_at
from workflow_trigger_batch b
where b.trigger_id = t.trigger_id;

drop table workflow_trigger_batch;  -- and its index, whose name the new one takes
create index if not exists workflow_trigger_batch_due_idx on workflow_trigger (batch_due_at) where batch_due_at is not null;

-- ------------------------------------------------------------------ 5. a failing claim an approver let through
alter table content_claim
  add column if not exists accepted_by     text,
  add column if not exists accepted_reason text not null default '',
  add column if not exists accepted_at     timestamptz;
alter table content_claim drop constraint if exists content_claim_accepted_by_fkey;
alter table content_claim add constraint content_claim_accepted_by_fkey
  foreign key (accepted_by) references principal (principal_id);
alter table content_claim drop constraint if exists content_claim_accepted_check;
alter table content_claim add constraint content_claim_accepted_check check (
  (accepted_at is null and accepted_by is null and accepted_reason = '')
  or (accepted_at is not null and accepted_by is not null)
);

update content_claim c
set accepted_by = a.accepted_by, accepted_reason = a.reason, accepted_at = a.created_at
from claim_acceptance a
where a.check_id = c.check_id and a.n = c.n;

-- `claim_acceptance` could only be added to. Here the same holds for these three columns: written once, then fixed.
create or replace function conclave_keep_claim_acceptance() returns trigger language plpgsql as $$
begin
  if old.accepted_at is not null
     and (new.accepted_by, new.accepted_reason, new.accepted_at)
         is distinct from (old.accepted_by, old.accepted_reason, old.accepted_at) then
    raise exception 'claim % of check % was accepted and that cannot be changed', old.n, old.check_id
      using errcode = 'restrict_violation';
  end if;
  return new;
end;
$$;
drop trigger if exists trg_keep_claim_acceptance on content_claim;
create trigger trg_keep_claim_acceptance before update on content_claim
  for each row execute function conclave_keep_claim_acceptance();

drop table claim_acceptance;

-- ------------------------------------------------------------------ 6. an approved email that did not go out
-- An approval sends one email (one outbox row in conclave-data), so there is one report at most.
alter table approval
  add column if not exists delivery_outbox_id   text,
  add column if not exists delivery_status      text,
  add column if not exists delivery_reason      text not null default '',
  add column if not exists delivery_reported_at timestamptz;
alter table approval drop constraint if exists approval_delivery_status_check;
alter table approval add constraint approval_delivery_status_check
  check (delivery_status is null or delivery_status in ('failed', 'blocked', 'unconfirmed'));

update approval a
set delivery_outbox_id = r.outbox_id, delivery_status = r.status, delivery_reason = r.reason,
    delivery_reported_at = r.created_at
from (
  select distinct on (approval_id) approval_id, outbox_id, status, reason, created_at
  from approval_delivery_report
  order by approval_id, created_at, outbox_id
) r
where r.approval_id = a.approval_id;

create unique index if not exists approval_delivery_outbox_uq
  on approval (delivery_outbox_id) where delivery_outbox_id is not null;
drop table approval_delivery_report;
