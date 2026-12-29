-- 0061_domain_event_bus.sql: one stream of events in place of two.
--
-- `bus_event` held what workflows react to: what arrives from outside (webhooks, what a running agent emits), that a
-- workflow finished, and a copy of each event of the room that a job read out of `domain_event` every two seconds.
-- Now all of it is a row of `domain_event`, and the workflow dispatcher is one more reader of that stream.
--
--   what happened                      source_id      kind                 bus_event_type
--   a file, a message, an approval ... 'internal'     the kind, as before  ''
--   a workflow finished                'internal'     'workflow.completed' ''
--   a webhook, or an agent's event     its source     'bus.external'       the type its sender gave it
--
-- * The check below keeps the two apart: nothing from outside can carry a kind that the notifications, the checks,
--   the monitors or the runs read, whatever type its sender gives it. Those readers ask for `source_id = 'internal'`
--   as well (session_svc.events.drain).
-- * `trust_level` says 'external_untrusted' unless the writer says otherwise. The triggers and `events.emit` say so.
-- * `bus_event_id` is what a workflow run names its events by. What comes from outside and a finished workflow get
--   one when written; an event of the room gets one when a workflow's trigger matches it. Events without one are
--   removed after 30 days as before; the others stay, as rows of `bus_event` did.
-- * Nothing is replayed: rows that are carried over get transaction id 0, which lies behind every reader.
--
-- Not a rolling change: a direct expand+contract step of the dev baseline. Stop services of the previous version first.
set local lock_timeout = '10s';

alter table domain_event
  add column if not exists bus_event_id    text,
  add column if not exists source_id       text not null default 'internal',
  add column if not exists bus_event_type  text not null default '',
  add column if not exists subject_ref     text not null default '',
  add column if not exists principal_id    text references principal (principal_id) on delete set null,
  add column if not exists trust_level     text not null default 'external_untrusted'
    check (trust_level in ('internal_verified', 'external_untrusted')),
  add column if not exists idempotency_key text not null default '',
  add column if not exists causation_id    text not null default '',
  add column if not exists chain_depth     int not null default 0 check (chain_depth between 0 and 10),
  add column if not exists occurred_at     timestamptz not null default now();

do $$ begin
  if not exists (select 1 from pg_constraint where conname = 'domain_event_bus_namespace_ck') then
    alter table domain_event add constraint domain_event_bus_namespace_ck check (
      (source_id = 'internal' and kind <> 'bus.external' and bus_event_type = '')
      or (source_id <> 'internal' and kind = 'bus.external' and bus_event_type <> '')
    );
  end if;
end $$;

-- Everything written so far came from the triggers and from the code.
update domain_event set trust_level = 'internal_verified', occurred_at = created_at;

create unique index if not exists domain_event_bus_id_uq on domain_event (bus_event_id) where bus_event_id is not null;
create unique index if not exists domain_event_idemp_uq
  on domain_event (source_id, coalesce(space_id, ''), idempotency_key) where idempotency_key <> '';
-- Removing a person clears `principal_id`; without this that would read the whole stream.
create index if not exists domain_event_principal_idx on domain_event (principal_id) where principal_id is not null;

-- ------------------------------------------------------------------ the triggers say whom they are from
-- As in 0026, with `trust_level` given in each insert.
create or replace function conclave_emit_domain_event() returns trigger
language plpgsql as $$
declare
  k text;
  eff_epoch int;
  eff_labels int[];
  root_id text;
  root_epoch int;
  root_labels int[];
  sp_kind text;
  t_rec record;
begin
  if tg_table_name = 'artifact' then
    if new.uploaded_by is not null and new.task_id is null then
      k := 'file.uploaded';
    elsif new.version > 1 then
      k := 'artifact.revised';
    else
      k := 'artifact.created';
    end if;
    eff_epoch := new.epoch;
    eff_labels := coalesce(new.label_ids, '{}');
    if new.task_id is not null then
      select t.thread_root_id into root_id from task t where t.task_id = new.task_id;
      if root_id is not null then
        select m.epoch, m.label_ids, s.kind into root_epoch, root_labels, sp_kind
        from message m join space s using (space_id)
        where m.message_id = root_id and m.space_id = new.space_id and m.thread_root_id is null;
        if found then
          if sp_kind = 'private' then
            eff_epoch := least(eff_epoch, root_epoch);
          end if;
          if coalesce(cardinality(root_labels), 0) > 0 then
            eff_labels := coalesce(
              array(select distinct x from unnest(eff_labels || root_labels) as x order by 1),
              '{}'::int[]
            );
          end if;
        end if;
      end if;
    end if;
    insert into domain_event (kind, space_id, epoch, actor, ref_id, label_ids, trust_level, payload)
    values (k, new.space_id, eff_epoch, new.uploaded_by, new.artifact_id, eff_labels, 'internal_verified',
            jsonb_build_object('series_id', new.series_id, 'version', new.version, 'task_id', new.task_id, 'kind', new.kind));
  elsif tg_table_name = 'message' then
    eff_epoch := new.epoch;
    eff_labels := coalesce(new.label_ids, '{}');
    if new.thread_root_id is not null then
      select m.epoch, m.label_ids, s.kind into root_epoch, root_labels, sp_kind
      from message m join space s using (space_id)
      where m.message_id = new.thread_root_id and m.space_id = new.space_id and m.thread_root_id is null;
      if found then
        if sp_kind = 'private' then
          eff_epoch := least(eff_epoch, root_epoch);
        end if;
        if coalesce(cardinality(root_labels), 0) > 0 then
          eff_labels := coalesce(
            array(select distinct x from unnest(eff_labels || root_labels) as x order by 1),
            '{}'::int[]
          );
        end if;
      elsif exists (select 1 from space where space_id = new.space_id and kind = 'private') then
        eff_epoch := 0;
      end if;
    end if;
    insert into domain_event (kind, space_id, epoch, actor, ref_id, label_ids, trust_level, payload)
    values ('message.posted', new.space_id, eff_epoch, new.author, new.message_id, eff_labels, 'internal_verified',
            jsonb_build_object('kind', new.kind, 'task_id', new.task_id, 'thread_root_id', new.thread_root_id));
  elsif tg_table_name = 'approval' then
    if tg_op = 'INSERT' then
      k := 'approval.requested';
    elsif new.status is distinct from old.status then
      k := 'approval.decided';
    elsif new.current_stage is distinct from old.current_stage then
      k := 'approval.advanced';
    else
      return new;
    end if;
    select t.space_id, t.epoch, t.requested_by, t.thread_root_id, s.kind as space_kind
      into t_rec
    from task t join space s using (space_id) where t.task_id = new.task_id;
    if found then
      eff_epoch := t_rec.epoch;
      eff_labels := '{}'::int[];
      if t_rec.thread_root_id is not null then
        select m.epoch, m.label_ids into root_epoch, root_labels
        from message m
        where m.message_id = t_rec.thread_root_id and m.space_id = t_rec.space_id and m.thread_root_id is null;
        if found then
          if t_rec.space_kind = 'private' then
            eff_epoch := least(eff_epoch, root_epoch);
          end if;
          eff_labels := coalesce(root_labels, '{}'::int[]);
        elsif t_rec.space_kind = 'private' then
          eff_epoch := 0;
        end if;
      end if;
      insert into domain_event (kind, space_id, epoch, actor, ref_id, label_ids, trust_level, payload)
      values (k, t_rec.space_id, eff_epoch, t_rec.requested_by, new.approval_id, eff_labels, 'internal_verified',
              jsonb_build_object('task_id', new.task_id, 'tool', new.tool, 'status', new.status, 'thread_root_id', t_rec.thread_root_id));
    end if;
  elsif tg_table_name = 'task' then
    if new.parent_task_id is null and new.status <> 'running' and old.status = 'running' then
      eff_epoch := new.epoch;
      eff_labels := '{}'::int[];
      if new.thread_root_id is not null then
        select m.epoch, m.label_ids, s.kind into root_epoch, root_labels, sp_kind
        from message m join space s using (space_id)
        where m.message_id = new.thread_root_id and m.space_id = new.space_id and m.thread_root_id is null;
        if found then
          if sp_kind = 'private' then
            eff_epoch := least(eff_epoch, root_epoch);
          end if;
          eff_labels := coalesce(root_labels, '{}'::int[]);
        elsif exists (select 1 from space where space_id = new.space_id and kind = 'private') then
          eff_epoch := 0;
        end if;
      end if;
      insert into domain_event (kind, space_id, epoch, actor, ref_id, label_ids, trust_level, payload)
      values ('task.finished', new.space_id, eff_epoch, new.requested_by, new.task_id, eff_labels, 'internal_verified',
              jsonb_build_object('status', new.status, 'purpose', new.purpose, 'purpose_ref', new.purpose_ref, 'thread_root_id', new.thread_root_id));
    end if;
  elsif tg_table_name = 'artifact_comment' then
    insert into domain_event (kind, space_id, epoch, actor, ref_id, label_ids, trust_level, payload)
    values ('comment.created', new.space_id, new.epoch, new.author, new.comment_id, new.label_ids, 'internal_verified',
            jsonb_build_object('artifact_id', new.artifact_id, 'series_id', new.series_id));
  end if;
  return new;
end;
$$;

-- ------------------------------------------------------------------ what `bus_event` held
do $$ begin
  if exists (select 1 from domain_event_cursor where last_txid = '0'::xid8) then
    raise exception 'a reader of domain_event stands at transaction 0 and would read the carried-over rows again';
  end if;
end $$;

-- The dispatcher goes on where the copying job had come to. Without one, it starts at the present.
insert into domain_event_cursor (consumer, last_txid, last_event)
select 'workflow-dispatcher', last_txid, last_event from domain_event_cursor where consumer = 'event-bus-bridge'
union all
select 'workflow-dispatcher', pg_snapshot_xmin(pg_current_snapshot()), 0
where not exists (select 1 from domain_event_cursor where consumer = 'event-bus-bridge')
on conflict (consumer) do nothing;

-- 1. A copy of an event of the room ('dom:' and the event's number): the event is still there, so it only gets the
--    copy's id. It is never written a second time.
update domain_event d
set bus_event_id = b.bus_event_id
from bus_event b
where b.source_id = 'internal' and b.idempotency_key ~ '^dom:[0-9]{1,18}$'
  and d.event_id = substring(b.idempotency_key from 5)::bigint
  and d.bus_event_id is null;

-- 2. A copy whose event was removed after its 30 days: the copy is all that is left of it, so it goes back where it
--    was, under its old number. Its payload already holds `ref_id`, `actor` and `epoch`, as the copying job wrote them.
insert into domain_event (event_id, txid, kind, space_id, epoch, actor, ref_id, label_ids, payload, created_at,
                          bus_event_id, trust_level, occurred_at)
select substring(b.idempotency_key from 5)::bigint, '0'::xid8,
       case b.event_type when 'room.file_uploaded' then 'file.uploaded'
                         when 'room.artifact_created' then 'artifact.created'
                         when 'room.message_posted' then 'message.posted'
                         else b.event_type end,
       b.space_id, b.epoch, b.payload ->> 'actor', coalesce(b.payload ->> 'ref_id', b.subject_ref), b.label_ids,
       b.payload, b.occurred_at, b.bus_event_id, b.trust_level, b.occurred_at
from bus_event b
where b.source_id = 'internal' and b.idempotency_key ~ '^dom:[0-9]{1,18}$'
  and b.event_type <> 'bus.external'
  and not exists (select 1 from domain_event d where d.bus_event_id = b.bus_event_id)
  and not exists (select 1 from domain_event d where d.event_id = substring(b.idempotency_key from 5)::bigint)
order by b.received_at, b.bus_event_id
on conflict do nothing;

-- Those numbers may lie ahead of the sequence that numbers new events. It is moved past them (only ever forwards, and
-- not at all while there are no events), so that no later event is refused for a number that is taken.
select setval(pg_get_serial_sequence('domain_event', 'event_id'), m.last_id, true)
from (select max(event_id) as last_id from domain_event) m, domain_event_event_id_seq s
where m.last_id >= s.last_value;

-- 3. Everything else was only ever in `bus_event`: webhooks, agents' events, finished workflows.
insert into domain_event (txid, kind, space_id, epoch, label_ids, payload, created_at, bus_event_id, source_id,
                          bus_event_type, subject_ref, principal_id, trust_level, idempotency_key, causation_id,
                          chain_depth, occurred_at)
select '0'::xid8,
       case when b.source_id = 'internal' then b.event_type else 'bus.external' end,
       b.space_id, b.epoch, b.label_ids, b.payload, b.received_at, b.bus_event_id, b.source_id,
       case when b.source_id = 'internal' then '' else b.event_type end,
       b.subject_ref, b.principal_id, b.trust_level, b.idempotency_key, b.causation_id, b.chain_depth, b.occurred_at
from bus_event b
where not (b.source_id = 'internal' and b.idempotency_key ~ '^dom:[0-9]{1,18}$')
order by b.received_at, b.bus_event_id
on conflict (bus_event_id) where bus_event_id is not null do nothing;

-- What no trigger had been tried on yet lies behind the dispatcher now, so it is handed to it as work to try again:
-- once, and not at all if workflows are switched off.
insert into domain_event_failure (consumer, event_id, attempts, status, next_try_at, last_error)
select 'workflow-dispatcher', d.event_id, 0, 'retry', now(), 'carried over from bus_event before any trigger was tried'
from bus_event b
join domain_event d on d.bus_event_id = b.bus_event_id
where not b.dispatched
on conflict (consumer, event_id) do nothing;

delete from domain_event_cursor where consumer = 'event-bus-bridge';
drop table if exists bus_event;

-- Giving a matched event its id is the one update the service makes here, and the only one it may make. 0002 gives
-- it `update` on every new table, so it could rewrite whom a stored event is from and how far it is trusted. That is
-- taken away for the table, which takes it from every column too, and the one column is granted afterwards.
do $$ begin
  if exists (select 1 from pg_roles where rolname = 'conclave_core') then
    revoke update on domain_event from conclave_core;
    grant update (bus_event_id) on domain_event to conclave_core;
  end if;
end $$;
