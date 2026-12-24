-- Integration seam additions (0026):
-- 1. `thread_read`: per-person, per-thread read position so thread unread marks live in Postgres alongside `space_read`.
-- 2. Backfill `division.enabled_tools` idempotently so divisions with explicit tool lists get the suite's new tools
--    (`scenarios.*`, `grids.*`, `monitors.*`, and `store1.query` where `store1.*` wasn't already granted).

create table if not exists thread_read (
  principal_id   text not null references principal (principal_id) on delete cascade,
  space_id       text not null references space (space_id) on delete cascade,
  thread_root_id text not null references message (message_id) on delete cascade,
  last_read_at   timestamptz not null default now(),
  primary key (principal_id, space_id, thread_root_id)
);
create index if not exists thread_read_space_idx on thread_read (principal_id, space_id);

-- Existing threads count as read for current members on upgrade, matching `space_read` in 0023.
insert into thread_read (principal_id, space_id, thread_root_id, last_read_at)
select distinct sm.principal_id, m.space_id, m.thread_root_id, now()
from message m
join space_member sm on sm.space_id = m.space_id
where m.thread_root_id is not null
on conflict do nothing;

-- Divisions that list their tools explicitly get the suite's new tools idempotently.
update division
set enabled_tools = array_append(enabled_tools, 'scenarios.*'),
    updated_at = now()
where cardinality(enabled_tools) > 0
  and not ('scenarios.*' = any(enabled_tools));

update division
set enabled_tools = array_append(enabled_tools, 'grids.*'),
    updated_at = now()
where cardinality(enabled_tools) > 0
  and 'room_files.*' = any(enabled_tools)
  and not ('grids.*' = any(enabled_tools));

update division
set enabled_tools = array_append(enabled_tools, 'monitors.*'),
    updated_at = now()
where cardinality(enabled_tools) > 0
  and not ('monitors.*' = any(enabled_tools));

update division
set enabled_tools = array_append(enabled_tools, 'store1.query'),
    updated_at = now()
where cardinality(enabled_tools) > 0
  and ('store1.search' = any(enabled_tools) or 'store1.get' = any(enabled_tools))
  and not ('store1.*' = any(enabled_tools))
  and not ('store1.query' = any(enabled_tools));

do $$ begin
  if exists (select 1 from pg_roles where rolname = 'conclave_core') then
    grant select, insert, update, delete on thread_read to conclave_core;
  end if;
end $$;

-- Per-consumer event retry and dead-letter state so one bad event never stalls a consumer or vanishes without a trace.
create table if not exists domain_event_failure (
  consumer     text not null,
  event_id     bigint not null references domain_event (event_id) on delete cascade,
  attempts     int not null default 1,
  status       text not null default 'retry' check (status in ('retry', 'failed')),
  next_try_at  timestamptz not null default now(),
  last_error   text not null default '',
  created_at   timestamptz not null default now(),
  updated_at   timestamptz not null default now(),
  primary key (consumer, event_id)
);
create index if not exists domain_event_failure_retry_idx
  on domain_event_failure (consumer, next_try_at) where status = 'retry';

do $$ begin
  if exists (select 1 from pg_roles where rolname = 'conclave_core') then
    grant select, insert, update, delete on domain_event_failure to conclave_core;
  end if;
end $$;

-- ------------------------------------------------------------------ thread visibility inheritance (Findings 4 & 10)
-- Keep domain_event and search_entry triggers consistent with effective_thread_visibility, and repair existing
-- legacy rows (from origin/main or earlier builds) idempotently so anything produced inside a thread is at most
-- as visible as the thread's root message.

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
    insert into domain_event (kind, space_id, epoch, actor, ref_id, label_ids, payload)
    values (k, new.space_id, eff_epoch, new.uploaded_by, new.artifact_id, eff_labels,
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
    insert into domain_event (kind, space_id, epoch, actor, ref_id, label_ids, payload)
    values ('message.posted', new.space_id, eff_epoch, new.author, new.message_id, eff_labels,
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
      insert into domain_event (kind, space_id, epoch, actor, ref_id, label_ids, payload)
      values (k, t_rec.space_id, eff_epoch, t_rec.requested_by, new.approval_id, eff_labels,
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
      insert into domain_event (kind, space_id, epoch, actor, ref_id, label_ids, payload)
      values ('task.finished', new.space_id, eff_epoch, new.requested_by, new.task_id, eff_labels,
              jsonb_build_object('status', new.status, 'purpose', new.purpose, 'purpose_ref', new.purpose_ref, 'thread_root_id', new.thread_root_id));
    end if;
  elsif tg_table_name = 'artifact_comment' then
    insert into domain_event (kind, space_id, epoch, actor, ref_id, label_ids, payload)
    values ('comment.created', new.space_id, new.epoch, new.author, new.comment_id, new.label_ids,
            jsonb_build_object('artifact_id', new.artifact_id, 'series_id', new.series_id));
  end if;
  return new;
end;
$$;

create or replace function conclave_index_message() returns trigger
language plpgsql as $$
declare
  words text;
  eff_epoch int := new.epoch;
  eff_labels int[] := coalesce(new.label_ids, '{}');
  root_epoch int;
  root_labels int[];
  sp_kind text;
begin
  if tg_op = 'DELETE' then
    delete from search_entry where kind in ('message', 'answer') and ref_id = old.message_id;
    return old;
  end if;
  words := conclave_message_text(new.kind, new.body);
  if btrim(words) = '' then
    if tg_op = 'UPDATE' then
      delete from search_entry where kind in ('message', 'answer') and ref_id = new.message_id;
    end if;
    return new;
  end if;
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
    else
      eff_epoch := 0;
    end if;
  end if;
  insert into search_entry (kind, ref_id, space_id, epoch, label_ids, author, created_at, tsv)
  values (case when new.kind = 'agent' then 'answer' else 'message' end, new.message_id, new.space_id, eff_epoch,
          eff_labels, case when new.kind = 'agent' then 'agent' else new.author end, new.created_at,
          conclave_search_vector(words))
  on conflict (kind, ref_id) do update
    set epoch = excluded.epoch, label_ids = excluded.label_ids, tsv = excluded.tsv;
  return new;
end;
$$;

drop trigger if exists trg_search_message on message;
create trigger trg_search_message after insert or update of body, label_ids, epoch, thread_root_id or delete on message
  for each row execute function conclave_index_message();

-- 1. Move existing threaded approval cards into their thread (and clamp epoch/labels to thread root).
update message m
set thread_root_id = t.thread_root_id,
    epoch = case when s.kind = 'private' then least(m.epoch, r.epoch) else m.epoch end,
    label_ids = coalesce(
      array(select distinct x from unnest(coalesce(m.label_ids, '{}') || coalesce(r.label_ids, '{}')) as x order by 1),
      '{}'::int[]
    )
from task t
join space s on s.space_id = t.space_id
join message r on r.message_id = t.thread_root_id and r.space_id = t.space_id and r.thread_root_id is null
where m.kind = 'approval'
  and m.task_id = t.task_id
  and m.space_id = t.space_id
  and t.thread_root_id is not null
  and (
    m.thread_root_id is distinct from t.thread_root_id
    or (s.kind = 'private' and m.epoch > r.epoch)
    or not (coalesce(r.label_ids, '{}') <@ coalesce(m.label_ids, '{}'))
  );

-- 2. Clamp existing threaded messages (replies & delivered answers) to their thread root's epoch and labels.
update message m
set epoch = case when s.kind = 'private' then least(m.epoch, r.epoch) else m.epoch end,
    label_ids = coalesce(
      array(select distinct x from unnest(coalesce(m.label_ids, '{}') || coalesce(r.label_ids, '{}')) as x order by 1),
      '{}'::int[]
    )
from space s, message r
where s.space_id = m.space_id
  and r.message_id = m.thread_root_id
  and r.space_id = m.space_id
  and r.thread_root_id is null
  and (
    (s.kind = 'private' and m.epoch > r.epoch)
    or not (coalesce(r.label_ids, '{}') <@ coalesce(m.label_ids, '{}'))
  );

-- 3. Clamp existing pinned memories created from threaded messages or threaded tasks.
update memory mem
set epoch = case when s.kind = 'private' then least(mem.epoch, r.epoch) else mem.epoch end,
    label_ids = coalesce(
      array(select distinct x from unnest(coalesce(mem.label_ids, '{}') || coalesce(r.label_ids, '{}')) as x order by 1),
      '{}'::int[]
    )
from space s, message r
where s.space_id = mem.space_id
  and r.space_id = mem.space_id
  and r.thread_root_id is null
  and r.message_id = coalesce(
    (select src.thread_root_id from message src where src.message_id = mem.source_message_id and src.space_id = mem.space_id),
    (select tk.thread_root_id from task tk where tk.task_id = mem.task_id and tk.space_id = mem.space_id)
  )
  and (
    (s.kind = 'private' and mem.epoch > r.epoch)
    or not (coalesce(r.label_ids, '{}') <@ coalesce(mem.label_ids, '{}'))
  );

-- 4. Clamp existing artifacts (including calculators and sandbox exports) created by threaded tasks.
update artifact a
set epoch = case when s.kind = 'private' then least(a.epoch, r.epoch) else a.epoch end,
    label_ids = coalesce(
      array(select distinct x from unnest(coalesce(a.label_ids, '{}') || coalesce(r.label_ids, '{}')) as x order by 1),
      '{}'::int[]
    )
from task t
join space s on s.space_id = t.space_id
join message r on r.message_id = t.thread_root_id and r.space_id = t.space_id and r.thread_root_id is null
where a.task_id = t.task_id
  and a.space_id = t.space_id
  and t.thread_root_id is not null
  and (
    (s.kind = 'private' and a.epoch > r.epoch)
    or not (coalesce(r.label_ids, '{}') <@ coalesce(a.label_ids, '{}'))
  );

update space_file_chunk c
set epoch = a.epoch
from artifact a
where c.artifact_id = a.artifact_id
  and c.epoch is distinct from a.epoch;

-- 5. Sync search_entry rows for threaded messages so past_authors and search filters never leak hidden threads.
update search_entry se
set epoch = case when s.kind = 'private' then least(se.epoch, m.epoch, r.epoch) else se.epoch end,
    label_ids = coalesce(
      array(select distinct x from unnest(coalesce(se.label_ids, '{}') || coalesce(m.label_ids, '{}') || coalesce(r.label_ids, '{}')) as x order by 1),
      '{}'::int[]
    )
from message m
join space s on s.space_id = m.space_id
join message r on r.message_id = m.thread_root_id and r.space_id = m.space_id and r.thread_root_id is null
where se.kind in ('message', 'answer')
  and se.ref_id = m.message_id
  and m.thread_root_id is not null
  and (
    (s.kind = 'private' and se.epoch > least(m.epoch, r.epoch))
    or not (coalesce(m.label_ids, '{}') <@ coalesce(se.label_ids, '{}'))
    or not (coalesce(r.label_ids, '{}') <@ coalesce(se.label_ids, '{}'))
  );

-- 6. Clamp monitors, monitor drafts, mentions, desk approvals, citation reports, and content checks tied to threads.
update monitor mon
set epoch = case when s.kind = 'private' then least(mon.epoch, r.epoch) else mon.epoch end,
    label_ids = coalesce(
      array(select distinct x from unnest(coalesce(mon.label_ids, '{}') || coalesce(r.label_ids, '{}')) as x order by 1),
      '{}'::int[]
    )
from space s, message r
where s.space_id = mon.space_id
  and r.space_id = mon.space_id
  and r.thread_root_id is null
  and r.message_id = coalesce(
    (select src.thread_root_id from message src where src.message_id = mon.source_message_id and src.space_id = mon.space_id),
    (select tk.thread_root_id from task tk where tk.task_id = mon.source_task_id and tk.space_id = mon.space_id)
  )
  and (
    (s.kind = 'private' and mon.epoch > r.epoch)
    or not (coalesce(r.label_ids, '{}') <@ coalesce(mon.label_ids, '{}'))
  );

update monitor_draft md
set epoch = case when s.kind = 'private' then least(md.epoch, r.epoch) else md.epoch end,
    label_ids = coalesce(
      array(select distinct x from unnest(coalesce(md.label_ids, '{}') || coalesce(r.label_ids, '{}')) as x order by 1),
      '{}'::int[]
    )
from space s, message src, message r
where s.space_id = md.space_id
  and src.message_id = md.message_id
  and src.space_id = md.space_id
  and r.message_id = src.thread_root_id
  and r.space_id = md.space_id
  and r.thread_root_id is null
  and (
    (s.kind = 'private' and md.epoch > r.epoch)
    or not (coalesce(r.label_ids, '{}') <@ coalesce(md.label_ids, '{}'))
  );

update message_mention mm
set epoch = case when s.kind = 'private' then least(mm.epoch, m.epoch, r.epoch) else mm.epoch end,
    label_ids = coalesce(
      array(select distinct x from unnest(coalesce(mm.label_ids, '{}') || coalesce(m.label_ids, '{}') || coalesce(r.label_ids, '{}')) as x order by 1),
      '{}'::int[]
    )
from message m
join space s on s.space_id = m.space_id
join message r on r.message_id = m.thread_root_id and r.space_id = m.space_id and r.thread_root_id is null
where mm.message_id = m.message_id
  and m.thread_root_id is not null
  and (
    (s.kind = 'private' and mm.epoch > least(m.epoch, r.epoch))
    or not (coalesce(r.label_ids, '{}') <@ coalesce(mm.label_ids, '{}'))
  );

update desk_approval da
set epoch = case when s.kind = 'private' then least(da.epoch, m.epoch, r.epoch) else da.epoch end,
    label_ids = coalesce(
      array(select distinct x from unnest(coalesce(da.label_ids, '{}') || coalesce(m.label_ids, '{}') || coalesce(r.label_ids, '{}')) as x order by 1),
      '{}'::int[]
    )
from message m
join space s on s.space_id = m.space_id
join message r on r.message_id = m.thread_root_id and r.space_id = m.space_id and r.thread_root_id is null
where da.subject_kind = 'message'
  and da.subject_id = m.message_id
  and m.thread_root_id is not null
  and (
    (s.kind = 'private' and da.epoch > least(m.epoch, r.epoch))
    or not (coalesce(r.label_ids, '{}') <@ coalesce(da.label_ids, '{}'))
  );

update citation_report cr
set epoch = case when s.kind = 'private' then least(cr.epoch, m.epoch, r.epoch) else cr.epoch end,
    label_ids = coalesce(
      array(select distinct x from unnest(coalesce(cr.label_ids, '{}') || coalesce(m.label_ids, '{}') || coalesce(r.label_ids, '{}')) as x order by 1),
      '{}'::int[]
    )
from message m
join space s on s.space_id = m.space_id
join message r on r.message_id = m.thread_root_id and r.space_id = m.space_id and r.thread_root_id is null
where cr.message_id = m.message_id
  and m.thread_root_id is not null
  and (
    (s.kind = 'private' and cr.epoch > least(m.epoch, r.epoch))
    or not (coalesce(r.label_ids, '{}') <@ coalesce(cr.label_ids, '{}'))
  );

update content_check cc
set epoch = case when s.kind = 'private' then least(cc.epoch, r.epoch) else cc.epoch end,
    label_ids = coalesce(
      array(select distinct x from unnest(coalesce(cc.label_ids, '{}') || coalesce(r.label_ids, '{}')) as x order by 1),
      '{}'::int[]
    )
from space s, message r
where s.space_id = cc.space_id
  and r.space_id = cc.space_id
  and r.thread_root_id is null
  and r.message_id = coalesce(
    case when cc.subject_kind = 'message' then (select m.thread_root_id from message m where m.message_id = cc.subject_id and m.space_id = cc.space_id) end,
    (select tk.thread_root_id from task tk where tk.task_id = cc.root_task_id and tk.space_id = cc.space_id)
  )
  and (
    (s.kind = 'private' and cc.epoch > r.epoch)
    or not (coalesce(r.label_ids, '{}') <@ coalesce(cc.label_ids, '{}'))
  );

update notification n
set epoch = case when s.kind = 'private' and n.epoch is not null then least(n.epoch, r.epoch) else n.epoch end,
    label_ids = coalesce(
      array(select distinct x from unnest(coalesce(n.label_ids, '{}') || coalesce(r.label_ids, '{}')) as x order by 1),
      '{}'::int[]
    )
from space s, message r
where n.space_id is not null
  and s.space_id = n.space_id
  and r.space_id = n.space_id
  and r.thread_root_id is null
  and r.message_id = coalesce(
    nullif(n.source->>'thread_root_id', ''),
    (select m.thread_root_id from message m where m.message_id = n.source->>'message_id' and m.space_id = n.space_id),
    (select tk.thread_root_id from task tk where tk.task_id = n.source->>'task_id' and tk.space_id = n.space_id),
    (select tk.thread_root_id from approval ap join task tk using (task_id) where ap.approval_id = n.source->>'approval_id' and tk.space_id = n.space_id)
  )
  and (
    (s.kind = 'private' and n.epoch is not null and n.epoch > r.epoch)
    or not (coalesce(r.label_ids, '{}') <@ coalesce(n.label_ids, '{}'))
  );
