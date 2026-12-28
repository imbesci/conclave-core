-- An open page used to ask again and again whether anything had changed: whether its viewer still has access (every 2
-- seconds) and what the list of rooms looks like (every 5). Now the database says when something did.

-- Rather fail and be run again than hold up everybody's writes behind a transaction that has long been open.
set local lock_timeout = '10s';

-- ------------------------------------------------------------------ who may see what
-- One row for each change to what a person may see, written by triggers so that no code path can forget it. Each
-- session-svc copy reads what is new once a second (session_svc.access_watch) for all the live streams it serves.
create table if not exists access_change (
  txid         xid8 not null default pg_current_xact_id(),
  principal_id text not null,
  created_at   timestamptz not null default now()
);
create index if not exists access_change_txid_idx on access_change (txid);

-- A trigger names the columns of the people a row is about.
create or replace function conclave_note_access_change() returns trigger
language plpgsql as $$
begin
  if tg_op <> 'INSERT' then
    insert into access_change (principal_id) values (old.principal_id);
  end if;
  if tg_op = 'INSERT' or (tg_op = 'UPDATE' and new.principal_id is distinct from old.principal_id) then
    insert into access_change (principal_id) values (new.principal_id);
  end if;
  return null;
end $$;

-- What room_scope and the list of a person's rooms go by.
drop trigger if exists trg_access_space_member on space_member;
create trigger trg_access_space_member after insert or update or delete on space_member
  for each row execute function conclave_note_access_change();
drop trigger if exists trg_access_principal_group on principal_group;
create trigger trg_access_principal_group after insert or update or delete on principal_group
  for each row execute function conclave_note_access_change();
drop trigger if exists trg_access_wall_crossing on wall_crossing;
create trigger trg_access_wall_crossing after insert or update or delete on wall_crossing
  for each row execute function conclave_note_access_change();
drop trigger if exists trg_access_principal on principal;
create trigger trg_access_principal after update on principal
  for each row when (old.active is distinct from new.active or old.entry_denied is distinct from new.entry_denied
                     or old.barrier is distinct from new.barrier)
  execute function conclave_note_access_change();
drop trigger if exists trg_access_principal_gone on principal;
create trigger trg_access_principal_gone after delete on principal
  for each row execute function conclave_note_access_change();

-- A room that changes kind changes what all its members may see of it.
create or replace function conclave_note_room_kind_change() returns trigger
language plpgsql as $$
begin
  insert into access_change (principal_id) select principal_id from space_member where space_id = new.space_id;
  return null;
end $$;
drop trigger if exists trg_access_space_kind on space;
create trigger trg_access_space_kind after update of kind on space
  for each row when (old.kind is distinct from new.kind) execute function conclave_note_room_kind_change();

-- ------------------------------------------------------------------ the list of rooms
-- Whether a room is working or waits for somebody, its name, and whether it is closed: told on the channel that the live
-- streams listen to. Like all events there it says only that something changed, and to whom that may be known.
create or replace function conclave_tell_rooms() returns trigger
language plpgsql as $$
declare
  t      record;
  ev     jsonb;
  kind   text := 'run';
begin
  if tg_table_name = 'space' and tg_argv[0] = 'joinable' then
    -- Who may join isn't worked out here: everybody's list is loaded again. That says nothing about the room.
    ev := jsonb_build_object('type', 'space_event', 'kind', 'joinable', 'space_id', 'global:features');
  elsif tg_table_name = 'space' then
    ev := jsonb_build_object('type', 'space_event', 'kind', 'room', 'space_id', new.space_id, 'epoch', new.current_epoch);
  else
    if tg_table_name = 'approval' then
      kind := 'approval';  -- also when it ran out or its run was stopped, which no code tells the open pages
      select space_id, epoch, thread_root_id into t from task where task_id = new.task_id;
    else
      t := new;
    end if;
    if t.space_id is null then
      return null;
    end if;
    ev := jsonb_build_object('type', 'space_event', 'kind', kind, 'space_id', t.space_id, 'epoch', t.epoch);
    if t.thread_root_id is not null then
      select ev || jsonb_build_object('_vis_epoch', least(m.epoch, t.epoch), '_vis_labels', to_jsonb(m.label_ids))
        into ev from message m where m.message_id = t.thread_root_id;
    end if;
  end if;
  if ev is not null and octet_length(ev::text) < 7000 then
    perform pg_notify('conclave_live', ev::text);
  end if;
  return null;
end $$;

drop trigger if exists trg_rooms_task_started on task;
create trigger trg_rooms_task_started after insert on task
  for each row when (new.parent_task_id is null and new.purpose = 'chat') execute function conclave_tell_rooms();
drop trigger if exists trg_rooms_task_ended on task;
create trigger trg_rooms_task_ended after update of status on task
  for each row when (new.parent_task_id is null and 'chat' in (old.purpose, new.purpose) and old.status is distinct from new.status)
  execute function conclave_tell_rooms();
drop trigger if exists trg_rooms_approval_asked on approval;
create trigger trg_rooms_approval_asked after insert on approval
  for each row execute function conclave_tell_rooms();
drop trigger if exists trg_rooms_approval_settled on approval;
create trigger trg_rooms_approval_settled after update on approval
  for each row when (old.status is distinct from new.status or old.current_stage is distinct from new.current_stage
                     or old.approver is distinct from new.approver) execute function conclave_tell_rooms();
drop trigger if exists trg_rooms_space on space;
create trigger trg_rooms_space after update on space
  for each row when (old.name is distinct from new.name or old.archived_at is distinct from new.archived_at
                     or old.closed_by is distinct from new.closed_by or old.division_id is distinct from new.division_id)
  execute function conclave_tell_rooms();

-- Division rooms are also listed for those who aren't in them but may join.
drop trigger if exists trg_rooms_joinable_new on space;
create trigger trg_rooms_joinable_new after insert on space
  for each row when (new.kind = 'division') execute function conclave_tell_rooms('joinable');
drop trigger if exists trg_rooms_joinable on space;
create trigger trg_rooms_joinable after update on space
  for each row when ('division' in (old.kind, new.kind)
                     and (old.name, old.kind, old.division_id, old.archived_at, old.admission)
                         is distinct from (new.name, new.kind, new.division_id, new.archived_at, new.admission))
  execute function conclave_tell_rooms('joinable');

do $$ begin
  if exists (select 1 from pg_roles where rolname = 'conclave_core') then
    grant select, insert, delete on access_change to conclave_core;
  end if;
end $$;
