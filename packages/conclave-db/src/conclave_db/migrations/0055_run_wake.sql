-- 0055_run_wake.sql: one queue of runs to wake, in place of `approval_wake` and `question_wake`.
-- A row says that an approval was decided outside the web app, or that a question was settled, and that the agents
-- service has yet to pass this on to the waiting run.
--
-- * An approval's row is given up after a week. A question's row is never dropped for its age: an answer must reach
--   its run however long the agents service was away. It goes when the agents service confirms it or the run ends.
-- * `ref_id` is an approval or a question, so it can be no foreign key. A trigger on each of the two tables removes
--   the row with what it points at, as `on delete cascade` did.
--
-- Not a rolling change: a direct expand+contract step of the dev baseline. Stop services of the previous version first.
set local lock_timeout = '10s';

create table if not exists run_wake (
  kind       text not null check (kind in ('approval', 'question')),
  ref_id     text not null,
  attempts   int not null default 0,
  not_before timestamptz not null default now(),
  created_at timestamptz not null default now(),
  primary key (kind, ref_id)
);
create index if not exists run_wake_due_idx on run_wake (kind, not_before);

insert into run_wake (kind, ref_id, attempts, not_before, created_at)
select 'approval', approval_id, attempts, not_before, created_at from approval_wake
on conflict do nothing;
insert into run_wake (kind, ref_id, attempts, not_before, created_at)
select 'question', question_id, attempts, not_before, created_at from question_wake
on conflict do nothing;

-- As in 0043, with the wake written to `run_wake`.
create or replace function conclave_question_settled() returns trigger language plpgsql as $$
declare
  who text;
begin
  select display_name into who from principal where principal_id = new.answered_by;
  update message set body = body || jsonb_build_object(
      'status', new.status, 'answer', new.answer, 'answer_text', new.answer_text, 'answered_by', new.answered_by,
      'answered_by_name', who, 'via', new.via, 'settled_at', new.settled_at)
    where message_id = new.message_id;
  update notification n
    set settled = case new.status when 'answered' then left('Answered by ' || coalesce(who, 'someone'), 200)
                                  when 'expired' then 'Nobody answered in time' else 'No longer needed' end,
        read_at = coalesce(n.read_at, now())
    from task t
    where t.task_id = new.task_id and n.principal_id = t.requested_by
      and n.dedupe_key = 'question:' || new.question_id and n.settled = '';
  if new.status <> 'cancelled' then
    insert into run_wake (kind, ref_id) values ('question', new.question_id) on conflict do nothing;
  end if;
  return null;
end;
$$;

create or replace function conclave_close_questions_of_run() returns trigger language plpgsql as $$
begin
  update agent_question set status = 'cancelled', via = 'run_ended', settled_at = now()
    where task_id = new.task_id and status = 'pending';
  delete from run_wake w using agent_question q
    where w.kind = 'question' and q.question_id = w.ref_id and q.task_id = new.task_id;
  return null;
end;
$$;

-- A wake goes with the approval or question it is for. The trigger is told which kind, and the column with the id.
create or replace function conclave_forget_run_wake() returns trigger language plpgsql as $$
begin
  delete from run_wake where kind = tg_argv[0] and ref_id = to_jsonb(old) ->> tg_argv[1];
  return null;
end;
$$;

drop trigger if exists trg_forget_run_wake on approval;
create trigger trg_forget_run_wake after delete on approval
  for each row execute function conclave_forget_run_wake('approval', 'approval_id');
drop trigger if exists trg_forget_run_wake on agent_question;
create trigger trg_forget_run_wake after delete on agent_question
  for each row execute function conclave_forget_run_wake('question', 'question_id');

drop table approval_wake;
drop table question_wake;

do $$ begin
  if exists (select 1 from pg_roles where rolname = 'conclave_core') then
    grant select, insert, update, delete on run_wake to conclave_core;
  end if;
end $$;
