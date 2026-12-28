-- 0043_agent_questions.sql: questions a run puts to the people in its room, and waits for.
--
-- The card in the conversation is a message of kind 'question'. The row here is the record of who asked what and how it
-- was settled; triggers keep the card, the notification and the waiting run in step with it, so that no code path that
-- ends a run or settles a question can forget one of them.

-- Only a run that somebody started from the conversation, in an app that can show a card, may ask. Everything else keeps
-- the default: an app or a feature that doesn't know about questions must never leave a run waiting for nobody.
alter table task add column if not exists can_ask boolean not null default false;

create table if not exists agent_question (
  question_id    text primary key,
  task_id        text not null references task on delete cascade,
  call_id        text not null,                 -- the agent's own id for the call, so that one repeated asks nothing new
  workflow_id    text not null default '',      -- whom to wake
  space_id       text not null,
  epoch          int not null,
  thread_root_id text,
  message_id     text not null references message on delete cascade,
  label_ids      int[] not null default '{}',
  kind           text not null check (kind in ('yes_no', 'pick_one', 'pick_several', 'rank', 'compare', 'text', 'number',
                                               'assumptions', 'questionnaire')),
  spec           jsonb not null,
  status         text not null default 'pending' check (status in ('pending', 'answered', 'expired', 'withdrawn', 'cancelled')),
  answer         jsonb,                         -- also set on an expired one that went on with the recommended answer
  answer_text    text not null default '',      -- the same in words
  answered_by    text references principal,
  via            text not null default '' check (via in ('', 'card', 'message', 'deadline', 'feature_off', 'run_ended')),
  settled_at     timestamptz,
  expires_at     timestamptz not null,
  created_at     timestamptz not null default now(),
  unique (task_id, call_id)
);
create unique index if not exists agent_question_open_uq on agent_question (task_id) where status = 'pending';
create index if not exists agent_question_space_open_idx on agent_question (space_id) where status = 'pending';

-- Runs to wake because their question was settled. A row stays until the agents service says it has passed it on.
create table if not exists question_wake (
  question_id text primary key references agent_question on delete cascade,
  attempts    int not null default 0,
  not_before  timestamptz not null default now(),
  created_at  timestamptz not null default now()
);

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
    insert into question_wake (question_id) values (new.question_id) on conflict do nothing;
  end if;
  return null;
end;
$$;

drop trigger if exists trg_question_settled on agent_question;
create trigger trg_question_settled after update of status on agent_question
  for each row when (old.status = 'pending' and new.status <> 'pending') execute function conclave_question_settled();

create or replace function conclave_close_questions_of_run() returns trigger language plpgsql as $$
begin
  update agent_question set status = 'cancelled', via = 'run_ended', settled_at = now()
    where task_id = new.task_id and status = 'pending';
  delete from question_wake w using agent_question q where q.question_id = w.question_id and q.task_id = new.task_id;
  return null;
end;
$$;

drop trigger if exists trg_close_questions_of_run on task;
create trigger trg_close_questions_of_run after update of status on task
  for each row when (old.status = 'running' and new.status <> 'running' and new.can_ask)
  execute function conclave_close_questions_of_run();

drop trigger if exists trg_audit_agent_question on agent_question;
create trigger trg_audit_agent_question after insert or update or delete on agent_question
  for each row execute function conclave_record_audit_event('agent_question', 'question_id');

insert into feature_flag (feature_key, parent_key, category, display_name, description) values
  ('agent_questions', null, 'ai_controls', 'Agent questions',
   'Let an agent stop at a key decision, ask the people in the room, and go on with their answer.')
on conflict (feature_key) do nothing;

do $$ begin
  if exists (select 1 from pg_roles where rolname = 'conclave_core') then
    grant select, insert, update, delete on agent_question, question_wake to conclave_core;
  end if;
end $$;
