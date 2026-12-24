-- Multi-compartment ethical walls (`barrier_conflict`), approval TTLs & decision rationale,
-- task token/cost usage ledger, and cross-replica LiveHub spillover for >7KB frames.

alter table approval add column if not exists expires_at timestamptz;
alter table approval add column if not exists decision_reason text;
create index if not exists approval_pending_expires_idx
  on approval (expires_at) where status = 'pending' and expires_at is not null;

alter table approval_policy
  add column if not exists ttl_minutes integer not null default 4320
  check (ttl_minutes >= 1 and ttl_minutes <= 43200);

alter table task
  add column if not exists usage jsonb not null default '{}'::jsonb;

-- Multi-compartment ethical wall conflict matrix (symmetric canonical pairs: barrier_a < barrier_b).
create table if not exists barrier_conflict (
  barrier_a   text not null,
  barrier_b   text not null,
  description text not null default '',
  created_by  text not null default 'system',
  created_at  timestamptz not null default now(),
  primary key (barrier_a, barrier_b),
  check (barrier_a < barrier_b)
);

insert into barrier_conflict (barrier_a, barrier_b, description, created_by)
values ('private', 'public', 'Default private-side vs public-side information barrier', 'system')
on conflict (barrier_a, barrier_b) do nothing;

drop trigger if exists trg_audit_barrier_conflict on barrier_conflict;
create trigger trg_audit_barrier_conflict
  after insert or update or delete on barrier_conflict
  for each row execute function conclave_record_audit_event('barrier_conflict', 'barrier_a');

-- Transient spillover storage for LiveHub cross-replica frames exceeding Postgres NOTIFY's ~8KB limit.
-- Unlogged and excluded from WORM audit (ephemeral streaming drafts only).
create unlogged table if not exists live_frame_spillover (
  frame_id   text primary key,
  space_id   text not null,
  payload    jsonb not null,
  created_at timestamptz not null default now()
);
create index if not exists live_frame_spillover_created_idx
  on live_frame_spillover (created_at);

do $$
begin
  if exists (select 1 from pg_roles where rolname = 'conclave_core') then
    grant select, insert, update, delete on barrier_conflict to conclave_core;
    grant select, insert, delete on live_frame_spillover to conclave_core;
  end if;
end $$;
