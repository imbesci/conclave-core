-- 0039_sandbox_audit_occurred_at.sql: bring a database up to date that ran 0038 before it had occurred_at.
--
-- Everywhere else 0038 has made both already and this changes nothing. Events from before get the time of this migration,
-- as when they happened wasn't kept; their order comes from source_event_id and created_at.

alter table sandbox_audit_event add column if not exists occurred_at timestamptz not null default now();
create index if not exists sandbox_audit_event_root_occurred_idx on sandbox_audit_event (root_task_id, occurred_at);

-- The name the index on root_task_id had in earlier versions of 0038.
drop index if exists sandbox_audit_event_root_idx;
