-- migrate: no-transaction
-- 0068_observability_trace_indexes.sql:
-- Build partial trace_id lookup indexes concurrently so hot tables (audit_event, task, etc.)
-- do not block concurrent writes during online deployments.
create index concurrently if not exists audit_event_trace_id_idx on audit_event (trace_id) where trace_id is not null;
create index concurrently if not exists task_trace_id_idx on task (trace_id) where trace_id is not null;
create index concurrently if not exists token_mint_log_trace_id_idx on token_mint_log (trace_id) where trace_id is not null;
create index concurrently if not exists sandbox_audit_event_trace_id_idx on sandbox_audit_event (trace_id) where trace_id is not null;
create index concurrently if not exists domain_event_trace_id_idx on domain_event (trace_id) where trace_id is not null;
create index concurrently if not exists workflow_run_trace_id_idx on workflow_run (trace_id) where trace_id is not null;
create index concurrently if not exists playbook_run_trace_id_idx on playbook_run (trace_id) where trace_id is not null;
create index concurrently if not exists approval_trace_id_idx on approval (trace_id) where trace_id is not null;
create index concurrently if not exists agent_launch_trace_id_idx on agent_launch (trace_id) where trace_id is not null;
