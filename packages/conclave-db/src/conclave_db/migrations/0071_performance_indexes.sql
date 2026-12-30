-- migrate: no-transaction
-- 0071_performance_indexes.sql:
-- Add missing online indexes for hot core lookup paths and drop exact duplicate indexes.
create index concurrently if not exists space_member_principal_idx on space_member (principal_id, space_id);
create index concurrently if not exists token_mint_log_task_created_idx on token_mint_log (task_id, created_at);
create index concurrently if not exists epoch_open_idx on epoch (space_id, epoch) where ended_at is null;
create index concurrently if not exists agent_launch_task_idx on agent_launch (task_id) where task_id is not null;
create index concurrently if not exists agent_launch_active_claimed_idx on agent_launch (status, claimed_at) where status in ('claimed', 'started');
create index concurrently if not exists domain_event_kind_space_ref_idx on domain_event (kind, space_id, ref_id, event_id desc);
create index concurrently if not exists domain_event_kind_ref_idx on domain_event (kind, ref_id, event_id desc);
create index concurrently if not exists artifact_task_idx on artifact (task_id) where task_id is not null;
create index concurrently if not exists artifact_uri_idx on artifact (uri);
create index concurrently if not exists task_parent_idx on task (parent_task_id) where parent_task_id is not null;
create index concurrently if not exists message_chat_mentions_trgm_idx on message using gin ((body->>'text') gin_trgm_ops) where kind = 'chat' and (body->>'text') like '%@%';
drop index concurrently if exists approval_open_idx;
drop index concurrently if exists message_space_idx;
