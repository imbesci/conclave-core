-- 0050_agent_drafts.sql: a skill or workflow that an agent wrote carries the labels of what the agent had read. Whoever
-- may not read those any more no longer sees it, and a run that starts from it counts as having read them. Empty for what
-- a person wrote.
alter table skill add column if not exists label_ids int[] not null default '{}';
alter table workflow_agent add column if not exists label_ids int[] not null default '{}';
