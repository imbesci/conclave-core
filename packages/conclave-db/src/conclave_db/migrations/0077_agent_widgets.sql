-- 0077_agent_widgets.sql: agents can put widgets on the board of the person they work for.
--
-- `label_ids` are of what the agent had read when it wrote the title and the question. A widget is shown only while its
-- owner may read them. Widgets people make themselves have none.

alter table widget add column if not exists label_ids int[] not null default '{}';

update division set enabled_tools = array_append(enabled_tools, 'widgets.*'), updated_at = now()
where cardinality(enabled_tools) > 0 and not ('widgets.*' = any(enabled_tools));
