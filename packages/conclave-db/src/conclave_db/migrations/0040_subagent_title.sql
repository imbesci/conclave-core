-- 0040_subagent_title.sql: the short name a lead gives a piece of work it hands to a subagent.

alter table task add column if not exists title text;
