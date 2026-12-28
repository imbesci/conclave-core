-- How often a trigger's run could not be queued, so that it is tried again with longer waits and not forever.
alter table workflow_trigger_batch add column if not exists attempts int not null default 0;
