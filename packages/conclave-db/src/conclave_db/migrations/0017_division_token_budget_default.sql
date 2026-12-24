-- Raise the default token limit per task from 200,000 to 1,000,000, now that agents enforce it.
-- Divisions still on the old default move to the new one; limits an admin chose stay as they are.
alter table division alter column token_budget_per_task set default 1000000;

update division
set token_budget_per_task = 1000000, updated_at = now()
where token_budget_per_task = 200000;
