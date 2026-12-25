-- Platform-admin adjustable system prompts per agent role, versioned inside platform_config.
alter table platform_config
  add column if not exists system_prompts jsonb not null default '{}'::jsonb;
