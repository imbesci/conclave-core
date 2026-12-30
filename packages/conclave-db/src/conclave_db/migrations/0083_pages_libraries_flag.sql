-- 0083_pages_libraries_flag.sql:
-- Pages can use common libraries that the edge comes with. Off, agents are not told of them and can't publish a new page with
-- one. Pages that have one keep it.
insert into feature_flag (feature_key, parent_key, category, display_name, description, default_enabled, owners, approval_policy)
values (
  'pages.libraries', 'pages', 'workspaces', 'Libraries on pages',
  'Let agents build pages with a fixed set of common libraries, such as three.js, PDF.js and D3, that Conclave comes with.',
  true,
  '[{"kind":"role","id":"platform_admin"}]'::jsonb,
  '{"enable_stages":[{"kind":"owner","label":"Feature owner"}],"disable_requires_approval":false,"allow_owner_self_approve":true,"reminder_hours":24,"ttl_hours":168}'::jsonb
)
on conflict (feature_key) do nothing;
