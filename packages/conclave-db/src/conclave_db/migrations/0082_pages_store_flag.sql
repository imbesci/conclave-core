-- 0082_pages_store_flag.sql:
-- Saving on pages (`conclave.store`) can be turned off on its own, under 'pages'. It starts on, as it was. While it is off
-- agents are not told that it exists, and what people saved stays where it is until it is on again.
insert into feature_flag (feature_key, parent_key, category, display_name, description, default_enabled, owners, approval_policy)
values (
  'pages.store', 'pages', 'workspaces', 'Saving on pages',
  'Let pages keep what people do on them, such as ticked tasks, votes and sign-ups, shared by everybody who can open the page.',
  true,
  '[{"kind":"role","id":"platform_admin"}]'::jsonb,
  '{"enable_stages":[{"kind":"owner","label":"Feature owner"}],"disable_requires_approval":false,"allow_owner_self_approve":true,"reminder_hours":24,"ttl_hours":168}'::jsonb
)
on conflict (feature_key) do nothing;
