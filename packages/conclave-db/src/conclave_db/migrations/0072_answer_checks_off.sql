-- 0072_answer_checks_off.sql:
-- Checking an answer claim by claim becomes a feature of its own, and it starts off. A source number now opens the exact
-- words behind a statement, which is how people check one. Workbook formula checks and the "before send" gate stay under
-- 'verification'. Turning 'verification.answers' on brings the checks back as they were.
insert into feature_flag (feature_key, parent_key, category, display_name, description, default_enabled, owners, approval_policy)
values (
  'verification.answers', 'verification', 'room_tools', 'Answer claim checks',
  'Check agents'' answers claim by claim, on request or automatically, and mark in the text what could not be confirmed.',
  false,
  '[{"kind":"role","id":"platform_admin"}]'::jsonb,
  '{"enable_stages":[{"kind":"owner","label":"Feature owner"}],"disable_requires_approval":false,"allow_owner_self_approve":true,"reminder_hours":24,"ttl_hours":168}'::jsonb
)
on conflict (feature_key) do nothing;
