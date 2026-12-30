-- Dedicated provenance & screening columns for cross-session cloned artifacts (H1, H2, H3, L3)
-- and persisted reply metadata on agent_made for immutable idempotent replays (L2).

alter table artifact
  add column if not exists copied_from_artifact_id text references artifact(artifact_id) on delete set null,
  add column if not exists copied_from_space_id text references space(space_id) on delete set null,
  add column if not exists origin_is_agent boolean not null default false,
  add column if not exists unscreened_copy boolean not null default false;

create index if not exists artifact_copied_from_idx
  on artifact (copied_from_artifact_id)
  where copied_from_artifact_id is not null;

alter table agent_made
  add column if not exists extra jsonb not null default '{}'::jsonb;
