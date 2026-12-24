-- 0025_scenarios.sql: fast lookup of versioned scenario calculators stored in `artifact`.
-- Scenario versions live in `artifact` (kind = 'scenario', render_mode = 'scenario'), inheriting
-- space_id, epoch, label_ids, series_id, version, WORM audit triggers, and domain_event triggers.

create index if not exists artifact_scenario_space_idx
  on artifact (space_id, series_id, version desc)
  where kind = 'scenario';
