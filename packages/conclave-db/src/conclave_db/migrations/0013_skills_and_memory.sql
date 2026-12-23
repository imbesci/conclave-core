-- 0013_skills_and_memory.sql:
-- 1. Extend labeled `memory` table with optional title, source_message_id, pinned, untrusted, and truncated flags.
-- 2. Add `skill` table for reusable Prompt Templates & Agent Skills (SKILL.md-style procedures) scoped to
--    global / division / personal tiers with strict zero-god-mode isolation.
-- 3. Enhance `conclave_record_audit_event()` to capture optional transaction-local `conclave.actor` on INSERT/UPDATE/DELETE,
--    wire WORM audit triggers on `skill` and `memory` BEFORE seeding built-in skills, and backfill `room_files.*`
--    and `skills.load` into existing non-empty `division.enabled_tools` ceilings.

alter table memory
  add column if not exists title text not null default '',
  add column if not exists source_message_id text references message(message_id) on delete set null,
  add column if not exists pinned boolean not null default true,
  add column if not exists untrusted boolean not null default false,
  add column if not exists truncated boolean not null default false;

create index if not exists memory_space_pinned_idx on memory (space_id, pinned, created_at desc);

create table if not exists skill (
  skill_id       text primary key,
  slug           text not null,
  scope          text not null check (scope in ('global', 'division', 'personal')),
  division_id    text references division(division_id) on delete cascade,
  owner_id       text references principal(principal_id) on delete cascade,
  kind           text not null default 'skill' check (kind in ('skill', 'template')),
  name           text not null,
  description    text not null default '',
  instructions   text not null,
  parameters     jsonb not null default '[]'::jsonb,
  preferred_role text not null default 'lead' check (preferred_role in ('lead', 'analyst', 'researcher', 'reviewer')),
  tags           text[] not null default '{}',
  enabled        boolean not null default true,
  created_by     text not null,
  updated_by     text,
  created_at     timestamptz not null default now(),
  updated_at     timestamptz not null default now(),
  constraint skill_scope_owner_chk check (
    (scope = 'global' and division_id is null and owner_id is null) or
    (scope = 'division' and division_id is not null and owner_id is null) or
    (scope = 'personal' and owner_id is not null and division_id is null)
  )
);

alter table skill add column if not exists updated_by text;

create unique index if not exists skill_global_slug_uq on skill (slug) where scope = 'global';
create unique index if not exists skill_division_slug_uq on skill (division_id, slug) where scope = 'division';
create unique index if not exists skill_personal_slug_uq on skill (owner_id, slug) where scope = 'personal';
create index if not exists skill_scope_idx on skill (scope, division_id, owner_id);

-- Capture transaction-local actor (`set_config('conclave.actor', ..., true)`) on every audited op (including DELETE).
create or replace function conclave_record_audit_event() returns trigger
language plpgsql as $$
declare
  rid text;
  stream_name text := tg_argv[0];
  pk_col text := tg_argv[1];
  payload jsonb := case when tg_op = 'DELETE' then to_jsonb(old) else to_jsonb(new) end;
  act text := nullif(current_setting('conclave.actor', true), '');
begin
  rid := coalesce(payload ->> pk_col, '');
  if act is not null then
    payload := payload || jsonb_build_object('_actor', act);
  end if;
  insert into audit_event (stream, record_id, op, record)
  values (stream_name, rid, lower(tg_op), payload);
  return coalesce(new, old);
end;
$$;

drop trigger if exists trg_audit_skill on skill;
create trigger trg_audit_skill after insert or update or delete on skill
  for each row execute function conclave_record_audit_event('skill', 'skill_id');

drop trigger if exists trg_audit_memory on memory;
create trigger trg_audit_memory after insert or update or delete on memory
  for each row execute function conclave_record_audit_event('memory', 'memory_id');

-- Seed four institutional default skills/templates AFTER wiring the audit trigger so built-ins enter WORM audit.
insert into skill (skill_id, slug, scope, kind, name, description, instructions, parameters, preferred_role, tags, enabled, created_by, updated_by)
values
  (
    'skl_builtin_ic_memo',
    'ic-memo',
    'global',
    'skill',
    'Investment Committee Memo',
    'Structured IC memo with executive thesis, right-aligned financial metrics table, covenants, risks, and Click-to-Verify citations.',
    E'# Skill: Investment Committee Memo\n\nPrepare a concise institutional Investment Committee memo for **{{issuer}}**.\nFocus angle: {{focus}}\n\n## Required Structure\n1. **Executive Thesis** (3 bullet points max, decision-oriented)\n2. **Exposure & Financial Snapshot** (GFM Markdown table with right-aligned figures: Metric | Current | Stress / Target | Notes)\n3. **Covenants & Downside Risks** (cite exact warehouse records, docs, or uploaded room file pages)\n4. **Recommendation & Next Steps**\n\n## Rules\n- Search warehouse (`store1`), document library (`docs`), client notes (`crm`), and uploaded room files (`room_files`) as permitted.\n- Cite every quantitative claim with its exact source id; never speculate on missing data.',
    '[{"name":"issuer","label":"Issuer / Company","type":"text","required":true,"placeholder":"e.g. Northwind"},{"name":"focus","label":"Focus / Thesis Angle","type":"text","required":false,"placeholder":"e.g. Refinancing & +200bp rate stress","default":"Full credit & valuation overview"}]'::jsonb,
    'lead',
    array['credit','memo','ic'],
    true,
    'system',
    'system'
  ),
  (
    'skl_builtin_covenant_check',
    'covenant-check',
    'global',
    'skill',
    'Covenant & Leverage Check',
    'Audit leverage ratios, interest coverage, headroom, and upcoming maturities across warehouse data and uploaded credit docs.',
    E'# Skill: Covenant & Leverage Check\n\nPerform a rigorous covenant headroom and leverage review for **{{issuer}}** ({{period}}).\n\n## Checklist\n1. Check attached or uploaded credit agreements / CIMs (`room_files`) and research docs (`docs`) for maintenance and incurrence covenants.\n2. Pull current positions, notionals, and exposure from `store1`.\n3. Present a Markdown table comparing: **Covenant | Limit | Current | Headroom | Status**.\n4. Flag any tightening headroom, negative EBITDA trends, or maturity walls within 24 months.\n5. Cite exact page numbers and record IDs for every threshold.',
    '[{"name":"issuer","label":"Issuer / Borrower","type":"text","required":true,"placeholder":"e.g. Northwind"},{"name":"period","label":"Review Period","type":"text","required":false,"placeholder":"e.g. Q4 2026","default":"Current quarter"}]'::jsonb,
    'lead',
    array['credit','covenants','risk'],
    true,
    'system',
    'system'
  ),
  (
    'skl_builtin_comp_table',
    'comp-table',
    'global',
    'template',
    'Peer Comparison Table',
    'Side-by-side Markdown comparison table of issuers or positions with right-aligned financial metrics and cited sources.',
    E'Build a clean side-by-side Markdown peer comparison table covering **{{issuers}}**.\nMetrics to compare: {{metrics}}.\nPull all available figures from `store1`, `docs`, and any uploaded room spreadsheets (`room_files`), align numeric columns cleanly, highlight the largest outlier in 2 bullets below the table, and cite every source id.',
    '[{"name":"issuers","label":"Issuers / Peers","type":"text","required":true,"placeholder":"e.g. Northwind, Harbor, Zephyr"},{"name":"metrics","label":"Metrics","type":"text","required":false,"placeholder":"e.g. Notional, Leverage, Spread, Rating","default":"Exposure, Leverage, Liquidity, Risk Rating"}]'::jsonb,
    'lead',
    array['comps','table','analysis'],
    true,
    'system',
    'system'
  ),
  (
    'skl_builtin_red_flag_scan',
    'red-flag-scan',
    'global',
    'skill',
    'Red-Flag Diligence Scan',
    'Scan uploaded PDFs, spreadsheets, docs, and CRM notes for contingencies, downgrades, litigation, or covenant erosion.',
    E'# Skill: Red-Flag Diligence Scan\n\nConduct a high-precision risk and red-flag scan on **{{subject}}**.\n\n## Procedure\n1. Search uploaded room files (`room_files`), document library (`docs`), warehouse (`store1`), and client notes (`crm`) within this room''s permitted scope.\n2. Group findings by severity (**High**, **Medium**, **Watch**) with exact source/page citations.\n3. Highlight any discrepancies between uploaded documents and warehouse records.\n4. Conclude with 3 concrete diligence follow-up questions for management.',
    '[{"name":"subject","label":"Deal / Document / Issuer","type":"text","required":true,"placeholder":"e.g. Zephyr Q4 CIM or Northwind"}]'::jsonb,
    'lead',
    array['diligence','risk','red-flags'],
    true,
    'system',
    'system'
  )
on conflict (skill_id) do nothing;

-- Idempotently backfill `room_files.*` and `skills.load` into existing non-empty division tool ceilings
-- so existing division spaces continue supporting room uploads and Agent Skills cleanly.
update division
set enabled_tools = array_append(enabled_tools, 'room_files.*'),
    updated_at = now()
where cardinality(enabled_tools) > 0
  and not ('room_files.*' = any(enabled_tools))
  and not ('room_files.search' = any(enabled_tools));

update division
set enabled_tools = array_append(enabled_tools, 'skills.load'),
    updated_at = now()
where cardinality(enabled_tools) > 0
  and not ('skills.load' = any(enabled_tools))
  and not ('skills.*' = any(enabled_tools));

do $$ begin
  if exists (select 1 from pg_roles where rolname = 'conclave_core') then
    execute 'grant select, insert, update, delete on skill to conclave_core';
    execute 'grant select, insert, update, delete on memory to conclave_core';
  end if;
end $$;
