-- 0069_autonomous_memory.sql:
-- Autonomous, IFC-safe, governed agent memory system (Phases 1-4):
-- 1. Enable pgvector (`vector`) for exact post-filter cosine similarity with pluggable embeddings.
-- 2. Grant `memory.manage` permission to super_admin, platform_admin, and division_admin roles.
-- 3. Evolve `memory` table in place with orthogonal Scope, Authority, Lifecycle Status, Subject Key,
--    Keywords, Versioning, Superseding, and Stemmed/Simple FTS + Trigram indexes.
-- 4. Update closed-room trigger (null space_id short-circuit), search_entry trigger (active space
--    memories only), and WORM audit trigger (metadata + SHA-256 hash ONLY for personal/session
--    memories; full bodies for space/division memories — Locked Decision #4).
-- 5. Add companion tables: `memory_evidence`, `memory_version`, `memory_share`,
--    `memory_change_request`, `memory_embedding`, `memory_usage`, and `memory_tool_call`.

create extension if not exists vector;

-- 1. Permission: `memory.manage` granted to super_admin, platform_admin, and division_admin.
update access_role
set permissions = array_append(permissions, 'memory.manage'),
    updated_at = now()
where role_id in ('super_admin', 'platform_admin', 'division_admin')
  and not ('memory.manage' = any(permissions));

-- Seed independent autonomous_memory feature flag row immediately (matches features.py FEATURE_CATALOG).
insert into feature_flag (
  feature_key, parent_key, category, display_name, description,
  default_enabled, owners, approval_policy
)
values (
  'autonomous_memory',
  null,
  'ai_controls',
  'Autonomous agent memory',
  'Allow agents to autonomously capture session corrections, learn repeated preferences, search eligible memories, and request removals.',
  true,
  '[{"kind":"role","id":"platform_admin"}]'::jsonb,
  '{"enable_stages":[{"kind":"owner","label":"Feature owner"}],"disable_requires_approval":false,"allow_owner_self_approve":true,"reminder_hours":24,"ttl_hours":168}'::jsonb
)
on conflict (feature_key) do nothing;

-- 2. Evolve `memory` in place (zero parallel debt).
alter table memory
  alter column space_id drop not null,
  alter column epoch drop not null;

alter table memory
  add column if not exists scope text not null default 'space'
    check (scope in ('session', 'personal', 'space', 'division')),
  add column if not exists owner_id text references principal(principal_id) on delete cascade,
  add column if not exists division_id text references division(division_id) on delete cascade,
  add column if not exists thread_root_id text references message(message_id) on delete set null,
  add column if not exists kind text not null default 'reference'
    check (kind in ('correction', 'preference', 'procedure', 'decision', 'fact', 'reference')),
  add column if not exists authority text not null default 'data'
    check (authority in ('directive', 'data')),
  add column if not exists status text not null default 'active'
    check (status in ('candidate', 'active', 'superseded', 'expired', 'removed')),
  add column if not exists subject_key text not null default '',
  add column if not exists keywords text[] not null default '{}',
  add column if not exists version int not null default 1 check (version >= 1),
  add column if not exists supersedes_id text references memory(memory_id) on delete set null,
  add column if not exists body_sha256 text not null default '',
  add column if not exists shared_room_opt_in boolean not null default false,
  add column if not exists origin text not null default 'human'
    check (origin in ('human', 'agent', 'extractor', 'published')),
  add column if not exists source_steer_id text,
  add column if not exists valid_until timestamptz,
  add column if not exists updated_at timestamptz not null default now(),
  add column if not exists updated_by text,
  add column if not exists tsv tsvector not null default ''::tsvector;

alter table memory drop constraint if exists memory_scope_keys_chk;
alter table memory add constraint memory_scope_keys_chk check (
  (scope = 'session'  and space_id is not null and owner_id is not null and division_id is null) or
  (scope = 'personal' and owner_id is not null and space_id is null and division_id is null) or
  (scope = 'space'    and space_id is not null and epoch is not null and division_id is null) or
  (scope = 'division' and division_id is not null and space_id is null)
);

-- Maintain weighted stemmed + simple tsvector and deterministic SHA-256 on every insert/update.
create or replace function conclave_memory_maintain_fields() returns trigger
language plpgsql as $$
declare
  kw_text text := coalesce(array_to_string(coalesce(new.keywords, '{}'::text[]), ' '), '');
  title_clean text := public.conclave_search_words(coalesce(new.title, ''));
  kw_clean text := public.conclave_search_words(kw_text);
  body_clean text := public.conclave_search_words(coalesce(new.body, ''));
begin
  new.body_sha256 := encode(sha256(convert_to(coalesce(new.title, '') || E'\n' || coalesce(new.body, ''), 'UTF8')), 'hex');
  new.tsv :=
    setweight(to_tsvector('pg_catalog.english'::regconfig, title_clean), 'A') ||
    setweight(to_tsvector('pg_catalog.simple'::regconfig, title_clean), 'A') ||
    setweight(to_tsvector('pg_catalog.english'::regconfig, kw_clean), 'B') ||
    setweight(to_tsvector('pg_catalog.simple'::regconfig, kw_clean), 'B') ||
    setweight(to_tsvector('pg_catalog.english'::regconfig, body_clean), 'C') ||
    setweight(to_tsvector('pg_catalog.simple'::regconfig, body_clean), 'C');
  if new.updated_at is null then
    new.updated_at := now();
  end if;
  return new;
end;
$$;

drop trigger if exists trg_memory_maintain_fields on memory;
create trigger trg_memory_maintain_fields before insert or update on memory
  for each row execute function conclave_memory_maintain_fields();

-- 3. Closed-room trigger (defined BEFORE backfill — H5):
--    - Short-circuit cleanly when space_id is NULL (personal/division memories).
--    - Allow internal system lifecycle/reclassification/migration updates on `memory` when the
--      transaction explicitly sets `conclave.system_memory_op = '1'` (human edits still fail with CL001).
create or replace function conclave_refuse_closed_room() returns trigger language plpgsql as $$
declare
  sid  text := case when tg_op = 'DELETE' then old.space_id else new.space_id end;
  shut text;
begin
  if sid is null then
    return case when tg_op = 'DELETE' then old else new end;
  end if;
  if tg_table_name = 'memory' and current_setting('conclave.system_memory_op', true) = '1' then
    return case when tg_op = 'DELETE' then old else new end;
  end if;
  if tg_table_name = 'message' and tg_op = 'INSERT' and to_jsonb(new) ->> 'kind' = 'event' then
    return new;  -- "Someone left" is still noted
  end if;
  select closed_by into shut from space where space_id = sid for key share;
  if shut is not null then
    raise exception 'This room is closed, so nothing in it can be changed.' using errcode = 'CL001';
  end if;
  return case when tg_op = 'DELETE' then old else new end;
end;
$$;

-- Backfill tsv & body_sha256 for any existing rows safely even in closed rooms (H5).
select set_config('conclave.system_memory_op', '1', true);
update memory set updated_at = coalesce(updated_at, created_at) where body_sha256 = '';
select set_config('conclave.system_memory_op', '0', true);

create index if not exists memory_scope_status_idx on memory (scope, status, updated_at desc);
create index if not exists memory_owner_status_idx on memory (owner_id, status, updated_at desc) where owner_id is not null;
create index if not exists memory_division_status_idx on memory (division_id, status, updated_at desc) where division_id is not null;
create index if not exists memory_session_idx on memory (space_id, owner_id, status) where scope = 'session';
create index if not exists memory_subject_key_idx on memory (owner_id, scope, subject_key) where subject_key <> '';
create unique index if not exists memory_active_personal_subject_uq
  on memory (owner_id, subject_key)
  where scope = 'personal' and status = 'active' and owner_id is not null and subject_key <> '';
create unique index if not exists memory_active_session_subject_uq
  on memory (owner_id, space_id, coalesce(thread_root_id, ''), subject_key)
  where scope = 'session' and status = 'active' and owner_id is not null and space_id is not null and subject_key <> '';
create index if not exists memory_tsv_idx on memory using gin (tsv);
create index if not exists memory_trgm_idx on memory using gin ((title || ' ' || body) gin_trgm_ops);

-- L3: Steer messages are internal mid-run history records and must not trigger `message.posted` workflow events.
drop trigger if exists trg_event_message on message;
create trigger trg_event_message after insert on message
  for each row when (new.kind <> 'steer')
  execute function conclave_emit_domain_event();

-- 4. Room search_entry trigger: index ONLY active space-scoped memories (which have space_id & epoch).
create or replace function conclave_index_note() returns trigger
language plpgsql as $$
begin
  if tg_op = 'DELETE' then
    delete from search_entry where kind = 'note' and ref_id = old.memory_id;
    return old;
  end if;
  if new.scope <> 'space' or new.status <> 'active' or new.space_id is null or new.epoch is null then
    delete from search_entry where kind = 'note' and ref_id = new.memory_id;
    return new;
  end if;
  insert into search_entry (kind, ref_id, space_id, epoch, label_ids, author, created_at, tsv)
  values ('note', new.memory_id, new.space_id, new.epoch, new.label_ids, new.created_by, new.created_at,
          conclave_search_vector(new.title || ' ' || new.body))
  on conflict (kind, ref_id) do update
    set epoch = excluded.epoch, label_ids = excluded.label_ids, tsv = excluded.tsv;
  return new;
end;
$$;

-- 5. WORM audit trigger for `memory` (Locked Decision #4):
--    - `personal` and `session` memories record ONLY metadata + body_sha256 (never title/body/keywords).
--    - `space` and `division` memories record full payload (minus tsv).
create or replace function conclave_record_memory_audit_event() returns trigger
language plpgsql as $$
declare
  src jsonb := (case when tg_op = 'DELETE' then to_jsonb(old) else to_jsonb(new) end) - 'tsv';
  sc text := coalesce(src ->> 'scope', 'space');
  rid text := coalesce(src ->> 'memory_id', '');
  act text := nullif(current_setting('conclave.actor', true), '');
  tid text := nullif(current_setting('conclave.trace_id', true), '');
  payload jsonb;
begin
  if sc in ('personal', 'session') then
    payload := jsonb_build_object(
      'memory_id', src -> 'memory_id',
      'scope', src -> 'scope',
      'owner_id', src -> 'owner_id',
      'space_id', src -> 'space_id',
      'epoch', src -> 'epoch',
      'thread_root_id', src -> 'thread_root_id',
      'kind', src -> 'kind',
      'authority', src -> 'authority',
      'status', src -> 'status',
      'version', src -> 'version',
      'supersedes_id', src -> 'supersedes_id',
      'body_sha256', src -> 'body_sha256',
      'label_ids', src -> 'label_ids',
      'pinned', src -> 'pinned',
      'untrusted', src -> 'untrusted',
      'origin', src -> 'origin',
      'shared_room_opt_in', src -> 'shared_room_opt_in',
      'created_by', src -> 'created_by',
      'updated_by', src -> 'updated_by',
      'created_at', src -> 'created_at',
      'updated_at', src -> 'updated_at'
    );
  else
    payload := src;
  end if;
  if act is not null then
    payload := payload || jsonb_build_object('_actor', act);
  end if;
  if tid is not null then
    payload := payload || jsonb_build_object('_trace_id', tid);
  end if;
  insert into audit_event (stream, record_id, op, record, trace_id)
  values ('memory', rid, lower(tg_op), payload, tid);
  return coalesce(new, old);
end;
$$;

drop trigger if exists trg_audit_memory on memory;
create trigger trg_audit_memory after insert or update or delete on memory
  for each row execute function conclave_record_memory_audit_event();

-- 6. Companion tables.

-- Append-only provenance evidence (powers repetition counts, retroactive relabelling, rooms_behind, and "Why saved?").
create table if not exists memory_evidence (
  evidence_id  text primary key,
  memory_id    text not null references memory(memory_id) on delete cascade,
  kind         text not null check (kind in ('quote', 'reinforcement', 'pin', 'agent_note', 'edit', 'publish', 'supersede')),
  space_id     text references space(space_id) on delete set null,
  message_id   text references message(message_id) on delete set null,
  task_id      text references task(task_id) on delete set null,
  artifact_id  text references artifact(artifact_id) on delete set null,
  steer_id     text,
  speaker_id   text,
  quote        text not null default '',
  quote_sha256 text not null default '',
  label_ids    int[] not null default '{}',
  created_at   timestamptz not null default now()
);
create index if not exists memory_evidence_mem_idx on memory_evidence (memory_id, created_at desc);
create index if not exists memory_evidence_space_idx on memory_evidence (space_id) where space_id is not null;
create index if not exists memory_evidence_msg_idx on memory_evidence (message_id) where message_id is not null;
create index if not exists memory_evidence_task_idx on memory_evidence (task_id) where task_id is not null;
create index if not exists memory_evidence_art_idx on memory_evidence (artifact_id) where artifact_id is not null;

-- Version history snapshots for edits, Undo, and live-share re-acceptance diffs (cascades on delete).
create table if not exists memory_version (
  version_id   text primary key,
  memory_id    text not null references memory(memory_id) on delete cascade,
  version      int not null check (version >= 1),
  title        text not null default '',
  body         text not null,
  body_sha256  text not null,
  authority    text not null,
  kind         text not null,
  keywords     text[] not null default '{}',
  label_ids    int[] not null default '{}',
  edited_by    text not null,
  change_note  text not null default '',
  created_at   timestamptz not null default now(),
  unique (memory_id, version)
);
create index if not exists memory_version_mem_idx on memory_version (memory_id, version desc);

-- Live person-to-person memory inheritance with version-pinned re-acceptance on edits.
create table if not exists memory_share (
  share_id           text primary key,
  memory_id          text not null references memory(memory_id) on delete cascade,
  owner_id           text not null references principal(principal_id) on delete cascade,
  recipient_id       text not null references principal(principal_id) on delete cascade,
  status             text not null default 'offered'
    check (status in ('offered', 'accepted', 'declined', 'muted', 'revoked')),
  accepted_version   int,
  accepted_sha256    text,
  accepted_title     text,
  accepted_body      text,
  accepted_authority text,
  note               text not null default '',
  created_at         timestamptz not null default now(),
  updated_at         timestamptz not null default now(),
  unique (memory_id, recipient_id),
  check (owner_id <> recipient_id)
);
create index if not exists memory_share_recipient_idx on memory_share (recipient_id, status, updated_at desc);
create index if not exists memory_share_owner_idx on memory_share (owner_id, updated_at desc);

-- Governed approval requests: agent removal of active memories, room 4-eyes directive upgrade, space/division publication.
create table if not exists memory_change_request (
  request_id           text primary key,
  request_kind         text not null check (request_kind in ('remove_active', 'upgrade_room_directive', 'publish_space', 'publish_division')),
  source_memory_id     text references memory(memory_id) on delete set null,
  source_scope         text not null default 'personal',
  target_scope         text check (target_scope is null or target_scope in ('space', 'division')),
  target_space_id      text references space(space_id) on delete cascade,
  target_division_id   text references division(division_id) on delete cascade,
  target_authority     text not null default 'data' check (target_authority in ('directive', 'data')),
  target_kind          text not null default 'reference',
  snapshot_title       text not null default '',
  snapshot_body        text not null default '',
  snapshot_keywords    text[] not null default '{}',
  snapshot_subject_key text not null default '',
  snapshot_sha256      text not null default '',
  snapshot_version     int not null default 1,
  snapshot_label_ids   int[] not null default '{}',
  snapshot_epoch       int,
  snapshot_untrusted   boolean not null default false,
  rationale            text not null default '',
  requested_by         text not null,
  source_task_id       text references task(task_id) on delete set null,
  untrusted_source     boolean not null default false,
  stages               jsonb not null default '[]'::jsonb,
  current_stage        int not null default 0,
  allow_self_approve   boolean not null default false,
  reminder_hours       int not null default 24 check (reminder_hours between 1 and 720),
  ttl_hours            int not null default 168 check (ttl_hours between 1 and 2160),
  status               text not null default 'pending'
    check (status in ('pending', 'approved', 'applied', 'declined', 'expired', 'cancelled')),
  decision_reason      text,
  applied_memory_id    text references memory(memory_id) on delete set null,
  applied_at           timestamptz,
  created_at           timestamptz not null default now(),
  updated_at           timestamptz not null default now()
);
create index if not exists memory_change_req_status_idx on memory_change_request (status, created_at desc);
create index if not exists memory_change_req_source_idx on memory_change_request (source_memory_id, status);
create index if not exists memory_change_req_task_idx on memory_change_request (source_task_id) where source_task_id is not null;

-- Metadata-only / hash-redacted WORM audit for memory_change_request whenever source_scope is personal/session
-- OR request_kind is remove_active (C3 & N-M2: zero personal/session plaintext or free-text reason in WORM audit,
-- including inside stages[*].reason!).
create or replace function conclave_record_memory_change_audit_event() returns trigger
language plpgsql as $$
declare
  src jsonb := case when tg_op = 'DELETE' then to_jsonb(old) else to_jsonb(new) end;
  rid text := coalesce(src ->> 'request_id', '');
  act text := nullif(current_setting('conclave.actor', true), '');
  tid text := nullif(current_setting('conclave.trace_id', true), '');
  clean_stages jsonb;
  payload jsonb;
begin
  if coalesce(src ->> 'source_scope', '') in ('personal', 'session') or coalesce(src ->> 'request_kind', '') = 'remove_active' then
    select coalesce(jsonb_agg(elem - 'reason'), '[]'::jsonb)
    into clean_stages
    from jsonb_array_elements(coalesce(src -> 'stages', '[]'::jsonb)) as elem;
    payload := (src - 'snapshot_title' - 'snapshot_body' - 'snapshot_keywords' - 'snapshot_subject_key' - 'rationale' - 'decision_reason')
      || jsonb_build_object('stages', clean_stages);
  else
    payload := src;
  end if;
  if act is not null then
    payload := payload || jsonb_build_object('_actor', act);
  end if;
  if tid is not null then
    payload := payload || jsonb_build_object('_trace_id', tid);
  end if;
  insert into audit_event (stream, record_id, op, record, trace_id)
  values ('memory_change_request', rid, lower(tg_op), payload, tid);
  return coalesce(new, old);
end;
$$;

drop trigger if exists trg_audit_memory_change_request on memory_change_request;
create trigger trg_audit_memory_change_request after insert or update or delete on memory_change_request
  for each row execute function conclave_record_memory_change_audit_event();

-- Metadata-only WORM audit for memory_share (never copies accepted_title/accepted_body/note into WORM audit).
create or replace function conclave_record_memory_share_audit_event() returns trigger
language plpgsql as $$
declare
  src jsonb := (case when tg_op = 'DELETE' then to_jsonb(old) else to_jsonb(new) end) - 'accepted_title' - 'accepted_body' - 'note';
  rid text := coalesce(src ->> 'share_id', '');
  act text := nullif(current_setting('conclave.actor', true), '');
  tid text := nullif(current_setting('conclave.trace_id', true), '');
begin
  if act is not null then
    src := src || jsonb_build_object('_actor', act);
  end if;
  if tid is not null then
    src := src || jsonb_build_object('_trace_id', tid);
  end if;
  insert into audit_event (stream, record_id, op, record, trace_id)
  values ('memory_share', rid, lower(tg_op), src, tid);
  return coalesce(new, old);
end;
$$;

drop trigger if exists trg_audit_memory_share on memory_share;
create trigger trg_audit_memory_share after insert or update or delete on memory_share
  for each row execute function conclave_record_memory_share_audit_event();

-- Pluggable embeddings (OpenRouter or Local ONNX FastEmbed; unbounded vector dims allow zero-DDL model swaps).
create table if not exists memory_embedding (
  memory_id      text not null references memory(memory_id) on delete cascade,
  model_id       text not null,
  dims           int not null check (dims between 32 and 4096),
  content_sha256 text not null,
  embedding      vector not null,
  updated_at     timestamptz not null default now(),
  primary key (memory_id, model_id)
);
create index if not exists memory_embedding_model_idx on memory_embedding (model_id, memory_id);

-- Unaudited lightweight usage counters (kept off `memory` so reads never trigger WORM audit bloat).
create table if not exists memory_usage (
  memory_id    text primary key references memory(memory_id) on delete cascade,
  hit_count    bigint not null default 0,
  last_used_at timestamptz
);

-- Idempotency table for agent memory write tools (`memory__remember`, `memory__update`, `memory__request_removal`).
create table if not exists memory_tool_call (
  task_id    text not null references task(task_id) on delete cascade,
  call_id    text not null,
  tool       text not null,
  response   jsonb not null,
  created_at timestamptz not null default now(),
  primary key (task_id, call_id)
);

do $$ begin
  if exists (select 1 from pg_roles where rolname = 'conclave_core') then
    grant select, insert, update, delete on memory_evidence to conclave_core;
    grant select, insert, update, delete on memory_version to conclave_core;
    grant select, insert, update, delete on memory_share to conclave_core;
    grant select, insert, update, delete on memory_change_request to conclave_core;
    grant select, insert, update, delete on memory_embedding to conclave_core;
    grant select, insert, update, delete on memory_usage to conclave_core;
    grant select, insert, update, delete on memory_tool_call to conclave_core;
  end if;
end $$;
