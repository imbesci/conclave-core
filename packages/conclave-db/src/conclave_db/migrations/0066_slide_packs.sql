-- 0066_slide_packs.sql: Scoped corporate PowerPoint slide packs (global / division / group / space)
-- with per-scope defaults, attached brand assets (logos & custom fonts), pre-indexed layout/theme/accessible-icon
-- catalog, IFC label propagation, and WORM audit trail.

-- 1. Permission: `slide_packs.manage` granted to super_admin, platform_admin, and division_admin.
update access_role
set permissions = array_append(permissions, 'slide_packs.manage'),
    updated_at = now()
where role_id in ('super_admin', 'platform_admin', 'division_admin')
  and not ('slide_packs.manage' = any(permissions));

-- 2. Scoped corporate slide pack registry.
create table if not exists slide_pack (
  pack_id             text primary key,
  slug                text not null,
  scope               text not null check (scope in ('global', 'division', 'group', 'space')),
  division_id         text references division (division_id) on delete cascade,
  group_id            text references acg_group (group_id) on delete cascade,
  space_id            text references space (space_id) on delete cascade,
  created_epoch       int not null default 0,
  name                text not null,
  description         text not null default '',
  when_to_use         text not null default '',
  tags                text[] not null default '{}',
  is_default          boolean not null default false,
  enabled             boolean not null default true,
  label_ids           int[] not null default '{}',
  template_uri        text not null,
  template_filename   text not null,
  template_sha256     text not null,
  template_size_bytes bigint not null check (template_size_bytes > 0),
  logo_light_uri      text,
  logo_light_filename text,
  logo_light_sha256   text,
  logo_dark_uri       text,
  logo_dark_filename  text,
  logo_dark_sha256    text,
  logo_position       text not null default 'top_right'
    check (logo_position in ('top_right', 'top_left', 'bottom_right', 'bottom_left', 'none')),
  logo_width_in       double precision check (logo_width_in is null or (logo_width_in >= 0.4 and logo_width_in <= 4.0)),
  brand_name          text not null default '',
  footer_text         text not null default '',
  fonts               jsonb not null default '[]'::jsonb,
  catalog             jsonb not null default '{}'::jsonb,
  version             int not null default 1 check (version >= 1),
  created_by          text not null,
  updated_by          text not null,
  created_at          timestamptz not null default now(),
  updated_at          timestamptz not null default now(),
  archived_at         timestamptz,
  constraint slide_pack_scope_target_chk check (
    (scope = 'global'   and division_id is null and group_id is null and space_id is null) or
    (scope = 'division' and division_id is not null and group_id is null and space_id is null) or
    (scope = 'group'    and group_id is not null and division_id is null and space_id is null) or
    (scope = 'space'    and space_id is not null and division_id is null and group_id is null)
  )
);

-- Unique active slug per scope target.
create unique index if not exists slide_pack_global_slug_uq
  on slide_pack (slug) where scope = 'global' and archived_at is null;
create unique index if not exists slide_pack_division_slug_uq
  on slide_pack (division_id, slug) where scope = 'division' and archived_at is null;
create unique index if not exists slide_pack_group_slug_uq
  on slide_pack (group_id, slug) where scope = 'group' and archived_at is null;
create unique index if not exists slide_pack_space_slug_uq
  on slide_pack (space_id, slug) where scope = 'space' and archived_at is null;

-- At most one active default slide pack per scope target.
create unique index if not exists slide_pack_global_default_uq
  on slide_pack ((1)) where scope = 'global' and is_default and enabled and archived_at is null;
create unique index if not exists slide_pack_division_default_uq
  on slide_pack (division_id) where scope = 'division' and is_default and enabled and archived_at is null;
create unique index if not exists slide_pack_group_default_uq
  on slide_pack (group_id) where scope = 'group' and is_default and enabled and archived_at is null;
create unique index if not exists slide_pack_space_default_uq
  on slide_pack (space_id) where scope = 'space' and is_default and enabled and archived_at is null;

create index if not exists slide_pack_scope_idx
  on slide_pack (scope, enabled, is_default) where archived_at is null;
create index if not exists slide_pack_division_idx
  on slide_pack (division_id) where division_id is not null and archived_at is null;
create index if not exists slide_pack_group_idx
  on slide_pack (group_id) where group_id is not null and archived_at is null;
create index if not exists slide_pack_space_idx
  on slide_pack (space_id) where space_id is not null and archived_at is null;

drop trigger if exists trg_audit_slide_pack on slide_pack;
create trigger trg_audit_slide_pack after insert or update or delete on slide_pack
  for each row execute function conclave_record_audit_event('slide_pack', 'pack_id');

do $$ begin
  if exists (select 1 from pg_roles where rolname = 'conclave_core') then
    grant select, insert, update, delete on slide_pack to conclave_core;
  end if;
end $$;
