-- 0081_page_items.sql: what people save on a published page, such as a ticked task, a vote or a name on a list.
--
-- * It belongs to the page and not to a version, so it stays when a new version is published.
-- * Whoever can open the page can add, change and remove shared items. Each keeps the name of who saved it last.
-- * `private_to` is '' for a shared item, or the one person it is for.
-- * A removed item stays a while without its value, so that pages that are open see that something changed.

create sequence if not exists shared_page_item_rev;
create table if not exists shared_page_item (
  item_id    text primary key,
  page_id    text not null references shared_page (page_id) on delete cascade,
  private_to text not null default '',
  key        text not null,
  value      jsonb,
  saved_by   text not null references principal (principal_id) on delete cascade,
  rev        bigint not null default nextval('shared_page_item_rev'),  -- goes up with every change
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  unique (page_id, private_to, key)
);

drop trigger if exists trg_audit_shared_page_item on shared_page_item;
create trigger trg_audit_shared_page_item after insert or update or delete on shared_page_item
  for each row execute function conclave_record_audit_event('shared_page_item', 'item_id');

do $$ begin
  if exists (select 1 from pg_roles where rolname = 'conclave_core') then
    grant select, insert, update, delete on shared_page_item to conclave_core;
    grant usage on sequence shared_page_item_rev to conclave_core;
  end if;
end $$;
