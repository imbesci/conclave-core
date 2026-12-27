-- 0041_space_title_source.sql: track how a space got its title ('default', 'pending', 'fallback', 'auto', 'user')
-- so a solo LLM call can auto-name a newly created personal session from its first prompt without ever
-- overwriting an explicit user rename.

alter table space
  add column if not exists title_source text not null default 'default'
  check (title_source in ('default', 'pending', 'fallback', 'auto', 'user'));

update space
set title_source = 'user'
where title_customized and title_source = 'default';
