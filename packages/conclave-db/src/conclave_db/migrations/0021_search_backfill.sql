-- Fill `search_entry` for what was already there. A separate step, so the triggers of 0021_search.sql are committed
-- first: rows written meanwhile index themselves, and this only reads the source tables.

insert into search_entry (kind, ref_id, space_id, epoch, label_ids, author, created_at, tsv)
select case when m.kind = 'agent' then 'answer' else 'message' end, m.message_id, m.space_id, m.epoch, m.label_ids,
       case when m.kind = 'agent' then 'agent' else m.author end, m.created_at,
       conclave_search_vector(conclave_message_text(m.kind, m.body))
from message m
where btrim(conclave_message_text(m.kind, m.body)) <> ''
on conflict do nothing;

insert into search_entry (kind, ref_id, space_id, epoch, label_ids, author, created_at, tsv)
select 'note', n.memory_id, n.space_id, n.epoch, n.label_ids, n.created_by, n.created_at,
       conclave_search_vector(n.title || ' ' || n.body)
from memory n
on conflict do nothing;

insert into search_entry (kind, ref_id, parent_id, space_id, epoch, label_ids, author, created_at, tsv)
select 'file', c.chunk_id, a.artifact_id, a.space_id, a.epoch, a.label_ids, coalesce(a.uploaded_by, 'agent'), a.created_at,
       conclave_search_vector(c.heading || ' ' || c.text, a.title || ' ' || a.name)
from space_file_chunk c join artifact a using (artifact_id)
on conflict do nothing;

insert into search_entry (kind, ref_id, parent_id, space_id, epoch, label_ids, author, created_at, tsv)
select 'file', a.artifact_id, a.artifact_id, a.space_id, a.epoch, a.label_ids, coalesce(a.uploaded_by, 'agent'), a.created_at,
       conclave_search_vector(conclave_artifact_text(a.render_mode, a.inline_content), a.title || ' ' || a.name)
from artifact a
where coalesce(a.inline_content, '') <> ''
on conflict do nothing;

select gin_clean_pending_list(i) from unnest(array[
  'search_entry_message_idx', 'search_entry_answer_idx', 'search_entry_note_idx', 'search_entry_file_idx']) as i;
analyze search_entry;
