-- Remediation migration (0005):
-- 1. C1 backfill: stamp pre-0004 approval messages with their task's read_log labels and strip raw email `body`.
-- 2. N4 backfill: capture any rows written between the last pre-0004 audit_cursor and 0004 triggers into audit_event.
-- 3. M8 privilege hardening: restrict conclave_core UPDATE on audit_event to the `exported` column only.

update message m
set
  label_ids = coalesce(
    (select array_agg(distinct r.label_id order by r.label_id)
     from task t join read_log r on r.root_task_id = t.root_task_id
     where t.task_id = m.task_id),
    m.label_ids
  ),
  body = m.body - 'body'
where m.kind = 'approval' and (m.body ? 'body' or cardinality(m.label_ids) = 0);

-- Backfill any pre-trigger records since the last audit_cursor into audit_event (idempotent: skips already-logged ids).
do $$
declare
  c_msg timestamptz := coalesce((select last_ts from audit_cursor where stream = 'message'), '1970-01-01+00');
  c_rl  timestamptz := coalesce((select last_ts from audit_cursor where stream = 'read_log'), '1970-01-01+00');
  c_tm  timestamptz := coalesce((select last_ts from audit_cursor where stream = 'token_mint_log'), '1970-01-01+00');
  c_ap  timestamptz := coalesce((select last_ts from audit_cursor where stream = 'approval'), '1970-01-01+00');
  c_ee  timestamptz := coalesce((select last_ts from audit_cursor where stream = 'entitlement_event'), '1970-01-01+00');
  c_wc  timestamptz := coalesce((select last_ts from audit_cursor where stream = 'wall_crossing'), '1970-01-01+00');
  c_rr  timestamptz := coalesce((select last_ts from audit_cursor where stream = 'release_request'), '1970-01-01+00');
  c_ar  timestamptz := coalesce((select last_ts from audit_cursor where stream = 'artifact'), '1970-01-01+00');
begin
  insert into audit_event (stream, record_id, op, record)
  select 'message', m.message_id, 'backfill', to_jsonb(m) from message m
  where m.created_at > c_msg
    and not exists (select 1 from audit_event ae where ae.stream = 'message' and ae.record_id = m.message_id);

  insert into audit_event (stream, record_id, op, record)
  select 'read_log', r.id::text, 'backfill', to_jsonb(r) from read_log r
  where r.read_at > c_rl
    and not exists (select 1 from audit_event ae where ae.stream = 'read_log' and ae.record_id = r.id::text);

  insert into audit_event (stream, record_id, op, record)
  select 'token_mint_log', t.jti, 'backfill', to_jsonb(t) from token_mint_log t
  where t.created_at > c_tm
    and not exists (select 1 from audit_event ae where ae.stream = 'token_mint_log' and ae.record_id = t.jti);

  insert into audit_event (stream, record_id, op, record)
  select 'approval', a.approval_id, 'backfill', to_jsonb(a) from approval a
  where greatest(a.created_at, coalesce(a.decided_at, a.created_at)) > c_ap
    and not exists (select 1 from audit_event ae where ae.stream = 'approval' and ae.record_id = a.approval_id);

  insert into audit_event (stream, record_id, op, record)
  select 'entitlement_event', e.id::text, 'backfill', to_jsonb(e) from entitlement_event e
  where e.received_at > c_ee
    and not exists (select 1 from audit_event ae where ae.stream = 'entitlement_event' and ae.record_id = e.id::text);

  insert into audit_event (stream, record_id, op, record)
  select 'wall_crossing', w.crossing_id, 'backfill', to_jsonb(w) from wall_crossing w
  where greatest(w.created_at, coalesce(w.decided_at, w.created_at), coalesce(w.revoked_at, w.created_at)) > c_wc
    and not exists (select 1 from audit_event ae where ae.stream = 'wall_crossing' and ae.record_id = w.crossing_id);

  insert into audit_event (stream, record_id, op, record)
  select 'release_request', rr.release_id, 'backfill', to_jsonb(rr) from release_request rr
  where greatest(rr.created_at, coalesce(rr.decided_at, rr.created_at)) > c_rr
    and not exists (select 1 from audit_event ae where ae.stream = 'release_request' and ae.record_id = rr.release_id);

  insert into audit_event (stream, record_id, op, record)
  select 'artifact', a.artifact_id, 'backfill', to_jsonb(a) from artifact a
  where a.created_at > c_ar
    and not exists (select 1 from audit_event ae where ae.stream = 'artifact' and ae.record_id = a.artifact_id);
end $$;

-- Restrict conclave_core so it can only flip audit_event.exported (never rewrite audit_event.record or truncate).
do $$ begin
  if exists (select 1 from pg_roles where rolname = 'conclave_core') then
    revoke update, delete, truncate on audit_event from conclave_core;
    revoke delete, truncate on audit_export from conclave_core;
    grant select, insert on audit_event to conclave_core;
    grant update (exported) on audit_event to conclave_core;
  end if;
end $$;
