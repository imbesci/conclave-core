-- 0062_baseline_hardening.sql: what the service may change in two tables that are otherwise only added to, and a
-- sequence that must lie ahead of every event.
--
-- * `monitor_reading`: a reading that was kept as "0.95%" from a fraction is put right as 95%
--   (session_svc.monitor_checks._correct_fractions). 0022 took `update` from the service, so that failed. It may now
--   change the six columns a value is kept in and no other: which monitor, check, room, subject and figure a reading
--   belongs to, its labels, status, date, evidence and time stay as they were written, and no reading can be deleted.
--   Every such correction is written to the audit ledger, as every new reading already was.
-- * `domain_event`: 0002 gives the service `update` on every new table, so it could rewrite a stored event: whom it
--   is from, how far it is trusted, its kind, labels and payload. It may now only give an event the id a workflow
--   run names it by (`bus_event_id`), which is the one update the code makes.
-- * 0061 put events back under their old numbers. The sequence that numbers new events is moved past all of them,
--   so that no new event is ever refused for a number that is taken.
--
-- Safe while services of the previous version run, and safe to run again.
set local lock_timeout = '10s';

drop trigger if exists trg_audit_monitor_reading on monitor_reading;
create trigger trg_audit_monitor_reading after insert or update on monitor_reading
  for each row execute function conclave_record_audit_event('monitor_reading', 'reading_id');

do $$ begin
  if exists (select 1 from pg_roles where rolname = 'conclave_core') then
    grant update (kind, value, step, currency, shown, how) on monitor_reading to conclave_core;
    revoke delete, truncate on monitor_reading from conclave_core;
    -- Revoking it for the table takes it from every column too, so the one column is granted afterwards.
    revoke update on domain_event from conclave_core;
    grant update (bus_event_id) on domain_event to conclave_core;
  end if;
end $$;

-- Only ever forwards, and nothing at all while there are no events.
select setval(pg_get_serial_sequence('domain_event', 'event_id'), m.last_id, true)
from (select max(event_id) as last_id from domain_event) m, domain_event_event_id_seq s
where m.last_id >= s.last_value;
