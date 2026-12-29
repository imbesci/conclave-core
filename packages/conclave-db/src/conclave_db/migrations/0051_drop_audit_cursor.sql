-- 0051_drop_audit_cursor.sql: `audit_cursor` was the watermark of the audit export before 0004. Since then
-- `audit_event.exported` says what has been sent, and nothing reads or writes this table.
set local lock_timeout = '10s';

drop table if exists audit_cursor;
