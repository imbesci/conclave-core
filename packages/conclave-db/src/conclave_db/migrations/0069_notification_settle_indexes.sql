-- migrate: no-transaction
-- 0069_notification_settle_indexes.sql:
-- Add partial expression indexes matching notification settle queries for feature requests,
-- calculator promotions, and monitors (mirroring notification_approval_idx in 0023_notifications.sql).
create index concurrently if not exists notification_feature_request_idx
  on notification ((source ->> 'feature_request_id')) where source ? 'feature_request_id';
create index concurrently if not exists notification_calculator_promotion_idx
  on notification ((source ->> 'calculator_promotion_id')) where source ? 'calculator_promotion_id';
create index concurrently if not exists notification_monitor_idx
  on notification ((source ->> 'monitor_id')) where source ? 'monitor_id';
