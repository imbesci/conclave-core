-- 0080_team_boards.sql: several widgets shared as one board, which its people open next to their own Home.
--
-- * A board is a run of `widget_share` rows of kind 'board' with one `board_id`: a second person checks each version, and
--   the one that is 'approved' is what people see until the next is approved.
-- * Whoever opens a board gets a copy of its widgets (`widget.share_id`), so each reads with that person's own access and
--   keeps its own answers. The copies go when the version ends.

alter table widget_share alter column widget_id drop not null;
alter table widget_share add column if not exists board_id text;
alter table widget_share drop constraint if exists widget_share_kind_check;
alter table widget_share add constraint widget_share_kind_check check (kind in ('layout', 'connected', 'board'));
alter table widget_share drop constraint if exists widget_share_board_check;
alter table widget_share add constraint widget_share_board_check
  check ((kind = 'board') = (board_id is not null) and (kind = 'board') = (widget_id is null));
create unique index if not exists widget_share_board_pending_idx on widget_share (board_id) where status = 'pending';
create unique index if not exists widget_share_board_live_idx on widget_share (board_id) where status = 'approved';
create index if not exists widget_share_owner_boards_idx on widget_share (requested_by) where kind = 'board';

alter table widget add column if not exists share_id text references widget_share (share_id) on delete cascade;
create index if not exists widget_share_copies_idx on widget (share_id, owner_id) where share_id is not null;
