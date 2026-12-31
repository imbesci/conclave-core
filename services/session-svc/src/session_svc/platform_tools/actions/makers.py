from __future__ import annotations

from session_svc.platform_tools.actions.administration import (
    AdminProposeFeatureIn,
    ComplianceProposeIn,
    _admin_feat_card,
    _admin_feat_make,
    _comp_propose_card,
    _comp_propose_make,
)
from session_svc.platform_tools.actions.calculators import (
    CalcProposePromotionIn,
    _calc_promo_card,
    _calc_promo_find,
    _calc_promo_make,
)
from session_svc.platform_tools.actions.comments import (
    CommentAddIn,
    CommentResolveIn,
    _comment_add_card,
    _comment_add_find,
    _comment_add_make,
    _comment_resolve_card,
    _comment_resolve_find,
    _comment_resolve_make,
)
from session_svc.platform_tools.actions.digest import (
    DigestMarkIn,
    _digest_mark_card,
    _digest_mark_find,
    _digest_mark_make,
)
from session_svc.platform_tools.actions.file_import import (
    FileSourceImportIn,
    _fs_import_card,
    _fs_import_find,
    _fs_import_make,
)
from session_svc.platform_tools.actions.forking import ForkRoomIn, _fork_card, _fork_find, _fork_make
from session_svc.platform_tools.actions.grids import (
    GridAddColumnsIn,
    GridAddFilesIn,
    GridRerunIn,
    GridStopIn,
    _grid_add_cols_card,
    _grid_add_cols_find,
    _grid_add_cols_make,
    _grid_add_files_card,
    _grid_add_files_find,
    _grid_add_files_make,
    _grid_rerun_card,
    _grid_rerun_find,
    _grid_rerun_make,
    _grid_stop_card,
    _grid_stop_find,
    _grid_stop_make,
)
from session_svc.platform_tools.actions.memory import (
    MemoryPinIn,
    MemoryUnpinIn,
    _mem_pin_card,
    _mem_pin_find,
    _mem_pin_make,
    _mem_unpin_card,
    _mem_unpin_find,
    _mem_unpin_make,
)
from session_svc.platform_tools.actions.monitors import (
    MonitorFollowIn,
    MonitorIdIn,
    MonitorUpdateIn,
    _mon_check_now_card,
    _mon_check_now_make,
    _mon_delete_card,
    _mon_delete_make,
    _mon_find,
    _mon_follow_card,
    _mon_follow_make,
    _mon_resume_card,
    _mon_resume_make,
    _mon_update_card,
    _mon_update_make,
)
from session_svc.platform_tools.actions.notifications import (
    NotificationsManageIn,
    _notif_card,
    _notif_find,
    _notif_make,
)
from session_svc.platform_tools.actions.reviews import (
    ReviewApplyCommentsIn,
    _review_apply_card,
    _review_apply_find,
    _review_apply_make,
)
from session_svc.platform_tools.actions.room_settings import (
    PromoteItemIn,
    UpdateRoomIn,
    _promote_card,
    _promote_find,
    _promote_make,
    _update_room_card,
    _update_room_find,
    _update_room_make,
)
from session_svc.platform_tools.actions.rooms import (
    CreateRoomIn,
    InviteMemberIn,
    _create_room_card,
    _create_room_find,
    _create_room_make,
    _invite_card,
    _invite_find,
    _invite_make,
)
from session_svc.platform_tools.actions.workflows import (
    WorkflowRunIn,
    _wf_run_card,
    _wf_run_find,
    _wf_run_make,
)
from session_svc.platform_tools.making.makers import MAKERS
from session_svc.platform_tools.making.proposals import Maker

PLATFORM_ACTION_MAKERS: dict[str, Maker] = {
    "conclave.create_room": Maker(CreateRoomIn, _create_room_card, _create_room_make, _create_room_find),
    "conclave.invite_member": Maker(InviteMemberIn, _invite_card, _invite_make, _invite_find),
    "conclave.fork_room": Maker(ForkRoomIn, _fork_card, _fork_make, _fork_find),
    "conclave.update_room": Maker(UpdateRoomIn, _update_room_card, _update_room_make, _update_room_find),
    "conclave.promote_item": Maker(PromoteItemIn, _promote_card, _promote_make, _promote_find),
    "grids.add_columns": Maker(
        GridAddColumnsIn, _grid_add_cols_card, _grid_add_cols_make, _grid_add_cols_find
    ),
    "grids.add_files": Maker(
        GridAddFilesIn, _grid_add_files_card, _grid_add_files_make, _grid_add_files_find
    ),
    "grids.rerun": Maker(GridRerunIn, _grid_rerun_card, _grid_rerun_make, _grid_rerun_find),
    "grids.stop": Maker(GridStopIn, _grid_stop_card, _grid_stop_make, _grid_stop_find),
    "monitors.update": Maker(MonitorUpdateIn, _mon_update_card, _mon_update_make, _mon_find),
    "monitors.resume": Maker(MonitorIdIn, _mon_resume_card, _mon_resume_make, _mon_find),
    "monitors.check_now": Maker(MonitorIdIn, _mon_check_now_card, _mon_check_now_make, _mon_find),
    "monitors.follow": Maker(MonitorFollowIn, _mon_follow_card, _mon_follow_make, _mon_find),
    "monitors.delete": Maker(MonitorIdIn, _mon_delete_card, _mon_delete_make, _mon_find),
    "calculators.propose_promotion": Maker(
        CalcProposePromotionIn, _calc_promo_card, _calc_promo_make, _calc_promo_find
    ),
    "workflows.run": Maker(WorkflowRunIn, _wf_run_card, _wf_run_make, _wf_run_find),
    "memory.pin": Maker(MemoryPinIn, _mem_pin_card, _mem_pin_make, _mem_pin_find),
    "memory.unpin": Maker(MemoryUnpinIn, _mem_unpin_card, _mem_unpin_make, _mem_unpin_find),
    "comments.add": Maker(CommentAddIn, _comment_add_card, _comment_add_make, _comment_add_find),
    "comments.resolve": Maker(
        CommentResolveIn, _comment_resolve_card, _comment_resolve_make, _comment_resolve_find
    ),
    "reviews.apply_comments": Maker(
        ReviewApplyCommentsIn, _review_apply_card, _review_apply_make, _review_apply_find
    ),
    "file_sources.import": Maker(FileSourceImportIn, _fs_import_card, _fs_import_make, _fs_import_find),
    "digest.mark": Maker(DigestMarkIn, _digest_mark_card, _digest_mark_make, _digest_mark_find),
    "notifications.manage": Maker(NotificationsManageIn, _notif_card, _notif_make, _notif_find),
    "admin.propose_feature_request": Maker(AdminProposeFeatureIn, _admin_feat_card, _admin_feat_make),
    "compliance.propose_request": Maker(ComplianceProposeIn, _comp_propose_card, _comp_propose_make),
}


def register_platform_actions() -> None:
    """Register all 26 approval-gated platform action makers into ``platform_making.MAKERS``."""
    MAKERS.update(PLATFORM_ACTION_MAKERS)
