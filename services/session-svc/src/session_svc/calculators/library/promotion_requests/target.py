from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from conclave_labels import label_set_readable
from conclave_policy import groups_of, viewer_permitted
from fastapi import HTTPException

from session_svc.access.permissions import can
from session_svc.access.viewer_access.rooms import room_scope


@dataclass
class PromotionTarget:
    """Where a calculator is to be shared: a room, a group, a division or the whole firm."""

    scope: str
    slug: str
    space_id: str | None = None
    group_id: str | None = None
    division_id: str | None = None
    calc_id: str | None = None
    space: dict[str, Any] | None = None

    @classmethod
    def of_calculator(cls, calculator: dict[str, Any]) -> PromotionTarget:
        """Where the calculator is shared already."""
        return cls(
            scope=calculator["scope"],
            slug=calculator["slug"],
            space_id=calculator.get("space_id"),
            group_id=calculator.get("group_id"),
            division_id=calculator.get("division_id"),
            calc_id=calculator["calc_id"],
        )

    @property
    def owner_ids(self) -> tuple[str | None, str | None, str | None]:
        return self.space_id, self.group_id, self.division_id

    @property
    def is_private_room(self) -> bool:
        return self.scope == "space" and bool(self.space) and self.space.get("kind") == "private"

    def check_access(self, conn, person: str, divisions) -> None:
        """Refuse a target that does not exist or that the person does not belong to."""
        if self.scope == "space":
            self._check_room(conn, person)
        elif self.scope == "group":
            self._check_group(conn, person)
        elif self.scope == "division":
            self._check_division(conn, divisions)

    def _check_room(self, conn, person: str) -> None:
        if not self.space_id:
            raise HTTPException(400, "target_space_id is required when target_scope='space'")
        space, _epoch, _labels = room_scope(conn, self.space_id, person)
        if space.get("archived_at") is not None:
            raise HTTPException(409, "target space is archived")
        self.space = dict(space)

    def _check_group(self, conn, person: str) -> None:
        if not self.group_id:
            raise HTTPException(400, "target_group_id is required when target_scope='group'")
        if not conn.execute("select 1 from acg_group where group_id = %s", (self.group_id,)).fetchone():
            raise HTTPException(404, "unknown group")
        if self.group_id not in groups_of(conn, person) and not can(conn, person, "calculators.manage"):
            raise HTTPException(403, "you must belong to the target group to promote a calculator to it")

    def _check_division(self, conn, divisions) -> None:
        if not self.division_id:
            raise HTTPException(400, "target_division_id is required when target_scope='division'")
        if not conn.execute("select 1 from division where division_id = %s", (self.division_id,)).fetchone():
            raise HTTPException(404, "unknown division")
        if self.division_id not in divisions:
            raise HTTPException(403, "you do not have access to the target division")

    def find_existing(self, conn) -> dict[str, Any] | None:
        """The calculator that this one would replace. The caller may have named it."""
        by_slug = conn.execute(
            """
            select * from calculator_def
            where scope = %s and slug = %s and status <> 'archived'
              and space_id is not distinct from %s
              and group_id is not distinct from %s
              and division_id is not distinct from %s
            """,
            (self.scope, self.slug, *self.owner_ids),
        ).fetchone()
        if not self.calc_id:
            if by_slug:
                self.calc_id = by_slug["calc_id"]
            return by_slug
        named = conn.execute(
            "select * from calculator_def where calc_id = %s and status <> 'archived'", (self.calc_id,)
        ).fetchone()
        if not named or (
            named["scope"],
            named.get("space_id"),
            named.get("group_id"),
            named.get("division_id"),
        ) != (self.scope, *self.owner_ids):
            raise HTTPException(404, "target_calc_id not found in target scope")
        self.slug = named["slug"]
        return named

    def check_texts(self, conn, person: str, texts: list[str], label_ids) -> None:
        """Refuse when the calculator's own words may not be read by everybody at the target."""
        from session_svc.governance.content_guard.checking import (
            check_text_dlp_global,
            classify_and_check_room_content,
        )

        if self.scope == "space" and self.space is not None:
            classify_and_check_room_content(
                conn,
                space=self.space,
                actor=person,
                texts=texts,
                existing_label_ids=label_ids or [],
                epoch=int(self.space["current_epoch"]),
                enforce_actor=True,
                enforce_epoch=True,
                enforce_epoch_on_existing=True,
            )
        elif self.scope == "group" and self.group_id:
            self._check_texts_for_group(conn, person, texts)
        else:
            check_text_dlp_global(conn, texts=texts, actor=person)

    def _check_texts_for_group(self, conn, person: str, texts: list[str]) -> None:
        from session_svc.governance.content_guard.checking import (
            classify_text_to_label_ids,
            match_group_dlp_patterns,
        )

        label_ids = classify_text_to_label_ids(conn, texts)
        if not label_ids:
            return
        if not label_set_readable(label_ids, viewer_permitted(conn, person)):
            raise HTTPException(403, "This content is restricted and cannot be promoted here.")
        if not match_group_dlp_patterns(conn, texts) <= {self.group_id}:
            raise HTTPException(403, "This content is restricted and cannot be promoted to this group.")
