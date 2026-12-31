"""Pages: web pages people and agents publish from a session, each opened at a link of its own.

Who may open one:
* Its session. Where a page is made sets who it starts with: the people in that session who may read what the page was
  made from (`audience` 'session'), or its owner alone ('owner'). The room's own rules decide, through `room_scope`.
* People it was shared with. Sharing past the session is a request for ONE version, and a second person who can read that
  version and holds `pages.approve` decides it. Once approved, the people named may open that version even if they couldn't
  read the data behind it. Temporal looks after the request (`supervise`): reminders, and an end when nobody decides.

What a share can't do, checked at every opening and not only when it was asked for:
* It never crosses an ethical wall between the owner and the viewer, nor a label's `none_of`.
* Content of a group marked "never release" (deal walls) stays with people who may read that content anyway.
* A new version is not covered by an old approval. People the page was shared with stay on the version that was checked.

The page's HTML leaves here only for a ticket (`/open`), which lives two minutes: its frame has no way to sign in.
"""

from __future__ import annotations

from conclave_db import Database
from fastapi import APIRouter

from session_svc.pages.routes.agent_pages import add_agent_pages_routes
from session_svc.pages.routes.publishing import add_publishing_routes
from session_svc.pages.routes.sharing import add_sharing_routes


def build_pages_router(db: Database) -> APIRouter:
    router = APIRouter()
    add_publishing_routes(router, db)
    add_sharing_routes(router, db)
    add_agent_pages_routes(router, db)
    return router
