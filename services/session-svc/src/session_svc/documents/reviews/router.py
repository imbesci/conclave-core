"""Applying comments as a new version, and editing a document directly.

"Apply comments" starts one background run that returns exact edits for each comment. The agent never touches the file:
for documents kept as text the edits are made here, and for Office files the edge picks them up, writes them into the
file (tracked changes in Word, cell edits in Excel) and reports back. Either way an edit whose old text is no longer
there is refused, and nothing is saved over a version somebody else saved in the meantime.
"""

from __future__ import annotations

from conclave_db import Database
from fastapi import APIRouter

from session_svc.documents.reviews.applying import _reap_dead_reviews, _shown
from session_svc.documents.reviews.routes.applying import add_applying_routes
from session_svc.documents.reviews.routes.direct_edits import add_direct_edits_routes
from session_svc.documents.reviews.routes.reading import add_reading_routes
from session_svc.documents.reviews.routes.worker import add_worker_routes


def build_reviews_router(db: Database) -> APIRouter:
    router = APIRouter()
    add_applying_routes(router, db, _reap_dead_reviews, _shown)
    add_reading_routes(router, db, _reap_dead_reviews, _shown)
    add_worker_routes(router, db)
    add_direct_edits_routes(router, db)
    return router
