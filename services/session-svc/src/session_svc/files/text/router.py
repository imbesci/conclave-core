"""The text of uploaded files: stored in sections, read in the background, and shown a page at a time.

A file is registered first, with its bytes already in storage. If its text wasn't sent along, the edge claims it here,
reads it, and posts the text back in batches (``append``), then ``finish`` or ``fail``. A claim that goes quiet is given
to someone else, so a crashed reader delays a file but never loses it. ``notice`` says, in words a person can act on,
what a reader left out: nothing is cut without saying so. ``file.text_ready`` and ``file.text_failed`` events tell other
features when a file's text can be used.
"""

from __future__ import annotations

from conclave_db import Database
from fastapi import APIRouter

from session_svc.files.text.routes.reading_jobs import add_reading_jobs_routes
from session_svc.files.text.routes.viewing import add_viewing_routes


def build_file_text_router(db: Database) -> APIRouter:
    router = APIRouter()
    add_reading_jobs_routes(router, db)
    add_viewing_routes(router, db)
    return router
