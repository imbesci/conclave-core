"""Building blocks every Conclave MCP server uses.

* ``TaskTokenVerifier``: accepts only ES256 task tokens the broker minted for this server (audience-bound;
  token passthrough is never possible because servers never forward the caller's token).
* ``guard``: inside a tool, confirms the token names this exact tool and its epoch is still live.
* ``labeled_tx``: a store connection opened for one call, with the epoch's permitted labels set so row-level
  security filters every query, even a buggy one.
* ``labeled_result``: the tool result plus ``_meta.conclave`` (label IDs, epoch, task) for the harness, after
  reporting the reads to core, which keeps the authoritative read log.
"""

from .artifacts import ArtifactStore
from .auth import TaskTokenVerifier, current_claims
from .changes import ChangeLogSpec, poll_change_log, prune_change_log, start_poll_loop
from .core_client import CoreClient, service_headers
from .guard import Guard
from .results import labeled_result, refused, text_result
from .server import build_server, serve
from .stores import labeled_tx

__all__ = [
    "ArtifactStore",
    "ChangeLogSpec",
    "CoreClient",
    "Guard",
    "TaskTokenVerifier",
    "build_server",
    "current_claims",
    "labeled_result",
    "labeled_tx",
    "poll_change_log",
    "prune_change_log",
    "refused",
    "serve",
    "service_headers",
    "start_poll_loop",
    "text_result",
]
