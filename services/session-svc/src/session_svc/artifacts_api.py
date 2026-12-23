"""Versioned interactive artifacts (charts, HTML/SVG/Mermaid/Markdown, Office versions) and anchored review comments.

Security & IFC invariants:
* Every interactive artifact created or revised by an agent inherits the task's authoritative `read_log` taint
  `label_ids` (plus monotonic union with parent labels on revision — taint can NEVER be stripped).
* On revision, parent taint is committed to `read_log` BEFORE applying surgical edits so failed probes can never
  read content without taint (M3).
* Every inline payload AND all metadata fields are scanned against credential patterns (with HTML-entity decoding
  and stateful tag stripping matching sandbox DLP parity) plus live `platform_config.export_deny_regex` (H5).
* Private-room `joined_epoch` bounds, `space_member` checks, and `viewer_permitted` label checks are enforced on
  detail reads, version histories, anchored comments (checking BOTH comment AND anchored artifact!), human
  save-back versions, and agent revision preflight checks (C1, C2, H4).
* Every mutation records transaction-local `conclave.actor` for WORM audit triggers and broadcasts a live event.
"""

from __future__ import annotations

import hashlib
import html
import json
import math
import re
import unicodedata
from typing import Any, Literal

from conclave_labels import Label, label_set_readable
from conclave_policy import intern_label, viewer_permitted
from conclave_service import EdgeOrCoreCaller, new_id, require_caller_roles
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from .compliance import expire_wall_crossings
from .config_api import check_tool_policy_allowed, has_role, latest_platform_config
from .epochs import epoch_info
from .live import hub
from .uploads import _division_upload_labels, _room_file_min_epoch

AgentsOrCoreCaller = require_caller_roles(
    "agents:conclave-agents-worker", "agents:conclave-agents-api", "core:conclave-core"
)

MAX_INLINE_ARTIFACT_BYTES = 200_000
MAX_CHART_DATA_ROWS = 200
MAX_CHART_SERIES = 8
MAX_ANCHOR_BYTES = 1024

VALID_INTERACTIVE_MODES = frozenset({"chart", "html", "svg", "mermaid", "markdown"})
VALID_CHART_TYPES = frozenset(
    {"bar", "grouped_bar", "stacked_bar", "line", "area", "waterfall", "scatter", "donut"}
)
_SAFE_NAME_RE = re.compile(r"[^A-Za-z0-9._ -]+")

# H5: Parity with sandbox-mcp's credential patterns (no leading \b before AKIA/ASIA so prefixed keys like kAKIA... match).
_CREDENTIAL_RES = [
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"(?:AKIA|ASIA)[0-9A-Z]{16}"),
    re.compile(r"(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{20,}"),
    re.compile(r"github_pat_[A-Za-z0-9_]{20,}"),
    re.compile(r"xox[baprs]-[0-9A-Za-z-]{10,}"),
]
# Linear O(N) possessive-quantifier JWT matcher (avoids quadratic backtracking on 200 KB of repeated 'eyJ').
_JWT_CAND_RE = re.compile(
    r"(?<![A-Za-z0-9_-])([A-Za-z0-9_-]++)(?=\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})"
)


def _has_jwt(text: str) -> bool:
    return any(0 <= m[1].find("eyJ") <= len(m[1]) - 13 for m in _JWT_CAND_RE.finditer(text))


def infer_render_mode(kind: str, name: str) -> str:
    k = (kind or "").strip().lower()
    if k in VALID_INTERACTIVE_MODES:
        return k
    if k in ("docx", "xlsx", "pptx", "pdf", "image", "csv", "json", "text"):
        return k
    ext = ("." + name.rsplit(".", 1)[-1].lower()) if "." in (name or "") else ""
    if ext in (".docx", ".doc", ".odt"):
        return "docx"
    if ext in (".xlsx", ".xlsm", ".xlsb", ".xls"):
        return "xlsx"
    if ext in (".pptx", ".ppt", ".odp"):
        return "pptx"
    if ext == ".pdf":
        return "pdf"
    if ext in (".png", ".jpg", ".jpeg", ".webp", ".gif"):
        return "image"
    if ext == ".svg":
        return "svg"
    if ext in (".html", ".htm"):
        return "html"
    if ext in (".mmd", ".mermaid"):
        return "mermaid"
    if ext in (".md", ".markdown") or k == "markdown":
        return "markdown"
    if ext == ".csv":
        return "csv"
    if ext == ".json":
        return "json"
    if ext == ".txt":
        return "text"
    return "file"


def effective_render_mode(stored_mode: str | None, kind: str, name: str) -> str:
    """Resolve effective viewer mode, upgrading legacy '' or 'file' rows via kind/name inference (H7/M12)."""
    sm = (stored_mode or "").strip().lower()
    if sm and sm != "file":
        return sm
    return infer_render_mode(kind, name)


def infer_mime_type(render_mode: str, name: str) -> str:
    ext = ("." + name.rsplit(".", 1)[-1].lower()) if "." in (name or "") else ""
    by_ext = {
        ".docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        ".xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        ".pptx": "application/vnd.openxmlformats-officedocument.presentationml.presentation",
        ".pdf": "application/pdf",
        ".png": "image/png",
        ".jpg": "image/jpeg",
        ".jpeg": "image/jpeg",
        ".webp": "image/webp",
        ".gif": "image/gif",
        ".svg": "image/svg+xml",
        ".html": "text/html; charset=utf-8",
        ".md": "text/markdown; charset=utf-8",
        ".csv": "text/csv; charset=utf-8",
        ".json": "application/json; charset=utf-8",
        ".txt": "text/plain; charset=utf-8",
    }
    if ext in by_ext:
        return by_ext[ext]
    by_mode = {
        "chart": "application/vnd.conclave.chart+json",
        "html": "text/html; charset=utf-8",
        "svg": "image/svg+xml",
        "mermaid": "text/vnd.mermaid",
        "markdown": "text/markdown; charset=utf-8",
        "docx": by_ext[".docx"],
        "xlsx": by_ext[".xlsx"],
        "pptx": by_ext[".pptx"],
        "pdf": by_ext[".pdf"],
        "image": "image/png",
        "csv": by_ext[".csv"],
        "json": by_ext[".json"],
        "text": by_ext[".txt"],
    }
    return by_mode.get(render_mode, "application/octet-stream")


def _strip_tags_simple(text: str) -> str:
    """Strict O(N) linear equivalent of re.sub(r'<[^>]*>', '', text) — zero quadratic backtracking on '<'*200_000."""
    out: list[str] = []
    pos = 0
    n = len(text)
    while pos < n:
        lt = text.find("<", pos)
        if lt == -1:
            out.append(text[pos:])
            break
        gt = text.find(">", lt + 1)
        if gt == -1:
            out.append(text[pos:])
            break
        if lt > pos:
            out.append(text[pos:lt])
        pos = gt + 1
    return "".join(out)


def _strip_tags_stateful(text: str) -> str:
    """Linear-time HTML/XML tag & comment stripper (L16: handles quoted '>' inside attributes and '<!-- > -->',
    and only enters tag mode on valid tag/comment openers so prose like `EBITDA < 5 isn't met` never stalls)."""
    out: list[str] = []
    pos = 0
    n = len(text)
    while pos < n:
        lt = text.find("<", pos)
        if lt == -1:
            out.append(text[pos:])
            break
        if lt > pos:
            out.append(text[pos:lt])
        # HTML/XML comment: scan until '-->' (not stopping on bare '>' inside comment!).
        if text.startswith("<!--", lt):
            end_c = text.find("-->", lt + 4)
            if end_c == -1:
                break
            pos = end_c + 3
            continue
        # Only treat `<` as a tag opener when followed by an ASCII letter or `/`, `?`, `!`.
        if lt + 1 >= n or not (text[lt + 1].isalpha() or text[lt + 1] in ("/", "?", "!")):
            out.append("<")
            pos = lt + 1
            continue
        # Element tag: track single/double quotes so `<b title=">">` doesn't terminate early.
        i = lt + 1
        quote: str | None = None
        while i < n:
            ch = text[i]
            if quote:
                if ch == quote:
                    quote = None
            elif ch in ('"', "'"):
                quote = ch
            elif ch == ">":
                i += 1
                break
            i += 1
        pos = i
    return "".join(out)


def _scan_text_variants(text: str, extra_regex: str) -> str | None:
    """Scan raw text, HTML-entity-decoded text, classic tag-stripped text, and quote/comment-aware tag-stripped text (H5/L16)."""
    variants = [text]
    if "&" in text:
        variants.append(html.unescape(text))
    if "<" in text:
        simple = _strip_tags_simple(text)
        variants.append(simple)
        if "&" in simple:
            variants.append(html.unescape(simple))
        stripped = _strip_tags_stateful(text)
        if stripped != simple:
            variants.append(stripped)
            if "&" in stripped:
                variants.append(html.unescape(stripped))
    for v in variants:
        for rx in _CREDENTIAL_RES:
            if rx.search(v):
                return "artifact refused: output contains a credential or private key pattern"
        if "eyJ" in v and _has_jwt(v):
            return "artifact refused: output contains a credential or private key pattern"
        if extra_regex:
            try:
                if re.search(extra_regex, v, re.IGNORECASE | re.DOTALL):
                    return "artifact refused: output matched platform export_deny_regex policy"
            except re.error:
                return "artifact refused: malformed platform export_deny_regex"
    return None


def _scan_inline_dlp(conn, *texts: str) -> str | None:
    """Fail-closed credential + live export_deny_regex check across raw, canonical, and metadata strings."""
    pc = latest_platform_config(conn)
    extra = str(pc.get("export_deny_regex") or "").strip()
    for t in texts:
        if not t:
            continue
        blocked = _scan_text_variants(t, extra)
        if blocked:
            return blocked
    return None


_INVISIBLE_FILLER_CHARS = frozenset({"\u2800", "\u3164", "\u115f", "\u1160", "\uffa0", "\u034f", "\ufe0e", "\ufe0f"})


def _has_visible_text(text: str) -> bool:
    """Return True iff text contains at least one visible (non-whitespace, non-zero-width/filler/combining-only) char."""
    for ch in text:
        if ch.isspace() or ch in _INVISIBLE_FILLER_CHARS:
            continue
        if unicodedata.category(ch) in ("Cf", "Cc", "Cs", "Co", "Cn", "Zs", "Zl", "Zp", "Mn"):
            continue
        return True
    return False


def _validate_clean_strings(value: Any, *, max_depth: int = 32) -> None:
    """B3/M4/M13/MEDIUM-4: Recursively reject NUL bytes, lone surrogates, NaN/Infinity, and depth > 32 (400, never 500)."""
    stack: list[tuple[Any, int]] = [(value, 0)]
    steps = 0
    while stack:
        cur, depth = stack.pop()
        if depth > max_depth:
            raise HTTPException(400, f"request payload exceeds maximum nesting depth ({max_depth})")
        steps += 1
        if steps > 50_000:
            raise HTTPException(400, "request payload exceeds maximum nesting complexity")
        if isinstance(cur, str):
            if "\x00" in cur:
                raise HTTPException(400, "NUL bytes are not permitted in text fields")
            try:
                cur.encode("utf-8")
            except UnicodeEncodeError as exc:
                raise HTTPException(400, "invalid Unicode surrogate in text field") from exc
        elif isinstance(cur, float):
            if not math.isfinite(cur):
                raise HTTPException(400, "non-finite float (NaN/Infinity) is not permitted")
        elif isinstance(cur, dict):
            nd = depth + 1
            for k, v in cur.items():
                stack.append((k, nd))
                stack.append((v, nd))
        elif isinstance(cur, (list, tuple)):
            nd = depth + 1
            for item in cur:
                stack.append((item, nd))


def _validate_flat_anchor(anchor: dict[str, Any]) -> None:
    """B3: Require comment anchors to be a flat map of scalar values (prevents recursive serialization 500s)."""
    if len(anchor) > 16:
        raise HTTPException(400, "comment anchor may contain at most 16 fields")
    for k, v in anchor.items():
        if not isinstance(k, str) or len(k) > 64:
            raise HTTPException(400, "comment anchor keys must be strings up to 64 characters")
        if not isinstance(v, (str, int, float, bool, type(None))):
            raise HTTPException(400, "comment anchor values must be scalar (string, number, boolean, or null)")
        if isinstance(v, str) and len(v) > 256:
            raise HTTPException(400, "comment anchor string values must be at most 256 characters")
        if isinstance(v, float) and not math.isfinite(v):
            raise HTTPException(400, "comment anchor values must be finite numbers")


def _reject_nul(*values: Any) -> None:
    for v in values:
        if v is not None:
            _validate_clean_strings(v)


def _validate_chart_spec(raw: str) -> str:
    """Validate and canonicalize a structured Conclave Chart JSON spec (rejects NaN/Infinity/deep nesting/huge ints)."""
    try:
        obj = json.loads(raw)
    except (json.JSONDecodeError, ValueError, RecursionError, OverflowError) as exc:
        raise HTTPException(400, f"invalid chart JSON: {exc}") from exc
    if not isinstance(obj, dict):
        raise HTTPException(400, "chart spec must be a JSON object")
    _validate_clean_strings(obj)
    ctype = str(obj.get("type") or "bar").strip().lower()
    if ctype not in VALID_CHART_TYPES:
        raise HTTPException(400, f"unsupported chart type '{ctype}'; allowed: {sorted(VALID_CHART_TYPES)}")
    title = str(obj.get("title") or "").strip()[:160]
    subtitle = str(obj.get("subtitle") or "").strip()[:240]
    y_label = str(obj.get("yLabel") or obj.get("y_label") or "").strip()[:64]
    value_prefix = str(obj.get("valuePrefix") or obj.get("value_prefix") or "").strip()[:16]
    value_suffix = str(obj.get("valueSuffix") or obj.get("value_suffix") or "").strip()[:16]
    notes = str(obj.get("notes") or "").strip()[:500]

    raw_data = obj.get("data")
    if not isinstance(raw_data, list) or not raw_data:
        raise HTTPException(400, "chart spec requires a non-empty 'data' array")
    if len(raw_data) > MAX_CHART_DATA_ROWS:
        raise HTTPException(400, f"chart data exceeds {MAX_CHART_DATA_ROWS} rows")

    raw_series = obj.get("series")
    if not isinstance(raw_series, list) or not raw_series:
        raise HTTPException(400, "chart spec requires a non-empty 'series' array")
    if len(raw_series) > MAX_CHART_SERIES:
        raise HTTPException(400, f"chart spec supports at most {MAX_CHART_SERIES} series")

    clean_series: list[dict[str, Any]] = []
    series_keys: set[str] = set()
    for s in raw_series:
        if not isinstance(s, dict) or not str(s.get("key") or "").strip():
            raise HTTPException(400, "each chart series entry requires a non-empty 'key'")
        k = str(s["key"]).strip()[:64]
        if k in series_keys:
            continue
        series_keys.add(k)
        entry: dict[str, Any] = {"key": k, "label": str(s.get("label") or k).strip()[:80]}
        if s.get("color") and isinstance(s["color"], str) and re.match(r"^#[0-9a-fA-F]{3,8}$", s["color"].strip()):
            entry["color"] = s["color"].strip()
        clean_series.append(entry)

    # M7: When xKey is omitted, infer the first non-series label key from row 0 instead of dropping labels!
    raw_x = obj.get("xKey") or obj.get("x_key")
    if isinstance(raw_x, str) and raw_x.strip():
        x_key = raw_x.strip()[:64]
    else:
        first_row = raw_data[0] if isinstance(raw_data[0], dict) else {}
        inferred = next(
            (str(k).strip()[:64] for k in first_row if str(k) not in series_keys and str(k) not in ("isTotal", "is_total", "note")),
            "label",
        )
        x_key = inferred or "label"

    def _safe_float(val: Any, label: str) -> float:
        if isinstance(val, bool):
            raise HTTPException(400, f"non-numeric value for {label}")
        try:
            f = float(val)
        except (TypeError, ValueError, OverflowError) as exc:
            raise HTTPException(400, f"invalid numeric value for {label}") from exc
        if not math.isfinite(f):
            raise HTTPException(400, f"non-finite numeric value for {label}")
        return round(f, 6)

    clean_data: list[dict[str, Any]] = []
    for row in raw_data:
        if not isinstance(row, dict):
            raise HTTPException(400, "each chart data row must be an object")
        out_row: dict[str, Any] = {}
        x_val = row.get(x_key)
        if isinstance(x_val, (int, float)) and not isinstance(x_val, bool):
            out_row[x_key] = _safe_float(x_val, f"xKey '{x_key}'")
        else:
            out_row[x_key] = str(x_val if x_val is not None else "")[:80]
        if row.get("isTotal") or row.get("is_total"):
            out_row["isTotal"] = True
        if row.get("note"):
            out_row["note"] = str(row["note"])[:160]
        for sk in series_keys:
            v = row.get(sk)
            if v is None:
                continue
            out_row[sk] = _safe_float(v, f"series '{sk}'")
        clean_data.append(out_row)

    normalized = {
        "type": ctype,
        "title": title,
        "subtitle": subtitle,
        "xKey": x_key,
        "yLabel": y_label,
        "valuePrefix": value_prefix,
        "valueSuffix": value_suffix,
        "series": clean_series,
        "data": clean_data,
        **({"notes": notes} if notes else {}),
    }
    # H5: ensure_ascii=False preserves non-ASCII characters so export_deny_regex matches canonical JSON too!
    return json.dumps(normalized, separators=(",", ":"), allow_nan=False, ensure_ascii=False)


def _sanitize_content(conn, render_mode: str, content: str, *metadata_fields: str) -> tuple[str, str]:
    _reject_nul(content, *metadata_fields)
    raw_bytes = content.encode("utf-8")
    if len(raw_bytes) > MAX_INLINE_ARTIFACT_BYTES:
        raise HTTPException(413, f"interactive artifact exceeds {MAX_INLINE_ARTIFACT_BYTES // 1024} KB limit")
    if not content.strip():
        raise HTTPException(400, "artifact content cannot be empty")
    raw_content = content
    if render_mode == "chart":
        content = _validate_chart_spec(content)
    # H5: Scan BOTH raw input, canonical content, AND all metadata strings (title, name, description, summary).
    blocked = _scan_inline_dlp(conn, raw_content, content, *metadata_fields)
    if blocked:
        raise HTTPException(403, blocked)
    sha = "sha256:" + hashlib.sha256(content.encode("utf-8")).hexdigest()
    return content, sha


def _task_taint_labels(conn, task: dict, space: dict) -> list[int]:
    """Compute authoritative high-water-mark labels for a task from read_log (never trusts caller labels)."""
    rows = conn.execute(
        "select distinct label_id from read_log where root_task_id = %s order by label_id",
        (task["root_task_id"],),
    ).fetchall()
    lids = {int(r["label_id"]) for r in rows}
    lids |= set(_division_upload_labels(conn, space))
    if not lids:
        lids.add(int(intern_label(conn, Label.of([], []))))
    return sorted(lids)


class TaskArtifactCreateIn(BaseModel):
    render_mode: Literal["chart", "html", "svg", "mermaid", "markdown"]
    title: str = Field(min_length=1, max_length=160)
    name: str | None = Field(default=None, max_length=180)
    content: str = Field(min_length=1, max_length=MAX_INLINE_ARTIFACT_BYTES)
    description: str = Field(default="", max_length=400)
    summary: str = Field(default="", max_length=400)
    series_id: str | None = Field(default=None, max_length=120)
    parent_artifact_id: str | None = Field(default=None, max_length=120)


class ArtifactEditPatch(BaseModel):
    find: str = Field(min_length=1, max_length=40_000)
    replace: str = Field(max_length=40_000)


class TaskArtifactReviseIn(BaseModel):
    title: str | None = Field(default=None, max_length=160)
    content: str | None = Field(default=None, max_length=MAX_INLINE_ARTIFACT_BYTES)
    edits: list[ArtifactEditPatch] = Field(default_factory=list, max_length=25)
    summary: str = Field(default="", max_length=400)


class HumanArtifactVersionIn(BaseModel):
    uploaded_by: str = Field(min_length=1, max_length=120)
    uri: str = Field(min_length=1, max_length=1024)
    name: str | None = Field(default=None, max_length=240)
    kind: str | None = Field(default=None, max_length=40)
    size_bytes: int = Field(ge=0, le=50 * 1024 * 1024)
    page_count: int | None = Field(default=None, ge=0, le=5000)
    meta: dict[str, Any] = Field(default_factory=dict)
    chunks: list[dict[str, Any]] = Field(default_factory=list, max_length=250)
    note: str = Field(default="", max_length=500)
    post_message: bool = True


class ArtifactCommentIn(BaseModel):
    author: str = Field(min_length=1, max_length=120)
    body: str = Field(min_length=1, max_length=2000)
    anchor: dict[str, Any] = Field(default_factory=dict)


class ArtifactCommentPatchIn(BaseModel):
    actor: str = Field(min_length=1, max_length=120)
    status: Literal["open", "resolved"]


class ArtifactReviseCheckIn(BaseModel):
    viewer: str = Field(min_length=1, max_length=120)
    include_open_comments: bool = True


def _default_filename(title: str, render_mode: str) -> str:
    ext = {"chart": ".chart.json", "html": ".html", "svg": ".svg", "mermaid": ".mmd", "markdown": ".md"}[render_mode]
    slug = re.sub(r"[^a-zA-Z0-9._-]+", "-", title.strip()).strip("-.").lower()[:64] or "artifact"
    return slug if slug.endswith(ext) else f"{slug}{ext}"


def build_artifacts_router(db, _space_fn) -> APIRouter:
    router = APIRouter()

    def _require_viewer_artifact(conn, space_id: str, artifact_id: str, viewer: str) -> tuple[dict, dict, dict, set[int]]:
        p = conn.execute("select active from principal where principal_id = %s", (viewer,)).fetchone()
        if not p or not p.get("active", True):
            raise HTTPException(403, "account is inactive")
        expire_wall_crossings(conn, space_id=space_id)
        space = _space_fn(conn, space_id, for_update=False)
        mem = conn.execute(
            "select joined_epoch from space_member where space_id = %s and principal_id = %s",
            (space_id, viewer),
        ).fetchone()
        if not mem:
            raise HTTPException(404, "unknown artifact")
        art = conn.execute(
            "select * from artifact where artifact_id = %s and space_id = %s",
            (artifact_id, space_id),
        ).fetchone()
        if not art:
            raise HTTPException(404, "unknown artifact")
        if space["kind"] == "private" and art["epoch"] < mem["joined_epoch"]:
            raise HTTPException(404, "unknown artifact")
        mine = set(viewer_permitted(conn, viewer))
        if not label_set_readable(art["label_ids"], mine):
            raise HTTPException(404, "unknown artifact")
        return space, mem, art, mine

    @router.get("/v1/tasks/{task_id}/artifacts/{artifact_id}")
    def read_task_artifact(task_id: str, artifact_id: str, _=AgentsOrCoreCaller) -> dict:
        """Read an existing room artifact's inline content + open review comments inside the task's IFC envelope (HIGH 5).

        Records read_log taint for the artifact AND visible open comments BEFORE returning.
        """
        _reject_nul(artifact_id)
        with db.tx() as conn:
            task = conn.execute("select * from task where task_id = %s", (task_id,)).fetchone()
            if not task:
                raise HTTPException(404, "unknown task")
            space = _space_fn(conn, task["space_id"], for_update=False)
            ep = epoch_info(conn, space["space_id"], task["epoch"])
            if (
                task["status"] != "running"
                or task["epoch"] != space["current_epoch"]
                or not ep
                or ep["end_reason"] == "revocation"
            ):
                raise HTTPException(409, "task is no longer active in the current epoch")
            blocked_pol = check_tool_policy_allowed(conn, task, space, "artifacts.read")
            if blocked_pol:
                raise HTTPException(403, blocked_pol)

            art = conn.execute(
                "select * from artifact where artifact_id = %s and space_id = %s",
                (artifact_id, space["space_id"]),
            ).fetchone()
            if not art:
                raise HTTPException(404, "unknown artifact")
            min_ep = _room_file_min_epoch(conn, space)
            if space["kind"] == "private" and (art["epoch"] < min_ep or art["epoch"] > task["epoch"]):
                raise HTTPException(404, "unknown artifact")
            permitted = set(ep["permitted_label_ids"])
            if not label_set_readable(art["label_ids"], permitted):
                raise HTTPException(404, "unknown artifact")

            rmode = effective_render_mode(art.get("render_mode"), art["kind"], art["name"])
            c_rows = conn.execute(
                """
                select c.comment_id, c.author, c.anchor, c.body, c.label_ids,
                       pa.label_ids as parent_label_ids, coalesce(p.display_name, c.author) as author_name
                from artifact_comment c
                join artifact pa on pa.artifact_id = c.artifact_id
                left join principal p on p.principal_id = c.author
                where c.space_id = %s and c.series_id = %s and c.status = 'open'
                  and c.epoch >= %s and pa.epoch >= %s
                order by c.created_at asc
                """,
                (space["space_id"], art["series_id"], min_ep, min_ep),
            ).fetchall()
            open_comments: list[dict] = []
            taint_lids = set(art["label_ids"] or [])
            for cr in c_rows:
                if label_set_readable(cr["label_ids"], permitted) and label_set_readable(
                    cr["parent_label_ids"], permitted
                ):
                    taint_lids |= set(cr["label_ids"] or [])
                    taint_lids |= set(cr["parent_label_ids"] or [])
                    open_comments.append(
                        {
                            "comment_id": cr["comment_id"],
                            "author": cr["author"],
                            "author_name": cr["author_name"],
                            "anchor": cr["anchor"],
                            "body": cr["body"],
                        }
                    )
                    if len(open_comments) >= 25:
                        break
            if not taint_lids:
                taint_lids.add(int(intern_label(conn, Label.of([], []))))
            sorted_lids = sorted(taint_lids)
            for idx, lid in enumerate(sorted_lids):
                conn.execute(
                    """
                    insert into read_log (task_id, root_task_id, label_id, server, object_ref, evidence)
                    values (%s, %s, %s, 'artifacts', %s, %s)
                    """,
                    (
                        task_id,
                        task["root_task_id"],
                        int(lid),
                        artifact_id,
                        json.dumps({"kind": "artifact", "title": art.get("title") or art["name"]})
                        if idx == 0
                        else "{}",
                    ),
                )
            chunks: list[dict] = []
            if art.get("inline_content") is None:
                chunks = conn.execute(
                    "select chunk_id, page, ord, heading, text from space_file_chunk where artifact_id = %s order by ord limit 40",
                    (artifact_id,),
                ).fetchall()
            return {
                "artifact_id": art["artifact_id"],
                "series_id": art["series_id"],
                "version": art["version"],
                "title": art.get("title") or art["name"],
                "name": art["name"],
                "render_mode": rmode,
                "content_sha256": art.get("content_sha256") or "",
                "inline_content": art.get("inline_content"),
                "open_comments": open_comments,
                "chunks": chunks,
                "label_ids": sorted_lids,
            }

    @router.post("/v1/tasks/{task_id}/artifacts", status_code=201)
    def create_task_artifact(task_id: str, body: TaskArtifactCreateIn, _=AgentsOrCoreCaller) -> dict:
        """Create a versioned interactive artifact (chart, HTML, SVG, Mermaid, Markdown) inside the task's IFC envelope."""
        _reject_nul(body.series_id, body.parent_artifact_id, body.title, body.name, body.description, body.summary)
        if not _has_visible_text(body.title):
            raise HTTPException(400, "artifact title cannot be empty")
        with db.tx() as conn:
            task = conn.execute("select * from task where task_id = %s", (task_id,)).fetchone()
            if not task:
                raise HTTPException(404, "unknown task")
            space = _space_fn(conn, task["space_id"], for_update=False)
            ep = epoch_info(conn, space["space_id"], task["epoch"])
            if (
                task["status"] != "running"
                or task["epoch"] != space["current_epoch"]
                or not ep
                or ep["end_reason"] == "revocation"
            ):
                raise HTTPException(409, "task is no longer active in the current epoch")
            blocked_pol = check_tool_policy_allowed(conn, task, space, "artifacts.create")
            if blocked_pol:
                raise HTTPException(403, blocked_pol)

            content, sha = _sanitize_content(
                conn,
                body.render_mode,
                body.content,
                body.title,
                body.name or "",
                body.description,
                body.summary,
            )
            lids = _task_taint_labels(conn, task, space)
            permitted = set(ep["permitted_label_ids"])
            if not label_set_readable(lids, permitted):
                raise HTTPException(403, "task taint labels exceed current room epoch")

            series_id: str | None = None
            version = 1
            parent_id: str | None = None
            parent: dict | None = None
            if body.parent_artifact_id:
                parent = conn.execute(
                    "select * from artifact where artifact_id = %s and space_id = %s",
                    (body.parent_artifact_id, space["space_id"]),
                ).fetchone()
                if not parent:
                    raise HTTPException(404, "unknown parent artifact")
            elif body.series_id:
                # M6: Honor explicit series_id by resolving latest visible version in the same space.
                parent = conn.execute(
                    """
                    select * from artifact
                    where series_id = %s and space_id = %s
                    order by version desc, created_at desc
                    limit 1
                    """,
                    (body.series_id, space["space_id"]),
                ).fetchone()
                if not parent:
                    raise HTTPException(404, "unknown artifact series")

            if parent is not None:
                min_ep = _room_file_min_epoch(conn, space)
                if space["kind"] == "private" and (parent["epoch"] < min_ep or parent["epoch"] > task["epoch"]):
                    raise HTTPException(404, "unknown parent artifact")
                if not label_set_readable(parent["label_ids"], permitted):
                    raise HTTPException(404, "unknown parent artifact")
                series_id = parent["series_id"]
                conn.execute("select artifact_id from artifact where series_id = %s for update", (series_id,))
                locked = conn.execute(
                    "select max(version) as mv from artifact where series_id = %s",
                    (series_id,),
                ).fetchone()
                version = int(locked["mv"] or 1) + 1
                parent_id = parent["artifact_id"]
                lids = sorted(set(lids) | set(parent["label_ids"] or []))

            artifact_id = new_id("art")
            if not series_id:
                series_id = artifact_id
            clean_name = (
                _SAFE_NAME_RE.sub("_", body.name).strip(" .")[:180]
                if body.name
                else _default_filename(body.title, body.render_mode)
            )
            mime = infer_mime_type(body.render_mode, clean_name)
            uri = f"inline://{space['space_id']}/e{task['epoch']}/{artifact_id}"
            size_bytes = len(content.encode("utf-8"))
            meta = {
                "raw_sha256": sha,
                "description": body.description.strip(),
                **({"summary": body.summary.strip()} if body.summary.strip() else {}),
                "interactive": True,
                "author_role": task["agent_role"],
            }
            conn.execute("select set_config('conclave.actor', %s, true)", (task["requested_by"],))
            conn.execute(
                """
                insert into artifact (
                    artifact_id, space_id, epoch, task_id, label_ids, uri, kind, name, size_bytes,
                    series_id, version, parent_artifact_id, title, mime_type, content_sha256,
                    render_mode, inline_content, meta
                )
                values (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                """,
                (
                    artifact_id,
                    space["space_id"],
                    int(task["epoch"]),
                    task_id,
                    lids,
                    uri,
                    body.render_mode,
                    clean_name,
                    size_bytes,
                    series_id,
                    version,
                    parent_id,
                    body.title.strip(),
                    mime,
                    sha,
                    body.render_mode,
                    content,
                    json.dumps(meta),
                ),
            )
            hub.publish_space_event(space["space_id"], "artifact", epoch=int(task["epoch"]), conn=conn)
            return {
                "artifact_id": artifact_id,
                "series_id": series_id,
                "version": version,
                "parent_artifact_id": parent_id,
                "title": body.title.strip(),
                "name": clean_name,
                "render_mode": body.render_mode,
                "mime_type": mime,
                "size_bytes": size_bytes,
                "content_sha256": sha,
                "label_ids": lids,
            }

    @router.post("/v1/tasks/{task_id}/artifacts/{artifact_id}/revise", status_code=201)
    def revise_task_artifact(
        task_id: str, artifact_id: str, body: TaskArtifactReviseIn, _=AgentsOrCoreCaller
    ) -> dict:
        """Create v(N+1) of an existing interactive artifact via surgical find/replace edits or full replacement."""
        if body.content is None and not body.edits:
            raise HTTPException(400, "provide either 'edits' patches or replacement 'content'")
        _reject_nul(artifact_id, body.title, body.content, body.summary, [e.model_dump() for e in body.edits])
        if body.title is not None and not body.title.strip():
            raise HTTPException(400, "artifact title cannot be empty")

        # M3: Phase 1 — validate access AND durably commit parent `read_log` taint BEFORE testing surgical edits
        # so failed find/replace calls can NEVER probe artifact content without tainting the task!
        with db.tx() as conn:
            task = conn.execute("select * from task where task_id = %s", (task_id,)).fetchone()
            if not task:
                raise HTTPException(404, "unknown task")
            space = _space_fn(conn, task["space_id"], for_update=False)
            ep = epoch_info(conn, space["space_id"], task["epoch"])
            if (
                task["status"] != "running"
                or task["epoch"] != space["current_epoch"]
                or not ep
                or ep["end_reason"] == "revocation"
            ):
                raise HTTPException(409, "task is no longer active in the current epoch")
            blocked_pol = check_tool_policy_allowed(conn, task, space, "artifacts.revise")
            if blocked_pol:
                raise HTTPException(403, blocked_pol)

            parent = conn.execute(
                "select * from artifact where artifact_id = %s and space_id = %s",
                (artifact_id, space["space_id"]),
            ).fetchone()
            if not parent:
                raise HTTPException(404, "unknown artifact")
            min_ep = _room_file_min_epoch(conn, space)
            if space["kind"] == "private" and (parent["epoch"] < min_ep or parent["epoch"] > task["epoch"]):
                raise HTTPException(404, "unknown artifact")
            permitted = set(ep["permitted_label_ids"])
            if not label_set_readable(parent["label_ids"], permitted):
                raise HTTPException(404, "unknown artifact")
            render_mode = effective_render_mode(parent.get("render_mode"), parent["kind"], parent["name"])
            if render_mode not in VALID_INTERACTIVE_MODES or parent.get("inline_content") is None:
                raise HTTPException(
                    400,
                    f"artifact {artifact_id} is binary ({render_mode}); use sandbox.office_mutate for Office files",
                )
            parent_lids = list(parent["label_ids"] or [])
            if not parent_lids:
                parent_lids = [int(intern_label(conn, Label.of([], [])))]
            for idx, lid in enumerate(parent_lids):
                conn.execute(
                    """
                    insert into read_log (task_id, root_task_id, label_id, server, object_ref, evidence)
                    values (%s, %s, %s, 'artifacts', %s, %s)
                    """,
                    (
                        task_id,
                        task["root_task_id"],
                        int(lid),
                        artifact_id,
                        json.dumps({"kind": "artifact", "title": parent["title"] or parent["name"]})
                        if idx == 0
                        else "{}",
                    ),
                )

        # Phase 2 — apply edits, run DLP, lock series, and insert v(N+1) (re-checking task/epoch atomically).
        with db.tx() as conn:
            task = conn.execute("select * from task where task_id = %s", (task_id,)).fetchone()
            if not task:
                raise HTTPException(404, "unknown task")
            space = _space_fn(conn, task["space_id"], for_update=False)
            ep = epoch_info(conn, space["space_id"], task["epoch"])
            if (
                task["status"] != "running"
                or task["epoch"] != space["current_epoch"]
                or not ep
                or ep["end_reason"] == "revocation"
            ):
                raise HTTPException(409, "task is no longer active in the current epoch")
            parent = conn.execute(
                "select * from artifact where artifact_id = %s and space_id = %s",
                (artifact_id, space["space_id"]),
            ).fetchone()
            if not parent or parent.get("inline_content") is None:
                raise HTTPException(404, "unknown artifact")
            render_mode = effective_render_mode(parent.get("render_mode"), parent["kind"], parent["name"])
            permitted = set(ep["permitted_label_ids"])

            updated = parent["inline_content"]
            if body.content is not None:
                updated = body.content
            else:
                for idx, ed in enumerate(body.edits):
                    if ed.find not in updated:
                        raise HTTPException(
                            400, f"edit #{idx + 1} could not locate target text in artifact {artifact_id}"
                        )
                    updated = updated.replace(ed.find, ed.replace, 1)

            if body.title is not None and not _has_visible_text(body.title):
                raise HTTPException(400, "artifact title cannot be empty")
            new_title = (body.title or parent["title"] or parent["name"]).strip()[:160]
            content, sha = _sanitize_content(conn, render_mode, updated, new_title, body.summary)
            lids = sorted(set(_task_taint_labels(conn, task, space)) | set(parent["label_ids"] or []))
            if not label_set_readable(lids, permitted):
                raise HTTPException(403, "revised artifact taint labels exceed current room epoch")

            series_id = parent["series_id"]
            conn.execute("select artifact_id from artifact where series_id = %s for update", (series_id,))
            max_row = conn.execute(
                "select max(version) as mv from artifact where series_id = %s", (series_id,)
            ).fetchone()
            next_version = int(max_row["mv"] or 1) + 1
            new_art_id = new_id("art")
            uri = f"inline://{space['space_id']}/e{task['epoch']}/{new_art_id}"
            size_bytes = len(content.encode("utf-8"))
            meta = {
                **(parent.get("meta") if isinstance(parent.get("meta"), dict) else {}),
                "raw_sha256": sha,
                "revision_summary": body.summary.strip(),
                "interactive": True,
                "author_role": task["agent_role"],
            }
            conn.execute("select set_config('conclave.actor', %s, true)", (task["requested_by"],))
            conn.execute(
                """
                insert into artifact (
                    artifact_id, space_id, epoch, task_id, label_ids, uri, kind, name, size_bytes,
                    series_id, version, parent_artifact_id, title, mime_type, content_sha256,
                    render_mode, inline_content, meta
                )
                values (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                """,
                (
                    new_art_id,
                    space["space_id"],
                    int(task["epoch"]),
                    task_id,
                    lids,
                    uri,
                    render_mode,
                    parent["name"],
                    size_bytes,
                    series_id,
                    next_version,
                    artifact_id,
                    new_title,
                    parent["mime_type"] or infer_mime_type(render_mode, parent["name"]),
                    sha,
                    render_mode,
                    content,
                    json.dumps(meta),
                ),
            )
            hub.publish_space_event(space["space_id"], "artifact", epoch=int(task["epoch"]), conn=conn)
            return {
                "artifact_id": new_art_id,
                "series_id": series_id,
                "version": next_version,
                "parent_artifact_id": artifact_id,
                "title": new_title,
                "name": parent["name"],
                "render_mode": render_mode,
                "mime_type": parent["mime_type"] or infer_mime_type(render_mode, parent["name"]),
                "size_bytes": size_bytes,
                "content_sha256": sha,
                "label_ids": lids,
            }

    @router.post("/v1/spaces/{space_id}/artifacts/{artifact_id}/revise-check")
    def revise_check(
        space_id: str, artifact_id: str, body: ArtifactReviseCheckIn, _=EdgeOrCoreCaller
    ) -> dict:
        """Preflight IFC/epoch check for 'Revise with agent' (C1 & C2):
        Refuses pre-join private-room artifacts, filters comments strictly to current-epoch permitted rows,
        and returns exact taint_label_ids so core stamps read_log atomically on task creation."""
        with db.tx() as conn:
            space, _mem, art, mine = _require_viewer_artifact(conn, space_id, artifact_id, body.viewer)
            ep = epoch_info(conn, space_id, int(space["current_epoch"]))
            if not ep:
                raise HTTPException(409, "space epoch unavailable")
            permitted = set(ep["permitted_label_ids"])
            min_ep = _room_file_min_epoch(conn, space)
            if space["kind"] == "private" and art["epoch"] < min_ep:
                raise HTTPException(
                    403,
                    "cannot revise an artifact created before newer members joined this private room",
                )
            if not label_set_readable(art["label_ids"], permitted):
                raise HTTPException(403, "artifact labels exceed what everyone in this room's current epoch may see")

            open_comments: list[dict] = []
            taint_lids = set(art["label_ids"] or [])
            if body.include_open_comments:
                c_rows = conn.execute(
                    """
                    select c.*, pa.epoch as parent_epoch, pa.label_ids as parent_label_ids,
                           coalesce(p.display_name, c.author) as author_name
                    from artifact_comment c
                    join artifact pa on pa.artifact_id = c.artifact_id
                    left join principal p on p.principal_id = c.author
                    where c.space_id = %s and c.series_id = %s and c.status = 'open'
                      and c.epoch >= %s and pa.epoch >= %s
                    order by c.created_at asc
                    """,
                    (space_id, art["series_id"], min_ep, min_ep),
                ).fetchall()
                for c in c_rows:
                    if not (
                        label_set_readable(c["label_ids"], mine)
                        and label_set_readable(c["label_ids"], permitted)
                        and label_set_readable(c["parent_label_ids"], mine)
                        and label_set_readable(c["parent_label_ids"], permitted)
                    ):
                        continue
                    taint_lids |= set(c["label_ids"] or [])
                    taint_lids |= set(c["parent_label_ids"] or [])
                    open_comments.append(
                        {
                            "comment_id": c["comment_id"],
                            "author": c["author"],
                            "author_name": c["author_name"],
                            "anchor": c["anchor"],
                            "body": c["body"],
                        }
                    )
                    if len(open_comments) >= 25:
                        break
            rmode = effective_render_mode(art.get("render_mode"), art["kind"], art["name"])
            return {
                "artifact_id": art["artifact_id"],
                "series_id": art["series_id"],
                "version": art["version"],
                "name": art["name"],
                "title": art.get("title") or art["name"],
                "render_mode": rmode,
                "open_comments": open_comments,
                "taint_label_ids": sorted(taint_lids),
            }

    @router.get("/v1/spaces/{space_id}/artifacts/{artifact_id}/detail")
    def artifact_detail(
        space_id: str, artifact_id: str, viewer: str, page: int | None = None, _=EdgeOrCoreCaller
    ) -> dict:
        """Full artifact inspector payload: artifact metadata + inline content + version timeline + chunks + comments."""
        with db.tx() as conn:
            space, mem, art, mine = _require_viewer_artifact(conn, space_id, artifact_id, viewer)
            min_ep = mem["joined_epoch"] if space["kind"] == "private" else 0
            v_rows = conn.execute(
                """
                select artifact_id, series_id, version, parent_artifact_id, title, name, kind, render_mode,
                       mime_type, size_bytes, content_sha256, epoch, task_id, uploaded_by, page_count,
                       meta, label_ids, created_at
                from artifact
                where space_id = %s and series_id = %s and epoch >= %s
                order by version desc, created_at desc
                """,
                (space_id, art["series_id"], min_ep),
            ).fetchall()
            visible_v_rows = [r for r in v_rows if label_set_readable(r["label_ids"], mine)]
            visible_ids = {r["artifact_id"] for r in visible_v_rows}
            versions: list[dict] = []
            for r in visible_v_rows:
                item = {k: v for k, v in dict(r).items() if k != "label_ids"}
                item["render_mode"] = effective_render_mode(item.get("render_mode"), item["kind"], item["name"])
                item["mime_type"] = item.get("mime_type") or infer_mime_type(item["render_mode"], item["name"])
                item["title"] = item.get("title") or item["name"]
                # H4: Never leak an inaccessible pre-join/unpermitted parent_artifact_id.
                if item.get("parent_artifact_id") not in visible_ids:
                    item["parent_artifact_id"] = None
                versions.append(item)

            if page is not None and page >= 1:
                chunks = conn.execute(
                    """
                    select chunk_id, page, ord, heading, text
                    from space_file_chunk
                    where artifact_id = %s and page = %s
                    order by ord
                    """,
                    (artifact_id, page),
                ).fetchall()
            else:
                chunks = conn.execute(
                    """
                    select chunk_id, page, ord, heading, text
                    from space_file_chunk
                    where artifact_id = %s
                    order by ord
                    limit 250
                    """,
                    (artifact_id,),
                ).fetchall()

            # H4: Join the commented artifact and verify BOTH comment AND commented artifact satisfy epoch + labels!
            c_rows = conn.execute(
                """
                select c.*, pa.epoch as parent_epoch, pa.label_ids as parent_label_ids,
                       coalesce(p.display_name, c.author) as author_name
                from artifact_comment c
                join artifact pa on pa.artifact_id = c.artifact_id
                left join principal p on p.principal_id = c.author
                where c.space_id = %s and c.series_id = %s and c.epoch >= %s and pa.epoch >= %s
                order by c.created_at asc
                """,
                (space_id, art["series_id"], min_ep, min_ep),
            ).fetchall()
            comments = [
                {
                    k: v
                    for k, v in dict(c).items()
                    if k not in ("label_ids", "parent_epoch", "parent_label_ids")
                }
                for c in c_rows
                if c["artifact_id"] in visible_ids
                and label_set_readable(c["label_ids"], mine)
                and label_set_readable(c["parent_label_ids"], mine)
            ][-200:]
            art_dict = dict(art)
            rmode = effective_render_mode(art_dict.get("render_mode"), art_dict["kind"], art_dict["name"])
            art_dict["render_mode"] = rmode
            art_dict["mime_type"] = art_dict.get("mime_type") or infer_mime_type(rmode, art_dict["name"])
            art_dict["title"] = art_dict.get("title") or art_dict["name"]
            if art_dict.get("parent_artifact_id") not in visible_ids:
                art_dict["parent_artifact_id"] = None
            return {
                "artifact": art_dict,
                "versions": versions,
                "chunks": chunks,
                "comments": comments,
            }

    @router.post("/v1/spaces/{space_id}/artifacts/{artifact_id}/versions", status_code=201)
    def create_human_artifact_version(
        space_id: str, artifact_id: str, body: HumanArtifactVersionIn, _=EdgeOrCoreCaller
    ) -> dict:
        """Save an edited Office/binary file from the browser viewer as v(N+1) in the same artifact series."""
        _reject_nul(body.uploaded_by, body.uri, body.name, body.kind, body.note, body.meta, body.chunks)
        with db.tx() as conn:
            space, _mem, parent, mine = _require_viewer_artifact(conn, space_id, artifact_id, body.uploaded_by)
            lids = sorted(set(parent["label_ids"] or []) | set(_division_upload_labels(conn, space)))
            if not label_set_readable(lids, mine):
                raise HTTPException(403, "uploader lacks entitlements for parent artifact labels")

            series_id = parent["series_id"]
            conn.execute("select artifact_id from artifact where series_id = %s for update", (series_id,))
            max_row = conn.execute(
                "select max(version) as mv from artifact where series_id = %s", (series_id,)
            ).fetchone()
            next_version = int(max_row["mv"] or 1) + 1
            new_art_id = new_id("art")
            epoch = int(space["current_epoch"])
            clean_name = _SAFE_NAME_RE.sub("_", body.name or parent["name"]).strip(" .")[:180] or parent["name"]
            kind = (body.kind or parent["kind"]).strip().lower()
            rmode = infer_render_mode(kind, clean_name)
            mime = infer_mime_type(rmode, clean_name)
            sha = str(body.meta.get("raw_sha256") or "")
            meta = {
                **body.meta,
                **({"save_note": body.note.strip()} if body.note.strip() else {}),
            }
            conn.execute("select set_config('conclave.actor', %s, true)", (body.uploaded_by,))
            conn.execute(
                """
                insert into artifact (
                    artifact_id, space_id, epoch, task_id, label_ids, uri, kind, name, size_bytes,
                    uploaded_by, page_count, meta, series_id, version, parent_artifact_id,
                    title, mime_type, content_sha256, render_mode
                )
                values (%s, %s, %s, null, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                """,
                (
                    new_art_id,
                    space_id,
                    epoch,
                    lids,
                    body.uri,
                    kind,
                    clean_name,
                    body.size_bytes,
                    body.uploaded_by,
                    body.page_count,
                    json.dumps(meta),
                    series_id,
                    next_version,
                    artifact_id,
                    parent["title"] or clean_name,
                    mime,
                    sha,
                    rmode,
                ),
            )
            for idx, ch in enumerate(body.chunks[:250]):
                txt = str(ch.get("text") or "").replace("\x00", "").strip()
                if not txt:
                    continue
                conn.execute(
                    """
                    insert into space_file_chunk (chunk_id, artifact_id, space_id, epoch, page, ord, heading, text)
                    values (%s, %s, %s, %s, %s, %s, %s, %s)
                    """,
                    (
                        new_id("chk"),
                        new_art_id,
                        space_id,
                        epoch,
                        ch.get("page"),
                        int(ch.get("ord", idx)),
                        str(ch.get("heading") or "").replace("\x00", "")[:240],
                        txt[:8000],
                    ),
                )
            message_id: str | None = None
            if body.post_message:
                message_id = new_id("msg")
                att = {
                    "artifact_id": new_art_id,
                    "series_id": series_id,
                    "version": next_version,
                    "name": clean_name,
                    "title": parent["title"] or clean_name,
                    "kind": kind,
                    "render_mode": rmode,
                    "size_bytes": body.size_bytes,
                    "page_count": body.page_count,
                }
                note_txt = body.note.strip()
                msg_text = (
                    f"Saved v{next_version} of {clean_name}: {note_txt}"
                    if note_txt
                    else f"Saved v{next_version} of {clean_name}"
                )
                conn.execute(
                    """
                    insert into message (message_id, space_id, epoch, author, kind, body, label_ids)
                    values (%s, %s, %s, %s, 'chat', %s, %s)
                    """,
                    (
                        message_id,
                        space_id,
                        epoch,
                        body.uploaded_by,
                        json.dumps({"text": msg_text, "attachments": [att]}),
                        lids,
                    ),
                )
            hub.publish_space_event(space_id, "artifact", epoch=epoch, conn=conn)
            return {
                "artifact_id": new_art_id,
                "series_id": series_id,
                "version": next_version,
                "parent_artifact_id": artifact_id,
                "name": clean_name,
                "kind": kind,
                "render_mode": rmode,
                "mime_type": mime,
                "epoch": epoch,
                "size_bytes": body.size_bytes,
                "message_id": message_id,
            }

    @router.post("/v1/spaces/{space_id}/artifacts/{artifact_id}/comments", status_code=201)
    def add_artifact_comment(
        space_id: str, artifact_id: str, body: ArtifactCommentIn, _=EdgeOrCoreCaller
    ) -> dict:
        _reject_nul(body.author, body.body, body.anchor)
        _validate_flat_anchor(body.anchor)
        if not _has_visible_text(body.body):
            raise HTTPException(400, "comment body cannot be empty")
        anchor_json = json.dumps(body.anchor, separators=(",", ":"), allow_nan=False, ensure_ascii=False)
        _reject_nul(anchor_json)
        if len(anchor_json.encode("utf-8")) > MAX_ANCHOR_BYTES:
            raise HTTPException(400, "comment anchor metadata exceeds 1 KB limit")
        with db.tx() as conn:
            space, _mem, art, _mine = _require_viewer_artifact(conn, space_id, artifact_id, body.author)
            cid = new_id("cmt")
            epoch = int(space["current_epoch"])
            lids = list(art["label_ids"] or [])
            conn.execute("select set_config('conclave.actor', %s, true)", (body.author,))
            row = conn.execute(
                """
                insert into artifact_comment (comment_id, artifact_id, series_id, space_id, epoch, label_ids, author, anchor, body)
                values (%s, %s, %s, %s, %s, %s, %s, %s, %s)
                returning *
                """,
                (
                    cid,
                    artifact_id,
                    art["series_id"],
                    space_id,
                    epoch,
                    lids,
                    body.author,
                    anchor_json,
                    body.body.strip(),
                ),
            ).fetchone()
            p = conn.execute("select display_name from principal where principal_id = %s", (body.author,)).fetchone()
            hub.publish_space_event(space_id, "artifact", epoch=epoch, conn=conn)
            out = {k: v for k, v in dict(row).items() if k != "label_ids"}
            out["author_name"] = p["display_name"] if p else body.author
            return out

    @router.patch("/v1/spaces/{space_id}/artifacts/{artifact_id}/comments/{comment_id}")
    def patch_artifact_comment(
        space_id: str,
        artifact_id: str,
        comment_id: str,
        body: ArtifactCommentPatchIn,
        _=EdgeOrCoreCaller,
    ) -> dict:
        with db.tx() as conn:
            space, mem, art, mine = _require_viewer_artifact(conn, space_id, artifact_id, body.actor)
            c = conn.execute(
                """
                select c.*, pa.epoch as parent_epoch, pa.label_ids as parent_label_ids
                from artifact_comment c
                join artifact pa on pa.artifact_id = c.artifact_id
                where c.comment_id = %s and c.space_id = %s and c.series_id = %s
                """,
                (comment_id, space_id, art["series_id"]),
            ).fetchone()
            if not c:
                raise HTTPException(404, "unknown comment")
            if space["kind"] == "private" and (
                c["epoch"] < mem["joined_epoch"] or c["parent_epoch"] < mem["joined_epoch"]
            ):
                raise HTTPException(404, "unknown comment")
            if not (
                label_set_readable(c["label_ids"], mine)
                and label_set_readable(c["parent_label_ids"], mine)
            ):
                raise HTTPException(404, "unknown comment")
            can_edit = (
                c["author"] == body.actor
                or space["kind"] == "private"
                or has_role(conn, body.actor, "platform_admin")
                or (space.get("division_id") and has_role(conn, body.actor, "division_admin", space["division_id"]))
            )
            if not can_edit:
                raise HTTPException(403, "only the comment author or an admin can update this comment")
            conn.execute("select set_config('conclave.actor', %s, true)", (body.actor,))
            row = conn.execute(
                """
                update artifact_comment
                set status = %s,
                    resolved_by = case when %s = 'resolved' then %s else null end,
                    resolved_at = case when %s = 'resolved' then now() else null end
                where comment_id = %s
                returning *
                """,
                (body.status, body.status, body.actor, body.status, comment_id),
            ).fetchone()
            p = conn.execute("select display_name from principal where principal_id = %s", (row["author"],)).fetchone()
            hub.publish_space_event(space_id, "artifact", epoch=int(space["current_epoch"]), conn=conn)
            out = {k: v for k, v in dict(row).items() if k != "label_ids"}
            out["author_name"] = p["display_name"] if p else row["author"]
            return out

    return router
