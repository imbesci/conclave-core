from __future__ import annotations

import hashlib
import json
import logging
import os
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

log = logging.getLogger("conclave.audit")


GENESIS_HASH = "sha256:" + ("0" * 64)


AUDIT_LOCK_KEY = 88421077


def _audit_base() -> str:
    return os.environ.get("CONCLAVE_AUDIT_BASE", "file:///tmp/conclave-audit").rstrip("/")


def _head_uri() -> str:
    return f"{_audit_base()}/head.json"


def _write_blob(uri: str, data: bytes, content_type: str) -> None:
    parsed = urlparse(uri)
    if parsed.scheme == "file":
        path = Path(parsed.path)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
    elif parsed.scheme == "s3":
        import boto3

        boto3.client("s3").put_object(
            Bucket=parsed.netloc,
            Key=parsed.path.lstrip("/"),
            Body=data,
            ContentType=content_type,
            ServerSideEncryption="aws:kms",
        )
    else:
        raise ValueError(f"unsupported audit base {uri}")


def _read_blob(uri: str) -> bytes:
    parsed = urlparse(uri)
    if parsed.scheme == "file":
        return Path(parsed.path).read_bytes()
    if parsed.scheme == "s3":
        import boto3

        obj = boto3.client("s3").get_object(Bucket=parsed.netloc, Key=parsed.path.lstrip("/"))
        return obj["Body"].read()
    raise ValueError(f"unsupported audit uri {uri}")


def _read_head_anchor() -> dict[str, Any] | None:
    try:
        return json.loads(_read_blob(_head_uri()).decode("utf-8"))
    except FileNotFoundError:
        return None
    except Exception as exc:
        code = getattr(exc, "response", {}).get("Error", {}).get("Code")
        if code in ("NoSuchKey", "404"):
            return None
        raise


def _chain_hash(prev_hash: str, payload_bytes: bytes) -> str:
    h = hashlib.sha256()
    h.update(prev_hash.encode())
    h.update(b"\n")
    h.update(payload_bytes)
    return "sha256:" + h.hexdigest()
