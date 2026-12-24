from __future__ import annotations

import asyncio
import base64
import json
import os
import uuid
from pathlib import Path
from urllib.parse import urlparse


class ArtifactStore:
    """Labeled artifacts live in object storage: S3 on AWS (``s3://bucket/prefix``), a folder locally (``file:///path``).

    Objects are keyed by space and epoch, so a later epoch never reads an earlier one's files by accident,
    and on S3 carry the space ID in their KMS encryption context.
    """

    def __init__(self, base: str | None = None) -> None:
        self.base = (base or os.environ.get("CONCLAVE_ARTIFACT_BASE", "file:///tmp/conclave-artifacts")).rstrip("/")

    def _key(self, space: str, epoch: int, name: str) -> str:
        return f"{space}/e{epoch}/{uuid.uuid4().hex[:12]}-{Path(name).name}"

    async def put(self, space: str, epoch: int, name: str, data: bytes) -> str:
        uri = f"{self.base}/{self._key(space, epoch, name)}"
        await self.write(uri, space, data)
        return uri

    async def write(self, uri: str, space: str, data: bytes) -> None:
        parsed = urlparse(uri)
        if parsed.scheme == "file":
            path = Path(parsed.path)
            path.parent.mkdir(parents=True, exist_ok=True)
            await asyncio.to_thread(path.write_bytes, data)
        elif parsed.scheme == "s3":
            import boto3

            ctx = base64.b64encode(json.dumps({"space_id": space}).encode()).decode()
            await asyncio.to_thread(
                boto3.client("s3").put_object,
                Bucket=parsed.netloc,
                Key=parsed.path.lstrip("/"),
                Body=data,
                ServerSideEncryption="aws:kms",
                SSEKMSEncryptionContext=ctx,
            )
        else:
            raise ValueError(f"unsupported artifact store {self.base}")

    async def get(self, uri: str) -> bytes:
        parsed = urlparse(uri)
        if parsed.scheme == "file":
            return await asyncio.to_thread(Path(parsed.path).read_bytes)
        if parsed.scheme == "s3":
            import boto3

            obj = await asyncio.to_thread(boto3.client("s3").get_object, Bucket=parsed.netloc, Key=parsed.path.lstrip("/"))
            return await asyncio.to_thread(obj["Body"].read)
        raise ValueError(f"unsupported artifact uri {uri}")
