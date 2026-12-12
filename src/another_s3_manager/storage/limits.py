"""Limit checks of the Storage context (pure). Configured limit VALUES are resolved by config.py."""

from typing import Literal

from another_s3_manager.storage.errors import PresignedTtlOutOfRange, UploadTooLarge

# Shortest presigned-link lifetime ASM grants (seconds): links under a minute are refused or clamped.
PRESIGNED_URL_MIN_TTL = 60


def check_upload_size(size: int, limit: int) -> None:
    """An upload may be exactly ``limit`` bytes; one byte more is refused."""
    if size > limit:
        raise UploadTooLarge(size, limit)


def grant_presigned_ttl(
    requested: int | None,
    *,
    max_ttl: int,
    default_ttl: int | None = None,
    out_of_range: Literal["reject", "clamp"],
) -> int:
    """The presigned-link lifetime to grant, in seconds.

    ``reject`` (web): an omitted value gets ``default_ttl``; a value outside
    ``[PRESIGNED_URL_MIN_TTL, max_ttl]`` raises ``PresignedTtlOutOfRange``.
    ``clamp`` (MCP, documented in its tool): the value is clamped into that range.
    """
    if out_of_range == "clamp":
        return max(PRESIGNED_URL_MIN_TTL, min(int(requested), max_ttl))
    if requested is None:
        return default_ttl
    if requested < PRESIGNED_URL_MIN_TTL or requested > max_ttl:
        raise PresignedTtlOutOfRange(PRESIGNED_URL_MIN_TTL, max_ttl)
    return requested
