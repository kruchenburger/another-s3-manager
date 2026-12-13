"""Limit checks of the Storage context (pure). Configured limit VALUES are resolved by config.py."""

from typing import Literal

from another_s3_manager.storage.errors import PresignedTtlOutOfRange, ReadTooLarge, UploadTooLarge

# Shortest presigned-link lifetime ASM grants (seconds): links under a minute are refused or clamped.
PRESIGNED_URL_MIN_TTL = 60


def check_upload_size(size: int, limit: int) -> None:
    """An upload may be exactly ``limit`` bytes; one byte more is refused."""
    if size > limit:
        raise UploadTooLarge(size, limit)


def check_read_size(size: int, limit: int) -> None:
    """A read may return exactly ``limit`` bytes; one byte more is refused."""
    if size > limit:
        raise ReadTooLarge(size, limit)


def clamp_presigned_ttl(value: int, max_ttl: int) -> int:
    """Clamp a lifetime into ``[PRESIGNED_URL_MIN_TTL, max_ttl]`` (the floor wins if max is below it)."""
    return max(PRESIGNED_URL_MIN_TTL, min(int(value), max_ttl))


def grant_presigned_ttl(
    requested: int | None,
    *,
    max_ttl: int,
    default_ttl: int | None = None,
    out_of_range: Literal["reject", "clamp"],
) -> int:
    """The presigned-link lifetime to grant, in seconds.

    An omitted value gets ``default_ttl`` clamped into ``[PRESIGNED_URL_MIN_TTL, max_ttl]`` in both
    modes, so a hand-edited or env default below the floor never yields a shorter link. A value outside ``[PRESIGNED_URL_MIN_TTL, max_ttl]``
    raises ``PresignedTtlOutOfRange`` with ``reject`` (web) or is clamped into that range with
    ``clamp`` (MCP, documented in its tool).
    """
    if requested is None:
        return clamp_presigned_ttl(default_ttl, max_ttl)
    if out_of_range == "clamp":
        return clamp_presigned_ttl(requested, max_ttl)
    if requested < PRESIGNED_URL_MIN_TTL or requested > max_ttl:
        raise PresignedTtlOutOfRange(PRESIGNED_URL_MIN_TTL, max_ttl)
    return requested
