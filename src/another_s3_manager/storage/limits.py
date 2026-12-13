"""Limit checks of the Storage context (pure). Configured limit VALUES are resolved by config.py."""

from collections.abc import Callable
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


class InvalidLimitSetting(ValueError):
    """Invalid submitted limit, distinct from a failed environment or stored-value conversion."""


def _integer_setting(field: str, value: object) -> int:
    try:
        return int(value)
    except (ValueError, TypeError):
        raise InvalidLimitSetting(f"{field} must be a valid integer") from None


def validate_lazy_loading(value: object) -> None:
    if not isinstance(value, bool):
        raise InvalidLimitSetting("enable_lazy_loading must be a boolean")


def validate_max_file_size(value: object) -> None:
    """Check the integer value without changing the representation saved by older clients."""
    if _integer_setting("max_file_size", value) < 1024:
        raise InvalidLimitSetting("max_file_size must be at least 1024 bytes (1KB)")


def validate_move_max_objects(value: object) -> int:
    if isinstance(value, bool) or not str(value).isdigit() or int(value) < 1:
        raise InvalidLimitSetting("move_max_objects must be a positive integer")
    return int(value)


def validate_max_client_load(value: object) -> int:
    limit = _integer_setting("max_client_load", value)
    if not 1 <= limit <= 200_000:
        raise InvalidLimitSetting("max_client_load must be between 1 and 200000")
    return limit


def validate_ttl_settings(candidate: dict, old: dict, *, ceiling: int) -> None:
    """Reject invalid submitted TTLs and compare the pair after restoring omissions."""
    for field in ("presigned_url_default_ttl", "presigned_url_max_ttl"):
        if field not in candidate:
            if old.get(field) is not None:
                candidate[field] = old[field]
            continue
        value = _integer_setting(field, candidate[field])
        try:
            candidate[field] = grant_presigned_ttl(value, max_ttl=ceiling, out_of_range="reject")
        except PresignedTtlOutOfRange:
            raise InvalidLimitSetting(
                f"{field} must be between {PRESIGNED_URL_MIN_TTL} and {ceiling} seconds"
            ) from None

    default = candidate.get("presigned_url_default_ttl")
    maximum = candidate.get("presigned_url_max_ttl")
    if default is not None and maximum is not None and int(default) > int(maximum):
        raise InvalidLimitSetting("presigned_url_default_ttl cannot exceed presigned_url_max_ttl")


def validate_mcp_limits(candidate: dict, *, read_cap_in_range: Callable[[int], bool]) -> None:
    """MCP settings require actual integers, including for the shared read cap."""
    if "mcp_global_max_read_bytes" in candidate:
        value = candidate["mcp_global_max_read_bytes"]
        if isinstance(value, bool) or not isinstance(value, int) or not read_cap_in_range(value):
            raise InvalidLimitSetting("mcp_global_max_read_bytes must be 1..10485760")
    for field, low, high in (
        ("mcp_summary_max_keys", 1_000, 1_000_000),
        ("mcp_summary_prefix_scan_pages", 1, 200),
        ("mcp_list_page_size", 1, 10_000),
        ("mcp_list_max_page_size", 1, 10_000),
    ):
        if field in candidate:
            value = candidate[field]
            if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
                raise InvalidLimitSetting(f"{field} must be {low}..{high}")
