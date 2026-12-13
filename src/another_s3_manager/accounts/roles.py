"""Pure validation of storage role settings."""

from another_s3_manager.utils import sanitize_bucket_name


def validate_allowed_buckets(value: object) -> list[str] | None:
    """Return canonical names in order. Both null and an empty list leave the role unrestricted."""
    if value is None:
        return None
    if not isinstance(value, list):
        raise ValueError("allowed_buckets must be a list of bucket names or null")

    names = []
    seen = set()
    for index, item in enumerate(value):
        if not isinstance(item, str):
            raise ValueError(f"allowed_buckets[{index}] must be a string")
        try:
            name = sanitize_bucket_name(item)
        except ValueError as error:
            raise ValueError(f"allowed_buckets[{index}]: {error}") from None
        if name in seen:
            raise ValueError(f"allowed_buckets[{index}] duplicates an earlier bucket name")
        seen.add(name)
        names.append(name)
    return names
