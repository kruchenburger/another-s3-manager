"""Metadata rules for uploaded objects."""

from collections.abc import Collection
from pathlib import Path


def upload_content_disposition(key: str, inline_extensions: Collection[str]) -> str | None:
    """Set inline for configured extensions and leave the header unset otherwise."""
    if not inline_extensions:
        return None
    extension = Path(key).suffix.lstrip(".").lower()
    return "inline" if extension in inline_extensions else None
