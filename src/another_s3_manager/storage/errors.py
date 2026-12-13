"""Storage context errors. Adapters translate them into their own answers."""


class InvalidPath(ValueError):
    """A rejected S3 key, folder path or search prefix.

    ``str(error)`` is exactly the text the adapters already expose: the human message for the
    web legacy rules and the bare code for the exact (move/folder) rules, which Pydantic
    validators surface and the web move routes map by code. It stays a ``ValueError`` so the
    existing ``except ValueError`` mappings and Pydantic validators keep working.
    """

    def __init__(self, code: str, message: str | None = None) -> None:
        super().__init__(message if message is not None else code)
        self.code = code


class UploadTooLarge(Exception):
    """An upload above the size limit. Deliberately NOT a ValueError: no catch-all may swallow it."""

    def __init__(self, size: int, limit: int) -> None:
        super().__init__(f"upload of {size} bytes exceeds the limit of {limit} bytes")
        self.size = size
        self.limit = limit


class ReadTooLarge(Exception):
    """An object read above the caller's read cap. NOT a ValueError: no catch-all may swallow it.

    ``size`` is the object's size when the storage reported it, else the number of bytes
    actually received (a lower bound: reads stop at ``limit + 1`` bytes).
    """

    def __init__(self, size: int, limit: int) -> None:
        super().__init__(f"object of {size} bytes exceeds the read limit of {limit} bytes")
        self.size = size
        self.limit = limit


class PresignedTtlOutOfRange(Exception):
    """A requested presigned-link lifetime outside [minimum, maximum]. NOT a ValueError."""

    def __init__(self, minimum: int, maximum: int) -> None:
        super().__init__(f"expires_in must be between {minimum} and {maximum} seconds")
        self.minimum = minimum
        self.maximum = maximum
