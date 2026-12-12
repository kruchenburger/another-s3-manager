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
