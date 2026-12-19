"""Transport-independent access denials."""


class AccessDenied(PermissionError):
    """Keep legacy PermissionError handling and message text intact."""

    def __init__(self, code: str, message: str, details: dict | None = None) -> None:
        self.code = code
        self.message = message
        self.details = details if details is not None else {}
        super().__init__(message)


class InvalidUsername(ValueError):
    """A new username cannot be stored on all supported databases."""


class TokenError(ValueError):
    """A PAT management refusal, compatible with the repository's ValueError API."""

    def __init__(self, code: str, message: str) -> None:
        self.code = code
        self.message = message
        super().__init__(message)


class AuthenticationError(AccessDenied):
    """A credential refusal, translated by the calling transport adapter."""


class ConfigurationChanged(Exception):
    """The configuration a write was decided on is no longer the published one; nothing was written.

    Access decides again and retries a few times. Only a configuration that keeps changing gets
    past the retries, so adapters answer "try again" and never a credential refusal.
    """

    code = "CONFIG_UNAVAILABLE"
    # What the stopped request left in the storage: a sentence for the client, set by Storage.
    left_behind = ""

    def public_message(self) -> str:
        return f"The configuration is being changed. Try again in a moment. {self.left_behind}".rstrip()

    def public_detail(self) -> dict[str, str]:
        return {"code": self.code, "message": self.public_message()}


CURRENT_ACCOUNT_DENIALS = frozenset(
    {
        "ACCOUNT_DISABLED",
        "ACCOUNT_REPLACED",
        "SESSION_EPOCH_MISMATCH",
        "SSO_AUTHZ_EXPIRED",
    }
)


class OAuthError(Exception):
    """An MCP OAuth refusal with a fixed code; never carries submitted values.

    `redirectable` marks a refusal the web adapter sends back to the client's
    validated redirect URI (`redirect`, built by Access only); otherwise the
    adapter answers with its own error page or JSON. `reason` refines a code
    (for example why an account may not connect).
    """

    def __init__(
        self,
        code: str,
        description: str = "",
        redirectable: bool = False,
        *,
        redirect: str | None = None,
        reason: str | None = None,
    ) -> None:
        self.code = code
        self.description = description
        self.redirectable = redirectable and redirect is not None
        self.redirect = redirect
        self.reason = reason
        super().__init__(code)
