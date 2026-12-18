"""
Utility functions for validation and sanitization
"""

import re
from typing import Optional, Union


def sanitize_bucket_name(bucket_name: str) -> str:
    """
    Sanitize S3 bucket name.

    Args:
        bucket_name: Bucket name to sanitize

    Returns:
        Sanitized bucket name

    Raises:
        ValueError: If bucket name is invalid
    """
    if not bucket_name:
        raise ValueError("Bucket name cannot be empty")

    bucket_name = bucket_name.strip()

    # Basic S3 bucket name validation
    if len(bucket_name) < 3 or len(bucket_name) > 63:
        raise ValueError("Bucket name must be between 3 and 63 characters")

    # Check for invalid characters (S3 bucket names can contain lowercase letters, numbers, dots, and hyphens)
    # Must start and end with letter or number
    if not re.match(r"^[a-z0-9][a-z0-9\-\.]*[a-z0-9]$|^[a-z0-9]$", bucket_name.lower()):
        raise ValueError("Invalid bucket name format")

    return bucket_name.lower()


def is_valid_new_role_name(name: object) -> bool:
    """The one rule for a newly defined role name (POST /api/config and s3manager env roles).

    Non-empty, no surrounding whitespace and no comma (grants and lists are comma-joined).
    """
    return isinstance(name, str) and bool(name) and name == name.strip() and "," not in name


# First path segments ASM serves at its root. A base path may not start with one: ASM accepts
# requests both with and without the base (spec ASM-86), and only a non-colliding first
# segment keeps the two unambiguous. tests/test_reserved_base_segments.py keeps this list
# complete against the FastAPI routes, the SPA router and frontend/public/.
RESERVED_BASE_SEGMENTS = frozenset(
    {
        "api",
        "mcp",
        "health",
        "metrics",
        "assets",
        "favicon.ico",
        "docs",
        "redoc",
        "openapi.json",
        "login",
        "r",
        "admin",
        "change-password",
        "api-tokens",
        # MCP OAuth (1.8.0): /oauth/* and the RFC 8414 / RFC 9728 well-known documents.
        "oauth",
        ".well-known",
    }
)
_BASE_PATH_SEGMENT = re.compile(r"[A-Za-z0-9._~-]+")
_BASE_PATH_MAX_LENGTH = 256


def normalize_base_path(value: str) -> str:
    """The one syntax rule for a sub-path ASM is served under (BASE_PATH, s3manager ROOT_URL).

    Returns "" (served at the root) or "/seg[/seg...]" without a trailing slash: whitespace
    stripped, "" or "/" means the root, one trailing "/" trimmed and a leading "/" added
    (s3manager turns "teamx" into "/teamx"). Raises ValueError with the reason (never
    naming the variable: the caller does) for a URL, a query or fragment, an empty, "." or
    ".." segment, a character outside [A-Za-z0-9._~-] (no percent-encoding), more than 256
    characters, or a first segment ASM serves at its root (RESERVED_BASE_SEGMENTS).
    """
    path = (value or "").strip()
    if path in ("", "/"):
        return ""
    if "://" in path or path.startswith("//"):
        raise ValueError("must be a path such as /teamx, not a URL")
    if "?" in path or "#" in path:
        raise ValueError("must be a path without a query or fragment")
    if path.endswith("/"):
        path = path[:-1]
    if not path.startswith("/"):
        path = "/" + path
    if len(path) > _BASE_PATH_MAX_LENGTH:
        raise ValueError(f"must be at most {_BASE_PATH_MAX_LENGTH} characters")
    segments = path[1:].split("/")
    for segment in segments:
        if segment in ("", ".", ".."):
            raise ValueError("must not contain an empty, '.' or '..' segment")
        if not _BASE_PATH_SEGMENT.fullmatch(segment):
            raise ValueError("may contain only letters, digits and . _ ~ - in each segment")
    if segments[0].lower() in RESERVED_BASE_SEGMENTS:
        raise ValueError(f"must not start with /{segments[0]}: ASM serves that path itself")
    return path


def validate_role_name(role_name: Optional[str]) -> Optional[str]:
    """
    Validate role name.

    Args:
        role_name: Role name to validate

    Returns:
        Validated role name or None
    """
    if not role_name:
        return None

    role_name = role_name.strip()
    if not role_name:
        return None

    # Basic validation - no special characters
    if re.search(r'[<>:"|?*\x00-\x1f]', role_name):
        raise ValueError("Invalid role name: contains invalid characters")

    return role_name


def format_boto_error(error: Union[Exception, BaseException]) -> str:
    """
    Extract user-friendly error message from botocore/boto3 exceptions.

    Args:
        error: Exception from botocore/boto3

    Returns:
        User-friendly error message
    """
    # Handle specific botocore exceptions
    error_type = type(error).__name__
    error_message = str(error)

    # Check for SSO token errors - this is the most common case
    if "UnauthorizedSSOTokenError" in error_type:
        return "AWS SSO session has expired or is invalid. Please run 'aws sso login' with the corresponding profile to refresh your session."

    # Check for SSO-related messages in the error text
    if "SSO" in error_message and ("expired" in error_message.lower() or "invalid" in error_message.lower()):
        # Try to extract profile name if mentioned
        if "profile" in error_message.lower():
            return "AWS SSO session has expired or is invalid. Please run 'aws sso login' with the corresponding profile to refresh your session."
        return "AWS SSO session has expired or is invalid. Please run 'aws sso login' to refresh your session."

    # Check for generic expired credentials that require re-authentication
    lower_message = error_message.lower()
    expired_phrases = [
        "token is expired",
        "token expired",
        "expiredtoken",
        "basic claim validations",
        "credentials have expired",
        "session expired",
    ]
    if any(phrase in lower_message for phrase in expired_phrases):
        return (
            "AWS credentials have expired and automatic refresh failed. "
            "Please re-authenticate the container or refresh the service account token."
        )

    # Check for credential errors
    if "InvalidAccessKeyId" in error_message or "InvalidAccessKeyId" in error_type:
        return "Invalid AWS Access Key ID. Please check your credentials."

    if "SignatureDoesNotMatch" in error_message or "SignatureDoesNotMatch" in error_type:
        return "AWS credentials signature mismatch. Please check your secret access key."

    if "NoCredentialsError" in error_type or "Unable to locate credentials" in error_message:
        return "AWS credentials not found. Please configure your credentials."

    # Handle ClientError with error codes
    if hasattr(error, "response"):
        error_code = error.response.get("Error", {}).get("Code", "")
        error_msg = error.response.get("Error", {}).get("Message", "")

        if error_code == "AccessDenied":
            # Check if this is an assume role error
            if "assume" in error_message.lower() or "AssumeRole" in error_type:
                return (
                    f"Access denied when trying to assume IAM role. "
                    f"Check that the pod/service account has sts:AssumeRole permission for the target role. "
                    f"Error: {error_msg}"
                    if error_msg
                    else "Access denied. Check IAM permissions for role assumption."
                )
            return f"Access denied: {error_msg}" if error_msg else "Access denied. Check your IAM permissions."

        if error_code == "NoSuchBucket":
            return f"Bucket not found: {error_msg}" if error_msg else "Bucket not found."

        if error_code == "NoSuchKey":
            return f"Object not found: {error_msg}" if error_msg else "Object not found."

        if error_code == "InvalidAccessKeyId":
            return "Invalid AWS Access Key ID. Please check your credentials."

        if error_code == "SignatureDoesNotMatch":
            return "AWS credentials signature mismatch. Please check your secret access key."

        # Return the error message from AWS if available
        if error_msg:
            return error_msg

    # For other exceptions, try to extract meaningful message
    # Remove common prefixes that don't add value
    message = error_message

    # Try to extract just the error description
    if "operation:" in message:
        parts = message.split("operation:")
        if len(parts) > 1:
            message = parts[-1].strip()

    # Clean up the message
    message = message.strip()
    if message.startswith("An error occurred"):
        # Try to extract the actual error message
        if ":" in message:
            message = message.split(":", 1)[-1].strip()

    return message if message else "An error occurred while accessing AWS services."


def format_content_disposition(filename: str) -> str:
    """
    Format Content-Disposition header with UTF-8 support (RFC 5987).

    Args:
        filename: Filename that may contain non-ASCII characters

    Returns:
        Properly formatted Content-Disposition header value
    """
    # Create ASCII-safe fallback filename (replace non-ASCII with underscore)
    ascii_filename = filename.encode("ascii", "replace").decode("ascii").replace("?", "_")

    # URL-encode the UTF-8 filename for RFC 5987 format
    # Encode filename to UTF-8 bytes, then percent-encode each byte
    utf8_bytes = filename.encode("utf-8")
    # Convert bytes to percent-encoded string (each byte becomes %XX)
    utf8_filename = "".join(f"%{b:02X}" for b in utf8_bytes)

    # Use RFC 5987 format: filename="fallback"; filename*=UTF-8''encoded
    return f"attachment; filename=\"{ascii_filename}\"; filename*=UTF-8''{utf8_filename}"


def validate_password(password: str, policy: dict) -> list[str]:
    """Validate a password against the configured policy.

    Args:
        password: The plaintext password to check.
        policy: A dict with optional keys password_min_length, password_min_uppercase,
                password_min_lowercase, password_min_digits, password_min_special.
                Missing keys are treated as 0 (not required).

    Returns:
        List of human-readable failure strings. Empty list means the password
        meets every required minimum.

    Notes:
        - 0 for any field disables that requirement.
        - Length is total len(password) including any whitespace.
        - "Special" = any character that is not a letter or digit (spaces count).
        - Letter classes follow Python's str.isupper / str.islower (Unicode-aware).
    """
    failures: list[str] = []

    min_length = policy.get("password_min_length", 0)
    if min_length > 0 and len(password) < min_length:
        failures.append(f"password_min_length: need {min_length}, got {len(password)}")

    min_upper = policy.get("password_min_uppercase", 0)
    if min_upper > 0:
        upper_count = sum(1 for c in password if c.isupper())
        if upper_count < min_upper:
            failures.append(f"password_min_uppercase: need {min_upper}, got {upper_count}")

    min_lower = policy.get("password_min_lowercase", 0)
    if min_lower > 0:
        lower_count = sum(1 for c in password if c.islower())
        if lower_count < min_lower:
            failures.append(f"password_min_lowercase: need {min_lower}, got {lower_count}")

    min_digits = policy.get("password_min_digits", 0)
    if min_digits > 0:
        digit_count = sum(1 for c in password if c.isdigit())
        if digit_count < min_digits:
            failures.append(f"password_min_digits: need {min_digits}, got {digit_count}")

    min_special = policy.get("password_min_special", 0)
    if min_special > 0:
        special_count = sum(1 for c in password if not c.isalnum())
        if special_count < min_special:
            failures.append(f"password_min_special: need {min_special}, got {special_count}")

    return failures
