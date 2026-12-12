"""Server-side encryption rules of the Storage context (pure).

The one home of "which SSE parameters an S3 request of a role carries" and "may a role sign
temporary links". `config.resolve_role_encryption` reads the key variable and calls
`encryption_from_role`; the S3 client applies `sse_request_params` in a single botocore
handler. No other module names an SSE request parameter (tests enforce it).

Secrets: the SSE-C key and the KMS key ID never appear in an error text or a repr.
"""

from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Literal

EncryptionMode = Literal["SSE-S3", "SSE-KMS", "SSE-C"]

SSE_MODES: tuple[EncryptionMode, ...] = ("SSE-S3", "SSE-KMS", "SSE-C")

# SSE-C uses AES-256: the key is exactly 32 raw bytes (the variable's UTF-8 bytes, not base64).
SSE_C_KEY_BYTES = 32
_KMS_KEY_ID_MAX = 2048

# Mirrors s3_client._parse_bool (pinned by a parity test): the TLS rule must read `use_ssl`
# exactly as the client that opens the connection does.
_TRUTHY = frozenset({"1", "true", "yes", "on"})


class InvalidEncryption(ValueError):
    """A role's encryption settings are refused.

    `field` names the role field (`sse_type`, `sse_kms_key_id`, `sse_customer_key_env`,
    `endpoint`) or the key variable; `reason` never contains a configured value.
    """

    def __init__(self, field_name: str, reason: str) -> None:
        super().__init__(f"{field_name}: {reason}")
        self.field = field_name
        self.reason = reason


class PresignUnavailable(Exception):
    """Temporary links can't carry the role's SSE-C key. Not a ValueError: adapters map it explicitly."""

    code = "PRESIGN_UNAVAILABLE"

    def __init__(self, role: str) -> None:
        super().__init__(
            f"Temporary links aren't available for role '{role}': "
            "its objects are encrypted with a customer key (SSE-C)."
        )
        self.role = role


@dataclass(frozen=True)
class Encryption:
    """A role's resolved server-side encryption; `mode=None` means off."""

    mode: EncryptionMode | None
    kms_key_id: str | None = field(default=None, repr=False)
    customer_key: bytes | None = field(default=None, repr=False)


NO_ENCRYPTION = Encryption(mode=None)


def _tls_off(role: Mapping) -> bool:
    endpoint = role.get("endpoint_url")
    if isinstance(endpoint, str) and endpoint.strip().lower().startswith("http://"):
        return True
    use_ssl = role.get("use_ssl")
    if use_ssl is None:
        return False
    if isinstance(use_ssl, bool):
        return not use_ssl
    if isinstance(use_ssl, str):
        return use_ssl.strip().lower() not in _TRUTHY
    return not bool(use_ssl)


def _check_kms_key_id(value: object) -> str:
    if (
        not isinstance(value, str)
        or not 1 <= len(value) <= _KMS_KEY_ID_MAX
        or any(char.isspace() or not char.isprintable() for char in value)
    ):
        raise InvalidEncryption(
            "sse_kms_key_id", f"must be 1 to {_KMS_KEY_ID_MAX} characters without whitespace or control characters"
        )
    return value


def encryption_from_role(role: Mapping, customer_key: bytes | None) -> Encryption:
    """Validate a role's `sse_*` fields and build its Encryption.

    `customer_key` is the SSE-C key the caller read from the variable the role names
    (`sse_customer_key_env`); it is ignored by the other modes, which refuse that field.
    """
    mode = role.get("sse_type")
    kms_key_id = role.get("sse_kms_key_id")
    key_env = role.get("sse_customer_key_env")
    if mode is not None and mode not in SSE_MODES:
        raise InvalidEncryption("sse_type", "must be SSE-S3, SSE-KMS or SSE-C")
    if kms_key_id is not None and mode != "SSE-KMS":
        raise InvalidEncryption("sse_kms_key_id", "is allowed only with sse_type SSE-KMS")
    if key_env is not None and mode != "SSE-C":
        raise InvalidEncryption("sse_customer_key_env", "is allowed only with sse_type SSE-C")
    if mode is None:
        return NO_ENCRYPTION
    if mode == "SSE-S3":
        return Encryption(mode="SSE-S3")
    if mode == "SSE-KMS":
        return Encryption(mode="SSE-KMS", kms_key_id=None if kms_key_id is None else _check_kms_key_id(kms_key_id))
    if not isinstance(key_env, str) or not key_env:
        raise InvalidEncryption("sse_customer_key_env", "is required with sse_type SSE-C")
    if customer_key is None or len(customer_key) != SSE_C_KEY_BYTES:
        raise InvalidEncryption(
            key_env, f"the SSE-C key must be exactly {SSE_C_KEY_BYTES} bytes (the value's UTF-8 bytes, not base64)"
        )
    if _tls_off(role):
        raise InvalidEncryption("endpoint", "SSE-C sends the key with every request; use an HTTPS endpoint")
    return Encryption(mode="SSE-C", customer_key=bytes(customer_key))


# Operations whose request carries the destination's encryption settings.
_WRITE_OPERATIONS = frozenset({"PutObject", "CreateMultipartUpload", "CopyObject"})
# SSE-C only: every request that reads or extends an SSE-C object repeats the key.
_SSE_C_KEY_OPERATIONS = frozenset(
    {
        "PutObject",
        "CreateMultipartUpload",
        "CopyObject",
        "UploadPart",
        "CompleteMultipartUpload",
        "UploadPartCopy",
        "HeadObject",
        "GetObject",
    }
)
# SSE-C only: copies read an SSE-C source, encrypted with the same key.
_SSE_C_COPY_SOURCE_OPERATIONS = frozenset({"CopyObject", "UploadPartCopy"})

# Every operation `sse_request_params` may answer for; the S3 client registers its handler on these.
SSE_OPERATIONS = tuple(sorted(_SSE_C_KEY_OPERATIONS))


def sse_request_params(enc: Encryption, operation: str) -> dict[str, str | bytes]:
    """The SSE request parameters an S3 `operation` of a role with `enc` carries ({} when none)."""
    if enc.mode in ("SSE-S3", "SSE-KMS"):
        if operation not in _WRITE_OPERATIONS:
            return {}
        if enc.mode == "SSE-S3":
            return {"ServerSideEncryption": "AES256"}
        params: dict[str, str | bytes] = {"ServerSideEncryption": "aws:kms"}
        if enc.kms_key_id is not None:
            params["SSEKMSKeyId"] = enc.kms_key_id
        return params
    if enc.mode == "SSE-C" and enc.customer_key is not None and operation in _SSE_C_KEY_OPERATIONS:
        params = {"SSECustomerAlgorithm": "AES256", "SSECustomerKey": enc.customer_key}
        if operation in _SSE_C_COPY_SOURCE_OPERATIONS:
            params["CopySourceSSECustomerAlgorithm"] = "AES256"
            params["CopySourceSSECustomerKey"] = enc.customer_key
        return params
    return {}


def presign_allowed(enc: Encryption) -> bool:
    """A temporary link can't send the SSE-C key headers; every other mode signs links as usual."""
    return enc.mode != "SSE-C"


def require_presign_allowed(enc: Encryption, *, role: str) -> None:
    """Raise PresignUnavailable (naming the role) when the role can't sign temporary links."""
    if not presign_allowed(enc):
        raise PresignUnavailable(role)
