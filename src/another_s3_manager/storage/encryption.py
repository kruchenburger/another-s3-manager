"""Server-side encryption rules of the Storage context (pure).

The one home of "which SSE parameters an S3 request of a role carries" and "may a role sign
temporary links". `config.resolve_role_encryption` reads the key variable and calls
`encryption_from_role`; the S3 client applies `sse_request_params` in a single botocore
handler. No other module names an SSE request parameter (tests enforce it).

Secrets: the SSE-C key and the KMS key ID never appear in an error text or a repr.
"""

import re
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


def parse_client_bool(value: object, default: bool) -> bool:
    """A role flag (`use_ssl`, `verify_ssl`, `path_style`) read exactly as the S3 client reads it."""
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        return value.strip().lower() in _TRUTHY
    return bool(value)


def _tls_off(role: Mapping) -> bool:
    endpoint = role.get("endpoint_url")
    if isinstance(endpoint, str) and endpoint.strip().lower().startswith("http://"):
        return True
    return not parse_client_bool(role.get("use_ssl"), True)


def _verify_off(role: Mapping) -> bool:
    """Certificate checks are on unless `verify_ssl` says otherwise (same reading as `use_ssl`)."""
    return not parse_client_bool(role.get("verify_ssl"), True)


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


def check_encryption_fields(role: Mapping) -> None:
    """Every encryption rule of a role except the key itself (its presence and length).

    Saves and config reloads run this, so a role whose SSE-C key variable isn't set yet can be
    saved; `encryption_from_role` adds the key check when a request needs the key.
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
    if mode == "SSE-KMS" and kms_key_id is not None:
        _check_kms_key_id(kms_key_id)
    if mode != "SSE-C":
        return
    if not isinstance(key_env, str) or not key_env:
        raise InvalidEncryption("sse_customer_key_env", "is required with sse_type SSE-C")
    if _tls_off(role):
        raise InvalidEncryption("endpoint", "SSE-C sends the key with every request; use an HTTPS endpoint")
    if _verify_off(role):
        # The key would go to a peer nobody checked; a self-signed endpoint is trusted via its CA.
        raise InvalidEncryption(
            "verify_ssl",
            "SSE-C sends the key with every request; keep certificate checks on "
            "(trust a self-signed endpoint with AWS_CA_BUNDLE)",
        )


def sse_key_env_for(role_name: object) -> str:
    """The one variable a config.json role may read its SSE-C key from: ASM_SSE_KEY_<ROLE>.

    <ROLE> is the role name upper-cased with every character outside A-Z and 0-9 turned
    into `_` (`team-a` -> `ASM_SSE_KEY_TEAM_A`). Binding the variable to the role's own name
    means an admin who controls a role's endpoint can't point it at another role's key,
    the s3manager `SSE_KEY` or any other secret: ASM would send that value to the endpoint.
    Renaming a role changes its variable. `SSE_KEY` belongs to the environment roles only.
    """
    return "ASM_SSE_KEY_" + re.sub(r"[^A-Z0-9]", "_", str(role_name).upper())


def check_key_variable(role: Mapping, *, from_env: bool) -> str | None:
    """The SSE-C key variable a role may read (None unless SSE-C with a variable named).

    `from_env`: an environment (s3manager) role, which reads `SSE_KEY`.
    """
    key_env = role.get("sse_customer_key_env")
    if role.get("sse_type") != "SSE-C" or key_env is None:
        return None
    if not from_env and not re.search(r"[A-Z0-9]", str(role.get("name")).upper()):
        raise InvalidEncryption(
            "name",
            "SSE-C reads its key from a variable named after the role, so the name needs "
            "a letter A-Z or a digit; rename the role",
        )
    expected = "SSE_KEY" if from_env else sse_key_env_for(role.get("name"))
    if key_env != expected:
        raise InvalidEncryption(
            "sse_customer_key_env",
            f"must be {expected}: a role reads its SSE-C key only from the variable named after it",
        )
    return expected


def check_customer_key(key_env: str, customer_key: bytes) -> None:
    """The SSE-C key read from `key_env` is exactly 32 bytes (the error names the variable only)."""
    if len(customer_key) != SSE_C_KEY_BYTES:
        raise InvalidEncryption(
            key_env, f"the SSE-C key must be exactly {SSE_C_KEY_BYTES} bytes (the value's UTF-8 bytes, not base64)"
        )


def encryption_from_role(role: Mapping, customer_key: bytes | None) -> Encryption:
    """Validate a role's `sse_*` fields and build its Encryption.

    `customer_key` is the SSE-C key the caller read from the variable the role names
    (`sse_customer_key_env`); it is ignored by the other modes, which refuse that field.
    """
    check_encryption_fields(role)
    mode = role.get("sse_type")
    if mode is None:
        return NO_ENCRYPTION
    if mode == "SSE-S3":
        return Encryption(mode="SSE-S3")
    kms_key_id = role.get("sse_kms_key_id")
    if mode == "SSE-KMS":
        return Encryption(mode="SSE-KMS", kms_key_id=kms_key_id)
    key_env = role["sse_customer_key_env"]
    if customer_key is None:
        raise InvalidEncryption(key_env, "is not set; it must hold the 32-byte SSE-C key")
    check_customer_key(key_env, customer_key)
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


def require_role_presign_allowed(role: Mapping) -> None:
    """The presign rule read from a role's fields: it depends on the mode only, never on the key.

    So it answers for a role whose SSE-C key variable isn't set yet, and builds no Encryption.
    """
    mode = role.get("sse_type")
    require_presign_allowed(Encryption(mode=mode if mode in SSE_MODES else None), role=str(role.get("name")))


# KMS key ARNs and alias ARNs, wherever a storage service quotes them.
_KMS_ARN = re.compile(r"arn:aws[a-z-]*:kms:[^\s'\"<>,;)]+")
REDACTED_KMS_KEY = "[KMS key]"


def redact_kms_key_ids(text: str, kms_key_id: str | None = None) -> str:
    """`text` without the role's configured KMS key ID or any KMS ARN (S3/KMS error messages quote them)."""
    if kms_key_id:
        text = text.replace(kms_key_id, REDACTED_KMS_KEY)
    return _KMS_ARN.sub(REDACTED_KMS_KEY, text)
