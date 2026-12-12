"""cloudlena/s3manager environment variables -> ASM role definitions and diagnostics.

The one home of the rule "an s3manager (v0.13.0) `environment:` block configures the same S3
accounts as ASM roles". Pure: it reads only the mapping it is given and imports the standard
library plus the stdlib-only name rules in `utils`; it never touches config, Access, boto3 or a
framework. `config.py` publishes the roles; the startup adapter logs the diagnostics.

Diagnostics never contain a secret value: every message comes from `_TEMPLATES`, whose
placeholders are variable names, instance names and enumerated (non-secret) values only.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass
from urllib.parse import urlsplit

from another_s3_manager.utils import is_valid_new_role_name, sanitize_bucket_name

# Go strconv.ParseBool accepts exactly these spellings (viper silently maps anything else to
# false; ASM refuses it instead, so `USE_SSL=yes` can never silently turn TLS off).
_GO_TRUE = frozenset({"1", "t", "T", "TRUE", "true", "True"})
_GO_FALSE = frozenset({"0", "f", "F", "FALSE", "false", "False"})
_GO_BOOL_SPELLINGS = "1, t, T, TRUE, true, True, 0, f, F, FALSE, false, False"

AWS_DEFAULT_ENDPOINT = "s3.amazonaws.com"
_VIRTUAL_HOST_SUFFIXES = ("amazonaws.com", "storage.googleapis.com")
# s3manager SSE_TYPE (exact, case-sensitive) -> the ASM role sse_type (ASM-85).
_SSE_TYPES = {"SSE": "SSE-S3", "KMS": "SSE-KMS", "SSE-C": "SSE-C"}
_COMPAT_VALUES = frozenset({"auto", "off"})

# Every per-instance setting s3manager v0.13.0 reads (S3_<n>_<suffix>); anything else is a typo.
_INSTANCE_SUFFIXES = frozenset(
    {
        "NAME",
        "ENDPOINT",
        "REGION",
        "ACCESS_KEY_ID",
        "SECRET_ACCESS_KEY",
        "USE_IAM",
        "IAM_ENDPOINT",
        "USE_SSL",
        "SKIP_SSL_VERIFICATION",
        "SIGNATURE_TYPE",
        "BUCKET_LOOKUP",
        "PUBLIC_URL",
        "PRESIGN_URL",
        "BUCKETS",
    }
)
_INSTANCE_VARIABLE = re.compile(r"S3_([0-9]+)_(.+)")

# Variables whose values are secrets: their values are never passed to a template.
SECRET_SUFFIXES = ("SECRET_ACCESS_KEY", "SSE_KEY")

# The one table of operator-facing messages. Placeholders: {var} variable name, {name} role
# name, {source} variable group, {value} an enumerated non-secret value (booleans,
# SIGNATURE_TYPE, BUCKET_LOOKUP, S3MANAGER_COMPAT, a bucket name).
_TEMPLATES = {
    # Refusals.
    "compat_invalid": "S3MANAGER_COMPAT must be 'auto' or 'off' (got {value!r})",
    "bool_invalid": "{var} must be one of " + _GO_BOOL_SPELLINGS + " (got {value!r})",
    "name_invalid": (
        "{var} must be a role name without surrounding spaces or commas (got {value!r}); rename the instance"
    ),
    "name_duplicate": "{var} repeats the role name {value!r}; every instance needs a unique S3_<n>_NAME",
    "endpoint_invalid": (
        "{var} must be host[:port], optionally with http:// or https://, without a path, query or user info"
    ),
    "endpoint_scheme_conflict": "{var} uses {value} but {other} says otherwise; make them agree or remove {other}",
    "key_missing": "please provide {var} for instance {name}",
    "signature_anonymous": (
        "{var}=Anonymous is not supported: ASM signs every request; provide access keys or set {prefix}USE_IAM=true"
    ),
    "signature_invalid": "{var} must be V4, V4Streaming or V2 (got {value!r})",
    "lookup_invalid": "{var} must be Auto, Path or DNS (got {value!r})",
    "bucket_name_invalid": "BUCKET_NAME contains an invalid bucket name {value!r}",
    "root_url_refused": (
        "ROOT_URL: ASM must be served at the root of its host name; use a separate host name instead of a "
        "path prefix and remove ROOT_URL"
    ),
    "public_url_collision": (
        "PUBLIC_URL is an s3manager object-link template; ASM uses PUBLIC_URL as its own address for single "
        "sign-on. Remove the template"
    ),
    # Warnings.
    "use_iam_keys_ignored": "{var} is ignored for role {name} because {prefix}USE_IAM=true",
    "iam_endpoint_ignored": (
        "{var} is ignored; set AWS_EC2_METADATA_SERVICE_ENDPOINT to point the AWS SDK at another metadata endpoint"
    ),
    "tls_verification_off": "TLS verification is off for role {name} ({var}=true)",
    "signature_v2": (
        "{var}=V2: ASM signs with SigV4; servers that accept only SigV2 will refuse requests from role {name}"
    ),
    "public_url_ignored": "{var} is ignored: ASM has no public object-link templates",
    "presign_url_ignored": "{var} is ignored: temporary links are signed for the endpoint ASM connects to",
    "buckets_ignored": (
        "{var} is ignored: ASM lists the buckets the credentials can see; use BUCKET_NAME or the role's "
        "bucket list to restrict access"
    ),
    "list_recursive_ignored": "LIST_RECURSIVE is ignored: ASM lists one folder level at a time; MCP list_files has recursive",
    "show_versions_ignored": "SHOW_VERSIONS is ignored: ASM shows only current object versions",
    "show_metadata_ignored": "SHOW_METADATA=false is ignored: ASM does not hide object metadata",
    "sse_c_key_missing": (
        "SSE_TYPE=SSE-C without SSE_KEY: these roles refuse their S3 requests until SSE_KEY "
        "(exactly 32 bytes) is set and ASM restarts"
    ),
    "sse_type_unknown": "SSE_TYPE has an unknown value and is ignored (s3manager treats it as off)",
    "sse_key_ignored": "SSE_KEY is ignored without SSE_TYPE; its value is not logged",
    "sse_key_ignored_with_sse": "SSE_KEY is ignored with SSE_TYPE=SSE; its value is not logged",
    "instance_bucket_name_ignored": (
        "{var} is ignored: s3manager has no per-instance bucket name; BUCKET_NAME (unnumbered) applies to every role"
    ),
    "instance_key_unknown": "{var} is ignored: s3manager has no per-instance setting {value}",
    "instance_not_read": (
        "{var} is ignored: instance {prefix}* is not read because {prefix}NAME is unset or an earlier "
        "instance in the S3_1_, S3_2_, ... sequence is missing"
    ),
    "timeout_ignored": (
        "TIMEOUT is ignored: ASM has no server read/write timeout; S3 calls use a 10 s connect and 30 s read timeout"
    ),
}


@dataclass(frozen=True)
class EnvBootstrap:
    """Result of reading an s3manager environment. `errors` non-empty => `roles == ()`."""

    active: bool
    roles: tuple[dict, ...] = ()
    warnings: tuple[str, ...] = ()
    errors: tuple[str, ...] = ()
    # Parallel to `roles`: the variable group each role comes from ("S3_1_*", ...).
    sources: tuple[str, ...] = ()

    def source_of(self, name: str) -> str:
        """The variable group that defines role `name` (for "change it and restart" messages)."""
        for role, source in zip(self.roles, self.sources):
            if role["name"] == name:
                return source
        return "the s3manager variables"


class _Report:
    def __init__(self) -> None:
        self.warnings: list[str] = []
        self.errors: list[str] = []

    def warn(self, key: str, **values: str) -> None:
        self.warnings.append(_TEMPLATES[key].format(**values))

    def refuse(self, key: str, **values: str) -> None:
        self.errors.append(_TEMPLATES[key].format(**values))


def _get(environ: Mapping[str, str], name: str) -> str:
    """viper semantics: an empty value is the same as unset."""
    return environ.get(name, "") or ""


def _bool(environ: Mapping[str, str], name: str, default: bool, report: _Report) -> tuple[bool, bool]:
    """(value, explicitly set). Only Go ParseBool spellings are accepted."""
    raw = _get(environ, name)
    if raw == "":
        return default, False
    if raw in _GO_TRUE:
        return True, True
    if raw in _GO_FALSE:
        return False, True
    report.refuse("bool_invalid", var=name, value=raw)
    return default, True


def _go_true(environ: Mapping[str, str], name: str) -> bool:
    return _get(environ, name) in _GO_TRUE


def is_active(environ: Mapping[str, str]) -> bool:
    """Compatibility applies only when an s3manager-specific variable is present (spec 1.5)."""
    if _get(environ, "S3MANAGER_COMPAT").strip().lower() == "off":
        return False
    return bool(
        _get(environ, "S3_1_NAME")
        or _get(environ, "ACCESS_KEY_ID")
        or _get(environ, "SECRET_ACCESS_KEY")
        or _go_true(environ, "USE_IAM")
    )


def _instances(environ: Mapping[str, str]) -> list[tuple[str, str]]:
    """(prefix, name) in s3manager's order, including the unnumbered-then-S3_2_ quirk."""
    instances: list[tuple[str, str]] = []
    n = 1
    if not _get(environ, "S3_1_NAME"):
        instances.append(("", "Default"))
        n = 2
    while _get(environ, f"S3_{n}_NAME"):
        instances.append((f"S3_{n}_", environ[f"S3_{n}_NAME"]))
        n += 1
    return instances


def _endpoint(prefix: str, environ: Mapping[str, str], report: _Report) -> tuple[str | None, str | None, bool]:
    """(endpoint_url or None for AWS, host for the Auto lookup, use_ssl)."""
    var = prefix + "ENDPOINT"
    ssl_var = prefix + "USE_SSL"
    use_ssl, ssl_explicit = _bool(environ, ssl_var, True, report)
    raw = _get(environ, var).strip()
    if raw in ("", AWS_DEFAULT_ENDPOINT):
        return None, None, use_ssl
    scheme = "https" if use_ssl else "http"
    rest = raw
    if "://" in raw:
        given, rest = raw.split("://", 1)
        given = given.lower()
        if given not in ("http", "https"):
            report.refuse("endpoint_invalid", var=var)
            return None, None, use_ssl
        if ssl_explicit and (given == "https") != use_ssl:
            report.refuse("endpoint_scheme_conflict", var=var, value=f"{given}://", other=ssl_var)
            return None, None, use_ssl
        scheme = given
        use_ssl = given == "https"
    try:
        parts = urlsplit(f"{scheme}://{rest}")
        host = parts.hostname
        parts.port  # noqa: B018 - raises ValueError on a malformed port
    except ValueError:
        report.refuse("endpoint_invalid", var=var)
        return None, None, use_ssl
    if (
        not host
        or parts.path not in ("", "/")
        or parts.query
        or parts.fragment
        or "@" in parts.netloc
        or "?" in rest
        or "#" in rest
    ):
        # Never echo the value: user info would be a credential.
        report.refuse("endpoint_invalid", var=var)
        return None, None, use_ssl
    return f"{scheme}://{parts.netloc}", host, use_ssl


def _role(prefix: str, name: str, environ: Mapping[str, str], report: _Report) -> dict:
    endpoint_url, host, use_ssl = _endpoint(prefix, environ, report)
    skip_verify, _ = _bool(environ, prefix + "SKIP_SSL_VERIFICATION", False, report)
    use_iam, _ = _bool(environ, prefix + "USE_IAM", False, report)
    access_key_id = _get(environ, prefix + "ACCESS_KEY_ID")
    secret_access_key = _get(environ, prefix + "SECRET_ACCESS_KEY")

    signature = _get(environ, prefix + "SIGNATURE_TYPE") or "V4"
    anonymous = signature == "Anonymous"
    if anonymous:
        report.refuse("signature_anonymous", var=prefix + "SIGNATURE_TYPE", prefix=prefix)
    elif signature == "V2":
        report.warn("signature_v2", var=prefix + "SIGNATURE_TYPE", name=name)
    elif signature not in ("V4", "V4Streaming"):
        report.refuse("signature_invalid", var=prefix + "SIGNATURE_TYPE", value=signature)

    role: dict = {"name": name}
    if use_iam:
        role["type"] = "default"
        for suffix in ("ACCESS_KEY_ID", "SECRET_ACCESS_KEY"):
            if _get(environ, prefix + suffix):
                report.warn("use_iam_keys_ignored", var=prefix + suffix, name=name, prefix=prefix)
    else:
        role["type"] = "credentials" if endpoint_url is None else "s3_compatible"
        if not anonymous:
            if not access_key_id:
                report.refuse("key_missing", var=prefix + "ACCESS_KEY_ID", name=name)
            if not secret_access_key:
                report.refuse("key_missing", var=prefix + "SECRET_ACCESS_KEY", name=name)
    role["description"] = "Set by environment variables ({})".format(f"{prefix}*" if prefix else "unnumbered")
    if not use_iam:
        role["access_key_id"] = access_key_id
        role["secret_access_key"] = secret_access_key
    region = _get(environ, prefix + "REGION").strip()
    if region:
        role["region"] = region
    if endpoint_url is not None:
        role["endpoint_url"] = endpoint_url
    role["use_ssl"] = use_ssl
    role["verify_ssl"] = not skip_verify
    if skip_verify:
        report.warn("tls_verification_off", var=prefix + "SKIP_SSL_VERIFICATION", name=name)

    lookup_var = prefix + "BUCKET_LOOKUP"
    lookup = (_get(environ, lookup_var) or "Auto").lower()
    if lookup == "path":
        role["addressing_style"] = "path"
    elif lookup == "dns":
        role["addressing_style"] = "virtual"
    elif lookup == "auto":
        # minio-go Auto: virtual-host style for AWS and Google Cloud Storage, path style elsewhere.
        if host is not None and not host.lower().endswith(_VIRTUAL_HOST_SUFFIXES):
            role["addressing_style"] = "path"
    else:
        report.refuse("lookup_invalid", var=lookup_var, value=_get(environ, lookup_var))

    if _get(environ, prefix + "IAM_ENDPOINT"):
        report.warn("iam_endpoint_ignored", var=prefix + "IAM_ENDPOINT")
    if _get(environ, prefix + "PRESIGN_URL"):
        report.warn("presign_url_ignored", var=prefix + "PRESIGN_URL")
    if _get(environ, prefix + "BUCKETS"):
        report.warn("buckets_ignored", var=prefix + "BUCKETS")
    public_url = _get(environ, prefix + "PUBLIC_URL")
    if public_url and prefix:
        report.warn("public_url_ignored", var=prefix + "PUBLIC_URL")
    elif "{key}" in public_url:
        # Unnumbered PUBLIC_URL is also ASM's own SSO origin; only an object-link template is s3manager's.
        if _get(environ, "OIDC_ISSUER"):
            report.refuse("public_url_collision")
        else:
            report.warn("public_url_ignored", var="PUBLIC_URL")
    return role


def _app_options(environ: Mapping[str, str], report: _Report) -> dict:
    """Instance-independent options: the fields they add to every role."""
    extra: dict = {}
    allow_delete, _ = _bool(environ, "ALLOW_DELETE", True, report)
    if not allow_delete:
        extra["allow_delete"] = False
    if _bool(environ, "LIST_RECURSIVE", False, report)[0]:
        report.warn("list_recursive_ignored")
    if _bool(environ, "SHOW_VERSIONS", False, report)[0]:
        report.warn("show_versions_ignored")
    if not _bool(environ, "SHOW_METADATA", True, report)[0]:
        report.warn("show_metadata_ignored")
    bucket_name = _get(environ, "BUCKET_NAME")
    if bucket_name:
        buckets: list[str] = []
        for item in bucket_name.split(","):
            if not item.strip():
                continue
            try:
                bucket = sanitize_bucket_name(item)
            except ValueError:
                report.refuse("bucket_name_invalid", value=item.strip())
                continue
            if bucket not in buckets:
                buckets.append(bucket)
        if buckets:
            extra["allowed_buckets"] = buckets
    # Fields only: the key length and the HTTPS rule are Storage rules, checked by config.
    sse_type = _get(environ, "SSE_TYPE")
    sse_key = _get(environ, "SSE_KEY")
    if sse_type == "SSE":
        extra["sse_type"] = _SSE_TYPES[sse_type]
        if sse_key:
            report.warn("sse_key_ignored_with_sse")
    elif sse_type == "KMS":
        extra["sse_type"] = _SSE_TYPES[sse_type]
        if sse_key:
            extra["sse_kms_key_id"] = sse_key
    elif sse_type == "SSE-C":
        # Fail closed per role: without the key every request of these roles is refused,
        # the instance (and its other roles) still starts.
        extra["sse_type"] = _SSE_TYPES[sse_type]
        extra["sse_customer_key_env"] = "SSE_KEY"
        if not sse_key:
            report.warn("sse_c_key_missing")
    else:
        if sse_type:
            report.warn("sse_type_unknown")
        if sse_key:
            report.warn("sse_key_ignored")
    if _get(environ, "TIMEOUT"):
        report.warn("timeout_ignored")
    if _get(environ, "ROOT_URL"):
        report.refuse("root_url_refused")
    # PORT is read by ASM itself (same default); TZ is a general process variable: both silent.
    return extra


def _unread_instance_variables(environ: Mapping[str, str], read_prefixes: set[str], report: _Report) -> None:
    """Name every set S3_<n>_* variable that no role reads (only the variable name is logged)."""
    for var in sorted(environ):
        match = _INSTANCE_VARIABLE.fullmatch(var)
        if not match or not _get(environ, var):
            continue
        prefix, suffix = f"S3_{match.group(1)}_", match.group(2)
        if suffix == "BUCKET_NAME":
            report.warn("instance_bucket_name_ignored", var=var)
        elif suffix not in _INSTANCE_SUFFIXES:
            report.warn("instance_key_unknown", var=var, value=suffix)
        elif prefix not in read_prefixes:
            report.warn("instance_not_read", var=var, prefix=prefix)


def parse_s3manager_env(environ: Mapping[str, str]) -> EnvBootstrap:
    """Read an s3manager environment; inactive (and silent) unless spec 1.5 activates it."""
    compat = _get(environ, "S3MANAGER_COMPAT").strip().lower()
    if compat and compat not in _COMPAT_VALUES:
        return EnvBootstrap(active=True, errors=(_TEMPLATES["compat_invalid"].format(value=compat),))
    if not is_active(environ):
        return EnvBootstrap(active=False)

    report = _Report()
    roles: list[dict] = []
    sources: list[str] = []
    seen: set[str] = set()
    for prefix, name in _instances(environ):
        name_var = f"{prefix}NAME"
        if prefix and not is_valid_new_role_name(name):
            report.refuse("name_invalid", var=name_var, value=name)
        elif name in seen:
            report.refuse("name_duplicate", var=name_var, value=name)
        seen.add(name)
        roles.append(_role(prefix, name, environ, report))
        sources.append(f"{prefix}*" if prefix else "the unnumbered variables (ENDPOINT, ACCESS_KEY_ID, ...)")

    _unread_instance_variables(environ, {prefix for prefix, _ in _instances(environ) if prefix}, report)
    extra = _app_options(environ, report)
    for role in roles:
        role.update(extra)
        if "allowed_buckets" in role:
            role["allowed_buckets"] = list(role["allowed_buckets"])

    if report.errors:
        return EnvBootstrap(active=True, warnings=tuple(report.warnings), errors=tuple(report.errors))
    return EnvBootstrap(
        active=True,
        roles=tuple(roles),
        warnings=tuple(report.warnings),
        sources=tuple(sources),
    )
