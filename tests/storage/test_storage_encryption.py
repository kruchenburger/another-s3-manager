"""Storage encryption rule: role fields -> Encryption, request parameters and the presign rule (ASM-85)."""

import string

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from another_s3_manager import storage

KEY = b"k" * 32
KMS_ID = "arn:aws:kms:eu-central-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab"


def role(**fields):
    return {"name": "r", "type": "s3_compatible", "endpoint_url": "https://minio.example:9000", **fields}


def test_off_when_sse_type_absent():
    assert storage.encryption_from_role(role(), None) == storage.Encryption(mode=None)
    assert storage.encryption_from_role(role(sse_type=None), None).mode is None


@pytest.mark.parametrize(
    ("fields", "key", "expected"),
    [
        ({"sse_type": "SSE-S3"}, None, storage.Encryption(mode="SSE-S3")),
        ({"sse_type": "SSE-KMS"}, None, storage.Encryption(mode="SSE-KMS")),
        (
            {"sse_type": "SSE-KMS", "sse_kms_key_id": KMS_ID},
            None,
            storage.Encryption(mode="SSE-KMS", kms_key_id=KMS_ID),
        ),
        (
            {"sse_type": "SSE-C", "sse_customer_key_env": "SSE_KEY"},
            KEY,
            storage.Encryption(mode="SSE-C", customer_key=KEY),
        ),
    ],
)
def test_modes_parsed(fields, key, expected):
    assert storage.encryption_from_role(role(**fields), key) == expected


@pytest.mark.parametrize("value", ["SSE", "KMS", "sse-s3", "aws:kms", "AES256", "", 1, True])
def test_invalid_sse_type_refused(value):
    with pytest.raises(storage.InvalidEncryption) as caught:
        storage.encryption_from_role(role(sse_type=value), None)
    assert caught.value.field == "sse_type"
    assert str(caught.value) == "sse_type: must be SSE-S3, SSE-KMS or SSE-C"
    assert isinstance(caught.value, ValueError)


@pytest.mark.parametrize("mode", [None, "SSE-S3", "SSE-C"])
def test_kms_key_id_only_with_kms(mode):
    fields = {"sse_type": mode, "sse_kms_key_id": "alias/k"}
    if mode == "SSE-C":
        fields["sse_customer_key_env"] = "SSE_KEY"
    with pytest.raises(storage.InvalidEncryption) as caught:
        storage.encryption_from_role(role(**fields), KEY)
    assert str(caught.value) == "sse_kms_key_id: is allowed only with sse_type SSE-KMS"


@pytest.mark.parametrize("mode", [None, "SSE-S3", "SSE-KMS"])
def test_customer_key_env_only_with_sse_c(mode):
    with pytest.raises(storage.InvalidEncryption) as caught:
        storage.encryption_from_role(role(sse_type=mode, sse_customer_key_env="SSE_KEY"), KEY)
    assert str(caught.value) == "sse_customer_key_env: is allowed only with sse_type SSE-C"


def test_sse_c_requires_key_env():
    with pytest.raises(storage.InvalidEncryption) as caught:
        storage.encryption_from_role(role(sse_type="SSE-C"), KEY)
    assert str(caught.value) == "sse_customer_key_env: is required with sse_type SSE-C"


@pytest.mark.parametrize("value", ["alias/with space", "key\tid", "key\x00id", "k" * 2049, "", 42])
def test_kms_key_id_format_refused(value):
    with pytest.raises(storage.InvalidEncryption) as caught:
        storage.encryption_from_role(role(sse_type="SSE-KMS", sse_kms_key_id=value), None)
    assert str(caught.value) == (
        "sse_kms_key_id: must be 1 to 2048 characters without whitespace or control characters"
    )


def test_kms_key_id_length_bounds_accepted():
    for value in ("k", "k" * 2048):
        assert storage.encryption_from_role(role(sse_type="SSE-KMS", sse_kms_key_id=value), None).kms_key_id == value


@pytest.mark.parametrize("key", [b"k" * 31, b"k" * 33, "é" * 32, b""], ids=["31", "33", "32-char-multibyte", "0"])
def test_customer_key_must_be_32_bytes(key):
    if isinstance(key, str):
        key = key.encode("utf-8")  # 32 characters, 64 bytes
    with pytest.raises(storage.InvalidEncryption) as caught:
        storage.encryption_from_role(role(sse_type="SSE-C", sse_customer_key_env="ASM_SSE_KEY_A"), key)
    assert caught.value.field == "ASM_SSE_KEY_A"
    assert str(caught.value) == (
        "ASM_SSE_KEY_A: the SSE-C key must be exactly 32 bytes (the value's UTF-8 bytes, not base64)"
    )


def test_customer_key_missing_names_the_variable():
    with pytest.raises(storage.InvalidEncryption) as caught:
        storage.encryption_from_role(role(sse_type="SSE-C", sse_customer_key_env="ASM_SSE_KEY_A"), None)
    assert str(caught.value) == "ASM_SSE_KEY_A: is not set; it must hold the 32-byte SSE-C key"


def test_field_check_needs_no_key():
    """Saves validate SSE-C before its variable is set; the key is checked per request."""
    storage.check_encryption_fields(role(sse_type="SSE-C", sse_customer_key_env="ASM_SSE_KEY_A"))


@pytest.mark.parametrize("value", [False, "false", "0", "no", 0])
def test_sse_c_requires_certificate_checks(value):
    with pytest.raises(storage.InvalidEncryption) as caught:
        storage.encryption_from_role(role(sse_type="SSE-C", sse_customer_key_env="SSE_KEY", verify_ssl=value), KEY)
    assert caught.value.field == "verify_ssl"
    assert "AWS_CA_BUNDLE" in caught.value.reason


@pytest.mark.parametrize("value", [None, True, "true", "1"])
def test_sse_c_with_certificate_checks_accepted(value):
    fields = {} if value is None else {"verify_ssl": value}
    assert storage.encryption_from_role(role(sse_type="SSE-C", sse_customer_key_env="SSE_KEY", **fields), KEY)


@pytest.mark.parametrize("mode", ["SSE-S3", "SSE-KMS", None])
def test_unverified_tls_is_fine_without_a_customer_key(mode):
    storage.encryption_from_role(role(sse_type=mode, verify_ssl=False), None)


@pytest.mark.parametrize(
    ("mode", "allowed"), [("SSE-C", False), ("SSE-KMS", True), ("SSE-S3", True), (None, True), ("bogus", True)]
)
def test_role_presign_rule_reads_the_mode_only(mode, allowed):
    target = role(sse_type=mode)  # no key, no variable: the rule needs neither
    if allowed:
        storage.require_role_presign_allowed(target)
    else:
        with pytest.raises(storage.PresignUnavailable) as caught:
            storage.require_role_presign_allowed(target)
        assert caught.value.role == "r"


@pytest.mark.parametrize(
    "text",
    [
        f"Access denied for {KMS_ID} while encrypting",
        "The alias arn:aws:kms:us-east-1:111122223333:alias/team does not exist",
        "Key 'arn:aws-us-gov:kms:us-gov-west-1:111122223333:key/abc' is disabled",
    ],
)
def test_kms_arns_are_redacted(text):
    out = storage.redact_kms_key_ids(text)
    assert "arn:aws" not in out and "[KMS key]" in out


def test_configured_kms_key_id_is_redacted():
    out = storage.redact_kms_key_ids("KMS key asm-smoke-key is not found", "asm-smoke-key")
    assert out == "KMS key [KMS key] is not found"


@pytest.mark.parametrize(
    "fields",
    [
        {"endpoint_url": "http://minio:9000"},
        {"endpoint_url": "HTTP://minio:9000"},
        {"endpoint_url": "https://minio:9000", "use_ssl": False},
        {"endpoint_url": "https://minio:9000", "use_ssl": "false"},
        {"type": "credentials", "endpoint_url": None, "use_ssl": False},
    ],
)
def test_sse_c_requires_https(fields):
    with pytest.raises(storage.InvalidEncryption) as caught:
        storage.encryption_from_role(role(sse_type="SSE-C", sse_customer_key_env="SSE_KEY", **fields), KEY)
    assert caught.value.field == "endpoint"
    assert caught.value.reason == "SSE-C sends the key with every request; use an HTTPS endpoint"


@pytest.mark.parametrize(
    "fields",
    [
        {"type": "credentials", "endpoint_url": None},  # the AWS default endpoint
        {"type": "default"},
        {"endpoint_url": "https://minio:9000", "use_ssl": True},
        {"endpoint_url": "https://minio:9000", "use_ssl": "true"},
    ],
)
def test_sse_c_over_https_accepted(fields):
    base = {"name": "r", "sse_type": "SSE-C", "sse_customer_key_env": "SSE_KEY", **fields}
    assert storage.encryption_from_role(base, KEY).mode == "SSE-C"


@pytest.mark.parametrize("value", [None, True, False, "1", "true", " yes ", "on", "0", "no", "", 0, 1, "off"])
@pytest.mark.parametrize("default", [True, False])
def test_parse_client_bool_matches_the_s3_client(value, default):
    from another_s3_manager.s3_client import _parse_bool

    assert storage.parse_client_bool(value, default) is _parse_bool(value, default)


@pytest.mark.parametrize("value", [None, True, False, "1", "true", "TRUE", " yes ", "on", "0", "false", "no", "", 0, 1])
def test_use_ssl_reading_matches_the_s3_client(value):
    """The HTTPS rule reads use_ssl exactly as s3_client builds the connection (parity guard)."""
    from another_s3_manager.s3_client import _parse_bool

    fields = {"sse_type": "SSE-C", "sse_customer_key_env": "SSE_KEY", "type": "default", "use_ssl": value}
    tls = _parse_bool(value, True)
    if tls:
        assert storage.encryption_from_role(fields, KEY).mode == "SSE-C"
    else:
        with pytest.raises(storage.InvalidEncryption):
            storage.encryption_from_role(fields, KEY)


S3 = storage.Encryption(mode="SSE-S3")
KMS_DEFAULT = storage.Encryption(mode="SSE-KMS")
KMS = storage.Encryption(mode="SSE-KMS", kms_key_id="alias/k")
SSEC = storage.Encryption(mode="SSE-C", customer_key=KEY)
ALG_KEY = {"SSECustomerAlgorithm": "AES256", "SSECustomerKey": KEY}
ALG_KEY_CS = {**ALG_KEY, "CopySourceSSECustomerAlgorithm": "AES256", "CopySourceSSECustomerKey": KEY}
PUT_S3 = {"ServerSideEncryption": "AES256"}
PUT_KMS = {"ServerSideEncryption": "aws:kms", "SSEKMSKeyId": "alias/k"}
PUT_KMS_DEFAULT = {"ServerSideEncryption": "aws:kms"}

# The spec table, written out by hand: (operation, SSE-S3, SSE-KMS with key, SSE-KMS default, SSE-C).
TABLE = [
    ("PutObject", PUT_S3, PUT_KMS, PUT_KMS_DEFAULT, ALG_KEY),
    ("CreateMultipartUpload", PUT_S3, PUT_KMS, PUT_KMS_DEFAULT, ALG_KEY),
    ("CopyObject", PUT_S3, PUT_KMS, PUT_KMS_DEFAULT, ALG_KEY_CS),
    ("UploadPart", {}, {}, {}, ALG_KEY),
    ("CompleteMultipartUpload", {}, {}, {}, ALG_KEY),
    ("UploadPartCopy", {}, {}, {}, ALG_KEY_CS),
    ("HeadObject", {}, {}, {}, ALG_KEY),
    ("GetObject", {}, {}, {}, ALG_KEY),
    ("ListObjectsV2", {}, {}, {}, {}),
    ("DeleteObject", {}, {}, {}, {}),
    ("DeleteObjects", {}, {}, {}, {}),
    ("ListBuckets", {}, {}, {}, {}),
    ("HeadBucket", {}, {}, {}, {}),
    ("AbortMultipartUpload", {}, {}, {}, {}),
]


@pytest.mark.parametrize(("operation", "s3", "kms", "kms_default", "ssec"), TABLE)
def test_request_params_table(operation, s3, kms, kms_default, ssec):
    assert storage.sse_request_params(S3, operation) == s3
    assert storage.sse_request_params(KMS, operation) == kms
    assert storage.sse_request_params(KMS_DEFAULT, operation) == kms_default
    assert storage.sse_request_params(SSEC, operation) == ssec
    assert storage.sse_request_params(storage.NO_ENCRYPTION, operation) == {}


def test_sse_operations_are_exactly_the_operations_with_params():
    with_params = {op for op, *modes in TABLE if any(modes)}
    assert set(storage.SSE_OPERATIONS) == with_params


@pytest.mark.parametrize("operation", storage.SSE_OPERATIONS)
def test_request_params_are_model_members(operation):
    """Every parameter exists in the pinned botocore S3 model for its operation."""
    import botocore.session

    model = botocore.session.get_session().get_service_model("s3")
    members = set(model.operation_model(operation).input_shape.members)
    for enc in (S3, KMS, SSEC):
        assert set(storage.sse_request_params(enc, operation)) <= members


def test_presign_allowed():
    assert storage.presign_allowed(storage.NO_ENCRYPTION)
    assert storage.presign_allowed(S3) and storage.presign_allowed(KMS)
    assert not storage.presign_allowed(SSEC)
    storage.require_presign_allowed(KMS, role="r")
    with pytest.raises(storage.PresignUnavailable) as caught:
        storage.require_presign_allowed(SSEC, role="team-a")
    assert caught.value.code == "PRESIGN_UNAVAILABLE"
    assert str(caught.value) == (
        "Temporary links aren't available for role 'team-a': its objects are encrypted with a customer key (SSE-C)."
    )
    assert not isinstance(caught.value, ValueError)


def test_repr_hides_key_material():
    text = repr(storage.Encryption(mode="SSE-C", customer_key=b"Z" * 32)) + repr(
        storage.Encryption(mode="SSE-KMS", kms_key_id="alias/secret-kms-id")
    )
    assert "ZZZZ" not in text and "secret-kms-id" not in text
    assert "SSE-C" in text and "SSE-KMS" in text


# "Q9" never occurs in a message, so a found value can only be an echo.
VALUE = st.text(alphabet=string.ascii_letters + string.digits + "/:-_ \t", max_size=80).map(lambda v: "Q9" + v)


@settings(max_examples=80, deadline=None)
@given(value=VALUE, key=st.binary(min_size=8, max_size=64), mode=st.sampled_from(["SSE-KMS", "SSE-C", "bogus"]))
def test_errors_never_contain_values(value, key, mode):
    """Whatever is refused, the message names fields and variables only."""
    candidates = [
        role(sse_type=mode, sse_kms_key_id=value),
        role(sse_type=mode, sse_customer_key_env="SSE_KEY", endpoint_url="http://h"),
        role(sse_type=value),
    ]
    for candidate in candidates:
        try:
            storage.encryption_from_role(candidate, key)
        except storage.InvalidEncryption as error:
            text = str(error)
            assert "Q9" not in text
            assert repr(key) not in text and key.hex() not in text
